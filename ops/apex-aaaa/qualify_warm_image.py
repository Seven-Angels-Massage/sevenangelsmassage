"""Container qualification only; never shipped in the runtime image.

Run with network=none and no credentials. Real Runtime/Service, fake coordinator
and provider sinks. This does NOT qualify actual provider fencing or DO durability.
"""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from http.client import HTTPConnection
from threading import RLock, Thread
from time import monotonic, sleep
from unittest.mock import Mock
from uuid import uuid4
import hashlib
import hmac
import json
import os
import resource
import secrets

import controller as dns
import warm_admission
import warm_broker_entrypoint
import warm_runtime as wr
import warm_service as ws
import warm_shadow


def main():
    start = monotonic()
    base = datetime.now(timezone.utc) - timedelta(seconds=15)
    stamp = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    numbers = (32, 4, 25)
    initial = {str(n): {"mode": "START", "revision": stamp(base)} for n in numbers}
    state = {"desired": deepcopy(initial), "applied": deepcopy(initial),
             "active": None, "owner": "northflank", "epoch": 1, "writes": []}
    lock = RLock()
    ticks = []
    discoveries = []

    def states():
        with lock:
            return {int(n): dns.MaintenanceState("closed" if a["mode"] == "STOP" else "open",
                    closed_at=a["revision"] if a["mode"] == "STOP" else None,
                    updated_at=a["revision"]) for n, a in state["desired"].items()}

    def rpc(command):
        with lock:
            if command["op"] == "observe":
                assert command["control"] == warm_admission.validated_vector(states())
                return {"epoch": state["epoch"]}
            assert command["op"] == "status"
            return deepcopy(state)

    class Sinks:
        def ordinary_normal(self):
            return {}, True

        def switch(self, number, value, **kwargs):
            mode = "STOP" if value.state == "closed" else "START"
            if number != 32 and mode == "START":
                assert kwargs["desired"] == {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}
            with lock:
                assert state["owner"] == "northflank"
                state["writes"].append((number, mode))
                state["applied"][str(number)] = deepcopy(state["desired"][str(number)])
                state["epoch"] += 1
            return {}, True

    def discover(number):
        discoveries.append(number)
        return {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}

    runtime = wr.Runtime(actor="northflank", rpc=rpc, read_states=states,
                         reserved=Sinks(), discover_managed=discover, managed_history=lambda _: ())
    real_tick = runtime.tick

    def tick(*, scheduled):
        answer = real_tick(scheduled=scheduled)
        ticks.append((scheduled, answer.status))
        if scheduled:
            print("SCHEDULED", answer.status, flush=True)
        return answer

    runtime.tick = tick
    reporter = Mock()
    reporter.switch.pending.return_value = []
    reporter.drain.return_value = (0, ())
    reporter.deliver_switch_page.return_value = 0
    secret = secrets.token_bytes(32)
    service = ws.Service(runtime, reporter, rpc=rpc, actor="northflank", secret=secret)
    server = ws.Server(("127.0.0.1", 0), service)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)

    def request(method, path, headers=None, body=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def wait(predicate, limit=12):
        until = monotonic() + limit
        while not predicate() and monotonic() < until:
            sleep(.025)
        assert predicate(), "qualification deadline"

    pid = os.getpid()

    def health():
        assert os.getpid() == pid and service.alive()
        assert request("GET", "/health") == 204

    def switch(number, mode, revision, expect_write=True):
        body = json.dumps({"repository": {"full_name": warm_shadow.REPOSITORY,
                         "id": warm_shadow.REPOSITORY_ID},
                         "action": "closed" if mode == "STOP" else "reopened",
                         "issue": {"number": number, "id": warm_shadow.ISSUES[number],
                         "state": "closed" if mode == "STOP" else "open",
                         "closed_at": revision if mode == "STOP" else None,
                         "updated_at": revision}}).encode()
        headers = {"X-Hub-Signature-256": "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest(),
                   "X-GitHub-Event": "issues", "X-GitHub-Delivery": str(uuid4())}
        assert request("POST", ws.WEBHOOK_PATH, {**headers, "X-Hub-Signature-256": "bad"}, body) == 403
        with lock:
            state["desired"][str(number)] = {"mode": mode, "revision": revision}
            before = len(state["writes"])
        count = len(ticks)
        began = monotonic()
        assert request("POST", ws.WEBHOOK_PATH, headers, body) == 204
        ack = monotonic() - began
        if expect_write:
            wait(lambda: state["applied"][str(number)] == state["desired"][str(number)])
            assert len(state["writes"]) == before + 1
        else:
            wait(lambda: len(ticks) > count and ticks[-1][1] == "standby")
            assert len(state["writes"]) == before
        assert request("POST", ws.WEBHOOK_PATH, headers, body) == 204
        health()
        print("SIMULATED", number, mode, "ack_ms", round(ack*1000, 2),
              "elapsed_s", round(monotonic()-began, 3), "pid", pid, flush=True)

    # Explicit default path rejects an unconfigured service without contacting a provider.
    assert warm_broker_entrypoint.main(["--check-config"]) == 2
    service.start()
    thread.start()
    try:
        wait(lambda: bool(ticks))
        health()
        print("INITIAL_HEALTH", round(monotonic()-start, 3), "pid", pid, flush=True)
        for i, number in enumerate(numbers, 1):
            switch(number, "STOP", stamp(base + timedelta(seconds=i)))
        assert discoveries == []
        assert all(row["mode"] == "STOP" for row in state["applied"].values())
        # A full real scheduled interval with ALL record groups stopped. Same
        # listener, same threads, same process, no repeat withdrawals/discovery.
        stopped_at = monotonic()
        scheduled_at = sum(x[0] for x in ticks)
        while monotonic() - stopped_at < 60:
            health()
            assert len(state["writes"]) == 3 and not discoveries
            sleep(1)
        wait(lambda: sum(x[0] for x in ticks) > scheduled_at)
        assert len(state["writes"]) == 3 and not discoveries
        print("ALL_STOPPED_HOT_60S_PASS", "pid", pid, flush=True)
        resumed = datetime.now(timezone.utc) - timedelta(seconds=5)
        for i, number in enumerate(numbers, 1):
            switch(number, "START", stamp(resumed + timedelta(seconds=i)))
        assert discoveries == [4, 25]
        assert state["writes"] == [(n, "STOP") for n in numbers] + [(n, "START") for n in numbers]
        assert all(row["mode"] == "START" for row in state["applied"].values())
        print("SIX_PASS_SAME_PID", pid, flush=True)
        # Non-owner is still hot, but cannot apply new requested control state.
        with lock:
            state["owner"] = "actions"
        switch(32, "STOP", stamp(datetime.now(timezone.utc)), expect_write=False)
        assert len(state["writes"]) == 6
        print("STANDBY_NO_WRITE_PASS", "peak_rss_kib", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, flush=True)
    finally:
        server.shutdown()
        server.server_close()
        assert service.close()
    print("GRACEFUL_EXIT_PASS", flush=True)


if __name__ == "__main__":
    main()
