"""Credential-free, loopback-only, prebuilt resident synthetic qualification.

Never a writer. No real GitHub issue reads, provider API, live alerts or probes.
A pod restart creates a new independent synthetic run; this is not evidence
of production durable-state recovery. The production entrypoint stays disabled.
"""
import argparse
import os
import signal
import secrets
import sys
import time
from threading import Event, Lock, Thread
from http.client import HTTPConnection

from test_broker_service_shadow import IntegratedService, LocalCoordinator
from resident_broker import ResidentTransport
import broker_integration_shadow as core
from publication_watch import BackgroundSample
from warm_service import Server
from warm_broker_entrypoint import inspect_startup


class ResidentCoordinator(LocalCoordinator):
    def __init__(self, path, keys):
        super().__init__(path, keys)
        self.transport = ResidentTransport(path, keys=self.keys, run=self.run)

    def _call(self, op, data=None, *, key=None):
        now = self.now()
        body = core.raw({"stamp": now, "nonce": secrets.token_hex(16), "run": self.run,
                         "case": self.case, "op": op, "data": data})
        envelope = {"body": body, "signature": core.mac(key or self.keys["SHADOW_BROKER_KEY"],
                    "sam-private-broker-network-v1\n" + body)}
        # Same bounded LOCAL fixture deadline and signed command as the CLI.
        # The child has only process-local synthetic keys and no network route.
        return self.transport.exchange({"now": now,
            "expires": int(time.time() * 1000) + 15 * 60 * 1000, "envelope": envelope})


class ResidentFixture(IntegratedService):
    def make_coordinator(self, path):
        coordinator = ResidentCoordinator(path, self.keys)
        self.addCleanup(coordinator.transport.close)
        return coordinator


def health(server,path="/health"):
    with_health = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        with_health.request("GET", path)
        reply = with_health.getresponse()
        reply.read()
        return reply.status
    finally:
        with_health.close()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualify-seconds", type=int, default=0,
                        help="Bounded offline CI only; zero keeps the shadow resident")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--full-regression", action="store_true",
                        help="CI only: run six extra synthetic switch operations before STOP")
    args = parser.parse_args(argv)
    if not 0 <= args.qualify_seconds <= 300 or not 1 <= args.port <= 65535:
        return 2
    # Never retain injected production credentials in Python or descendants.
    # The only subprocesses are the explicit local Node SQLite fixture and
    # synthetic proof child. The immutable image supplies PATH; discard PYTHONPATH.
    keep = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    os.environ.clear()
    os.environ.update(keep)
    fixture = ResidentFixture()
    service = server = listener = None
    stopping = False

    def stop(_sig, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        started = time.monotonic()
        import apex_ipv4, apex_switch, bunny_cloudflare, bunny_watch, controller
        import dual_controller, ordinary_apex, reconcile_state
        for mod in (apex_ipv4, apex_switch, bunny_cloudflare, bunny_watch,
                    dual_controller, ordinary_apex, reconcile_state):
            if type(mod.TTL) is not int or mod.TTL != 60:
                raise RuntimeError("Apex TTL mismatch")
        if controller.target_ttl(1) != 60 or controller.target_ttl(60) != 60:
            raise RuntimeError("Unexpected deSEC TTL")
        try:
            controller.target_ttl(61)
        except controller.ControllerError:
            pass
        else:
            raise RuntimeError("Unsupported deSEC minimum accepted")
        fixture.setUp()
        seeds = fixture.sink.source()
        if (not seeds or any(r["ttl"] != 60 or r["proxied"] is not False
                            for _,r in seeds.values())
                or any(row is None or row.ttl != 60 for row in fixture.sink.snapshot().values())):
            raise RuntimeError("Nonstandard synthetic apex inventory")
        print("RESIDENT_APEX_TTL_VERIFIED 60", flush=True)
        # The shadow has its own synthetic seed. Never use this self-derived
        # expectation in the private installer, which requires external pins.
        seed = fixture.co.state()
        imports = time.monotonic()
        fixture.components.prewarm()
        print("MANAGED_IMPORT_SECONDS", round(time.monotonic()-imports, 3), flush=True)
        # The slots can take tens of seconds to load on a small instance.
        # Sample admission after imports, before running any command.
        boot = inspect_startup(fixture.rpc, actor=fixture.actor, read_states=fixture.states,
                               expected_epoch=seed["epoch"],
                               expected_ordinary=seed["ordinaryCheckpoint"]["digest"])
        print("RESIDENT_BROKER_BOOT_VERIFIED", boot.epoch, boot.generation, flush=True)
        if args.full_regression:
            fixture.test_all_six_through_runtime_with_signed_shadow_reports()
        print("RESIDENT_SHADOW_STARTUP", "full" if args.full_regression else "light", flush=True)
        for index, issue in enumerate((32, 4, 25)):
            fixture.change(issue, "STOP", 10 + index)
            result = fixture.runtime.tick(scheduled=False)
            assert result.status == "api-verified", "synthetic STOP not verified"
            print("RESIDENT_SHADOW_STOP_VERIFIED", issue, flush=True)
        state = fixture.co.state()
        assert all(s["mode"] == "STOP" for s in state["applied"].values())
        baseline = list(fixture.sink.calls())
        observe = fixture.components.reporter.observe_switch
        fixture.components.reporter.observe_switch = lambda epoch, **kw: observe(
            epoch, **kw, authoritative=lambda *a, **opts:
            BackgroundSample(True, True) if opts["full"] else True)
        # Unlike a liveness-only marker, require a real verified scheduled
        # checkpoint AND its synthetic heartbeat acknowledgement. A cap or
        # failed coordinator must not appear to be a healthy warm controller.
        cycle_lock, cycle_ready = Lock(), Event()
        verified_cycles, last_ack = 0, None
        scheduled = fixture.components.reporter.scheduled

        def verified_schedule(outcome):
            nonlocal verified_cycles, last_ack
            result = scheduled(outcome)
            if result == "acknowledged":
                with cycle_lock:
                    verified_cycles += 1
                    last_ack = time.monotonic()
                    print("RESIDENT_SHADOW_CYCLE_VERIFIED", verified_cycles, flush=True)
                    cycle_ready.set()
            else:
                print("RESIDENT_SHADOW_CYCLE_HELD", flush=True)
            return result

        fixture.components.reporter.scheduled = verified_schedule
        service = fixture.components.service(secret=secrets.token_bytes(32),log=lambda label:print(label,flush=True),
                                             poll=60, report_interval=60)
        # No public write, webhook or configuration endpoint: only loopback.
        server = Server(("127.0.0.1", args.port), service)
        service.start()
        listener = Thread(target=server.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        listener.start()
        def check_live():
            assert fixture.co.transport.alive(), "resident synthetic broker not healthy"
            assert service.alive() and health(server) == 204, "resident service not healthy"
            assert fixture.sink.calls() == baseline, "unexpected synthetic provider writes while stopped"

        def check_settled():
            current = fixture.co.state()
            assert current["owner"] == "northflank" and current["active"] is None
            assert current["observed"] == current["applied"]
            assert all(s["mode"] == "STOP" for s in current["applied"].values())

        # No ready marker until the first real scheduled verification finishes.
        startup_deadline = time.monotonic() + 90
        while not cycle_ready.is_set() or health(server,"/ready")!=204:
            if stopping:
                return 0
            check_live()
            assert time.monotonic() < startup_deadline, "no verified initial scheduled cycle"
            time.sleep(.25)
        check_live()
        check_settled()
        print("RESIDENT_BROKER_PROCESS", fixture.co.transport.process.pid,
              fixture.co.transport.requests, flush=True)
        print("RESIDENT_SHADOW_READY", os.getpid(), round(time.monotonic()-started, 3),
              "synthetic-only all-stopped", flush=True)
        began = time.monotonic()
        last_report = began
        while not stopping:
            check_live()
            now = time.monotonic()
            with cycle_lock:
                count, acknowledged_at = verified_cycles, last_ack
            assert acknowledged_at is not None and now-acknowledged_at <= 90, "scheduled cycle verification stale"
            if now - last_report >= 60:
                check_settled()
                print("RESIDENT_SHADOW_ALIVE", os.getpid(), round(now-began, 3), flush=True)
                fixture.sent.clear()
                fixture.beats.clear()
                last_report = now
            if args.qualify_seconds and now-began >= args.qualify_seconds:
                assert count >= (2 if args.qualify_seconds >= 65 else 1), "no independent second verified cycle"
                assert health(server,"/ready")==204, "resident scheduled evidence is not fresh"
                check_settled()
                print("RESIDENT_BROKER_PROCESS", fixture.co.transport.process.pid,
                      fixture.co.transport.requests, flush=True)
                print("RESIDENT_SHADOW_QUALIFIED", args.qualify_seconds, flush=True)
                for field in ("memory.peak", "memory.events", "cpu.stat"):
                    try:
                        with open("/sys/fs/cgroup/" + field) as metrics:
                            print("RESIDENT_RESOURCE", field, repr(metrics.read().strip()), flush=True)
                    except OSError:
                        pass
                break
            time.sleep(1)
        return 0
    finally:
        if server:
            server.shutdown()
            server.server_close()
        if service:
            service.close()
        if listener:
            listener.join(5)
        fixture.doCleanups()


if __name__ == "__main__":
    sys.exit(main())
