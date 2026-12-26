"""Warm, cancellable DNS/HTTPS children; only parent can reserve a probe.

The fixed child entry point has no provider/issue/notification credentials in
its environment or request. This is a trusted-code process boundary, not an
OS security sandbox. Never send a provider mutation through this protocol.
"""
from copy import deepcopy
from dataclasses import asdict
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from threading import Event, Lock, RLock, Timer
from time import monotonic

import controller as dns
import ipv6_witness
import managed_discovery

TASKS = frozenset({"cf-start", "bunny-start", "bunny-ecs", "bunny-country", "A", "AAAA", "bunny", "publication"})
BUDGETED = frozenset({"bunny-start", "bunny", "bunny-ecs", "bunny-country"})
MAX_FRAME = 128 * 1024
CHECK_INTERVAL = 5.0
POLL = .10
DEADLINE = 180.0


class Superseded(dns.ControllerError):
    """A fresh trusted control revision superseded the read-only task."""


def frame(value):
    raw = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_FRAME:
        raise dns.ControllerError("Probe frame exceeds bound")
    return raw + b"\n"


def read_frame(stream):
    raw = stream.readline(MAX_FRAME + 2)
    if not raw or len(raw) > MAX_FRAME + 1 or not raw.endswith(b"\n"):
        raise dns.ControllerError("Invalid probe frame")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise dns.ControllerError("Invalid probe message")
    return value


def child_env(env, task):
    allowed = {"PATH", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"}
    if task in {"cf-start", "bunny-start"} and ipv6_witness.selected_profile(env) == (
            ipv6_witness.NF_PROVIDER, ipv6_witness.NF_INVOKER):
        allowed.update({ipv6_witness.ENABLE, ipv6_witness.RUNTIME, ipv6_witness.NF_TOKEN_FILE})
    return {**{k: v for k, v in env.items() if k in allowed},
            "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}


class Supervisor:
    def __init__(self, read_controls, env, *, command=None, interval=CHECK_INTERVAL,
                 poll=POLL, deadline=DEADLINE):
        self.read_controls, self.env = read_controls, env
        self.command = command or [sys.executable, "-u", str(Path(__file__).resolve())]
        self.interval, self.poll, self.deadline = interval, poll, deadline
        self.shutdown = Event()
        self.lock = RLock()
        self.generation = 0
        self.idle = {}
        self.refill = {}
        self.warming = False

    def _spawn(self, task, ready=False, preload=False):
        parent, child = socket.socketpair()
        try:
            parent.settimeout(1)
            env = child_env(self.env, task)
            process = subprocess.Popen([*self.command, str(child.fileno())],
                        env={**env, **({"APEX_PRELOAD": "1"} if preload else {}), **({"APEX_IMPORT_ACK": "1"} if ready else {})},
                        pass_fds=(child.fileno(),), start_new_session=True, stdin=subprocess.DEVNULL)
            return parent, process, env
        except BaseException:
            parent.close()
            raise
        finally:
            child.close()

    @staticmethod
    def _discard(slot):
        conn, process, _ = slot
        managed_discovery.terminate(process)
        conn.close()

    def prewarm(self):
        """Before serving, import once per managed slot. No request or network I/O."""
        slots = {}
        try:
            for task in ("cf-start", "bunny-start"):
                slots[task] = self._spawn(task, ready=True)
            end = monotonic() + 60
            for conn, _, _ in slots.values():
                conn.settimeout(max(.01, end - monotonic()))
                if conn.recv(1) != b"!":
                    raise dns.ControllerError("Managed probe startup failed")
                conn.settimeout(1)
            with self.lock:
                if self.shutdown.is_set() or self.warming:
                    raise dns.ControllerError("Invalid managed probe startup")
                self.warming = True
                self.idle, slots = slots, {}
        finally:
            for slot in slots.values():
                self._discard(slot)

    def ensure_hot(self):
        if not self.warming:
            self.prewarm()
        # A full restart rehearsal can consume preloaded children before
        # opening the listener. Wait for their acknowledged replacements.
        deadline = monotonic()+65
        while not self.hot_ready() and not self.shutdown.is_set() and monotonic()<deadline:
            self.maintain_hot()
            self.shutdown.wait(.1)
        if not self.hot_ready():
            raise dns.ControllerError("Managed probes unavailable at startup")

    def hot_ready(self):
        # Readiness is independent of provider liveness. No DNS/API polling.
        with self.lock:
            if not self.warming or self.shutdown.is_set():
                return False
            return all(task in self.idle and self.idle[task][1].poll() is None
                       and self.idle[task][2] == child_env(self.env,task)
                       for task in ("cf-start","bunny-start"))

    def maintain_hot(self):
        # A dead slot or changed child profile must be re-imported, never reused.
        stale = []
        with self.lock:
            if not self.warming or self.shutdown.is_set():
                return
            for task, slot in list(self.idle.items()):
                if slot[1].poll() is not None or slot[2] != child_env(self.env,task):
                    stale.append(self.idle.pop(task))
            for task in ("cf-start","bunny-start"):
                self._schedule(task)
        for slot in stale:
            self._discard(slot)

    def _replace(self, task):
        # Import outside the supervisor lock. STOP must stay responsive.
        slot = None
        try:
            with self.lock:
                if self.shutdown.is_set() or task in self.idle:
                    return
            slot = self._spawn(task,ready=True)
            conn, process, env = slot
            deadline = monotonic()+60
            while not self.shutdown.is_set() and monotonic()<deadline:
                if not select.select([conn],[],[],.1)[0]:
                    continue
                if conn.recv(1)!=b"!":
                    return
                with self.lock:
                    if (not self.shutdown.is_set() and task not in self.idle
                            and process.poll() is None and env==child_env(self.env,task)):
                        self.idle[task], slot = slot, None
                return
        except (OSError, subprocess.SubprocessError):
            pass
        finally:
            if slot:
                self._discard(slot)
            with self.lock:
                self.refill.pop(task,None)

    def _take(self, task):
        with self.lock:
            if self.shutdown.is_set():
                raise dns.ControllerError("Warm probe shutdown")
            slot = self.idle.pop(task, None)
        if slot:
            try:
                current = child_env(self.env, task)
            except Exception:
                self._discard(slot)
                raise
            if slot[1].poll() is None and slot[2] == current:
                return slot
            self._discard(slot)
        return self._spawn(task)

    def _schedule(self, task):
        with self.lock:
            if (self.warming and task in ("cf-start", "bunny-start") and
                    not self.shutdown.is_set() and task not in self.refill and task not in self.idle):
                # Delay imports past the immediate commit. Bursts can always
                # launch a clean child without waiting for an occupied slot.
                timer = Timer(5, self._replace, args=(task,))
                timer.daemon = True
                self.refill[task] = timer
                timer.start()

    def wake(self):
        with self.lock:
            self.generation += 1

    def close(self):
        with self.lock:
            self.shutdown.set()
            for timer in self.refill.values():
                timer.cancel()
            self.refill.clear()
            slots, self.idle = self.idle, {}
        for slot in slots.values():
            self._discard(slot)

    def revision(self):
        with self.lock:
            return self.generation

    def run(self, task, payload, *, control, reserve_probe=None):
        if task not in TASKS or (task in BUDGETED) != callable(reserve_probe):
            raise dns.ControllerError("Invalid warm probe task/budget")
        control = deepcopy(control)
        # A hint is never authoritative. Read the complete immutable issue vector
        # before launch, promptly on authenticated hints, periodically if lost,
        # and after completion. Never reset the service's own wake event.
        checked = 0.0
        observed_generation = -1

        def guard(force=False):
            nonlocal checked, observed_generation
            if self.shutdown.is_set():
                raise dns.ControllerError("Warm probe shutdown")
            generation = self.revision()
            if force or observed_generation != generation or monotonic() - checked >= self.interval:
                if self.read_controls() != control:
                    raise Superseded("Warm managed discovery superseded")
                checked, observed_generation = monotonic(), generation

        guard(force=True)
        request = frame({"task": task, "payload": payload})
        process = parent = None
        success = False
        try:
            parent, process, _ = self._take(task)
            guard()
            parent.sendall(request)
            deadline = monotonic() + self.deadline
            buffer = b""
            while monotonic() < deadline:
                guard()
                ready, _, _ = select.select([parent], [], [], self.poll)
                if not ready:
                    continue
                piece = parent.recv(16384)
                if not piece:
                    raise dns.ControllerError("Warm probe exited without result")
                buffer += piece
                if len(buffer) > MAX_FRAME + 1:
                    raise dns.ControllerError("Warm probe response exceeds bound")
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    message = json.loads(line)
                    if not isinstance(message, dict):
                        raise dns.ControllerError("Invalid warm probe response")
                    if set(message) == {"reserve"}:
                        count = message["reserve"]
                        if task not in BUDGETED or type(count) is not int or count not in (1, 4):
                            raise dns.ControllerError("Invalid warm probe charge")
                        guard()
                        # Parent-only coordinator call. If killed mid-reserve,
                        # a confirmed or uncertain spend is never refunded.
                        allowed = reserve_probe(count) is True
                        guard()
                        parent.sendall(frame({"reserved": allowed}))
                    elif set(message) == {"result"} and isinstance(message["result"], dict):
                        if buffer:
                            raise dns.ControllerError("Unexpected trailing probe frame")
                        exit_deadline = monotonic() + 2
                        while process.poll() is None and monotonic() < exit_deadline:
                            guard()
                            try:
                                process.wait(timeout=self.poll)
                            except subprocess.TimeoutExpired:
                                pass
                        if process.poll() != 0:
                            raise dns.ControllerError("Warm probe did not finish cleanly")
                        guard(force=True)
                        success = True
                        return message["result"]
                    else:
                        raise dns.ControllerError("Invalid warm probe response")
            raise dns.ControllerError("Warm probe deadline exceeded")
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            raise dns.ControllerError("Warm probe transport failed") from exc
        finally:
            if parent is not None:
                parent.close()
            if process is not None and not success:
                managed_discovery.terminate(process)
            self._schedule(task)


def dispatch(task, payload, reserve):
    if task == "cf-start":
        import apex_switch
        cp = payload["checkpoint"]
        if set(cp) != {"A", "AAAA"}:
            raise dns.ControllerError("Incomplete warm Cloudflare checkpoint")
        return apex_switch.cloudflare_start_discover(cp, witness=ipv6_witness.start_if_enabled())
    if task in {"bunny-ecs","bunny-country"}:
        # A separate, cancellable qualification, never a switch or schedule.
        # No caller-selected IP, resolver, endpoint, credential or ASN.
        if payload != {}:
            raise dns.ControllerError("Unexpected ECS input")
        import bunny_ecs_gate
        return bunny_ecs_gate.qualify(reserve,compare_country=task=="bunny-country")
    if task == "bunny-start":
        import apex_switch
        import bunny_edge_shadow
        desired = apex_switch.candidates(25, token="", bunny_checkpoint=payload["checkpoint"], reserve_probe=reserve)
        if set(desired) != {"A","AAAA"} or not all(desired.values()):
            return {}
        return bunny_edge_shadow.require_membership(desired)
    if task == "bunny":
        import bunny_watch
        from chat_notify import parsed_time
        state = payload["state"]
        checks, alerts, desired = bunny_watch.observe(state, parsed_time(payload["now"]),
                         published=payload["published"], reserve_probe=reserve)
        if desired:
            import bunny_edge_shadow
            bunny_edge_shadow.require_membership(desired)
        return {"state": state, "checks": checks, "alerts": [asdict(a) for a in alerts],
                "desired": {k: sorted(v) for k, v in desired.items()}}
    if task == "publication":
        import apex_ipv4
        return {"verified": apex_ipv4.verify_publication(tuple(payload["expected"]), rrtype=payload["rrtype"])}
    if task in {"A", "AAAA"}:
        return managed_discovery.child(task, payload)
    raise dns.ControllerError("Unsupported warm probe")


def child_main(fd):
    with socket.socket(fileno=fd) as conn, conn.makefile("rwb") as stream:
        # Do not let subprocess descendants inherit the protocol fd.
        os.set_inheritable(fd, False)
        ack = os.environ.pop("APEX_IMPORT_ACK", "") == "1"
        if ack or os.environ.pop("APEX_PRELOAD", "") == "1":
            import apex_switch
            import bunny_edge_shadow
        if ack:
            conn.sendall(b"!")
        spec = read_frame(stream)
        if set(spec) != {"task", "payload"} or spec["task"] not in TASKS:
            raise dns.ControllerError("Invalid warm probe request")
        lock = Lock()

        def reserve(count):
            with lock:
                stream.write(frame({"reserve": count}))
                stream.flush()
                response = read_frame(stream)
                if set(response) != {"reserved"} or type(response["reserved"]) is not bool:
                    raise dns.ControllerError("Invalid parent reservation response")
                return response["reserved"]

        result = dispatch(spec["task"], spec["payload"], reserve if spec["task"] in BUDGETED else None)
        stream.write(frame({"result": result}))
        stream.flush()


if __name__ == "__main__":
    try:
        child_main(int(sys.argv[1]))
    except Exception:
        # Do not log request, environment, token or arbitrary exception strings.
        print("Warm read-only probe failed", file=sys.stderr, flush=True)
        raise SystemExit(2)
