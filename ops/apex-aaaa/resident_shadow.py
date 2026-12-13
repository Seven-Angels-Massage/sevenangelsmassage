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
from threading import Thread
from http.client import HTTPConnection

from test_broker_service_shadow import IntegratedService, LocalCoordinator
from publication_watch import BackgroundSample
from warm_service import Server


class ResidentCoordinator(LocalCoordinator):
    def _call(self, *args, **kwargs):
        # Fresh bounded LOCAL fixture session deadline. These process-local
        # keys are never exported, persisted or valid on any network Worker.
        self.expiry = int(time.time() * 1000) + 15 * 60 * 1000
        return super()._call(*args, **kwargs)


class ResidentFixture(IntegratedService):
    def make_coordinator(self, path):
        return ResidentCoordinator(path, self.keys)


def health(server):
    with_health = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        with_health.request("GET", "/health")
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
        fixture.setUp()
        fixture.test_all_six_through_runtime_with_signed_shadow_reports()
        for index, issue in enumerate((32, 4, 25)):
            fixture.change(issue, "STOP", 10 + index)
            result = fixture.runtime.tick(scheduled=False)
            assert result.status == "api-verified", "synthetic STOP not verified"
        state = fixture.co.state()
        assert all(s["mode"] == "STOP" for s in state["applied"].values())
        baseline = list(fixture.sink.calls())
        observe = fixture.components.reporter.observe_switch
        fixture.components.reporter.observe_switch = lambda epoch, **kw: observe(
            epoch, **kw, authoritative=lambda *a, **opts:
            BackgroundSample(True, True) if opts["full"] else True)
        service = fixture.components.service(secret=secrets.token_bytes(32),
                                             poll=60, report_interval=60)
        # No public write, webhook or configuration endpoint: only loopback.
        server = Server(("127.0.0.1", args.port), service)
        service.start()
        listener = Thread(target=server.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
        listener.start()
        print("RESIDENT_SHADOW_READY", os.getpid(), round(time.monotonic()-started, 3),
              "synthetic-only all-stopped", flush=True)
        began = time.monotonic()
        last_report = began
        while not stopping:
            assert service.alive() and health(server) == 204, "resident service not healthy"
            assert fixture.sink.calls() == baseline, "unexpected synthetic provider writes while stopped"
            now = time.monotonic()
            if now - last_report >= 60:
                print("RESIDENT_SHADOW_ALIVE", os.getpid(), round(now-began, 3), flush=True)
                fixture.sent.clear()
                fixture.beats.clear()
                last_report = now
            if args.qualify_seconds and now-began >= args.qualify_seconds:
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
