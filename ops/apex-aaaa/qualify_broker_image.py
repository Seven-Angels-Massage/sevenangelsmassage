"""Mounted CI-only harness. Exercises packaged assembly and real broker SQL.

The host Unix socket only exposes the synthetic coordinator fixture; no real
provider credentials or network. Production modules come from /controller.
"""
import json
import os
import resource
import secrets
import socket
import sys
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import broker_integration_shadow as core
from test_broker_service_shadow import IntegratedService, LocalCoordinator, FixtureProbes
from warm_service import Server
from publication_watch import BackgroundSample
import warm_broker_entrypoint


class SocketCoordinator(LocalCoordinator):
    def _call(self,op,data=None,*,key=None):
        now=self.now()
        body=core.raw({"stamp":now,"nonce":secrets.token_hex(16),"run":self.run,
                      "case":self.case,"op":op,"data":data})
        envelope={"body":body,"signature":core.mac(key or self.keys["SHADOW_BROKER_KEY"],
                  "sam-private-broker-network-v1\n"+body)}
        request={"run":self.run,"now":now,"expires":self.expiry,"keys":self.keys,"envelope":envelope}
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(22)
            sock.connect(os.environ["SAM_FIXTURE_SOCKET"])
            sock.sendall(core.raw(request).encode()+b"\n")
            with sock.makefile("rb") as stream:
                response=json.loads(stream.readline(1024*1024))
        assert set(response)=={"result"}, "Isolated broker fixture transaction failed"
        return response["result"]


class ImageService(IntegratedService):
    # A full scheduled managed cycle launches multiple isolated Python proof
    # children. At 0.1 CPU the initial 20s test-only wait can expire before
    # the heartbeat. Still require exactly one heartbeat before the next
    # 60-second scheduled cycle; measurement remains explicit.
    initial_heartbeat_timeout=55
    def test_managed_routine_checkpoint_and_outbox(self):
        # Record exception locations only inside the synthetic packaged test.
        # Runtime deliberately turns expected admission failures into a hold.
        # No exception messages, command inputs, addresses or payloads.
        from warm_runtime import Runtime
        original = self.runtime.tick
        def measured(*args, **kwargs):
            sites = []
            def trace(frame, event, arg):
                if frame.f_code is not Runtime.tick.__code__:
                    return None
                frame.f_trace_lines = False
                if event == "exception":
                    cls, _, tb = arg
                    path = []
                    while tb and len(path) < 12:
                        path.append((Path(tb.tb_frame.f_code.co_filename).name,tb.tb_lineno))
                        tb = tb.tb_next
                    sites.append((cls.__name__,path))
                return trace
            previous = sys.gettrace()
            try:
                sys.settrace(trace)
                result = original(*args, **kwargs)
            finally:
                sys.settrace(previous)
            print("BROKER_CHECKPOINT",result.status,round(result.elapsed,3),sites[-2:],flush=True)
            return result
        self.runtime.tick = measured
        super().test_managed_routine_checkpoint_and_outbox()

    def make_coordinator(self,path):
        return SocketCoordinator(path,self.keys)

    def test_all_six_through_runtime_with_signed_shadow_reports(self):
        # Match the resident startup contract. Track boot separately.
        began = time.monotonic()
        self.components.prewarm()
        self.assertTrue(self.probes.hot_ready())
        print("BROKER_PREWARM_SECONDS",round(time.monotonic()-began,3),flush=True)
        super().test_all_six_through_runtime_with_signed_shadow_reports()

    def test_hot_stopped_and_runtime_reconstruction(self):
        for i,n in enumerate((32,4,25)):
            self.change(n,"STOP",i)
            self.assertEqual(self.runtime.tick(scheduled=False).status,"api-verified")
        self.assertTrue(all(x["mode"]=="STOP" for x in self.co.state()["applied"].values()))
        before=self.sink.calls()
        pid=os.getpid()

        def resident(components, seconds):
            # All publication observations are fixture evidence as well. No
            # actual authority queries, even with pending managed STOP reports.
            observe=components.reporter.observe_switch
            components.reporter.observe_switch=lambda epoch,**kw:observe(epoch,**kw,
                authoritative=lambda *a,**options:BackgroundSample(True,True) if options["full"] else True)
            service=components.service(secret=secrets.token_bytes(32),poll=60,report_interval=60)
            server=Server(("127.0.0.1",0),service)
            thread=Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
            service.start();thread.start()
            self.assertTrue(components.probes.hot_ready())
            started=time.monotonic()
            try:
                while time.monotonic()-started<seconds:
                    conn=HTTPConnection("127.0.0.1",server.server_port,timeout=5)
                    try:
                        conn.request("GET","/health")
                        reply=conn.getresponse();reply.read()
                        self.assertEqual(reply.status,204)
                    finally:conn.close()
                    self.assertTrue(service.alive())
                    self.assertEqual(os.getpid(),pid)
                    self.assertEqual(self.sink.calls(),before)
                    time.sleep(1)
            finally:
                server.shutdown();server.server_close()
                self.assertTrue(service.close())
                thread.join(5)
            self.assertFalse(thread.is_alive())

        resident(self.components,60)
        print("BROKER_ALL_STOPPED_HOT_60S",pid,flush=True)
        # New runtime, new probe supervisor and listener, same durable broker
        # and provider DBs. No bootstrap/reset and no duplicate withdrawals.
        original=self.co.state()
        self.probes=FixtureProbes(self)
        recreated=self.build_components()
        resident(recreated,3)
        self.assertEqual(self.sink.calls(),before)
        self.assertEqual(self.co.state()["applied"],original["applied"])
        self.assertEqual(self.co.state()["ordinaryCheckpoint"],original["ordinaryCheckpoint"])
        print("BROKER_RUNTIME_RECONSTRUCTED_NO_REPLAY",flush=True)


if __name__=="__main__":
    if Path("/controller").is_dir():
        # Compare actual import paths, not the checkout mounted for fixtures.
        import warm_broker, warm_runtime, warm_service
        for module in (warm_broker_entrypoint,warm_broker,warm_runtime,warm_service):
            assert Path(module.__file__).parent==Path("/controller")
        assert not Path("/controller/warm_entrypoint.py").exists()
        assert os.getuid()==10001
    assert warm_broker_entrypoint.main(["--serve-enrolled"])==2
    began=time.monotonic()
    r=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ImageService))
    def read(name):
        path=Path("/sys/fs/cgroup")/name
        return path.read_text().strip() if path.exists() else None
    print("BROKER_IMAGE_RESOURCE",json.dumps({"elapsed_s":round(time.monotonic()-began,3),
          "rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
          "memory_peak":read("memory.peak"),"memory_events":read("memory.events"),
          "cpu_stat":read("cpu.stat")}),flush=True)
    sys.exit(0 if r.wasSuccessful() else 1)
