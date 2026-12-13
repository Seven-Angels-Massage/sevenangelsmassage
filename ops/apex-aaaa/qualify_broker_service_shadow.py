"""Actual isolated integrated service qualification, remote DO, fake providers.
Test keys via stdin only; no production calls, alerts or Globalping requests.
"""
import json
import resource
import sys
import threading
import time
import unittest
from qualify_broker_network_shadow import RemoteCoordinator, cgroup
from test_broker_service_shadow import IntegratedService

CASES={
 "test_all_six_through_runtime_with_signed_shadow_reports":"service-switches",
 "test_managed_routine_checkpoint_and_outbox":"service-routine",
 "test_normal_fanout_does_not_wait_for_delayed_inventory":"service-normal",
 "test_ordinary_switch_parallel_with_recovery_boundaries":"service-manual",
 "test_real_webhook_listener_and_same_process":"service-webhook",
}

class RemoteService(IntegratedService):
    config=None
    def make_coordinator(self,path):
        self.keys=self.config["keys"]
        co=RemoteCoordinator(self.config["endpoint"],self.config["run"],CASES[self._testMethodName],self.keys)
        self.addCleanup(lambda:print("NETWORK",self._testMethodName,json.dumps(co.timing()),flush=True))
        return co
    def age_probe_seed(self):
        # Conservative real-clock seed denial was asserted in setUp.
        # New shadow-only object has sent zero actual external probes.
        self.assertTrue(self.co.call("fixture-known-zero-spend")["accepted"])
        self.assertFalse(self.co.call("fixture-known-zero-spend")["accepted"])
    def test_managed_routine_checkpoint_and_outbox(self):
        super().test_managed_routine_checkpoint_and_outbox()
        state=self.co.state()
        checkpoint=self.rpc({"op":"checkpoint-get"})
        items=self.rpc({"op":"notification-list","after":0})
        self.assertEqual(self.co.reset_and_verify(),state)
        self.assertEqual(self.rpc({"op":"checkpoint-get"}),checkpoint)
        self.assertEqual(self.rpc({"op":"notification-list","after":0}),items)
        print("DURABLE_RESTART_OK",flush=True)
    def test_all_six_through_runtime_with_signed_shadow_reports(self):
        super().test_all_six_through_runtime_with_signed_shadow_reports()
        state=self.co.state();calls=self.sink.calls()
        start=time.monotonic();time.sleep(60)
        self.assertEqual(self.co.state(),state)
        self.assertEqual(self.sink.calls(),calls)
        print("RESIDENT_IDLE",round(time.monotonic()-start,3),flush=True)

def main():
    RemoteService.config=json.load(sys.stdin)
    cpu_before=cgroup("cpu.stat")
    peak=[0];stop=threading.Event()
    def sample():
        while not stop.is_set():
            try:peak[0]=max(peak[0],int(cgroup("memory.current") or 0))
            except ValueError:pass
            stop.wait(.25)
    thread=threading.Thread(target=sample,daemon=True);thread.start()
    started=time.monotonic()
    try:
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(RemoteService))
    finally:stop.set();thread.join()
    print("RESOURCE",json.dumps({"elapsed_s":round(time.monotonic()-started,3),
          "rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,"cgroup_peak_sample_bytes":peak[0],
          "cpu_before":cpu_before,"cpu_after":cgroup("cpu.stat"),"memory_events":cgroup("memory.events")}),flush=True)
    return 0 if result.wasSuccessful() else 1

if __name__=="__main__":sys.exit(main())
