"""Offline contention, sustained synthetic pressure and WWW preemption."""
import asyncio
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest import TestCase, skipUnless

import controller as dns
import rc2_vm_slot
import test_vm_batch
from vm_discovery import Headroom


@skipUnless(sys.platform.startswith("linux"), "Shared VM runs Linux")
class Admission(TestCase):
    def setUp(self):
        self.f = test_vm_batch.Paired()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        root = self.enterContext(TemporaryDirectory())
        self.file = Path(root)/"apex.lock"
        self.file.touch(mode=0o600)
        self.t = 0
        self.pressure = (2,0,0,250000)
        self.ready = Headroom(lambda:self.f.ready,lambda:self.pressure,clock=lambda:self.t)
        self.slot = rc2_vm_slot.Slot(self.file, headroom=self.ready,reserve=self.f.reserve)
        for self.t in range(5):
            self.assertEqual(self.ready(),self.t==4)

    def measure(self):
        f = self.f
        return self.slot.measure(f.prepared,f.a,f.aaaa,3,deployment="isolated",
                                 authorize=f.opts["authorize"],sign=f.sign)

    def test_cross_process_busy_no_claim_then_one_pair(self):
        args = [sys.executable,"-c", """
import sys, fcntl
with open(sys.argv[1]) as file:
    fcntl.flock(file, fcntl.LOCK_EX)
    print("acquired", flush=True)
    sys.stdin.readline()
""",str(self.file)]
        with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.stdout.readline(),b"acquired\n")
                with self.assertRaises(dns.ControllerError):
                    with self.slot.acquire(self.f.a,self.f.aaaa,monotonic()+3):
                        self.fail("overlap")
            finally:
                child.stdin.close()
        self.assertFalse(self.f.claims)
        self.assertEqual(set(self.measure()), {"vm4","vm6"})
        self.assertEqual((self.f.claims,self.f.done),(1,1))

    def test_sustained_then_pressure_cancels(self):
        for self.t in range(5,366):
            self.assertTrue(self.ready())
        self.pressure = (45,0,0,250000)
        self.assertRaises(dns.ControllerError,self.measure)
        self.pressure = (0,0,0,250000)
        self.assertFalse(self.ready())
        self.assertFalse(self.f.claims or self.f.sign.called)

    def test_priority_lost_in_flight(self):
        async def block(*args):
            self.f.ready = False
            await asyncio.sleep(5)
        self.f.head.side_effect = block
        with self.assertRaises(ExceptionGroup) as err:
            self.measure()
        self.assertTrue(err.exception.subgroup(dns.ControllerError))
        self.assertEqual((self.f.claims,self.f.done),(1,1))
        self.assertFalse(self.f.sign.called or self.ready())

    def test_passive_warm_window_rechecks_before_first_claim(self):
        # Only the live priority signal and local pressure are sampled here.
        gate = Headroom(lambda:self.f.ready, lambda:self.pressure, clock=lambda:self.t)
        for self.t in range(361):
            self.assertEqual(gate.standby(), self.t >= 4)
        self.assertFalse(gate.admitted or self.f.claims or self.f.sign.called)
        self.assertFalse(self.f.head.called)
        self.pressure = (26,0,0,250000)  # below hard stop but no longer quiet
        self.assertFalse(gate())
        self.pressure = (2,0,0,250000)
        for self.t in (361,363,365):
            self.assertEqual(gate.standby(),self.t==365)
        self.slot.ready = gate
        self.assertEqual(set(self.measure()), {"vm4","vm6"})
        self.assertTrue(gate.admitted)
        self.assertFalse(gate.standby())

    def test_parked_gap_and_www_priority(self):
        gate = Headroom(lambda:self.f.ready,lambda:self.pressure,clock=lambda:self.t)
        for self.t in (0,2,4):
            self.assertEqual(gate.standby(), self.t==4)
        self.t = 7
        self.assertFalse(gate())
        for self.t in (9,11):
            self.assertEqual(gate.standby(), self.t==11)
        self.f.ready = False
        self.slot.ready = gate
        self.assertRaises(dns.ControllerError,self.measure)
        self.assertFalse(self.f.claims or self.f.sign.called)
        self.assertTrue(gate.cancelled)
