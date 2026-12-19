import json
from pathlib import Path
from subprocess import Popen, PIPE
from unittest import TestCase
import test_broker_private_plan as setup

class Bridge(TestCase):
    def test_signed_pipe(self):
        for actor in ('actions','northflank'):
            with self.subTest(actor=actor):
                self.run_pipe(actor)

    def test_lost_acknowledgment(self):
        for actor in ('actions','northflank'):
            with self.subTest(actor=actor):
                self.run_pipe(actor,'lost')

    def test_bad_readback(self):
        for actor in ('actions','northflank'):
            with self.subTest(actor=actor):
                self.run_pipe(actor,'mismatch')

    def run_pipe(self,actor,fault=None):
        f=setup.PrivateTests()
        f.setUp()
        if actor=='northflank':
            f.r['epoch']+=2
            f.private._proposal['epoch']+=2
        with Popen(['node',Path(__file__).parent/'apex-coordinator/private_bridge_fixture.mjs'],
                   stdin=PIPE,stdout=PIPE,text=True) as p:
            def send(**msg):
                print(json.dumps(msg),file=p.stdin,flush=True)
            def read():
                return json.loads(p.stdout.readline())
            def guard(c):
                send(guard=c)
                return read()['guard']
            try:
                send(initial=f.f.coordinator.state,reservation=f.r,actor=actor,fault=fault)
                stages=['recovery'] if fault else ['recovery','cloudflare','desec']
                for stage in stages:
                    c=read()['claim']
                    self.assertEqual(c['stage'],stage)
                    send(readback=f.private.execute(c,owner=actor,reservation=f.r,guard=guard))
                if fault:
                    status='in-flight' if fault=='lost' else 'uncertain'
                    self.assertEqual(read(),dict(owner=actor,status=status))
                else:
                    successor='northflank' if actor=='actions' else 'actions'
                    self.assertEqual(read(),dict(owner=successor,active=None))
                p.stdin.close()
                self.assertEqual(p.wait(timeout=5),0)
                self.assertEqual(f.f.wire.calls,stages)
            finally:
                if p.poll() is None:p.kill()
