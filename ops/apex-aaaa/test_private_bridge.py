import json
from pathlib import Path
from subprocess import Popen, PIPE
from unittest import TestCase
import test_broker_private_plan as setup

class Bridge(TestCase):
    def test_signed_pipe(self):
        for actor in ('actions','northflank'):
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
                    send(initial=f.f.coordinator.state,reservation=f.r,actor=actor)
                    for stage in ('recovery','cloudflare','desec'):
                        c=read()['claim']
                        self.assertEqual(c['stage'],stage)
                        send(readback=f.private.execute(c,owner=actor,reservation=f.r,guard=guard))
                    self.assertEqual(read(),dict(owner='northflank',active=None))
                    p.stdin.close()
                    self.assertEqual(p.wait(timeout=5),0)
                    self.assertEqual(f.f.wire.calls,['recovery','cloudflare','desec'])
                finally:
                    if p.poll() is None:p.kill()
