"""Feed the actual sender into the disabled Worker with disposable in-memory keys."""
import hashlib
import hmac
import json
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock

import actions_bridge as bridge
import controller as dns

NODE = """
import gateway,{holdWake} from './disabled_wake.mjs';
import assert from 'node:assert/strict';
let data='';
for await(const s of process.stdin)data+=s;
const {cases,key,revision}=JSON.parse(data);
const common={APEX_ACTIONS_WAKE_KEY:key,APEX_PRIVATE_ADMISSION:'disabled',
  APEX_REVIEWED_REVISION:revision,CHECK_END:String(Date.now()+60000)};
const kv=new Map();kv.put=kv.set;
const broker={...common,APEX_PRIVATE_BROKER:{}};
const privateCall=(body,sig)=>holdWake(broker,{kv,transactionSync:f=>f()},body,sig);
const env={...common,PRIVATE:{holdWake:privateCall}};
const proof=[];
for(const {url,body,headers} of cases){
  const call=(e=env,b=body)=>gateway.fetch(new Request(url,{method:'POST',body:b,headers}),e);
  for(const edit of [{APEX_PRIVATE_ADMISSION:'enabled'},{APEX_PRIVATE_DESEC:'x'},
    {APEX_REVIEWED_REVISION:'e'.repeat(40)},{CHECK_END:'1'},
    {PRIVATE:{holdWake:()=>({status:200,signature:'fake'})}}])
    assert.equal((await call({...env,...edit})).status,404);
  assert.equal((await call(env,body+' ')).status,404);
  await assert.rejects(privateCall(body,'0'.repeat(64)));
  const first=await call();
  assert.equal(first.status,423);
  assert.equal(first.body,null);
  assert.equal(first.headers.has('x-sam-signature'),false);
  // Reconstruct the receiver with the persisted map as its only state.
  const second=await call();
  assert.equal(second.status,409);
  proof.push([first,second].map(r=>r.headers.get('x-sam-hold')));
}
assert.equal(kv.size,2*cases.length);
console.log(JSON.stringify(proof));
"""


class DisabledWake(TestCase):
    def test_real_wire_without_provider_access(self):
        session = MagicMock()
        key, revision = secrets.token_hex(32), "a" * 40
        cases = []
        now = datetime.now(timezone.utc).replace(microsecond=0)
        events = [("routine", None), ("bunny", None)]
        events += [("switch", (n, state, None, now))
                   for n in (4, 25, 32) for state in ("open", "closed")]
        for number, (kind, event) in enumerate(events, 1):
            session.post.return_value.__enter__.return_value.status_code = 423
            with self.assertRaisesRegex(dns.ControllerError, "Broker rejected"):
                bridge.submit(kind, event, key=key, run=str(number), revision=revision,
                              origin="https://sam-apex-actions-gateway.sevenangelsmassage.workers.dev",
                              session=session)
            args, kwargs = session.post.call_args
            self.assertFalse(kwargs["allow_redirects"])
            raw = kwargs["data"]
            cases.append(dict(url=args[0], body=raw.decode("ascii"),
                              headers={**kwargs["headers"], "Content-Length": str(len(raw))}))
        self.assertEqual(session.post.call_count, len(events))
        result = subprocess.run(["node", "--input-type=module", "-e", NODE],
                                cwd=Path(__file__).parent / "apex-coordinator",
                                input=json.dumps(dict(cases=cases, key=key, revision=revision)),
                                text=True, stdout=subprocess.PIPE, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout), [
            [hmac.new(bytes.fromhex(key), f"sam-disabled-wake-v1\n{status}\n{c['body']}".encode(),
                      hashlib.sha256).hexdigest() for status in (423, 409)] for c in cases])
