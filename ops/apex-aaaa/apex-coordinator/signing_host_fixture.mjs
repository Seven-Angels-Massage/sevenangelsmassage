// Child-process fixture only. All identity and evidence here are synthetic.
// No listener, console output, persisted key files or provider calls.
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {installWrapped} from './wrapped_custody.mjs';
import {approvalHost,verificationHost} from './signing_hosts.mjs';
import {inputs} from './account_test_fixture.mjs';
const role=process.argv[2];
const [{id}]=await once(process,'message');
const rows=new Map();
const storage={get:async k=>structuredClone(rows.get(k))};
async function create(){
  const raw=crypto.getRandomValues(new Uint8Array(32));
  const load=usages=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,usages);
  try{
    const installer=await load(['wrapKey','unwrapKey']);
    const pin=await installWrapped({...storage,transaction:async fn=>fn({
      list:async()=>rows,getAlarm:async()=>null,put:async(k,v)=>rows.set(k,structuredClone(v))
    })},role,id,installer);
    return {pin,kek:await load(['unwrapKey'])};
  }finally{raw.fill(0);}
}
const {pin,kek}=await create();
process.send({pin});
const [{settings,body,controls}]=await once(process,'message');
assert.equal(settings.pin,pin);
const local={settings,kek,storage};
if(role==='approval'){
  const {origin,user,email,audience}=settings;
  let proof;
  const service=await approvalHost({...local,review:async()=>body,
    observe:async()=>({...controls,at:Date.now()}),deliver:async p=>{proof=p;return true;}});
  assert.deepEqual(Object.keys(service),['fetch']);
  const ctx={access:{aud:audience,getIdentity:async()=>({email,user_uuid:user})}};
  const login=await service.fetch(new Request(origin),ctx);
  const cookie=login.headers.get('Set-Cookie').split(';')[0];
  const post=(path,fields)=>service.fetch(new Request(origin+path,{method:'POST',
    headers:{cookie,origin},body:new URLSearchParams(fields)}),ctx);
  const preview=await post('/preview',inputs(await login.text()));
  const result=await post('/confirm',{...inputs(await preview.text()),decision:'approve'});
  assert.equal(result.status,200);
  assert.ok(!(await result.text()).includes(proof.signature));
  process.send(proof);
}else{
  const verify=async observed=>verificationHost({...local,
    review:async()=>({source:settings.source,body:observed,accepted:true})});
  const service=await verify(body);
  assert.deepEqual(Object.keys(service),['verify']);
  process.send({ready:true});
  const [proof]=await once(process,'message');
  await assert.rejects((await verify(body+' ')).verify(proof));
  await assert.rejects((await verify(body)).verify({...proof,body}));
  const second=await service.verify(proof);
  await assert.rejects(service.verify(proof));
  process.send(second);
}
process.disconnect();
