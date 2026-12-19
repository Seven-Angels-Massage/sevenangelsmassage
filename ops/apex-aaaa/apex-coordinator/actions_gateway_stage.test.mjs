import assert from 'node:assert/strict';
import test from 'node:test';
import {createHmac,randomBytes} from 'node:crypto';
import entry from './actions_gateway_stage.mjs';
import {encode} from './native_inventory.mjs';
import {wakePath} from './native_actions.mjs';
const origin='https://example.account.workers.dev',url=origin+wakePath;
const now=Math.floor(Date.now()/1000),secret=randomBytes(32);
const env={ORIGIN:origin,MODE:'hold-only',STAGE_REVISION:'b'.repeat(40),
  STAGE_END:String(Date.now()+120000),STAGE_KEY:secret.toString('hex')};
const standard={kind:'routine',nonce:'c'.repeat(32),stamp:now,revision:env.STAGE_REVISION,run:'12',event:null};
const mac=(s,b)=>createHmac('sha256',secret).update(s+b).digest('hex');
async function send({edit={},where=url,extra={},params={},raw,method='POST'}={}){
  const body=raw??encode({...standard,...edit});
  const res=await entry.fetch(new Request(where,{method,body,headers:{'content-type':'application/json',
    'content-length':String(Buffer.byteLength(body)),'x-sam-signature':mac('sam-apex-actions-v1\nwake\n',body),...extra}}),{...env,...params});
  assert.equal(await res.text(),'');
  assert.equal(res.headers.has('x-sam-signature'),false);
  assert.equal(res.headers.has('access-control-allow-origin'),false);
  assert.match(res.headers.get('cache-control'),/no-store/);
  return [res.status,res.headers.get('x-sam-stage-hold'),body];
}
for(const edit of [{},{kind:'bunny'},...[4,25,32].flatMap(i=>['open','closed'].map(s=>({kind:'switch',event:[i,s,'2026-12-01T10:00:00Z']})))])
  test('valid signed request and repeat always held '+JSON.stringify(edit),async()=>{
    const [code,proof,body]=await send({edit});assert.equal(code,423);
    assert.equal(proof,mac('sam-apex-stage-v1\nhold\n',body));
    assert.deepEqual(await send({edit}),[code,proof,body]);
  });
const cases=[{where:url+'?x=1'},{where:origin+'/v1/private'},{where:url.replace('https','http')},
  {where:url.replace('example','other')},{method:'PUT'},{extra:{'x-sam-signature':'0'.repeat(64)}},
  {extra:{'content-length':'1'}},{extra:{'content-length':'2049'}},{extra:{'content-encoding':'gzip'}},
  {extra:{'content-type':'text/plain'}},{raw:'\ufeff'+encode(standard)},{raw:' '+encode(standard)},
  {params:{STAGE_KEY:undefined}},{params:{STAGE_END:'0'}},{params:{STAGE_END:String(Date.now()-5000)}},
  {params:{MODE:'enabled'}},...[{stamp:now-31},{stamp:now+20},{revision:'e'.repeat(40)},{kind:'activate'},
  {nonce:'a'},{run:1},{kind:'switch',event:[1,'open','2026-12-01T10:00:00Z']},{target:'provider'}].map(edit=>({edit}))];
for(const [i,c] of cases.entries())test('closed gateway input '+i,async()=>{
  assert.deepEqual((await send(c)).slice(0,2),[404,null]);
});
