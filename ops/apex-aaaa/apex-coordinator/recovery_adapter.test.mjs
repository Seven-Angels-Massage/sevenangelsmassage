import test from 'node:test';
import assert from 'node:assert/strict';
import {adapter,reviewHosts,privateRecoveryVault} from './recovery_adapter.mjs';
import {slot,hash} from './standby_envelope.mjs';
import {owner,path,reviewedIdentity,reviewedPin,reviewedRecoveryGrant,recoveryBinding} from './recovery_binding.mjs';
import {blobSha,encode,digest} from './native_inventory.mjs';

async function fixture(role,fault=''){
  const pin=reviewedPin(role),{app}=reviewedIdentity(role,pin),grant=await reviewedRecoveryGrant(role,pin);
  const state={phase:'active',closed_at:null,version:3,records:[],retired:[]};
  const sha=await blobSha(Buffer.from(encode(state)));
  const file={type:'file',path,encoding:'base64',content:btoa(encode(state)),sha};
  const id='a'.repeat(64),kv=new Map(),data=new ArrayBuffer(50);
  const metadata={owner,id:app,pin:Buffer.from(pin,'hex').toString('base64')};
  if(role==='enrollment'){
    kv.set('status',{id:app,phase:'sealed',pin:metadata.pin});
    kv.set('vault',{metadata,data,iv:new Uint8Array(12)});
  }else{
    kv.set(slot+'/state',{id:app,phase:'verified',pin,digest:hash(Buffer.from(data))});
    kv.set(slot+'/credential',{id:app,pin,data});
  }
  const db={kv:{get:k=>kv.get(k),put:()=>assert.fail()},transactionSync:f=>f(),
    get:k=>kv.get(k),put:(k,v)=>kv.set(k,v),transaction:f=>f(db)};
  const ctx={storage:db,id:{equals:x=>x===id}};
  const ns={idFromName:name=>name===(role==='enrollment'?'recovery-intake-v1':slot)?id:null};
  const env={STORE:ns,STANDBY_STORE:ns,ID:id,LANE:role,ADMISSION:'disabled',
    START:'1',END:'300',REVIEW_BLOB:sha};
  const calls=[];
  const options={clock:()=>100,open:async()=>{
    calls.push('open');
    return {rpc:{identify:()=>fault==='pin'?'wrong':grant,read:()=>{
      calls.push('read');
      if(fault==='read')throw Error('held');
      return fault==='bytes'?{...file,content:btoa(encode(state)+' ')}:file;
    }},close(){calls.push('close');if(fault==='close')throw Error('held');}};
  }};
  const host=()=>adapter(ctx,env,role,'vault',options);
  const rpc=recoveryBinding({APEX_RECOVERY_SERVICE:host(),APEX_ORDINARY_ADMISSION:'enabled'});
  return {rpc,role,grant,host,kv,ctx,env,calls,state,sha,file};
}
for(const role of ['enrollment','rollback']){
  test(role+' binds one read and closes before returning exact bytes',async()=>{
    const f=await fixture(role);
    assert.equal(await f.rpc.identify(),f.grant);
    assert.equal(f.rpc.replace,undefined);
    await assert.rejects(f.rpc.read('bad'));
    assert.deepEqual(f.calls,[]);
    assert.deepEqual(await f.rpc.read(f.grant),f.file);
    await assert.rejects(f.host().read(f.grant));
    assert.deepEqual(f.calls,['open','read','close']);
  });
  test(role+' valid replacement claim and stale role cannot open key material',async()=>{
    const f=await fixture(role);
    const target={...f.state,phase:'paused',closed_at:'2026-12-20T06:00:00Z'};
    const claim={stage:'recovery',epoch:1,actor:'actions',source:await digest(f.state),target:await digest(target)};
    await assert.rejects(f.rpc.replaceClaim({role,grant:f.grant,prior:[f.state,f.sha],claim,target}));
    f.env.LANE=role==='enrollment'?'rollback':'enrollment';
    await assert.rejects(f.rpc.read(f.grant));
    assert.deepEqual(f.calls,[]);
  });
  for(const fault of ['pin','bytes','read','close']){
    test(role+' rejects '+fault+' failure across reopened and later windows',async()=>{
      const f=await fixture(role,fault);
      await assert.rejects(f.rpc.read(f.grant),/^Error: Private recovery held$/);
      await assert.rejects(f.host().read(f.grant));
      Object.assign(f.env,{START:'301',END:'400'});
      const later=adapter(f.ctx,f.env,role,'vault',{clock:()=>350,open:()=>f.calls.push('unsafe')});
      await assert.rejects(later.read(f.grant));
      assert.deepEqual(f.calls,fault==='pin'?['open','close']:['open','read','close']);
    });
  }
  test(role+' rejects metadata drift, expired windows and permit bindings',async()=>{
    const f=await fixture(role);
    if(role==='enrollment')f.kv.get('vault').metadata.id++;
    else f.kv.get(slot+'/state').digest='1'.repeat(64);
    await assert.rejects(f.rpc.identify());
    await assert.rejects(f.rpc.read(f.grant));
    assert.deepEqual(f.calls,[]);
    f.env.END='100';assert.throws(f.host);
    f.env.END='300';f.env.MANAGED_PERMIT={consume:()=>true};assert.throws(f.host);
  });
  for(const kind of ['vault','provider'])test(role+' '+kind+' routes only the private interface',async()=>{
    const {Service,Store}=reviewHosts(class {},class {},role,kind);
    const worker=new Service();
    assert.equal(worker.fetch().status,404);
    for(const o of [worker,new Store()]){
      for(const method of ['identify','read','terminal',kind==='vault'?'replaceClaim':'dispatch'])
        assert.equal(typeof o[method],'function');
      for(const method of ['replace','sign','open','setup',kind==='vault'?'dispatch':'replaceClaim'])
        assert.equal(o[method],undefined);
    }
  });
}

for(const role of ['enrollment','rollback']){
  for(const fault of ['','lock','permit','lost','retirement','bytes','parent','interruption']){
    test(role+' scoped recovery with '+(fault||'verified settlement and restart'),async()=>{
      const f=await fixture(role),{ctx,env,state,sha,grant,kv}=f;
      const target={...state,phase:'paused',closed_at:'2026-12-20T06:00:00Z'};
      const claim={stage:'recovery',epoch:1,actor:'actions',source:await digest(state),target:await digest(target)};
      const msg={role,grant,claim,prior:[state,sha],target};
      const seal=await digest(msg),query={grant,role,claim,seal};
      const head='1'.repeat(40),next='2'.repeat(40),blob=await blobSha(Buffer.from(encode(target)));
      const opts={head,blob:sha,consume:s=>s===seal&&fault!=='permit',
        authority:c=>c.role===role&&c.head===head&&(!c.write||fault!=='lock')};
      let opened=0,submitted=0,closed=0;
      ctx.storage.kv.put=(k,v)=>kv.set(k,v);
      const host=()=>privateRecoveryVault(ctx,env,role,opts,{clock:()=>100,open:async(e,l,row,end,p)=>{
        opened++;
        assert.equal(l,role);assert.equal(p.head,submitted?next:head);
        return {rpc:{identify:()=>grant,read:()=>submitted?{...f.file,sha:blob,content:btoa(encode(target))}:f.file,replace(id,input){
          submitted++;
          assert.equal(id,grant);assert.deepEqual(input,{sha,content:btoa(encode(target))});
          if(fault==='lost')throw Error('ambiguous');
          return {commit:fault==='parent'?head:next,content:{path,sha:fault==='bytes'?sha:blob}};
        }},close(){
          closed++;
          if(p.write&&fault==='interruption')ctx.storage.transactionSync=()=>{throw Error('shutdown');};
          return {retired:!p.write||fault!=='retirement'};
        }};
      }});
      assert.throws(host);env.ADMISSION='scoped';
      assert.throws(f.host);
      for(let read=0;read<3;read++)assert.deepEqual(await host().read(grant),f.file);
      assert.equal(host().replace,undefined);
      if(fault){
        await assert.rejects(host().replaceClaim(msg));
        await assert.rejects(host().terminal(query));
      }else{
        const receipt=await host().replaceClaim(msg);
        assert.deepEqual(await host().terminal(query),receipt);
        const final=kv.get('private-recovery-read-v1');
        assert.equal(final.settled.commit,next);assert.equal(final.retired,true);
        assert.equal(final.settled.receipt,receipt.receipt);
        assert.equal((await host().read(grant)).sha,blob);
        assert.deepEqual(await host().terminal(query),receipt);
        await assert.rejects(host().terminal({...query,seal:'4'.repeat(64)}));
      }
      await assert.rejects(host().replaceClaim(msg));
      if(['lock','permit'].includes(fault))assert.deepEqual(await host().read(grant),f.file);
      await assert.rejects(host().read(grant));
      assert.equal(submitted,['lock','permit'].includes(fault)?0:1);
      assert.equal(opened,3+submitted+Number(['lock','permit',''].includes(fault)));assert.equal(closed,opened);
    });
  }
}
