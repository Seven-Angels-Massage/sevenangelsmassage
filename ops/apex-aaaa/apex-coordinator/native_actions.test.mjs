import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {switchReceiver} from './native_actions.mjs';
import {encode} from './native_inventory.mjs';

for(const kind of ['ordinary-normal','routine']){
  test(kind+' scheduled restart closes only fully verified work under fresh controls',async()=>{
    const revision='1'.repeat(40),key='a'.repeat(64),control={'32':{mode:'START'}};
    const raw=encode({kind:'routine',event:null,nonce:'b'.repeat(32),run:'29',revision,stamp:100});
    const sig=createHmac('sha256',Buffer.from(key,'hex')).update('sam-apex-actions-v1\nwake\n'+raw).digest('hex');
    for(const fault of ['pending','drift','wrong-owner','switch','scope','']){
      if(kind==='ordinary-normal'&&fault==='scope')continue;
      const active={actor:fault==='wrong-owner'?'northflank':'actions',epoch:3,kind:fault==='switch'?'switch':kind,
        control:fault==='drift'?{}:control,stages:{desec:fault==='pending'?'in-flight':'verified'},
        plan:{targets:{desec:'2'.repeat(64)},source:'3'.repeat(64),journal:{detail:{scope:fault==='scope'?'bunny':'routine'}}}};
      const s={owner:'actions',active},calls=[];
      const invoke=switchReceiver({key,admission:{APEX_ADMISSION_ACTIONS_KEY:'c'.repeat(64)},
        read:()=>s,controls:async()=>({control}),policy:()=>({revision,enabled:true,allowRoutine:true}),
        scheduled:async()=>!s.active,clock:()=>100000,broker:{consume:()=>true,request:async m=>{
          const c=JSON.parse(m.body);
          calls.push(c.op);
          if(c.op==='complete')s.active=null;
          return {accepted:true,result:{}};
        }}});
      assert.equal(!!await invoke(raw,sig),!fault);
      assert.deepEqual(calls,fault?['observe']:['observe','complete']);
    }
  });
}
