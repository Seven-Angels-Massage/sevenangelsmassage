import test from 'node:test';
import assert from 'node:assert/strict';
import {disabledTopology,reviewTopology} from './private_topology.mjs';
import {recordTerminal,terminal} from './terminal_receipt.mjs';
import {digest} from './native_inventory.mjs';

test('role-bound private wiring refuses crossovers, extra edges and preactivation',async()=>{
  const revision='a'.repeat(40),observer='sam-apex-fixture-observer',grants=new Set();
  for(const role of ['enrollment','rollback']){
    const expected={role,revision,observer};
    const make=()=>disabledTopology(role,revision,observer);
    const proof=await reviewTopology(make(),expected);
    assert.equal(proof.admission,'disabled');grants.add(proof.grant);
    for(const alter of [
      x=>x.broker.settings.APEX_PRIVATE_ADMISSION='enabled',
      x=>x.vault.services.MANAGED_PERMIT.entrypoint='Other',
      x=>x.broker.services.APEX_RECOVERY_SERVICE.service=x.provider.script,
      x=>x.provider.settings.ROLE='other',x=>x.vault.workersDev=true,
      x=>x.provider.previews=true,x=>x.broker.domains.push('example.invalid'),
      x=>x.broker.schedules.push('* * * * *'),x=>x.broker.settings.APEX_PRIVATE_DESEC='unexpected',
      x=>x.vault.services.extra={service:'unreviewed'},x=>delete x.broker.settings.APEX_ORDINARY_ADMISSION
    ]){
      const graph=make();alter(graph);await assert.rejects(reviewTopology(graph,expected));
    }
  }
  assert.equal(grants.size,2);
});

test('private receipt is scoped to exact grant, seal, role, epoch and stage, with bounded retention',async()=>{
  const kv=new Map();kv.put=kv.set;
  const storage={kv,transactionSync:f=>f()};
  const role='rollback',grant='b'.repeat(64);
  for(const stage of ['cloudflare','desec','recovery']){
    let first;
    for(const epoch of [1,2]){
      const msg={role,grant,claim:{actor:'actions',stage,epoch,source:'a'.repeat(64),target:'c'.repeat(64)}};
      const seal=await digest(msg),query={...msg,seal},result={seal,receipt:'e'.repeat(64)};
      assert.throws(()=>terminal(storage,role,grant,query));
      await recordTerminal(storage,msg,result);
      assert.deepEqual(terminal(storage,role,grant,query),result);
      for(const edit of [{role:'enrollment'},{grant:'d'.repeat(64)},{seal:'f'.repeat(64)},
        {claim:{...msg.claim,actor:'northflank'}}])assert.throws(()=>terminal(storage,role,grant,{...query,...edit}));
      if(first)await assert.rejects(recordTerminal(storage,...first));
      first=[msg,result];
    }
  }
  assert.equal(kv.size,3);
});
