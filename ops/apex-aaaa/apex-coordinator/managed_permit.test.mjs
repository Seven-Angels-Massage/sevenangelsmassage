import test from 'node:test';
import assert from 'node:assert/strict';
import {managedScope} from './managed_permit.mjs';
import {labels,protectedA,view} from './native_inventory.mjs';
import {managedStore,protectedStore,managedProviderHosts} from './provider_store.mjs';

const ordinary=['216.24.57.1','2604:2dc0:100:307b::1'];
const cf='104.21.11.22',bunny='84.17.46.51';
function sample(){
  const before=Object.fromEntries([...ordinary,cf,bunny,protectedA,'99.83.231.61'].map((ip,i)=>[ip,[String(i).repeat(32),
    {content:ip,type:ip.includes(':')?'AAAA':'A',comment:ip===cf?labels[4].A:ip===bunny?labels[25].A:''}]]));
  const initial={A:{records:[protectedA,'99.83.231.61',ordinary[0],cf,bunny]},AAAA:{records:[ordinary[1]]}};
  const targets={cloudflare:view(before),desec:structuredClone(initial)};
  delete targets.cloudflare[cf];
  targets.desec.A.records=targets.desec.A.records.filter(ip=>ip!==cf);
  const plan={ordinaryCheckpoint:null,journal:{before,initial,targets}};
  return {ordinaryCheckpoint:{records:ordinary},active:{kind:'switch',issue:'4',mode:'STOP',plan,
    stages:{cloudflare:'reserved',desec:'reserved'}}};
}
test('managed scope preserves protected, unrelated and ordinary addresses before either send',()=>{
  managedScope(sample());
  for(const ip of [...ordinary,protectedA,'99.83.231.61',bunny]){
    const s=sample();
    delete s.active.plan.journal.targets.cloudflare[ip];
    assert.throws(()=>managedScope(s));
  }
  for(const ip of [...ordinary,protectedA,'99.83.231.61',bunny]){
    const s=sample(),set=s.active.plan.journal.targets.desec[ip.includes(':')?'AAAA':'A'];
    set.records=set.records.filter(v=>v!==ip);
    assert.throws(()=>managedScope(s));
  }
});
test('managed scope denies ordinary reservations and ownership collisions',()=>{
  for(const kind of ['ordinary-normal','switch']){
    const s=sample();Object.assign(s.active,{kind,issue:'32'});
    assert.throws(()=>managedScope(s));
  }
  const s=sample();s.ordinaryCheckpoint.records=[...ordinary,cf];assert.throws(()=>managedScope(s));
});
test('read-only and write hosts cannot silently exchange authority',async()=>{
  const ctx={id:{equals:()=>true}},env={ROLE:'enrollment',ADMISSION:'managed-only',STORE:{idFromName:x=>x}};
  assert.throws(()=>managedStore(ctx,env));
  assert.equal(protectedStore(ctx,env).dispatch,undefined);
  const {Service}=managedProviderHosts(class {},class {});
  const service=new Service();
  assert.equal(service.fetch().status,404);
  service.env={...env,ADMISSION:'disabled'};
  assert.throws(()=>service.dispatch({}));
});
