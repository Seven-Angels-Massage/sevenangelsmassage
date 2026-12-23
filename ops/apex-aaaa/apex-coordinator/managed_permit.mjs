// Broker-local authority. Only redemption is available on the separate,
// private provider return binding. Never expose arming through an RPC.
import {check,digest,exact,labels,ordinary,pair,same,view,protectedAddresses,types} from './native_inventory.mjs';
import {isOrdinary,ordinaryScope} from './ordinary_scope.mjs';
import {validatePrior} from './ordinary_recovery.mjs';
import {transition} from './state.mjs';

const key=stage=>'managed-permit-v1:'+stage;
const stages=['cloudflare','desec'];
export function managedScope(s){
  const a=s.active,j=a.plan.journal;
  check((a.kind==='switch'&&['4','25'].includes(a.issue)||a.kind==='routine')&&
    a.plan.ordinaryCheckpoint===null&&exact(j.targets,stages)&&exact(a.stages,stages));
  const before=view(j.before),after=j.targets.cloudflare;
  const protectedIPs=new Set([...protectedAddresses,...(s.ordinaryCheckpoint?.records??[])]);
  for(const [ip,r] of Object.entries(before))if(ordinary(r))protectedIPs.add(ip);
  for(const ip of new Set([...Object.keys(before),...Object.keys(after)])){
    if(before[ip]&&after[ip]){check(same(before[ip],after[ip]));continue;}
    const r=before[ip]??after[ip];
    check(!protectedIPs.has(ip)&&
      (a.kind==='switch'?[a.issue]:['4','25']).some(n=>r.comment===labels[n][r.type]));
  }
  for(const k of types){
    const old=new Set(j.initial[k]?.records??[]),next=new Set(j.targets.desec[k]?.records??[]);
    for(const ip of protectedIPs)check(old.has(ip)===next.has(ip));
    for(const ip of next)if(!old.has(ip))check(after[ip]?.type===k&&!ordinary(after[ip]));
    for(const ip of old)if(!next.has(ip))check(!after[ip]);
  }
}

export function providerScope(s,allowOrdinary,stage){
  if(!isOrdinary(s.active))return managedScope(s);
  check(allowOrdinary===true);
  ordinaryScope(s,stage);
}

export function managedPermits(storage,role,pins,clock=Date.now,allowOrdinary=false){
  const kv=storage.kv;
  const grants={cloudflare:pins.cloudflare,desec:pins.desec,recovery:pins.recovery};
  check(['enrollment','rollback'].includes(role)&&new Set(Object.values(grants)).size===3);
  function current(c,prior,checkpoint){
    const s=kv.get('apex-v1'),a=s?.active,l=kv.get('operator-ledger-v1');
    const regular=isOrdinary(a);
    check((stages.includes(c.stage)||regular&&c.stage==='recovery')&&l?.handoff===null&&l.enrolled.owner===s.owner&&
      same(l.enrolled.grants,grants)&&Object.values(grants).every(g=>
        typeof g==='string'&&/^[0-9a-f]{64}$/.test(g)&&!/^0+$/.test(g)&&kv.get('retired-grant-v1:'+g)===undefined));
    check(s.owner===a.actor&&s.epoch===a.epoch&&same(c,{stage:c.stage,epoch:a.epoch,actor:a.actor,
      source:a.plan.source,target:a.plan.targets[c.stage]})&&
      (regular||a.kind==='switch'||c.stage==='cloudflare'||a.stages.cloudflare==='verified'));
    transition(s,c.actor,{op:'guard',epoch:c.epoch,stage:c.stage,source:c.source});
    providerScope(s,allowOrdinary,c.stage);
    const j=a.plan.journal;
    if(c.stage==='recovery'){
      if(prior!==undefined){
        check(checkpoint===s.ordinaryCheckpoint.digest);
        if(a.kind==='switch')check(same(j.detail.prior_recovery,prior));
      }
      return {role,claim:c,grant:grants.recovery,prior,target:j.targets.recovery};
    }
    return {...(regular?{scope:'ordinary'}:{}),role,claim:c,grant:grants[c.stage],before:j.before,
      initial:c.stage==='cloudflare'?null:pair(j.initial),target:j.targets[c.stage]};
  }
  async function arm(request){
    const msg=structuredClone(request),claim=msg.claim,seal=await digest(msg);
    const cp=claim.stage==='recovery'?await validatePrior(msg.prior):undefined;
    storage.transactionSync(()=>{
      check(same(current(claim,msg.prior,cp),msg));
      const prior=kv.get(key(claim.stage)),now=clock();
      check(Number.isSafeInteger(now)&&(prior===undefined||
        Number.isSafeInteger(prior.claim?.epoch)&&prior.claim.epoch<claim.epoch));
      kv.put(key(claim.stage),{seal,claim,role,grants,at:now,spent:false});
    });
    return seal;
  }
  function consume(seal,claim){
    try{
      return storage.transactionSync(()=>{
        current(claim);
        const k=key(claim.stage),p=kv.get(k),now=clock();
        check(p?.spent===false&&p.seal===seal&&p.role===role&&same(p.grants,grants)&&
          same(p.claim,claim)&&Number.isSafeInteger(now)&&now>=p.at&&now-p.at<10000);
        kv.put(k,{...p,spent:true});
        return true;
      });
    }catch{return false;}
  }
  function spent(seal,claim){
    const p=kv.get(key(claim.stage));
    return p?.spent===true&&p.seal===seal&&p.role===role&&same(p.grants,grants)&&same(p.claim,claim);
  }
  // A spent permit proves admission only. The fixed store must independently
  // attest a terminal upstream success for this exact sealed request.
  async function recover(claim,service){
    current(claim);
    const seal=kv.get(key(claim.stage))?.seal;
    check(typeof seal==='string'&&/^[a-f0-9]{64}$/.test(seal)&&spent(seal,claim));
    const result=await service.terminal(structuredClone({seal,role,grant:grants[claim.stage],claim}));
    current(claim);
    check(spent(seal,claim)&&exact(result,['seal','receipt'])&&result.seal===seal&&
      typeof result.receipt==='string'&&/^[a-f0-9]{64}$/.test(result.receipt));
    return result.receipt;
  }
  return Object.freeze({arm,consume,spent,recover});
}
