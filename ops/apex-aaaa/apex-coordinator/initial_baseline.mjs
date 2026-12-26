// Offline and private only. Inputs are complete apex snapshots and a managed
// payload prevalidated by warm_checkpoint.validated. No fetch or discovery.
// Require exact agreement. Never repair mismatches during enrollment.
import {DNS_TTL,check,digest,exact,inventory,labels,ordinary,pair,recovery,rrsets,same,types,view} from './native_inventory.mjs';
import {initialState,transition} from './state.mjs';

export async function prepareBaseline(input){
  const {cloudflare,desec,saved,payload,control}=structuredClone(input);
  check(exact(input,['cloudflare','desec','saved','payload','control']));
  check(Array.isArray(cloudflare)&&cloudflare.length<=500&&cloudflare.every(r=>types.includes(r.type)));
  const live=view(inventory(cloudflare)), sets=rrsets(desec), rows=Object.values(live);
  check(desec.every(r=>types.includes(r.type))&&!recovery(saved).retired.length);
  const active=saved.phase==='active';
  check(active===(control['32'].mode==='START'));
  const regular=rows.filter(ordinary).sort((a,b)=>a.content<b.content?-1:1);
  check(same(regular,active?saved.records:[])&&(active||saved.records.every(r=>!live[r.content])));
  const bunny=payload.bunny;
  check(exact(payload,['A','AAAA','bunny','alerts'])&&Array.isArray(payload.alerts)&&
    bunny.eligibility_version===3&&bunny.published&&typeof bunny.published==='object'&&
    !Array.isArray(bunny.published)&&bunny.reported_publication&&
    Object.keys(bunny.reported_publication).every(k=>types.includes(k)));
  for(const [ip,status] of Object.entries(bunny.published)){
    check(live[ip]&&live[ip].comment===labels['25'][live[ip].type]&&
      Number.isInteger(status.failures)&&status.failures>=0&&status.failures<=2&&typeof status.incident==='boolean');
  }
  for(const type of types){
    const group=rows.filter(r=>r.type===type);
    const ips=group.map(r=>r.content).sort();
    check(same(pair(sets)[type],ips.length?{ttl:DNS_TTL,records:ips}:null));
    for(const issue of ['4','25']){
      check(!group.some(r=>r.comment===labels[issue][type==='A'?'AAAA':'A']));
      const owned=group.filter(r=>r.comment===labels[issue][type]).map(r=>r.content).sort();
      check(control[issue].mode==='START'||!owned.length);
      if(issue==='4'){
        const managed=payload[type].desec_managed;
        check(managed===null||Array.isArray(managed));
        check(same((managed??[]).slice().sort(),owned));
      }else{
        check(owned.every(ip=>Object.hasOwn(bunny.published,ip)));
        const reported=bunny.reported_publication[type]??[];
        check(Array.isArray(reported)&&same(reported.slice().sort(),owned));
      }
    }
  }
  const baselines={cloudflare:await digest(live),desec:await digest(pair(sets)),recovery:await digest(saved)};
  const ordinaryCheckpoint={digest:baselines.recovery,records:saved.records.map(r=>r.content)};
  transition(initialState(),'operator',{op:'activate',owner:'actions',epoch:0,
    evidence:baselines.recovery,control,ordinaryCheckpoint});
  const seedDigest=await digest({sets,payload});
  return {manifest:{baselines,ordinaryCheckpoint,control,seedDigest},sets,payload};
}

// Require the complete dual-stack checkpoint at every native ownership
// boundary, including rollback. Never repair drift during a transfer.
export function requireNativeBaseline(seed){
  const {control}=seed.manifest;
  for(const k of types){
    const saved=seed.payload[k],managed=saved.desec_managed??[];
    check(same(saved.providers.cloudflare,managed)&&same(saved.providers.desec,seed.sets[k]?.records??[])&&
      (control['4'].mode==='START'?managed.length>0:managed.length===0));
    if(control['25'].mode==='START')check(seed.payload.bunny.reported_publication[k]?.length>0);
  }
}
