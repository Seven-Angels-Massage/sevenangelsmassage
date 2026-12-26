// Recheck the full permitted difference at arming and redemption. Ordinary
// records never own provider-labelled rows or the protected apex address.
import {DNS_TTL,check,exact,ordinary,protectedAddresses,recovery,same,types,view} from './native_inventory.mjs';
export const isOrdinary=a=>a.kind==='ordinary-normal'||a.kind==='switch'&&a.issue==='32';
export function ordinaryScope(s,stage){
  const a=s.active,j=a.plan.journal,t=j.targets,cp=s.ordinaryCheckpoint;
  const manual=a.kind==='switch',stop=manual&&a.mode==='STOP';
  const stages=manual?['cloudflare','desec','recovery']:['desec','recovery'];
  check(isOrdinary(a)&&cp&&exact(t,stages)&&exact(a.stages,stages)&&exact(a.plan.targets,stages));
  check(manual?['START','STOP'].includes(a.mode):a.control['32'].mode==='START');
  if(stage&&manual){
    if(stop&&stage!=='recovery')check(a.stages.recovery==='verified');
    if(!stop&&stage==='recovery')check(a.stages.cloudflare==='verified'&&a.stages.desec==='verified');
  }
  const before=view(j.before),after={...before},records=new Map();
  if(manual){
    const prior=recovery(j.detail.prior_recovery[0]);
    check(!prior.retired.length&&same(prior.records.map(r=>r.content),cp.records));
    if(prior.phase==='paused')for(const r of prior.records)records.set(r.content,r);
  }
  for(const r of Object.values(before))if(ordinary(r))records.set(r.content,r);
  const next=recovery(t.recovery);
  check(next.phase===(stop?'paused':'active')&&next.closed_at===(stop?j.detail.event_at:null)&&
    !next.retired.length&&next.records.length===records.size&&
    same(a.plan.ordinaryCheckpoint,{digest:a.plan.targets.recovery,records:next.records.map(r=>r.content)}));
  for(const r of next.records){
    check(same(records.get(r.content),r)&&(!before[r.content]||ordinary(before[r.content])));
    if(stop)delete after[r.content];else after[r.content]=r;
  }
  if(manual)check(same(t.cloudflare,after));
  for(const type of types){
    const set=new Set(j.initial[type]?.records??[]);
    for(const ip of cp.records){
      check(!protectedAddresses.includes(ip)&&(!before[ip]||ordinary(before[ip])));
      if(!after[ip])set.delete(ip);
    }
    for(const r of next.records)if(r.type===type){
      if(stop)set.delete(r.content);else set.add(r.content);
    }
    if(type==='A')check(protectedAddresses.every(ip=>set.has(ip)));
    check(same(t.desec[type],set.size?{ttl:DNS_TTL,records:[...set].sort()}:null));
  }
}
