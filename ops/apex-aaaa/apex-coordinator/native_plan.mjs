// Derive targets from provider observations. Never forward a caller's batch.
// Verified managed discovery and history must originate inside the broker.
import {DNS_TTL,same,view,ordinary,types,protectedAddresses,labels,domain,address,check,digest,recovery,inventory} from './native_inventory.mjs';
const sorted=rows=>rows.sort((a,b)=>a.content<b.content?-1:a.content>b.content?1:0);
export function batch(before,target){
  for(const ip of protectedAddresses)check(before[ip]&&same(before[ip][1],target[ip]));
  const deletes=Object.keys(before).sort().filter(k=>!target[k]).map(k=>({id:before[k][0]}));
  const posts=Object.keys(target).sort().filter(k=>!before[k]).map(k=>target[k]);
  check(posts.length+deletes.length<=200);
  return {...(deletes.length?{deletes}:{}),...(posts.length?{posts}:{})};
}
export async function derive(state,c,observed,proof,construct=false){
  const {before,initial,saved,issues}=observed;
  const {kind,issue,mode,control}=c;
  check(same(control,issues.control)&&same(state.observed,control)&&
    (state.ordinaryCheckpoint?.digest??null)===c.previousOrdinaryCheckpoint);
  const live=view(before), target={...live}, added=new Set(), removed=new Set();
  let next=null;
  const detail=c.plan.journal.detail;
  if(kind==='ordinary-normal'||kind==='switch'&&issue==='32'){
    const cp=state.ordinaryCheckpoint;
    check(cp&&saved&&await digest(saved[0])===cp.digest&&same(saved[0].records.map(r=>r.content),cp.records)&&
      !saved[0].retired.length);
    const active=saved[0].phase==='active';
    check(active===(state.applied['32'].mode==='START'));
    const records=new Map((active?[]:saved[0].records).map(r=>[r.content,r]));
    for(const r of Object.values(live))if(ordinary(r))records.set(r.content,r);
    for(const ip of records.keys())check(!live[ip]||ordinary(live[ip]));
    const stop=kind==='switch'&&mode==='STOP';
    if(kind==='ordinary-normal')check(active&&control['32'].mode==='START');
    else check(same(saved,detail.prior_recovery));
    next=recovery({version:3,phase:stop?'paused':'active',closed_at:stop?issues.closed['32']:null,
      records:sorted([...records.values()]),retired:[]});
    for(const ip of records.keys()){
      if(stop){delete target[ip];removed.add(ip);}
      else{target[ip]=records.get(ip);added.add(ip);}
    }
    for(const ip of cp.records)if(!target[ip])removed.add(ip);
  }else if(kind==='switch'){
    check(Object.hasOwn(labels,issue));
    const selected=Object.keys(live).filter(ip=>live[ip].comment===labels[issue][live[ip].type]);
    if(mode==='STOP'){
      for(const ip of selected)delete target[ip];
      check(Array.isArray(proof.history));
      for(const ip of [...selected,...proof.history])if(!target[ip]&&!protectedAddresses.includes(ip))removed.add(ip);
    }else{
      for(const ip of selected)added.add(ip);
      for(const type of types){
        const values=proof.desired[type];
        check(Array.isArray(values)&&values.length>0);
        for(const ip of values){
          address(ip,type);
          check(!live[ip]||selected.includes(ip));
          target[ip]={name:domain,type,content:ip,ttl:DNS_TTL,proxied:false,comment:labels[issue][type]};
          added.add(ip);
        }
      }
    }
  }else{
    check(kind==='routine'&&same(proof.checkpoint,detail.routineCheckpoint));
    const eligible=r=>Object.keys(labels).some(k=>control[k].mode==='START'&&r.comment===labels[k][r.type]);
    for(const ip of proof.retire){
      check(!protectedAddresses.includes(ip)&&eligible(live[ip]));delete target[ip];removed.add(ip);
    }
    for(const row of proof.add){
      check(eligible(row)&&!live[row.content]&&!target[row.content]);target[row.content]=row;
    }
    for(const ip of proof.mirror){check(eligible(target[ip]));added.add(ip);}
  }
  if(kind==='switch')check(detail.event_at===(mode==='STOP'?issues.closed[issue]:control[issue].revision));
  for(const ip of Object.keys(target))if(live[ip])check(same(live[ip],target[ip]));
  check(same(view(inventory(Object.values(target).map((r,i)=>({...r,id:i.toString(16).padStart(32,'0')})))),target));
  const desec={};
  for(const type of types){
    const set=new Set(initial[type]?.records??[]);
    for(const ip of removed)set.delete(ip);
    for(const ip of added)if(target[ip].type===type)set.add(ip);
    desec[type]=set.size?{ttl:DNS_TTL,records:[...set].sort()}:null;
  }
  check(protectedAddresses.every(ip=>initial.A?.records.includes(ip)&&desec.A?.records.includes(ip)));
  const targets={desec};
  if(kind!=='ordinary-normal')targets.cloudflare=target;
  if(next)targets.recovery=next;
  const checkpoint=next?{digest:await digest(next),records:next.records.map(r=>r.content)}:null;
  if(construct){
    check(kind==='switch'||kind==='routine'||kind==='ordinary-normal');
    const hashes={};
    for(const [k,v] of Object.entries(targets))hashes[k]=await digest(v);
    return {source:await digest(before),targets:hashes,ordinaryCheckpoint:checkpoint,
      journal:{before,initial,targets,detail:{...detail,batch:batch(before,target)}}};
  }
  const j=c.plan.journal;
  check(same(j.before,before)&&same(j.initial,initial)&&same(j.targets,targets)&&
    same(c.plan.ordinaryCheckpoint,checkpoint)&&c.plan.source===await digest(before));
  for(const [s,value] of Object.entries(targets))check(await digest(value)===c.plan.targets[s]);
  if(targets.cloudflare){
    const actual=batch(before,target),provided=detail.batch;
    check(Object.keys(provided).every(k=>['deletes','posts'].includes(k)&&Array.isArray(provided[k])));
    for(const [k,field] of [['deletes','id'],['posts','content']]){
      const sort=list=>[...list].sort((a,b)=>a[field]<b[field]?-1:a[field]>b[field]?1:0);
      check(same(sort(actual[k]??[]),sort(provided[k]??[])));
    }
  }
  return targets;
}
