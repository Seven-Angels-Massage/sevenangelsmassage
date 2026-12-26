// Exclusive warm checkpoint and shared pre-spend budget. Same storage
// transaction as authenticated nonce consumption and routine completion.
const CP='routine-checkpoint-v1', BUDGET='globalping-budget-v1';
const LIMIT=250, WINDOW=63; // conservative minute buckets + dispatch grace
// Protect the final 30 units for a pending Bunny START. All producers,
// owners and imported history share the same rolling total.
const ROUTINE_LIMIT=LIMIT-30;
const HEX=/^[a-f0-9]{64}$/;
const hash=x=>typeof x==='string'&&HEX.test(x);
// Python and JavaScript may encode the same control vector/object with
// different property insertion order. Preserve array ordering, normalize
// object keys before equality; this is not a relaxation of value matching.
const stable=v=>Array.isArray(v)?v.map(stable):v!==null&&typeof v==='object'?
  Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;
const eq=(a,b)=>JSON.stringify(stable(a))===JSON.stringify(stable(b));
const keys=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(s=>Object.hasOwn(v,s));
const bounded=v=>new TextEncoder().encode(JSON.stringify(v)).length<=32*1024;
function payloadValid(p){
  return keys(p,['A','AAAA','bunny','alerts'])&&['A','AAAA','bunny'].every(k=>p[k]&&typeof p[k]==='object'&&!Array.isArray(p[k]))&&
    Array.isArray(p.alerts)&&p.alerts.length<=64&&bounded(p);
}
function matching(c, cur){
  return c.epoch===cur.epoch && eq(c.control,cur.observed)&&cur.active===null;
}
function settled(cur){return eq(cur.applied,cur.observed);}
function appendOnly(prior,p){
  return payloadValid(p)&&prior.payload.alerts.length<=p.alerts.length&&
    prior.payload.alerts.every((a,i)=>eq(a,p.alerts[i]));
}
// Private enrollment only. The signed history must cover every minute,
// including zeroes, up to a verified drain of every producer. Never infer
// missing counts from the shorter, best-effort Bunny checkpoint.
export function importedMinutes(history,legacy,drained,now){
  if(!keys(history,['scope','at','receipt','minutes'])||
     history.scope!=='globalping-all-reservations-v1'||!hash(history.receipt)||
     !Number.isSafeInteger(history.at)||!Number.isSafeInteger(drained)||
     !Number.isSafeInteger(now)||history.at<drained||history.at>now||now-history.at>30000)return null;
  const end=Math.floor(history.at/60000);
  const required=Array.from({length:WINDOW+1},(_,i)=>String(end-i));
  if(!keys(history.minutes,required)||!legacy||typeof legacy!=='object'||Array.isArray(legacy))return null;
  const minutes={};
  let used=0;
  for(const k of required){
    const n=history.minutes[k];
    if(!Number.isSafeInteger(n)||n<0||n>LIMIT)return null;
    used+=n;
    if(n)minutes[k]=n;
  }
  for(const [k,n] of Object.entries(legacy)){
    if(!/^(0|[1-9][0-9]{0,9})$/.test(k)||Number(k)>end||!Number.isSafeInteger(n)||n<1||
       n>LIMIT||(Number(k)>=end-WINDOW&&n>history.minutes[k]))return null;
  }
  return used<=LIMIT?minutes:null;
}

function currentBudget(kv,now){
  const saved=kv.get(BUDGET);
  if(!saved||!Number.isSafeInteger(saved.lastNow)||!Number.isSafeInteger(now)||now<saved.lastNow||
     !saved.minutes||typeof saved.minutes!=='object'||Array.isArray(saved.minutes)||
     Object.entries(saved.minutes).some(([k,n])=>!/^(0|[1-9][0-9]{0,9})$/.test(k)||
       Number(k)>Math.floor(saved.lastNow/60000)||!Number.isSafeInteger(n)||n<1||n>LIMIT))return null;
  const minute=Math.floor(now/60000);
  const entries=Object.fromEntries(Object.entries(saved.minutes).filter(([k])=>Number(k)>=minute-WINDOW&&Number(k)<=minute));
  return {lastNow:now,authorization:saved.authorization??null,minutes:entries,used:Object.values(entries).reduce((a,b)=>a+b,0),minute};
}
// Advisory headroom for optional surveys. Only probe-reserve can debit.
export function routineHeadroom(kv,now,peers=0){
  const b=currentBudget(kv,now);
  if(!b||!Number.isSafeInteger(peers)||peers<0||peers>256)return 0;
  // Forecast the entire lifetime of a debit, including a cold initial
  // window with no older buckets to release. Protect both Manila families
  // every minute, then health checks before optional regional discovery.
  let used=b.used,peak=used;
  for(let step=1;step<=WINDOW;step++){
    used-=b.minutes[b.minute-WINDOW+step-1]??0;
    used+=2+(step%10===0?4*peers:0);
    peak=Math.max(peak,used);
  }
  return Math.max(0,ROUTINE_LIMIT-peak);
}
function keepCheckpoint(kv,c,cur,prior,now,verified=true){
  const cp={generation:prior?prior.generation+1:1,control:structuredClone(cur.observed),
    source:c.source,epoch:cur.epoch,payload:structuredClone(c.payload),savedAt:now,verified};
  kv.put(CP,cp);return {generation:cp.generation};
}
export function routineOperation(kv,cur,c,actor,now){
  if(cur.owner!==actor)return null;
  const prior=kv.get(CP);
  if(c.op==='checkpoint-get')return {checkpoint:prior??null,epoch:cur.epoch,control:cur.observed,active:cur.active!==null};
  if(!matching(c,cur))return null;
  if(c.op==='checkpoint-seed'){
    // Only after separately approved artifact migration, fenced incumbent
    // and exact provider audit. Unknown prior spend: consume the full initial
    // window, rather than trusting an incomplete legacy artifact.
    if(prior||kv.get(BUDGET)||!settled(cur)||!hash(c.source)||!payloadValid(c.payload))return null;
    kv.put(BUDGET,{lastNow:now,minutes:{[Math.floor(now/60000)]:LIMIT}});
    return keepCheckpoint(kv,c,cur,null,now,false);
  }
  if(!prior)return null;
  if(c.op==='probe-reserve'){
    if(!Number.isSafeInteger(c.count)||c.count<1||c.count>4||
       cur.observed['25'].mode!=='START'||
       Object.keys(cur.observed).some(k=>cur.observed[k].mode==='STOP'&&!eq(cur.observed[k],cur.applied[k])))return null;
    const pending=!eq(cur.applied['25'],cur.observed['25']);
    if(c.scope==='routine'?!settled(cur):c.scope!=='start'||!pending)return null;
    const b=currentBudget(kv,now);
    if(!b)return null;
    const limit=c.scope==='start'?LIMIT:ROUTINE_LIMIT;
    if(b.used+c.count>limit)return {reserved:false,used:b.used,limit};
    b.minutes[b.minute]=(b.minutes[b.minute]??0)+c.count;
    const authorization=c.scope==='start'?{actor,epoch:c.epoch,control:c.control,at:now}:b.authorization;
    kv.put(BUDGET,{lastNow:now,minutes:b.minutes,authorization});
    return {reserved:true,used:b.used+c.count,limit};
  }
  if(c.op==='checkpoint-save'){
    if(!settled(cur)||c.generation!==prior.generation||!hash(c.source)||!appendOnly(prior,c.payload))return null;
    if(eq(prior.payload,c.payload)&&eq(prior.control,cur.observed)&&prior.source===c.source){
      kv.put(CP,{...prior,epoch:cur.epoch,savedAt:now,verified:true});return {generation:prior.generation};
    }
    return keepCheckpoint(kv,c,cur,prior,now);
  }
  return null;
}

export function routineIntent(kv,cur,active){
  const intent=active?.plan?.journal?.detail?.routineCheckpoint;
  const prior=kv.get(CP);
  return prior&&keys(intent,['generation','payload'])&&intent.generation===prior.generation&&
    active.kind==='routine'&&eq(active.control,cur.observed)&&settled(cur)&&appendOnly(prior,intent.payload);
}

export function completeRoutine(kv,cur,completed,now){
  if(!routineIntent(kv,cur,completed))throw Error('stale routine checkpoint');
  const prior=kv.get(CP),intent=completed.plan.journal.detail.routineCheckpoint;
  // Bind to verified full Cloudflare target hash, not speculative source.
  keepCheckpoint(kv,{source:completed.plan.targets.cloudflare,payload:intent.payload},cur,prior,now);
}

export function bunnyStartAdmitted(kv,cur,active,now){
  const b=kv.get(BUDGET), a=b?.authorization;
  return !!kv.get(CP)&&a?.actor===cur.owner&&a.epoch===cur.epoch&&eq(a.control,active.control)&&Number.isSafeInteger(a.at)&&now>=a.at&&now-a.at<=180000;
}
