// Co-located scheduled execution. Wakes carry no plan, destinations or evidence.
import {check,view,same,digest,pair,domain,ordinary} from './native_inventory.mjs';
import {derive} from './native_plan.mjs';
import {routineOperation} from './routine_store.mjs';

export function endpoints(delivery){
  const chat=new URL(delivery.chat),hb=delivery.heartbeat;
  check(chat.origin==='https://chat.googleapis.com'&&!chat.username&&!chat.password&&!chat.hash&&
    /^\/v1\/spaces\/[A-Za-z0-9_-]+\/messages$/.test(chat.pathname)&&chat.searchParams.size===2&&
    ['key','token'].every(k=>chat.searchParams.get(k)&&chat.searchParams.get(k).length<=4096));
  check(typeof hb==='string'&&/^https:\/\/sm\.hetrixtools\.net\/(hb\/\?s=)?[A-Za-z0-9_-]+$/.test(hb));
  return {chat,hb};
}

// Render only the persisted event. A successful API change cannot certify
// public DNS, and an unchanged provider may have required no API request.
function recordedNotice(kind,payload){
  const stamp=new Date(payload.at+8*3600000).toISOString().slice(0,19).replace('T',' ');
  const lines=['Managed apex DNS — recorded observation','Zone: '+domain,'Recorded: '+stamp+' PHT',
    'Historical evidence. Current DNS availability requires a separate check.'];
  if(kind==='routine'){
    lines.push('Operation epoch: '+payload.epoch,'Authoritative publication unconfirmed by this receipt.');
    for(const [key,label] of [['cloudflare','Cloudflare'],['desec','deSEC']]){
      const changes=[];
      for(const type of ['A','AAAA'])for(const action of ['added','removed']){
        const ips=payload.delta[type][key][action];
        if(ips.length)changes.push('  '+type+' '+action+': '+ips.join(', '));
      }
      if(changes.length)lines.push(label+' API — Verified for this change',...changes);
      else lines.push(label+' — No managed address changes');
    }
  }else{
    const e=payload.event,labels={published:'Authoritative publication verified',
      restored:'Authoritative restoration verified',stop:'Authoritative withdrawal verified',
      withdraw:'Automatic withdrawal verified',https_failure:'Pinned HTTPS eligibility failure',
      https_recovery:'Pinned HTTPS eligibility recovery'};
    check(Object.hasOwn(labels,e.kind));
    lines.push('Bunny '+e.rrtype+': '+labels[e.kind]);
    for(const k of ['records','added','removed'])if(e[k].length)lines.push(k+': '+e[k].join(', '));
  }
  return lines.join('\n');
}

export async function deliver({call,transport,delivery,guard,clock,start,cp,control,epoch}){
  const {chat,hb}=endpoints(delivery);
  const {items}=await call({op:'notification-list',after:0});
  for(const {seq,status,kind} of items){
    if(status==='held-legacy')continue;
    check(status==='pending'&&['routine','bunny','monthly'].includes(kind));
    const {payload}=await call({op:'notification-get',seq});
    const text=kind==='monthly'?payload.message:recordedNotice(kind,payload);
    check(typeof text==='string'&&text.length>0&&text.length<=12000);
    const {claim}=await call({op:'notification-begin',seq});
    guard();
    const response=await transport(chat.href,{method:'POST',redirect:'manual',signal:AbortSignal.timeout(5000),
      headers:{'Content-Type':'application/json'},body:JSON.stringify({text})});
    check(response.ok&&!response.redirected);
    const name=(await response.json()).name;
    check(typeof name==='string'&&new RegExp('^spaces/'+chat.pathname.split('/')[3]+'/messages/[A-Za-z0-9._~-]{1,256}$').test(name));
    check((await call({op:'notification-ack',seq,claim})).acknowledged);
  }
  const cycle=await call({op:'cycle-record',status:'verified',duration_ms:clock()-start,
    epoch,control,generation:cp.generation,saved_at:cp.savedAt});
  if(!cycle.recorded)return false;
  check(cycle.heartbeat);
  guard();
  const response=await transport(hb,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(5000)});
  check(response.ok&&!response.redirected);
  return (await call({op:'cycle-ack',minute:cycle.minute,claim:cycle.claim})).acknowledged===true;
}

// A matched readback only becomes usable after its whole operation
// completes. Unknown, cancelled or transferred state never triggers a GET.
export async function settledMirror(storage,s){
  const last=s.last, row=storage.kv.get('native-mirror-v1');
  // A signed settlement is usable only in its own activation epoch.
  // A transfer never fabricates a completed switch or reuses the old epoch.
  if(row?.enrollment){
    const ledger=storage.kv.get('operator-ledger-v1');
    check(ledger?.nativeBaseline===true&&ledger.handoff===null&&ledger.enrolled?.owner===s.owner&&
      s.active===null&&['actions','northflank'].includes(s.owner)&&row.actor===s.owner&&row.epoch===s.epoch&&
      (last===null||last.epoch<s.epoch-1)&&s.handoff?.to===s.owner&&s.handoff.evidence===row.enrollment&&
      same(s.observed,s.applied)&&await digest(pair(row.sets))===row.baseline);
    return row.sets;
  }
  check(s.active===null&&last?.outcome==='verified'&&last.actor===s.owner&&
    last.epoch+1===s.epoch&&last.stages.desec==='verified'&&row?.epoch===last.epoch&&
    row.actor===s.owner&&await digest(pair(row.sets))===last.plan.targets.desec);
  return row.sets;
}
// Ordinary records originate in Cloudflare. Only address membership
// changes can open a transaction. Never infer them from managed DNS probes.
async function ordinaryChange(s,issueSet,before,initial,saved,call){
  const {control}=issueSet;
  if(control['32'].mode!=='START')return false;
  const cp=s.ordinaryCheckpoint;
  check(cp&&Array.isArray(cp.records));
  const records=Object.values(view(before)).filter(ordinary)
    .sort((a,b)=>a.content<b.content?-1:a.content>b.content?1:0);
  if(same(records.map(r=>r.content),cp.records)){
    // Metadata drift requires review. It cannot open deSEC.
    check(await digest({version:3,phase:'active',closed_at:null,records,retired:[]})===cp.digest);
    return false;
  }
  const c={op:'reserve',kind:'ordinary-normal',issue:null,mode:null,epoch:s.epoch,control,
    previousOrdinaryCheckpoint:cp.digest,plan:{journal:{detail:{}}}};
  c.plan=await derive(s,c,{before,initial,saved:await saved(),issues:issueSet},null,true);
  // The broker independently rebuilds and confirms the change at reserve.
  const {epoch}=await call(c),source=c.plan.source;
  const results=await Promise.allSettled(['recovery','desec'].map(stage=>
    call({op:'dispatch',stage,epoch,source})));
  check(results.every(r=>r.status==='fulfilled'&&r.value.status==='verified'));
  return (await call({op:'complete',epoch,source})).epoch;
}

export function scheduledReceiver({storage,read,cloud,saved,controls,evidence,clock,delivery,transport,actor='actions'}){
  // Fixed by the trusted caller at construction. Never read from the wake.
  check(['actions','northflank'].includes(actor));
  // Persist only the attempted minute. A cold start, failed GET or stale
  // epoch must hold until the next minute, never replay the request.
  let sample;
  function inventory(minute,s,control){
    const key='native-cf-poll-minute-v1';
    if(sample?.minute===minute){
      check(sample.epoch===s.epoch&&same(sample.control,control));
      return sample.pending;
    }
    storage.transactionSync(()=>{
      const prior=storage.kv.get(key);
      check(Number.isSafeInteger(minute)&&minute>=0&&
        (prior===undefined||Number.isSafeInteger(prior)&&prior<minute));
      storage.kv.put(key,minute);
    });
    // Overlapping routine and Bunny wakes share even an unsuccessful attempt.
    sample={minute,epoch:s.epoch,control:structuredClone(control),pending:Promise.resolve().then(cloud)};
    return sample.pending;
  }
  return async({kind,issueSet,call,permitted})=>{
    const start=clock(),{control}=issueSet;
    let s=read();
    const guard=()=>{
      const cur=read();
      check(permitted()&&!cur.active&&same(cur.applied,control)&&same(cur.observed,control)&&cur.owner===actor);
    };
    guard();
    if(kind==='routine')endpoints(delivery);
    else check(kind==='bunny'&&control['25'].mode==='START');
    let initial=await settledMirror(storage,s);
    const minute=Math.floor(clock()/60000);
    guard();check(read().epoch===s.epoch);
    const before=structuredClone(await inventory(minute,s,control));
    guard();check(read().epoch===s.epoch&&Math.floor(clock()/60000)===minute);
    if(kind==='routine'){
      const next=await ordinaryChange(s,issueSet,before,initial,saved,call);
      if(next!==false){
        // Ordinary sync never modifies Cloudflare. Continue with the same
        // inventory but only the new, verified mirror and ownership state.
        guard();s=read();
        check(Number.isSafeInteger(next)&&s.epoch===next&&s.last?.kind==='ordinary-normal');
        initial=await settledMirror(storage,s);
        guard();check(read().epoch===next&&Math.floor(clock()/60000)===minute);
      }
    }
    const input={kind:'routine',scope:kind,control,epoch:s.epoch,before,initial};
    const proof=await evidence(structuredClone(input));
    const detail={scope:kind,routineCheckpoint:proof.checkpoint};
    const c={op:'reserve',kind:'routine',issue:null,mode:null,epoch:s.epoch,control,
      previousOrdinaryCheckpoint:s.ordinaryCheckpoint?.digest??null,plan:{journal:{detail}}};
    c.plan=await derive(s,c,{before,initial,issues:issueSet},proof,true);
    const targets=c.plan.journal.targets;
    let epoch=s.epoch;
    if(same(view(before),targets.cloudflare)&&same(pair(initial),targets.desec)){
      // No mutation. Bind the checkpoint to the original minute sample.
      const [sets,issues]=await Promise.all([settledMirror(storage,read()),controls()]);
      check(same(sets,initial)&&same(issues.control,control));
      const source=await digest(view(before));
      check(same(proof,await evidence(input)));
      storage.transactionSync(()=>{
        guard();check(read().epoch===epoch&&Math.floor(clock()/60000)===minute);
        check(routineOperation(storage.kv,read(),{op:'checkpoint-save',control,epoch,source,
          generation:proof.checkpoint.generation,payload:proof.checkpoint.payload},actor,clock()));
      });
    }else{
      epoch=(await call(c)).epoch;
      const source=c.plan.source;
      for(const stage of ['cloudflare','desec'])
        check((await call({op:'dispatch',stage,epoch,source})).status==='verified');
      epoch=(await call({op:'complete',epoch,source})).epoch;
    }
    const settled=()=>{guard();check(read().epoch===epoch);};
    check(same((await controls()).control,control));
    settled();
    const checkpoint=()=>storage.kv.get('routine-checkpoint-v1');
    const cp=checkpoint();
    check(cp.verified&&cp.epoch===epoch&&same(cp.control,control)&&same(cp.payload,proof.checkpoint.payload));
    if(kind==='bunny')return true;
    await call({op:'notification-collect',epoch,control,generation:cp.generation});
    return deliver({call,transport,delivery,guard:settled,clock,start,cp:checkpoint(),control,epoch});
  };
}
