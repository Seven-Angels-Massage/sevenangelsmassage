import {isOrdinary} from './ordinary_scope.mjs';
import {submitRecovery} from './ordinary_recovery.mjs';
import {managedPermits,providerScope} from './managed_permit.mjs';
import {submitClaim} from './provider_dispatch.mjs';
import {storeReader,cf,ds} from './provider_binding.mjs';
import {observerCapabilities} from './observer_runtime.mjs';
import {recoveryBinding,path} from './recovery_binding.mjs';
import {prepareCustody,boundObserver} from './native_custody.mjs';
import {refresh} from './signed_observer.mjs';
import {scheduledReceiver,settledMirror} from './native_schedule.mjs';
import {switchReceiver} from './native_actions.mjs';
// Recovery is a fixed private binding. No caller-selected URLs or automatic retry.
import {sha256} from './operator_handoff.mjs';
import {createPrivateBroker} from './private_broker.mjs';
import {check,same,encode,digest,inventory,ordinary,view,rrsets,pair,recovery,blobSha,timestamp,types,domain,managedSource} from './native_inventory.mjs';
import {derive,batch} from './native_plan.mjs';
const issueRepo='https://api.github.com/repos/Seven-Angels-Massage/sevenangelsmassage';
// Recovery and issue permissions never share a repository or a token.

const ids={'4':6669544465,'25':6850530419,'32':6871017840};
const sinks=['cloudflare','desec','recovery'];

// Shared by both controllers on the same private object. No timer wakes
// deSEC to test recovery. Missing/invalid Retry-After needs operator review.
export async function desecRequest(storage,clock,send){
  const key='native-desec-hold-v1',now=clock(),hold=storage.kv.get(key);
  if(hold!==undefined)check(Number.isSafeInteger(hold?.until)&&now>=hold.until);
  const r=await send();
  if(r.status===429){
    const value=r.headers.get('retry-after')?.trim()??'';
    const at=clock();
    const retry=/^\d{1,9}$/.test(value)?at+Number(value)*1000:
      /^[A-Z][a-z]{2}, .* GMT$/.test(value)?Date.parse(value):NaN;
    const until=Number.isSafeInteger(retry)&&retry>at?retry:null;
    storage.transactionSync(()=>{
      const old=storage.kv.get(key);
      if(old===undefined||old.until!==null&&(until===null||until>old.until))storage.kv.put(key,{until});
    });
    throw Error('deSEC throttled');
  }
  return r;
}

export async function nativeBroker(storage,{admission,credentials,grants,providerEnv,recoveryService,evidence:local,observer,wakeKey,delivery,clock=Date.now,transport=fetch}){
  // Grant fingerprints must be independently pinned and scope-audited at
  // enrollment. A credential hash alone cannot attest external permissions.
  const tokens={...credentials},pins={...grants};
  const isolated=providerEnv!==undefined;
  if(isolated)check(Object.keys(tokens).length===1&&Object.hasOwn(tokens,'issues'));
  const allowOrdinary=isolated&&providerEnv.APEX_ORDINARY_ADMISSION==='enabled';
  if(allowOrdinary)check(typeof recoveryService?.replaceClaim==='function'&&
    typeof recoveryService.replace!=='function'&&await recoveryService.identify()===pins.recovery);
  const permits=isolated&&providerEnv.APEX_PRIVATE_ADMISSION==='enabled'?
    managedPermits(storage,providerEnv.APEX_RECOVERY_ROLE,pins,clock,allowOrdinary):null;
  const remote=isolated?await storeReader(providerEnv,pins,clock):null;
  const direct=isolated?['issues']:['cloudflare','desec','issues'];
  check(tokens.recovery===undefined&&typeof pins.recovery==='string'&&/^[a-f0-9]{64}$/.test(pins.recovery));
  const keys=direct.map(k=>tokens[k]);
  check(keys.every(v=>typeof v==='string'&&v.length>=16&&!/\s/.test(v)&&
    !Object.values(admission).includes(v))&&new Set(keys).size===direct.length);
  for(const stage of direct)check(await sha256(tokens[stage])===pins[stage]);
  const read=()=>storage.kv.get('apex-v1');
  // Private enrollment only. Never collect for ordinary work or STOP.
  const evidence=async input=>{
    if(!observer||input.kind==='auxiliary'||input.mode==='STOP')return local(input);
    try{return await local(input);}
    catch{
      const current=read();
      check(!current.active&&current.epoch===input.epoch&&same(current.observed,input.control));
      const client=observer.withScope?await observer.withScope(scope):observer;
      return refresh(storage,input,client,clock);
    }
  };
  async function api(stage,url,method='GET',body){
    if(remote&&stage!=='issues'){
      const invoke=()=>remote(stage,url,method,body);
      const response=stage==='desec'?await desecRequest(storage,clock,invoke):await invoke();
      check(response.status===200&&!response.headers.has('link'));
      const data=await response.json();
      if(stage==='cloudflare')check(data.success===true);
      return data;
    }
    const headers={Authorization:(stage==='desec'?'Token ':'Bearer ')+tokens[stage],
      Accept:'application/json','User-Agent':'SAM-Apex-Private-Broker','Cache-Control':'no-cache'};
    if(body)headers['Content-Type']='application/json';
    const send=()=>transport(url,{method,redirect:'manual',headers,signal:AbortSignal.timeout(8000),
      body:body?JSON.stringify(body):undefined});
    const r=stage==='desec'?await desecRequest(storage,clock,send):await send();
    check(!r.redirected&&(method==='GET'?r.status===200:stage==='desec'?[200,201,204].includes(r.status):r.status===200));
    if(stage==='desec'&&method==='GET')check(!r.headers.get('link'));
    if(r.status===204)return null;
    const data=await r.json();
    if(stage==='cloudflare')check(data.success===true);
    return data;
  }
  async function cloud(){
    // One response for the entire supported inventory. Never act on a
    // partial page, retry a failed GET or silently truncate the zone.
    const {result,result_info:i}=await api('cloudflare',cf+'?name='+domain+'&per_page=500&page=1');
    check(Array.isArray(result)&&result.length>0&&result.length<=500&&
      i.page===1&&i.total_pages===1&&i.count===result.length&&i.total_count===result.length);
    return inventory(result);
  }
  async function sourceRows(name){
    check(name===managedSource);
    const {result,result_info:i}=await api('cloudflare',cf+'?name='+name+'&per_page=500&page=1');
    check(Array.isArray(result)&&result.length<=500&&i.count===result.length&&
      i.total_count===result.length&&i.page===1&&i.total_pages===1);
    return result;
  }
  const scope=observerCapabilities(storage,sourceRows,cloud,clock);
  async function mirror(){return rrsets(await api('desec',ds+'?subname='));}
  async function saved(){
    const r=await recoveryService.read(pins.recovery);
    check(r.type==='file'&&r.path===path&&!r.submodule_git_url&&r.encoding==='base64'&&
      typeof r.content==='string'&&r.content.length<=131072);
    const bytes=Uint8Array.from(atob(r.content),c=>c.charCodeAt(0));
    check(await blobSha(bytes)===r.sha);
    return [recovery(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))),r.sha];
  }
  async function controls(){
    const control={},closed={};
    await Promise.all(Object.entries(ids).map(async([k,id])=>{
      const r=await api('issues',issueRepo+'/issues/'+k);
      check(r.id===id&&r.number===Number(k)&&!r.pull_request&&timestamp(r.updated_at)&&
        (r.state==='open'?r.closed_at===null:r.state==='closed'&&timestamp(r.closed_at)&&r.closed_at<=r.updated_at));
      control[k]={mode:r.state==='open'?'START':'STOP',revision:r.updated_at};
      closed[k]=r.closed_at;
    }));
    return {control,closed};
  }
  // Only share a read while it is actually running, between sibling
  // stages of the same reservation. Never cache across epochs, after a
  // response, on readback, or across different commands.
  const pending=new Map();
  function shared(c,which,get){
    const key=[c.actor,c.epoch,c.source,which].join('/');
    if(!pending.has(key))pending.set(key,get().finally(()=>pending.delete(key)));
    return pending.get(key);
  }
  async function authorize(a,s){
    try{
      const c=a.command;
      if(c.op==='observe')return same(s.observed,c.control)||same((await controls()).control,c.control);
      if(c.op==='reserve'){
        check(s.active===null&&s.epoch===c.epoch&&same(s.observed,c.control));
        const regular=c.kind==='ordinary-normal',manual=c.kind==='switch';
        check(manual||regular||c.kind==='routine');
        const ordinaryGroup=regular||c.issue==='32';
        if(isolated)check(permits&&(!ordinaryGroup||allowOrdinary));
        check(manual?Object.hasOwn(ids,c.issue)&&c.mode===c.control[c.issue].mode&&
          !same(s.applied[c.issue],c.control[c.issue]):same(s.applied,c.control));
        const [before,prior,issues]=await Promise.all([cloud(),ordinaryGroup?saved():null,controls()]);
        check(same(issues.control,c.control));
        if(regular){
          const addresses=Object.keys(before).filter(ip=>ordinary(before[ip][1])).sort();
          check(c.control['32'].mode==='START'&&!same(addresses,s.ordinaryCheckpoint.records.slice().sort())&&
            same(before,c.plan.journal.before));
          // The reserve read confirms the proposal's complete inventory.
          // A changed source is rejected before any deSEC access.
        }
        const initial=manual?await mirror():await settledMirror(storage,s);
        // No caller data is used to choose managed addresses, retired
        // addresses, probe evidence, or routine eligibility.
        const proof=ordinaryGroup?null:await evidence({kind:c.kind,scope:c.kind==='routine'?c.plan.journal.detail.scope:undefined,issue:c.issue,mode:c.mode,
          control:structuredClone(issues.control),epoch:s.epoch,before:structuredClone(before),initial:structuredClone(initial)});
        const targets=await derive(s,c,{before,initial,saved:prior,issues},proof);
        if(isolated)providerScope({...s,active:{...c,stages:Object.fromEntries(
          Object.keys(targets).map(k=>[k,'reserved']))}},allowOrdinary);
        if(!manual){
          // Transition from offline proposal to a separate confirmed change.
          // A timer, forged proposal or metadata-only edit cannot open deSEC.
          check(types.some(k=>!same(targets.desec[k]?.records??[],initial[k]?.records??[])));
          // derive compared the entire live sample with the sealed journal.
          // Avoid another back-to-back GET of the same inventory.
          check(same(before,c.plan.journal.before)&&same((await controls()).control,c.control)&&same(read(),s));
          // One automatic opening per completed epoch, even across a
          // timeout, restart or stale checkpoint. Manual switches stay separate.
          storage.transactionSync(()=>{
            const key='native-auto-attempt-v1';
            check(same(read(),s)&&storage.kv.get(key)!==s.epoch);
            storage.kv.put(key,s.epoch);
          });
          check(same(await mirror(),initial));
        }
        return true;
      }
      if(c.op==='complete')return same((await controls()).control,s.active.control);
      if(['status','cancel-unstarted','dispatch','checkpoint-get','probe-reserve'].includes(c.op))return true;
      // Independent checkpoint/notification policy is required for writes.
      return await evidence({kind:'auxiliary',command:c,state:s})===true;
    }catch{return false;}
  }
  function verifyPlan(s,c){
    const a=s.active;
    check(a.epoch===c.epoch&&a.plan.source===c.source&&same(a.control,s.observed));
    if(c.stage==='desec'&&(a.kind==='routine'||a.kind==='switch'&&a.issue!=='32'))
      check(a.stages.cloudflare==='verified');
    return {state:s,stage:c.stage,target:a.plan.targets[c.stage]};
  }
  const providers={};
  for(const stage of sinks){
    providers[stage]={stage,scope:'apex-a-aaaa-only',grantId:pins[stage],
      terminalReceipt:permits?c=>permits.recover(c,stage==='recovery'?
        recoveryService:providerEnv.APEX_PROVIDER_SERVICE):undefined,
      async readDigest(c){
        if(stage==='desec'){
          const sets=await mirror(),hash=await digest(pair(sets));
          const active=read().active;
          if(hash===c.target&&active?.epoch===c.epoch&&active.actor===c.actor&&active.stages.desec==='in-flight')
            storage.kv.put('native-mirror-v1',{epoch:c.epoch,actor:c.actor,sets});
          return hash;
        }
        const value=stage==='cloudflare'?view(await cloud()):(await saved())[0];
        return digest(value);
      },
      async prepare(c){
        const s=read(),a=s.active,j=a.plan.journal,target=j.targets[stage];
        if(isolated){check(permits);providerScope(s,allowOrdinary,stage);}
        check(a.actor===c.actor&&a.epoch===c.epoch&&await digest(target)===c.target);
        const [rows,prior,issues]=await Promise.all([
          shared(c,'inventory',cloud),stage==='desec'?mirror():stage==='recovery'?saved():null,
          shared(c,'controls',controls)]);
        check(same(issues.control,a.control));
        const unchanged=same(rows,j.before),after=same(view(rows),j.targets.cloudflare);
        check(unchanged||after&&['in-flight','verified'].includes(a.stages.cloudflare));
        let send;
        if(stage==='cloudflare'){
          check(unchanged);
          const ops=batch(rows,target);
          if(Object.keys(ops).length)send=()=>api(stage,cf+'/batch','POST',ops);
        }else if(stage==='desec'){
          check(same(prior,j.initial));
          const changes=types.filter(k=>!same(pair(prior)[k],target[k])).map(type=>
            ({subname:'',type,...(target[type]??{records:[]})}));
          if(changes.length)send=()=>api(stage,ds,'PATCH',changes);
        }else{
          if(a.kind==='switch')check(same(prior,j.detail.prior_recovery));
          else check(await digest(prior[0])===s.ordinaryCheckpoint.digest||same(prior[0],target));
          if(!same(prior[0],target)){
            const data=encode(recovery(target)),content=btoa(data),sha=prior[1];
            const expected=await blobSha(new TextEncoder().encode(data));
            send=isolated?()=>submitRecovery(recoveryService,permits,providerEnv.APEX_RECOVERY_ROLE,
              pins.recovery,c,prior,target):async()=>{
              const r=await recoveryService.replace(pins.recovery,{content,sha});
              check(r.content?.path===path&&r.content.sha===expected);return r;
            };
          }
        }
        if(!send)return {target:c.target,kind:'no-op'};
        if(isolated&&stage!=='recovery'){
          const invoke=()=>submitClaim(providerEnv.APEX_PROVIDER_SERVICE,providerEnv.APEX_RECOVERY_ROLE,
            pins[stage],c,j.before,j.initial,target,permits,isOrdinary(a));
          send=async()=>{
            const res=stage==='desec'?await desecRequest(storage,clock,invoke):await invoke();
            check(res.status===200);
            return res.json();
          };
        }
        let sent=false;
        return {target:c.target,kind:'write',async sendOnce(){
          check(!sent);sent=true;
          const response=await send();
          return {committed:true,target:c.target,receipt:await digest({claim:c,response})};
        }};
      }};
  }
  const broker=createPrivateBroker(storage,{admission,providers,authorize,verifyPlan,clock});
  // Resume only an already claimed stage after restart. A GET or spent
  // permit alone cannot settle a lost response. No idle reads or re-dispatch.
  if(permits){
    const a=read()?.active;
    const pending=sinks.filter(k=>a?.stages[k]==='in-flight');
    if(pending.length&&brokerCanRecover()){
      try{
        const fresh=await controls();
        if(same(fresh.control,a.control)&&same(a,read()?.active)&&brokerCanRecover())
          await Promise.all(pending.map(k=>broker.recoverAcknowledged(k)));
      }catch{} // leave the durable claim held
    }
    function brokerCanRecover(){
      const ledger=storage.kv.get('operator-ledger-v1');
      return a.actor===read()?.owner&&ledger?.handoff===null&&ledger.enrolled?.owner===a.actor&&
        same(read()?.observed,a.control)&&sinks.every(k=>ledger.enrolled.grants?.[k]===pins[k]&&
        storage.kv.get('retired-grant-v1:'+pins[k])===undefined);
    }
  }
  if(wakeKey!==undefined){
    check(!keys.includes(wakeKey));
    async function build(state,issues,issue,mode){
      const {control}=issues;
      const [before,initial,prior]=await Promise.all([cloud(),mirror(),issue==='32'?saved():null]);
      const proof=issue==='32'?null:await evidence({kind:'switch',issue,mode,control:structuredClone(control),
        epoch:state.epoch,before:structuredClone(before),initial:structuredClone(initial)});
      const detail={event_at:mode==='STOP'?issues.closed[issue]:control[issue].revision,prior_recovery:prior};
      const c={op:'reserve',epoch:state.epoch,kind:'switch',issue,mode,control,
        previousOrdinaryCheckpoint:state.ordinaryCheckpoint?.digest??null,plan:{journal:{detail}}};
      c.plan=await derive(state,c,{before,initial,saved:prior,issues},proof,true);
      return c;
    }
    broker.actionsWake=switchReceiver({key:wakeKey,admission,broker,read,controls,
      scheduled:scheduledReceiver({storage,read,cloud,saved,controls,evidence,clock,delivery,transport}),
      policy:()=>storage.kv.get('native-actions-policy-v1'),build,clock});
  }
  return broker;
}

// Only a broker-local verifier can supply history and managed eligibility.
// Disable all methods on an unprovisioned object or wrong namespace binding.
export function nativeCoordinatorClass(DurableObject,localEvidence){
  return class ApexPrivateBroker extends DurableObject {
    #broker;
    #redeem;
    constructor(ctx,env){
      super(ctx,env);
      check(ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1')));
      ctx.blockConcurrencyWhile(async()=>{
        const kv=ctx.storage.kv,ledger=kv.get('operator-ledger-v1');
        const pins=kv.get('native-pins-v1'),profile=kv.get('native-custody-v1');
        if(env.APEX_PRIVATE_ADMISSION!=='enabled'||!profile||!pins||!ledger?.enrolled||
           ledger.handoff!==null||ledger.nativeBaseline!==true||typeof localEvidence!=='function')return;
        const {grants,custody}=await prepareCustody(env);
        if(!same(profile,custody)||ledger.custodyDigest!==await digest(profile)||
           !same(grants,ledger.enrolled.grants)||!same(pins,{...grants,issues:profile.access.issues})||
           kv.get('native-actions-policy-v1')?.revision!==profile.revision)return;
        if(JSON.parse(env.APEX_WITNESS_PROFILE).deployment){
          const proof=ledger.regional,handoff=kv.get('apex-v1')?.handoff;
          const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
          if(!hash(proof?.receipt)||!hash(proof.history)||!hash(proof.authorization)||
             proof.authorization!==handoff?.evidence||handoff.to!==ledger.enrolled.owner||!Number.isSafeInteger(proof.finished)||
             proof.finished<=0||proof.finished>ledger.lastNow)return;
        }
        // Resolve the observation capability only on a managed evidence miss.
        // A disconnected observer must never gate manual STOP or ordinary switching.
        let client;
        const observer={async withScope(scope){
          client??=await boundObserver(env,profile.roles,scope);
          return client;
        }};
        const admission={APEX_ADMISSION_ACTIONS_KEY:env.APEX_ADMISSION_ACTIONS_KEY,
          APEX_ADMISSION_NORTHFLANK_KEY:env.APEX_ADMISSION_NORTHFLANK_KEY};
        const isolated=Object.hasOwn(env,'APEX_PROVIDER_SERVICE');
        if(isolated)this.#redeem=managedPermits(ctx.storage,env.APEX_RECOVERY_ROLE,pins,Date.now,
          env.APEX_ORDINARY_ADMISSION==='enabled').consume;
        this.#broker=await nativeBroker(ctx.storage,{admission,observer,grants:pins,wakeKey:env.APEX_ACTIONS_WAKE_KEY,
          delivery:{chat:env.APEX_PRIVATE_CHAT,heartbeat:env.APEX_PRIVATE_HEARTBEAT},
          ...(isolated?{providerEnv:env,credentials:{issues:env.APEX_PRIVATE_ISSUE_READER}}:{
            credentials:{cloudflare:env.APEX_PRIVATE_CLOUDFLARE,desec:env.APEX_PRIVATE_DESEC,
              issues:env.APEX_PRIVATE_ISSUE_READER}}),recoveryService:recoveryBinding(env),
          evidence:input=>localEvidence(ctx.storage,input)});
      });
    }
    consumeManaged(seal,claim){return !!this.#broker&&this.#redeem?.(seal,claim)===true;}
    actionsWake(raw,signature){return this.#broker?.actionsWake?.(raw,signature)??null;}
    brokerRequest(envelope){return this.#broker?.request(envelope)??{accepted:false,result:null};}
  };
}
