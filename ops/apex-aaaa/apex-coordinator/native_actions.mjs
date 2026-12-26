// Adapter for the existing actions_bridge.py switch protocol. Private only.
// No provider tokens, controller-selected commands or arbitrary HTTP proxy.
import {sha256} from './operator_handoff.mjs';
import {check,encode,exact,same,timestamp,types,view} from './native_inventory.mjs';
import {canonical,PRIVATE_PATH} from './writer_admission.mjs';
export const wakePath='/v1/apex-actions-wake';
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const unhex=s=>Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
const bytes=s=>new TextEncoder().encode(s);
const validKey=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const macKey=k=>crypto.subtle.importKey('raw',unhex(k),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
const signed=(purpose,body)=>bytes('sam-apex-actions-v1\n'+purpose+'\n'+body);
export async function authenticated(raw,sig,key){
  check(validKey(key)&&validKey(sig)&&typeof raw==='string'&&bytes(raw).length<=2048);
  check(await crypto.subtle.verify('HMAC',await macKey(key),unhex(sig),signed('wake',raw)));
  const r=JSON.parse(raw);
  check(exact(r,['kind','event','nonce','run','revision','stamp'])&&encode(r)===raw&&
    (r.kind==='switch'?Array.isArray(r.event)&&r.event.length===3&&[4,25,32].includes(r.event[0])&&
    ['open','closed'].includes(r.event[1])&&timestamp(r.event[2]):['routine','bunny'].includes(r.kind)&&r.event===null)&&Number.isSafeInteger(r.stamp)&&
    typeof r.run==='string'&&/^[1-9][0-9]{0,19}$/.test(r.run)&&typeof r.nonce==='string'&&
    /^[0-9a-f]{32}$/.test(r.nonce)&&typeof r.revision==='string'&&/^[0-9a-f]{40}$/.test(r.revision));
  return r;
}
function receipt(s,epoch,command,event,now){
  const a=s.last,[issue,state,event_at]=event;
  check(s.owner==='actions'&&s.active===null&&a.actor==='actions'&&a.epoch===epoch&&a.outcome==='verified'&&
    a.kind==='switch'&&a.issue===command.issue&&a.mode===command.mode&&same(a.control,command.control)&&
    same(a.plan,command.plan)&&same(s.observed,a.control)&&same(s.applied[a.issue],a.control[a.issue])&&
    Object.keys(a.plan.targets).every(k=>a.stages[k]==='verified')&&now>=Date.parse(event_at));
  const j=a.plan.journal;
  const out={version:1,changes:{},operation:{issue,state,event_at,api_verified_seconds:(now-Date.parse(event_at))/1000}};
  for(const sink of ['cloudflare','desec']){
    out[sink]={};out.changes[sink]={};
    for(const type of types){
      const records=rows=>sink==='cloudflare'?Object.keys(rows).filter(ip=>rows[ip].type===type).sort():rows[type]?.records??[];
      const before=records(sink==='cloudflare'?view(j.before):j.initial);
      const after=records(j.targets[sink]);
      out[sink][type]=after;
      out.changes[sink][type]={added:after.filter(ip=>!before.includes(ip)),removed:before.filter(ip=>!after.includes(ip))};
    }
  }
  return out;
}

export function switchReceiver({key,admission,broker,read,controls,policy,build,clock,scheduled}){
  return async(raw,sig)=>{
    try{
      const r=await authenticated(raw,sig,key);
      check(!Object.values(admission).includes(key));
      const scheduledWake=r.kind!=='switch';
      const [number,state,at]=r.event??[],issue=String(number),mode=state==='open'?'START':'STOP';
      const permitted=()=>{
        const p=policy();
        return p?.enabled===true&&p.revision===r.revision&&(scheduledWake?(r.kind==='bunny'?p.allowBunny:p.allowRoutine)===true:(mode==='STOP'||p.allowStart===true))&&read()?.owner==='actions';
      };
      check(permitted()&&broker.consume(r.run,r.nonce,r.stamp));
      const issueSet=await controls(),control=issueSet.control;
      if(!scheduledWake)check(control[issue].mode===mode&&(mode==='STOP'?issueSet.closed[issue]:control[issue].revision)===at);
      const call=async command=>{
        const body=encode(command),stamp=String(clock()),nonce=hex(crypto.getRandomValues(new Uint8Array(16)));
        const signature=hex(await crypto.subtle.sign('HMAC',await macKey(admission.APEX_ADMISSION_ACTIONS_KEY),
          bytes(canonical('actions',stamp,nonce,await sha256(body),PRIVATE_PATH))));
        check(permitted());
        const reply=await broker.request({actor:'actions',stamp,nonce,signature,body});
        check(reply.accepted);return reply.result;
      };
      const signResult=async result=>{
        const body=encode({request:await sha256(raw),result});
        check(bytes(body).length<=96*1024);
        return {body,signature:hex(await crypto.subtle.sign('HMAC',await macKey(key),signed('receipt',body)))};
      };
      await call({op:'observe',control});
      if(scheduledWake){
        const pending=read().active;
        if(pending){
          // A scheduled wake may finalize its own verified journal only.
          // All other interruptions stay pending, including unstarted steps.
          check(pending.actor==='actions'&&same(pending.control,control)&&
            (pending.kind==='ordinary-normal'?r.kind==='routine':
              pending.kind==='routine'&&pending.plan.journal.detail.scope===r.kind)&&
            Object.keys(pending.plan.targets).every(k=>pending.stages[k]==='verified'));
          await call({op:'complete',epoch:pending.epoch,source:pending.plan.source});
        }
        check(await scheduled({kind:r.kind,issueSet,call,permitted})===true&&permitted());
        return await signResult({status:'routine-verified',receipt:null});
      }
      const s=read();
      check(!same(s.applied[issue],control[issue])&&same(s.observed,control));
      if(s.active){
        // Only close a fully attested transaction on a fresh signed wake for
        // the very same event. Never restart or send a remaining operation.
        const a=s.active;
        check(a.actor==='actions'&&a.kind==='switch'&&a.issue===issue&&a.mode===mode&&
          same(a.control,control)&&a.plan.journal.detail.event_at===at&&
          Object.keys(a.plan.targets).every(k=>a.stages[k]==='verified'));
        await call({op:'complete',epoch:a.epoch,source:a.plan.source});
        return await signResult({status:'api-verified',receipt:receipt(read(),a.epoch,a,r.event,clock())});
      }
      const c=await build(s,issueSet,issue,mode);
      const {epoch}=await call(c),source=c.plan.source;
      const step=async stage=>check((await call({op:'dispatch',stage,epoch,source})).status==='verified');
      if(number===32&&mode==='STOP')await step('recovery');
      // Drain both claims even when one provider fails. Never retry here.
      const outcomes=await Promise.allSettled([step('cloudflare'),step('desec')]);
      check(outcomes.every(item=>item.status==='fulfilled'));
      if(number===32&&mode==='START')await step('recovery');
      await call({op:'complete',epoch,source});
      const result={status:'api-verified',receipt:receipt(read(),epoch,c,r.event,clock())};
      return await signResult(result);
    }catch{return null;}
  };
}

export async function wakeGateway(request,env){
  try{
    const url=new URL(request.url);
    check(url.pathname===wakePath&&!url.search&&request.method==='POST'&&
      request.headers.get('content-type')==='application/json'&&!request.headers.has('content-encoding')&&
      /^[1-9][0-9]{0,3}$/.test(request.headers.get('content-length'))&&
      Number(request.headers.get('content-length'))<=2048);
    const raw=await request.text(),sig=request.headers.get('x-sam-signature');
    await authenticated(raw,sig,env.APEX_ACTIONS_WAKE_KEY);
    const reply=await env.APEX_PRIVATE_BROKER.getByName('sam-apex-private-v1').actionsWake(raw,sig);
    check(reply);
    return new Response(reply.body,{headers:{'content-type':'application/json','cache-control':'no-store, no-transform',
      'x-sam-signature':reply.signature,'content-encoding':'identity'}});
  }catch{return new Response(null,{status:403});}
}
