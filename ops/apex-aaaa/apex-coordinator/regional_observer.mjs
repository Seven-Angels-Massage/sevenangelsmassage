// Bind this object in a separate private Worker. Export only lookup over
// RPC. It has no application storage, credentials, HTTP entry or target input.
import {dnsReaders} from './authority_dns.mjs';
import {address,check,exact,same,types} from './native_inventory.mjs';

export const regionalName='sam-apex-recursive-enam-v1';
const hint='enam',limit=8000;
const valid=(x,n)=>typeof x==='string'&&x.length===n&&/^[0-9a-f]+$/.test(x)&&!/^0+$/.test(x);
const nonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');

export function validateDeployment(d){
  check(exact(d,['resolver','revision','release','version'])&&valid(d.resolver,64)&&valid(d.revision,40)&&
    typeof d.release==='string'&&/^sam-apex-ipv6-witness-[a-z0-9-]{1,40}[a-z0-9]$/.test(d.release)&&
    Number.isSafeInteger(d.version)&&d.version>0);
}
function stamp(object,revision){
  check(valid(object,64)&&valid(revision,40));
  return {object,revision,hint};
}
export function regionalHost(ctx,env,{send=fetch,clock=Date.now}={}){
  check(exact(env,['APEX_REGIONAL_STORE','APEX_REVIEWED_REVISION'])&&
    ctx.id.equals(env.APEX_REGIONAL_STORE.idFromName(regionalName)));
  const identity=stamp(ctx.id.toString(),env.APEX_REVIEWED_REVISION);
  return Object.freeze({async lookup(q){
    check(exact(q,['identity','at','nonce'])&&same(identity,q.identity)&&valid(q.nonce,64));
    const {at,nonce}=q,start=clock();
    check(Number.isSafeInteger(at)&&at>0&&start>=at&&start-at<limit);
    const signal=AbortSignal.timeout(limit-(start-at));
    const answers=await dnsReaders().corroborate(signal,send);
    const finished=clock();
    check(!signal.aborted&&finished>=start&&finished-at<limit);
    return {identity:{...identity},at,nonce,finished,answers};
  }});
}

export function regionalResolver(env,deployment,clock=Date.now){
  validateDeployment(deployment);
  const store=env.APEX_REGIONAL_STORE,id=store.idFromName(regionalName);
  const identity=stamp(id.toString(),env.APEX_REVIEWED_REVISION);
  check(identity.object===deployment.resolver&&identity.revision===deployment.revision);
  return async signal=>{
    check(!signal.aborted);
    const q={identity,at:clock(),nonce:nonce()};
    // Location hints affect initial placement only. No fallback, region
    // search or retry. The signed authority comparison is still mandatory.
    const stub=store.get(id,{locationHint:hint});
    let timer,cancel;
    try{
      const timeout=new Promise((_,reject)=>{
        cancel=()=>reject(Error('regional observation held'));
        timer=setTimeout(cancel,limit);
        signal.addEventListener('abort',cancel,{once:true});
      });
      const r=await Promise.race([timeout,stub.lookup(structuredClone(q))]);
      const now=clock();
      check(!signal.aborted&&exact(r,['identity','at','nonce','finished','answers'])&&
        same(identity,r.identity)&&r.nonce===q.nonce&&r.at===q.at&&Number.isSafeInteger(r.finished)&&
        q.at<=r.finished&&r.finished<=now&&now-q.at<limit&&exact(r.answers,types));
      for(const k of types){
        const ips=r.answers[k];
        check(Array.isArray(ips)&&ips.length>0&&ips.length<=8&&same(ips,[...new Set(ips)].sort()));
        for(const ip of ips)address(ip,k);
      }
      return structuredClone(r.answers);
    }finally{clearTimeout(timer);signal.removeEventListener('abort',cancel);}
  };
}
