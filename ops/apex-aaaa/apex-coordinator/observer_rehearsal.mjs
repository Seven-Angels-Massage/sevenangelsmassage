// Isolated qualification only. No platform credentials, provider writes
// or network transport. Keys are ephemeral and local to each role.
import {observerRuntime,prepareObserver,observerIdentity,observerCapabilities,objectName} from './observer_runtime.mjs';
import {observerChannel} from './observer_channel.mjs';
import {refresh} from './signed_observer.mjs';
import {protectedA,domain,check,same} from './native_inventory.mjs';
import {witnessProfile} from './private_witness.mjs';

const pair=()=>crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
const raw=async key=>Array.from(new Uint8Array(await crypto.subtle.exportKey('raw',key.publicKey)),x=>x.toString(16).padStart(2,'0')).join('');
const pk=async key=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('pkcs8',key.privateKey))));
const desired={A:['84.17.46.52'],AAAA:['2400:52e0:1500::1094:1']};
const deny=async fn=>{try{await fn();}catch{return true;}return false;};

export async function receiverFixture(ctx,broker,audit){
  const key=await pair(),observer=await raw(key);
  const ec=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const {x,y}=await crypto.subtle.exportKey('jwk',ec.publicKey);
  const config={authority:2,observer,witness:await raw(await pair()),
    jwk:{kty:'EC',crv:'P-256',kid:'isolated',use:'sig',alg:'ES256',x,y}};
  const env={APEX_OBSERVER_STORE:{idFromName:n=>{check(n===objectName);return ctx.id;}},
    APEX_OBSERVER_MODE:'prepare',APEX_OBSERVER_PUBLIC_KEY:observer,APEX_AUDIT_PUBLIC_KEY:audit,
    APEX_REQUEST_PUBLIC_KEY:broker,APEX_WITNESS_PROFILE:JSON.stringify(config),APEX_REVIEWED_REVISION:'1'.repeat(40),
    SAM_OBSERVER_PKCS8:await pk(key),SAM_WIF_PKCS8:await pk(ec)};
  const id=await observerIdentity(ctx,env);
  await prepareObserver(ctx,env,id);
  check(await deny(()=>prepareObserver(ctx,env,id)));
  env.APEX_OBSERVER_MODE='enabled';
  check(await deny(()=>observerRuntime(ctx,{...env,APEX_PRIVATE_DESEC:'fixture'})));
  const queue=new Map();
  let posts=0;
  const send=async(url,opts)=>{
    const base='https://api.globalping.io/v1/measurements';
    check(opts.redirect==='manual');
    if(url==='https://api.bunny.net/system/edgeserverlist')return Response.json(desired.A);
    if(url==='https://api.bunny.net/system/edgeserverlist/ipv6')return Response.json(desired.AAAA);
    if(opts.method==='POST'){
      check(url===base);
      const id=String(++posts);queue.set(id,JSON.parse(opts.body));
      return Response.json({id},{status:202});
    }
    const id=url.split('/').at(-1);
    check(url===base+'/'+id&&opts.method==='GET'&&queue.has(id));
    const {type,target,measurementOptions:o}=queue.get(id);queue.delete(id);
    const results=type==='dns'?[{probe:{city:'Manila',country:'PH'},result:{
      status:'finished',statusCode:0,rawOutput:';; flags: qr aa;',
      answers:desired[o.query.type].map(value=>({name:target+'.',type:o.query.type,value}))}}]:
      ['AS','EU'].map(continent=>({probe:{continent},result:{status:'finished',statusCode:301,
        resolvedAddress:target,headers:{location:'https://'+(o.protocol==='HTTPS'?'www.':'')+domain+'/',
          'strict-transport-security':'max-age=31536000; includeSubDomains; preload'},
        tls:{authorized:true,protocol:'TLSv1.3',subject:{alt:'DNS:'+domain},
          createdAt:'2020-01-01T00:00:00Z',expiresAt:'2040-01-01T00:00:00Z'}}}));
    return Response.json({status:'finished',type,target,results,id});
  };
  return {config,
    async observe(...args){return (await observerRuntime(ctx,env,{send,delay:async()=>{}})).observe(...args);},
    audit(){
      const kv=ctx.storage.kv;
      check(!kv.get('apex-v1')&&!kv.get('globalping-budget-v1')&&queue.size===0);
      return {posts,claims:kv.get('observer-claims-v1').entries.length};
    }};
}
export async function brokerFixture(storage,remote,owner='actions'){
  const b=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  const brokerPin=await raw(b),auditPin=await raw(await pair());
  const config=await remote.install(brokerPin,auditPin);
  const epoch=1,{kv}=storage;
  const applied=Object.fromEntries(['4','25','32'].map(n=>[n,{mode:'STOP',revision:'2026-12-15T00:00:00Z'}]));
  const control=structuredClone(applied);control['25'].mode='START';
  kv.put('apex-v1',{owner,epoch,applied,observed:control,active:null});
  kv.put('routine-checkpoint-v1',{generation:1,control:applied,payload:{A:{},AAAA:{},bunny:{published:{}},alerts:[]}});
  kv.put('native-custody-v1',{access:{witness:await witnessProfile(config)}});
  const now=Date.now();
  kv.put('globalping-budget-v1',{lastNow:now,minutes:{[Math.floor(now/60000)]:220}});
  const fail=()=>{throw Error('unexpected provider call');};
  const scope=observerCapabilities(storage,fail,fail);
  let replay,callbackReached=false;
  const trip=()=>{callbackReached=true;fail();};
  const binding={observe(message,charge){
    replay=()=>remote.observe(message,trip,trip,trip,trip);
    return scope(message,(context,ready,confirm)=>remote.observe(message,charge,context,ready,confirm));
  }};
  const client=await observerChannel({binding,key:b.privateKey,pin:config.observer,brokerPin,auditPin});
  const before={'99.83.231.61':['f'.repeat(32),{content:'99.83.231.61',type:'A',name:domain,ttl:900,proxied:false}],
    [protectedA]:['a'.repeat(32),{content:protectedA,name:domain,ttl:900,proxied:false,type:'A'}]};
  const initial={A:{ttl:900,touched:'fixture',records:[protectedA,'99.83.231.61']},AAAA:null};
  const result=await refresh(storage,{kind:'switch',issue:'25',mode:'START',epoch,initial,control,before},client);
  check(same(result.desired,desired)&&!kv.get('observer-claims-v1'));
  const replayDenied=await deny(replay);
  const {posts,claims}=await remote.audit();
  const used=Object.values(kv.get('globalping-budget-v1').minutes).reduce((a,b)=>a+b,0);
  check(replayDenied&&!callbackReached&&claims===1&&posts===8&&used===232);
  return {owner,used,posts,claims,replayDenied,passed:true};
}
