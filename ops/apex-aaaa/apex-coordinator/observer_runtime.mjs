import {routineHeadroom} from './routine_store.mjs';
// Run in a separate credential scope. Only this named object stores replay
// claims. No script can pass in a URL, reader implementation or storage key.
import {isolatedObserver} from './observer_binding.mjs';
import {regionalResolver} from './regional_observer.mjs';
import {check,digest,domain,same,managedSource,managedTarget} from './native_inventory.mjs';
import {witnessProfile} from './private_witness.mjs';

const storeKey='observer-installation-v2';
export const objectName='sam-apex-observer-v2';
const allowed=new Set(['APEX_REGIONAL_STORE','APEX_OBSERVER_STORE','APEX_WITNESS_PROFILE','APEX_OBSERVER_PUBLIC_KEY',
  'APEX_REQUEST_PUBLIC_KEY','APEX_AUDIT_PUBLIC_KEY','SAM_OBSERVER_PKCS8','SAM_WIF_PKCS8',
  'APEX_REVIEWED_REVISION','APEX_OBSERVER_MODE']);
export async function observerIdentity(ctx,env){
  check(ctx.id.equals(env.APEX_OBSERVER_STORE.idFromName(objectName))&&
    Object.keys(env).every(k=>allowed.has(k))&&/^[a-f0-9]{40}$/.test(env.APEX_REVIEWED_REVISION));
  const config=JSON.parse(env.APEX_WITNESS_PROFILE);
  if(config.deployment){
    regionalResolver(env,config.deployment);
    check(config.deployment.resolver!==ctx.id.toString());
  }else check(env.APEX_REGIONAL_STORE===undefined);
  const roles=[config.observer,config.witness,env.APEX_REQUEST_PUBLIC_KEY,env.APEX_AUDIT_PUBLIC_KEY];
  check(config.authority===2&&config.observer===env.APEX_OBSERVER_PUBLIC_KEY&&new Set(roles).size===4&&
    roles.every(k=>typeof k==='string'&&/^[0-9a-f]{64}$/.test(k)&&!/^0+$/.test(k)));
  return digest({object:ctx.id.toString(),revision:env.APEX_REVIEWED_REVISION,roles,profile:await witnessProfile(config)});
}
// Operator-only helper. Never expose on the Worker RPC surface.
export async function prepareObserver(ctx,env,expected){
  check(env.APEX_OBSERVER_MODE==='prepare'&&await observerIdentity(ctx,env)===expected);
  await isolatedObserver({env,storage:ctx.storage,read:{}});
  const {kv,sql}=ctx.storage;
  // Removing a one-shot cleanup alarm leaves Cloudflare's metadata table.
  // Require no outstanding alarm and reject every application schema object.
  check(await ctx.storage.getAlarm()===null);
  return ctx.storage.transactionSync(()=>{
    check(kv.list({limit:1})[Symbol.iterator]().next().done&&
      !sql.exec("SELECT name FROM sqlite_schema WHERE type <> 'table' OR name NOT IN ('_cf_KV','_cf_METADATA') LIMIT 1").toArray().length);
    kv.put(storeKey,expected);
    kv.put('observer-claims-v1',{last:0,entries:[]});
    return expected;
  });
}
export async function observerRuntime(ctx,env,{send=fetch,clock=Date.now,delay}={}){
  const identity=await observerIdentity(ctx,env);
  const {kv}=ctx.storage;
  function guard(){
    const claims=kv.get('observer-claims-v1');
    check(env.APEX_OBSERVER_MODE==='enabled'&&kv.get(storeKey)===identity&&
      Number.isSafeInteger(claims?.last)&&Array.isArray(claims.entries)&&
      !kv.get('apex-v1')&&!kv.get('native-pins-v1'));
  }
  guard();
  return {
    async attest(nonce){
      guard();
      const receiver=await isolatedObserver({env,storage:ctx.storage,read:{},clock,send});
      return receiver.attest(nonce);
    },
    async observe(message,charge,context,ready,confirm){
      guard();
      let requests=0;
      const bounded=(url,opts)=>{
        check(++requests<=50&&opts.redirect==='manual'&&!opts.signal?.aborted);
        return send(url,opts);
      };
      // Functions travel over the private RPC binding only. Signals stay
      // local, and the authority of each callback ends with this exchange.
      const read={observations:kv,context:()=>context(),sourceReady:()=>ready(),
        confirmChange:()=>confirm(),send:bounded,clock,delay};
      const receiver=await isolatedObserver({env,managed:read,storage:ctx.storage,clock,send:bounded});
      const reply=await receiver.observe(message,charge);
      guard();return reply;
    }
  };
}

// Broker-side capabilities for one signed exchange. No general provider RPC.
export function observerCapabilities(storage,readSource,readInventory,clock=Date.now){
  return async function scope(message,invoke){
    const q=JSON.parse(message.body).challenge;
    let open=true,sourceCalls=0,confirmed=false;
    function context(){
      const s=storage.kv.get('apex-v1'),cp=storage.kv.get('routine-checkpoint-v1');
      const now=clock();
      check(open&&now>=q.at&&now-q.at<30000&&s.owner===q.owner&&s.active===null&&
        s.epoch===q.epoch&&cp.generation===q.generation);
      return {owner:s.owner,epoch:s.epoch,control:s.observed,
        cp:{...cp,healthRoom:routineHeadroom(storage.kv,now),
          headroom:routineHeadroom(storage.kv,now,Object.keys(cp.payload?.bunny?.published??{}).length)}};
    }
    async function ready(){
      const state=context();
      check(['4','routine'].includes(q.scope)&&state.control['4'].mode==='START'&&++sourceCalls<=2);
      const rows=await readSource(managedSource);
      context();
      const cn=rows.filter(r=>['A','AAAA','CNAME'].includes(r.type));
      return cn.length===1&&cn[0].name===managedSource&&cn[0].type==='CNAME'&&
        cn[0].content===managedTarget&&cn[0].proxied===true;
    }
    async function confirm(){
      const s=context();
      check(['routine','bunny'].includes(q.scope)&&!confirmed&&same(s.control,storage.kv.get('apex-v1').applied));
      confirmed=true;
      // A real change has already been proposed independently. Only now
      // may the broker open a second, guarded change operation.
      const sample=await readInventory();
      context();return sample;
    }
    try{return await invoke(context,ready,confirm);}
    finally{open=false;}
  };
}
