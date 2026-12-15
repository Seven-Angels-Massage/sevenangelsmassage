// One-shot private installer. Run BEFORE constructing the broker or creating
// report tables, only on an independently verified, unused production object.
// Never attach to fetch(), a controller method, or a missing-ledger fallback.
import {initialState,transition} from './state.mjs';
import {verifyFirstEnrollment} from './operator_handoff.mjs';

export async function enrollActions(ctx,env,expected,envelope,clock=Date.now){
  const manifest=structuredClone(expected);
  if(!ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1'))||
     ctx.id.toString()!==manifest?.objectId)return false;
  const start=clock();
  const check=await verifyFirstEnrollment(envelope,env,manifest);
  if(!check||!check(start))return false;
  const {storage}=ctx,{kv,sql}=storage;
  return storage.transactionSync(()=>{
    const now=clock(),proof=check(now);
    if(!proof||now<start||!Array.isArray(manifest.ordinaryCheckpoint?.records))return false;
    if(!kv.list({limit:1})[Symbol.iterator]().next().done)return false;
    if(sql.exec("SELECT name FROM sqlite_schema WHERE name <> '_cf_KV' LIMIT 1").toArray().length)return false;
    const {control,ordinaryCheckpoint,grants}=manifest;
    let state;
    try{
      state=transition(initialState(),'operator',{op:'activate',epoch:0,owner:'actions',
        control,ordinaryCheckpoint,evidence:proof.digest}).state;
    }catch{return false;}
    // Let storage exceptions escape so a partial install can never commit.
    for(const id of Object.values(manifest.oldGrants))kv.put('retired-grant-v1:'+id,proof.digest);
    kv.put('operator-ledger-v1',{lastNow:now,handoff:null,enrolled:{owner:'actions',grants},
      entries:[{nonce:proof.nonce,until:proof.until}]});
    kv.put('apex-auth-v1',{lastNow:now,entries:[]});
    kv.put('actions-wakes-v1',{last:Math.floor(now/1000),entries:[]});
    kv.put('apex-v1',state);
    return true;
  });
}
