// Service-local, bounded to one positive upstream acknowledgement per sink.
// Never persist a token, response body, provider inventory or signing material.
import {check,digest,exact,same} from './native_inventory.mjs';
const key=stage=>'private-terminal-v1:'+stage;
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export async function recordTerminal(storage,msg,result,settle){
  const {claim,role,grant}=msg;
  check(exact(result,['seal','receipt'])&&hash(result.receipt)&&result.seal===await digest(msg));
  const entry={claim,role,grant,...result};
  storage.transactionSync(()=>{
    const prior=storage.kv.get(key(claim.stage));
    check(prior===undefined||prior.claim.epoch<claim.epoch||same(prior,entry));
    if(settle!==undefined)check(settle(entry)===true);
    storage.kv.put(key(claim.stage),entry);
  });
  return result;
}
export function terminal(storage,role,grant,query){
  check(exact(query,['claim','role','grant','seal'])&&role===query.role&&grant===query.grant&&
    hash(grant)&&hash(query.seal)&&['cloudflare','desec','recovery'].includes(query.claim.stage));
  const entry=storage.kv.get(key(query.claim.stage));
  check(hash(entry?.receipt)&&same(entry,{...query,receipt:entry.receipt}));
  return {seal:entry.seal,receipt:entry.receipt};
}
