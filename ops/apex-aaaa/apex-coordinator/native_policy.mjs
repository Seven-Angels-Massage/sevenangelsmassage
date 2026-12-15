// Only private, independently validated observations may populate these
// records. No controller method can supply, write or refresh them.
import {address,check,digest,family,same,types} from './native_inventory.mjs';
function history(cp,issue){
  const p=cp.payload;
  const values=issue==='4'?types.flatMap(k=>p[k].desec_managed??[]):
    [...p.bunny.published,...Object.values(p.bunny.reported_publication).flat()];
  return [...new Set(values.map(ip=>address(ip,family(ip))))];
}
export async function localEvidence(storage,input,now=Date.now()){
  const kv=storage.kv;
  if(input.kind==='auxiliary'){
    const c=input.command;
    if(['checkpoint-seed','checkpoint-save','notification-import','notification-monthly'].includes(c.op)){
      const proof=kv.get('native-approved-v1:'+c.op);
      return !!proof&&proof.epoch===input.state.epoch&&proof.owner===input.state.owner&&
        Number.isSafeInteger(proof.at)&&proof.at<=now&&now-proof.at<=30000&&proof.digest===await digest(c);
    }
    return /^(notification-|report-|routine-report-|cycle-)/.test(c.op);
  }
  const cp=kv.get('routine-checkpoint-v1');
  check(cp&&Number.isSafeInteger(cp.generation)&&cp.generation>0);
  // A manual STOP uses last verified ownership without a discovery delay.
  if(input.kind==='switch'&&input.mode==='STOP')return {history:history(cp,input.issue)};
  const id=input.kind==='routine'?'routine':input.issue;
  const proof=kv.get('native-eligibility-v1:'+id);
  check(proof&&proof.epoch===input.epoch&&proof.generation===cp.generation&&
    Number.isSafeInteger(proof.at)&&proof.at<=now&&now-proof.at<=30000&&
    same(proof.control,input.control)&&proof.source===await digest(input.before)&&
    proof.initial===await digest(input.initial));
  return input.kind==='routine'?proof.routine:{desired:proof.desired};
}
