// Shared synchronous transaction body: exact operation completion, replay
// ledger and report outbox either all commit or all roll back.
import {initialState} from './state.mjs';
import {applyVerified} from './writer_admission.mjs';
import {enqueueReport,operateReport} from './report_store.mjs';

export function commitWriterRequest(storage,admitted,now){
  return storage.transactionSync(()=>{
    const current=storage.kv.get('apex-v1')??initialState();
    const old=storage.kv.get('apex-auth-v1')??{lastNow:0,entries:[]};
    const next=applyVerified(current,old,admitted,now,
      (command,actor,id,t)=>operateReport(storage.sql,current,command,actor,id,t));
    if(next.accepted&&admitted.command.op==='complete'&&next.state.last?.kind==='switch')
      enqueueReport(storage.sql,next.state.last,now);
    if(next.state!==current)storage.kv.put('apex-v1',next.state);
    if(next.nonces!==old)storage.kv.put('apex-auth-v1',next.nonces);
    return {accepted:next.accepted,result:next.result};
  });
}
