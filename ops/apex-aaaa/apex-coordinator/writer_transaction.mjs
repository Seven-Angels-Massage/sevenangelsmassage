import {operateNotification,recordCompletion} from './notification_store.mjs';
// Shared synchronous transaction body: exact operation completion, replay
// ledger and report outbox either all commit or all roll back.
import {initialState} from './state.mjs';
import {applyVerified} from './writer_admission.mjs';
import {enqueueReport,operateReport,enqueueRoutine,readRoutine} from './report_store.mjs';
import {routineOperation,routineIntent,completeRoutine,bunnyStartAdmitted} from './routine_store.mjs';

export function commitWriterRequest(storage,admitted,now){
  return storage.transactionSync(()=>{
    const current=storage.kv.get('apex-v1')??initialState();
    const old=storage.kv.get('apex-auth-v1')??{lastNow:0,entries:[]};
    const next=applyVerified(current,old,admitted,now,
      (command,actor,id,t)=>command.op.startsWith('notification-')||command.op.startsWith('cycle-')?
        operateNotification(storage,current,command,actor,id,t):command.op.startsWith('report-')?
        operateReport(storage.sql,current,command,actor,id,t):command.op.startsWith('routine-report-')?
        readRoutine(storage.sql,command):
        routineOperation(storage.kv,current,command,actor,t));
    // Refuse unverifiable/stale checkpoint intents before admitting any provider mutation.
    const a=next.state.active;
    if(next.accepted&&admitted.command.op==='reserve'&&
       ((a?.kind==='routine'&&!routineIntent(storage.kv,current,a))||
        (a?.kind==='switch'&&a.issue==='25'&&a.mode==='START'&&!bunnyStartAdmitted(storage.kv,current,a,now)))){
      if(next.nonces!==old)storage.kv.put('apex-auth-v1',next.nonces);
      return {accepted:false,result:null};
    }
    if(next.accepted&&admitted.command.op==='complete'&&next.state.last?.kind==='routine'){
      completeRoutine(storage.kv,next.state,next.state.last,now);
      enqueueRoutine(storage.sql,next.state.last,now);
    }
    if(next.accepted&&admitted.command.op==='complete'&&next.state.last?.kind==='switch')
      enqueueReport(storage.sql,next.state.last,now);
    if(next.accepted&&admitted.command.op==='complete')recordCompletion(storage.sql,next.state.last,now);
    if(next.state!==current)storage.kv.put('apex-v1',next.state);
    if(next.nonces!==old)storage.kv.put('apex-auth-v1',next.nonces);
    return {accepted:next.accepted,result:next.result};
  });
}
