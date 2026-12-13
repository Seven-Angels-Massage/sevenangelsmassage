// All mutations run in the writer DO's existing transactionSync.
// One bounded row per completed switch; routine ticks do not enqueue.
// In-flight external delivery is held, never retried by a new owner blindly.
const STAGES=new Set(['api','cloudflare','operational','full','pending','warning','escalated','superseded','target_changed']);
const TERMINAL=new Set(['full','escalated','superseded','target_changed']);
const validEpoch=x=>Number.isSafeInteger(x)&&x>0;
export function initializeReports(sql){
  sql.exec('CREATE TABLE IF NOT EXISTS switch_reports (epoch INTEGER PRIMARY KEY, payload TEXT NOT NULL, finished INTEGER NOT NULL DEFAULT 0)');
  sql.exec('CREATE INDEX IF NOT EXISTS switch_reports_pending ON switch_reports(finished,epoch)');
}
export function enqueueReport(sql,completed,now){
  if(completed.kind!=='switch'||completed.outcome!=='verified'||!validEpoch(completed.epoch)||
     !completed.plan?.journal||!Number.isSafeInteger(now))throw Error('invalid report completion');
  const value={completion:completed,completed_at:now,delivery:{}};
  sql.exec('INSERT INTO switch_reports(epoch,payload) VALUES (?,?)',completed.epoch,JSON.stringify(value));
}
export function operateReport(sql,current,c,actor,id,now){
  if(current.owner!==actor)return null;
  if(c.op==='report-list'){
    if(!Number.isSafeInteger(c.after)||c.after<0)return null;
    return {epochs:sql.exec('SELECT epoch FROM switch_reports WHERE finished=0 AND epoch>? ORDER BY epoch LIMIT 16',c.after).toArray().map(r=>r.epoch)};
  }
  if(!validEpoch(c.epoch))return null;
  const row=sql.exec('SELECT payload,finished FROM switch_reports WHERE epoch=?',c.epoch).toArray()[0];
  if(!row)return null;
  const item=JSON.parse(row.payload);
  if(c.op==='report-get')return item;
  if(row.finished||!STAGES.has(c.stage))return null;
  if(item.completion.issue==='32'&&!['api','superseded','target_changed'].includes(c.stage))return null;
  const old=item.delivery[c.stage];
  if(c.op==='report-begin'){
    if(!Number.isFinite(c.seconds)||c.seconds<0||typeof c.operational!=='boolean')return null;
    // Don't claim a stale success notification. Historical/superseded work
    // can be marked separately without asserting a current DNS target.
    if(!['superseded','target_changed'].includes(c.stage)&&
       (current.active!==null||JSON.stringify(current.observed)!==JSON.stringify(item.completion.control)))return null;
    if(old || Object.values(item.delivery).some(v=>v.status==='in-flight'))return null;
    if(!['api','superseded','target_changed'].includes(c.stage)&&item.delivery.api?.status!=='acknowledged')return null;
    item.delivery[c.stage]={status:'in-flight',claim:id,actor,at:now,seconds:c.seconds,operational:c.operational};
  }else if(c.op==='report-ack'){
    if(old?.status!=='in-flight'||old.claim!==c.claim||old.actor!==actor)return null;
    item.delivery[c.stage]={...old,status:'acknowledged',acknowledged_at:now};
  }else return null;
  const finished=c.op==='report-ack'&&(TERMINAL.has(c.stage)||(c.stage==='api'&&item.completion.issue==='32'));
  sql.exec('UPDATE switch_reports SET payload=?,finished=? WHERE epoch=?',JSON.stringify(item),Number(finished),c.epoch);
  return {stage:c.stage,...item.delivery[c.stage],finished};
}
