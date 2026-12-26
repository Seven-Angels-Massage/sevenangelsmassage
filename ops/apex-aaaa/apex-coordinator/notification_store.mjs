// Durable, owner-only notification claims. External sends never happen here.
// A lost acknowledgement holds the row; a restart cannot re-send it.
const CP='routine-checkpoint-v1';
// Python and JavaScript may encode the same control vector/object with
// different property insertion order. Preserve array ordering, normalize
// object keys before equality; this is not a relaxation of value matching.
const stable=v=>Array.isArray(v)?v.map(stable):v!==null&&typeof v==='object'?
  Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;
const eq=(a,b)=>JSON.stringify(stable(a))===JSON.stringify(stable(b));
const positive=x=>Number.isSafeInteger(x)&&x>0;
const safeText=x=>typeof x==='string'&&x.length>0&&x.length<=12000;
const dayAt=ms=>new Date(ms).toISOString().slice(0,10);
const settled=c=>c.active===null&&eq(c.observed,c.applied);
export function initializeNotifications(sql){
  sql.exec('CREATE TABLE IF NOT EXISTS warm_notices (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL, claim TEXT, actor TEXT, acknowledged_at INTEGER)');
  sql.exec('CREATE INDEX IF NOT EXISTS warm_notices_status ON warm_notices(status,seq)');
  sql.exec('CREATE TABLE IF NOT EXISTS warm_days (day TEXT PRIMARY KEY, payload TEXT NOT NULL)');
  sql.exec('CREATE TABLE IF NOT EXISTS warm_cycles (minute INTEGER PRIMARY KEY, proof TEXT UNIQUE, payload TEXT NOT NULL)');
}
function add(sql,id,kind,payload,status='pending'){
  sql.exec('INSERT OR IGNORE INTO warm_notices(id,kind,payload,status) VALUES (?,?,?,?)',id,kind,JSON.stringify(payload),status);
}
function dayStats(sql,now,fn){
  const day=dayAt(now),row=sql.exec('SELECT payload FROM warm_days WHERE day=?',day).toArray()[0];
  const p=row?JSON.parse(row.payload):{day,samples:0,verified:0,held:0,duration_ms:0,max_ms:0,changed_runs:0,changes:{A:[0,0],AAAA:[0,0]}};
  fn(p);
  sql.exec('INSERT OR REPLACE INTO warm_days(day,payload) VALUES (?,?)',day,JSON.stringify(p));
}
const managed=new Set(['SAM managed apex IPv4 backup','SAM managed apex IPv6 backup','IPv4 apex redirect via Bunny','IPv6 apex redirect via Bunny']);
export function recordCompletion(sql,a,now){
  if(a.kind==='ordinary-normal'||(a.kind==='switch'&&a.issue==='32'))return;
  const j=a.plan.journal, before=Object.fromEntries(Object.entries(j.before??{}).map(([ip,v])=>[ip,v[1]])),
    after=j.targets.cloudflare??{}, changes={A:[0,0],AAAA:[0,0]};
  const delta={};
  for(const k of ['A','AAAA']){
    const b=new Set(Object.keys(before).filter(ip=>before[ip]?.type===k&&managed.has(before[ip]?.comment)));
    const n=new Set(Object.keys(after).filter(ip=>after[ip]?.type===k&&managed.has(after[ip]?.comment)));
    const dsBefore=new Set(j.initial?.[k]?.records??[]),dsAfter=new Set(j.targets.desec?.[k]?.records??[]);
    const added=[...n].filter(ip=>!b.has(ip)),removed=[...b].filter(ip=>!n.has(ip));
    const dAdded=[...dsAfter].filter(ip=>!dsBefore.has(ip)&&n.has(ip)),dRemoved=[...dsBefore].filter(ip=>!dsAfter.has(ip)&&b.has(ip));
    // Count each provider separately. Address membership, not incidental
    // ordinary edits, determines attribution to the managed pool.
    changes[k]=[added.length+dAdded.length,removed.length+dRemoved.length];
    delta[k]={cloudflare:{added,removed},desec:{added:dAdded,removed:dRemoved}};
  }
  if(!Object.values(changes).some(v=>v.some(Boolean)))return;
  dayStats(sql,now,p=>{p.changed_runs++;for(const k of ['A','AAAA'])for(let i=0;i<2;i++)p.changes[k][i]+=changes[k][i];});
  if(a.kind==='routine')add(sql,'routine:'+a.epoch,'routine',{epoch:a.epoch,at:now,delta});
}
function collect(storage,cur,c,now){
  const cp=storage.kv.get(CP);
  if(!settled(cur)||!cp||c.generation!==cp.generation||c.epoch!==cur.epoch||!eq(c.control,cur.observed))return null;
  const p=structuredClone(cp.payload);
  let count=0;
  for(const [i,event] of p.alerts.entries()){
    add(storage.sql,'bunny:'+cp.generation+':'+i,'bunny',{at:cp.savedAt,event});count++;
  }
  p.alerts=[];
  // Old GitHub artifacts cannot prove whether a pending string already
  // reached Chat. Record them for independent operator review, not replay.
  for(const k of ['A','bunny']){
    if(!Array.isArray(p[k].pending))continue;
    for(const [i,message] of p[k].pending.entries()){
      if(!safeText(message))throw Error('invalid legacy alert');
      add(storage.sql,'legacy:'+k+':'+cp.generation+':'+i,'legacy',{at:cp.savedAt,family:k,message},'held-legacy');count++;
    }
    p[k].pending=[];
  }
  if(count)storage.kv.put(CP,{...cp,generation:cp.generation+1,payload:p});
  return {collected:count};
}
function previousMonth(now){
  const d=new Date(now);d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()-1);return d.toISOString().slice(0,7);
}
export function operateNotification(storage,cur,c,actor,id,now){
  const {sql,kv}=storage;
  if(cur.owner!==actor)return null;
  if(c.op==='notification-import'){
    if(!settled(cur)||c.epoch!==cur.epoch||!eq(c.control,cur.observed)||
       !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(c.event_id)||
       !positive(c.observed_at)||c.observed_at>now||!safeText(c.message))return null;
    add(sql,'legacy-chat:'+c.event_id,'legacy',{at:c.observed_at,message:c.message},'held-legacy');
    return {imported:true};
  }
  if(c.op==='notification-collect')return collect(storage,cur,c,now);
  if(c.op==='notification-list'){
    if(!Number.isSafeInteger(c.after)||c.after<0)return null;
    return {items:sql.exec("SELECT seq,id,kind,status FROM warm_notices WHERE seq>? AND status!='acknowledged' ORDER BY seq LIMIT 16",c.after).toArray()};
  }
  if(c.op==='notification-monthly'){
    if(!settled(cur)||c.month!==previousMonth(now)||!safeText(c.message))return null;
    add(sql,'monthly:'+c.month,'monthly',{month:c.month,message:c.message});
    return {queued:true};
  }
  if(c.op==='notification-month'){
    if(c.month!==previousMonth(now))return null;
    return {days:sql.exec('SELECT payload FROM warm_days WHERE day>=? AND day<=? ORDER BY day',c.month+'-01',c.month+'-31').toArray().map(r=>JSON.parse(r.payload))};
  }
  if(c.op==='cycle-record'){
    if(!Number.isSafeInteger(c.duration_ms)||c.duration_ms<0||c.duration_ms>3600000||
       !['verified','held'].includes(c.status))return null;
    const minute=Math.floor(now/60000),cp=kv.get(CP);
    if(c.status==='verified'&&(!settled(cur)||!cp||cp.verified!==true||c.epoch!==cur.epoch||c.epoch!==cp.epoch||
       c.generation!==cp.generation||c.saved_at!==cp.savedAt||!eq(c.control,cur.observed)||!eq(cp.control,cur.observed)||
       now<cp.savedAt||now-cp.savedAt>=60000))return null;
    const proof=c.status==='verified'?`${cp.epoch}:${cp.savedAt}`:null;
    const prior=sql.exec('SELECT payload FROM warm_cycles WHERE minute=? OR proof=?',minute,proof).toArray()[0];
    if(prior)return {recorded:false,heartbeat:false};
    const value={status:c.status,at:now,actor,claim:id,heartbeat:c.status==='verified'?'in-flight':'none'};
    sql.exec('INSERT INTO warm_cycles(minute,proof,payload) VALUES (?,?,?)',minute,proof,JSON.stringify(value));
    // Store bounded per-minute claim history; daily stats remain durable.
    sql.exec('DELETE FROM warm_cycles WHERE minute<?',minute-180);
    dayStats(sql,now,p=>{p.samples++;p[c.status]++;p.duration_ms+=c.duration_ms;p.max_ms=Math.max(p.max_ms??0,c.duration_ms);});
    return {recorded:true,heartbeat:c.status==='verified',minute,claim:id,actor};
  }
  if(c.op==='cycle-ack'){
    if(!positive(c.minute))return null;
    const row=sql.exec('SELECT proof,payload FROM warm_cycles WHERE minute=? AND minute=(SELECT MAX(minute) FROM warm_cycles)',c.minute).toArray()[0];
    if(!row)return null;
    const p=JSON.parse(row.payload);
    if(p.actor!==actor||p.claim!==c.claim||p.heartbeat!=='in-flight')return null;
    // Delivery can return after an ownership change, a stall or a later poll.
    // Retain the original claim without granting readiness or retrying it.
    const cp=kv.get(CP);
    if(!settled(cur)||!cp||cp.verified!==true||cp.epoch!==cur.epoch||
       row.proof!==String(cp.epoch)+':'+cp.savedAt||!eq(cp.control,cur.observed)||
       now<p.at||now<cp.savedAt||now-cp.savedAt>=60000)return null;
    p.heartbeat='acknowledged';
    sql.exec('UPDATE warm_cycles SET payload=? WHERE minute=?',JSON.stringify(p),c.minute);
    return {acknowledged:true};
  }
  if(!positive(c.seq))return null;
  const row=sql.exec('SELECT * FROM warm_notices WHERE seq=?',c.seq).toArray()[0];
  if(!row)return null;
  if(c.op==='notification-get')return {...row,payload:JSON.parse(row.payload)};
  if(c.op==='notification-begin'){
    if(!settled(cur)||row.status!=='pending')return null;
    sql.exec("UPDATE warm_notices SET status='in-flight',claim=?,actor=? WHERE seq=?",id,actor,c.seq);
    return {claim:id,actor};
  }
  if(c.op==='notification-ack'){
    if(row.status!=='in-flight'||row.claim!==c.claim||row.actor!==actor)return null;
    sql.exec("UPDATE warm_notices SET status='acknowledged',acknowledged_at=? WHERE seq=?",now,c.seq);
    return {acknowledged:true};
  }
  return null;
}
