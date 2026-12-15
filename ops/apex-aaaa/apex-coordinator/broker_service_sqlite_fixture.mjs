// Offline-only adapter for the actual shadow network transaction: no listener,
// routes, grants or outgoing fetch. Explicit virtual clock only in this CLI.
import {DatabaseSync} from 'node:sqlite';
import {invoke,invokeResident} from './broker_network_core.mjs';
const db=new DatabaseSync(process.argv[2],{timeout:5000});
db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS kv_fixture (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
const storage={
  kv:{get:key=>JSON.parse(db.prepare('SELECT value FROM kv_fixture WHERE key=?').get(key)?.value??'null'),
      put:(key,value)=>db.prepare('INSERT OR REPLACE INTO kv_fixture VALUES (?,?)').run(key,JSON.stringify(value))},
  sql:{exec(query,...args){
    const stmt=db.prepare(query);
    if(stmt.columns().length)return {toArray:()=>stmt.all(...args)};
    stmt.run(...args);return {toArray:()=>[]};
  }},
  transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}
};
const env=Object.fromEntries(['APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY',
 'APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY','SHADOW_BROKER_KEY','SHADOW_RUN','SHADOW_EXPIRES'].map(k=>[k,process.env[k]]));
// The resident synthetic image may retain one private stdin/stdout process.
// No HTTP listener, provider access or new grant; the same invoke() and SQL
// transactions are used for each strictly serialized, bounded message.
const STREAM_LIMIT=300*1024, RESPONSE_LIMIT=2*1024*1024;
async function dispatch(raw,now,expires=env.SHADOW_EXPIRES,resident=false){
  if(!Number.isSafeInteger(now))throw Error('fixture clock');
  const context={...env,SHADOW_EXPIRES:expires}, envelope=JSON.parse(raw);
  return resident?invokeResident(storage,context,envelope,()=>now):
    invoke(storage,context,envelope,'offline',()=>{},()=>now);
}
async function stream(){
  let pending=Buffer.alloc(0);
  for await(const chunk of process.stdin){
    let remaining=chunk;
    while(remaining.length){
      const end=remaining.indexOf(10), length=end<0?remaining.length:end;
      if(pending.length+length+1>STREAM_LIMIT)throw Error('fixture frame limit');
      pending=Buffer.concat([pending,remaining.subarray(0,length)]);
      if(end<0)break;
      const frame=JSON.parse(pending.toString('utf8'));
      if(!frame||Object.keys(frame).sort().join(',')!=='envelope,expires,now'||
         !Number.isSafeInteger(frame.now)||!Number.isSafeInteger(frame.expires)||
         frame.expires<=frame.now||frame.expires> Date.now()+16*60*1000||
         !frame.envelope||typeof frame.envelope!=='object')throw Error('fixture frame');
      const response=JSON.stringify(await dispatch(JSON.stringify(frame.envelope),frame.now,String(frame.expires),true))+'\n';
      if(Buffer.byteLength(response)>RESPONSE_LIMIT)throw Error('fixture response limit');
      // Wait for the pipe callback before processing a subsequent transaction.
      await new Promise((resolve,reject)=>process.stdout.write(response,e=>e?reject(e):resolve()));
      pending=Buffer.alloc(0);remaining=remaining.subarray(end+1);
    }
  }
  if(pending.length)throw Error('fixture truncated frame');
}
try{
  if(process.argv[3]==='--stream')await stream();
  else{
    let raw='';
    for await(const c of process.stdin){raw+=c;if(raw.length>300*1024)throw Error('fixture body limit');}
    console.log(JSON.stringify(await dispatch(raw,Number(process.argv[3]))));
  }
}finally{db.close();}
