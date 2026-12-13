// Offline-only adapter for the actual shadow network transaction: no listener,
// routes, grants or outgoing fetch. Explicit virtual clock only in this CLI.
import {DatabaseSync} from 'node:sqlite';
import {invoke} from './broker_network_core.mjs';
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
 'APEX_OPERATOR_APPROVAL_KEY','APEX_OPERATOR_VERIFIER_KEY','SHADOW_BROKER_KEY','SHADOW_RUN','SHADOW_EXPIRES'].map(k=>[k,process.env[k]]));
let raw='';
for await(const c of process.stdin){raw+=c;if(raw.length>300*1024)throw Error('fixture body limit');}
const now=Number(process.argv[3]);
if(!Number.isSafeInteger(now))throw Error('fixture clock');
try{console.log(JSON.stringify(await invoke(storage,env,JSON.parse(raw),'offline',()=>{},()=>now)));}
finally{db.close();}
