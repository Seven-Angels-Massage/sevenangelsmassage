// Offline subprocess fixture only (Node SQLite, no Worker binding or network).
// Each call opens the same durable SQLite database. Writer HMAC is bound to
// the shadow route; every operation also requires a distinct private broker
// HMAC. The actual worker/direct writer route must not coexist with this mode.
import {DatabaseSync} from 'node:sqlite';
import {createHmac,timingSafeEqual} from 'node:crypto';
import {initialState,transition} from './state.mjs';
import {verify,applyVerified} from './writer_admission.mjs';
import {writerAllowed,claimDispatch,finishDispatch} from './broker_dispatch.mjs';
import {verifyHandoff,applyHandoff,snapshot} from './operator_handoff.mjs';

const keys=['APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY',
  'APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY','SHADOW_BROKER_KEY'];
const env=Object.fromEntries(keys.map(k=>[k,process.env[k]]));
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
  Object.keys(x).length===k.length&&k.every(v=>Object.hasOwn(x,v));
const denied={accepted:false};
let raw='';
for await(const c of process.stdin){raw+=c;if(raw.length>256*1024)throw Error('oversized fixture envelope');}
const envelope=JSON.parse(raw);
if(!keys.every(k=>hex(env[k]))||new Set(Object.values(env)).size!==keys.length||
   !exact(envelope,['body','signature'])||typeof envelope.body!=='string'||!hex(envelope.signature)||
   !timingSafeEqual(Buffer.from(envelope.signature,'hex'),createHmac('sha256',Buffer.from(env.SHADOW_BROKER_KEY,'hex'))
     .update('sam-private-broker-shadow-v1\n'+envelope.body).digest())) {
  console.log(JSON.stringify(denied)); process.exit(0);
}
const req=JSON.parse(envelope.body), now=Date.now();
if(!exact(req,['stamp','op','data'])||!Number.isSafeInteger(req.stamp)||req.stamp<now-30000||req.stamp>now+5000){
  console.log(JSON.stringify(denied)); process.exit(0);
}
const db=new DatabaseSync(process.argv[2],{timeout:5000});
db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS fixture (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)');
const get=()=>JSON.parse(db.prepare('SELECT body FROM fixture WHERE id=1').get()?.body??'null');
const save=row=>db.prepare('INSERT INTO fixture VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body').run(JSON.stringify(row));
const transact=fn=>{db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}};
const empty=()=>({state:initialState(),nonces:{lastNow:0,entries:[]},handoff:{lastNow:0,entries:[],handoff:null}});
const success=(row,result=null)=>({accepted:true,state:row.state,result});
let result=denied;
try {
  if(req.op==='inspect'&&req.data===null)result=success(get()??empty());
  // Initial synthetic enrollment ONLY; a persisted database can never be reset
  // by this path. All later ownership transfers use the operator gate.
  else if(req.op==='bootstrap')result=transact(()=>{
    if(get()||!exact(req.data,['control','ordinaryCheckpoint']))return denied;
    const row=empty();row.state=transition(row.state,'operator',{op:'activate',owner:'actions',epoch:0,
      evidence:'a'.repeat(64),...req.data}).state;save(row);return success(row);
  });
  else if(req.op==='writer'&&exact(req.data,['envelope','before','verified'])){
    const a=await verify(req.data.envelope,env,now,true);
    if(a)result=transact(()=>{
      const row=get();if(!row||snapshot(row.state)!==snapshot(req.data.before))return denied;
      // Consume valid authenticated nonces even when the command is denied.
      const next=applyVerified(row.state,row.nonces,a,Date.now());
      if(next.nonces===row.nonces)return denied;
      row.nonces=next.nonces;
      if(a.command.op==='dispatch'){
        const c=claimDispatch(row.state,a.actor,a.command,req.data.verified);
        if(c.accepted){row.state=c.state;save(row);return success(row,c.dispatch);}
      }else if(writerAllowed(a.command)&&next.accepted&&req.data.verified===null){
        // Reserve/complete are authorized by the private broker's exact
        // independent plan/final readback; not a public direct writer path.
        row.state=next.state;save(row);return success(row,next.result);
      }
      save(row);return denied;
    });
  }else if(req.op==='finish'&&exact(req.data,['claim','evidence']))result=transact(()=>{
    const row=get();if(!row)return denied;
    const f=finishDispatch(row.state,req.data.claim,req.data.evidence);
    if(!f.accepted)return denied;
    row.state=f.state;save(row);return success(row,{status:f.status});
  });
  else if(req.op==='handoff'){
    const before=get();const a=before&&await verifyHandoff(req.data,env,before.state,now);
    if(a)result=transact(()=>{
      const row=get();if(!row||snapshot(row)!==snapshot(before))return denied;
      const f=applyHandoff(row.state,row.handoff,a,Date.now());
      row.handoff=f.ledger; if(f.accepted)row.state=f.state;
      save(row);return f.accepted?success(row):denied;
    });
  }
}catch{result=denied;}
db.close();
console.log(JSON.stringify(result));
