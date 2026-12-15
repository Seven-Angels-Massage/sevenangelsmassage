// TEMPORARY, synthetic-only Worker entrypoint. No external provider bindings.
// The only privileged state transition outside the tested gate is initial
// bootstrap of a fresh synthetic object. Never bind to the WWW controller.
import {ApexWriterCoordinator} from './writer_worker.mjs';
import {initialState,transition} from './state.mjs';
import {synth,testWindow} from './signed_fixture.mjs';
import {writerGateway,verify,PATH} from './writer_admission.mjs';
import {verifyHandoff,applyHandoff,snapshot,sha256} from './operator_handoff.mjs';
const OBJECT='qualification-operator-v1', ADMIN='/v1/operator-fixture-admin', HANDOFF='/v1/operator-fixture-handoff';
const SINKS=['cloudflare','desec','recovery'], H=x=>x.repeat(64);
const BASE=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}]));
const CP={digest:H('a'),records:['192.0.2.10','2001:db8::10']};
const grants=actor=>Object.fromEntries(SINKS.map((s,i)=>[s,H((actor==='actions'?'123':'456')[i])]));
const defaults=()=>({lastNow:0,entries:[],handoff:null});
const other=x=>x==='actions'?'northflank':'actions';
const OPS=['status','bootstrap','accept-late','revoke','old-attempt','current-attempt','settle','propose','evidence','restart'];
const exact=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
function adminAuth(token,env){
  const key=env.SHADOW_SIGNED_ADMIN_KEY;
  const all=[key,env.APEX_OPERATOR_APPROVAL_PUBLIC_KEY,env.APEX_OPERATOR_VERIFIER_PUBLIC_KEY,env.APEX_ADMISSION_ACTIONS_KEY,env.APEX_ADMISSION_NORTHFLANK_KEY];
  if(all.some(x=>typeof x!=='string'||!/^[a-f0-9]{64}$/.test(x))||new Set(all).size!==5||typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))return false;
  let d=0;for(let i=0;i<64;i++)d|=token.charCodeAt(i)^key.charCodeAt(i);return d===0;
}
function fakeInitial(){
  return {owner:'actions',grants:grants('actions'),prior:null,proposed:null,revoked:false,
    sinks:Object.fromEntries(SINKS.map(k=>[k,{pending:0,value:H('7'),committed:false}]))};
}
async function evidence(state,fake,at,nonce){
  if(!fake||!Number.isSafeInteger(at)||typeof nonce!=='string'||!/^[a-f0-9]{32}$/.test(nonce))throw Error('not fixture');
  const op=state.owner===null?'activate':state.active?'recover':'freeze';
  const rec=()=>({at,receipt:H('9')});
  return {version:1,scope:'apex-a-aaaa-only',op,epoch:state.epoch,stateDigest:await sha256(snapshot(state)),
    from:fake.owner,to:other(fake.owner),stamp:at,nonce,
    drain:{writer:fake.owner,schedulerDisabled:fake.revoked,runningJobs:fake.revoked?0:1,activeProcesses:fake.revoked?0:1,clientRequests:0,evidence:rec()},
    fences:Object.fromEntries(SINKS.map(s=>[s,{scope:'apex-a-aaaa-only',oldGrant:fake.grants[s],
      oldGrantDenied:fake.revoked,newGrant:op==='activate'?(fake.proposed?.[s]??null):null,
      newGrantScoped:op==='activate'&&!!fake.proposed,evidence:rec()}])),
    settlement:Object.fromEntries(SINKS.map(s=>{const f=fake.sinks[s];return [s,{stage:state.active?.stages?.[s]??'not-in-plan',
      terminal:f.pending===0,pending:f.pending,disposition:f.committed&&state.active?.stages?.[s]&&!['reserved'].includes(state.active.stages[s])?'committed':'settled',baseline:f.value,
      readback:f.value,evidence:rec()}];})),
    control:op==='activate'?state.observed:null,ordinaryCheckpoint:op==='activate'?state.ordinaryCheckpoint:null};
}
export class ApexCoordinator extends ApexWriterCoordinator {
  #instance=crypto.randomUUID();
  async writerRequest(envelope){
    if(!testWindow(this.env))return {accepted:false};
    const signed=await verify(envelope,this.env);
    if(!signed||!synth(signed.command))return {accepted:false};
    return super.writerRequest(envelope);
  }
  async fixtureAdmin(token,op){
    if(!testWindow(this.env)||!adminAuth(token,this.env)||!OPS.includes(op))throw Error('denied');
    if(op==='restart'){this.ctx.abort('operator synthetic fixture restart');throw Error('restart');}
    const storage=this.ctx.storage;
    const result=storage.transactionSync(()=>{
      let state=storage.kv.get('apex-v1')??initialState(),fake=storage.kv.get('operator-fake-v1')??null;
      const ledger=storage.kv.get('operator-ledger-v1')??defaults();
      if(op==='status'||op==='evidence')return {state,fake,ledger,instance:this.#instance};
      if(op==='bootstrap'){
        if(fake!==null||state.epoch!==0||state.owner!==null||state.active!==null)throw Error('already initialized');
        state=transition(state,'operator',{op:'activate',owner:'actions',epoch:0,control:BASE,ordinaryCheckpoint:CP,evidence:H('e')}).state;
        fake=fakeInitial();storage.kv.put('apex-v1',state);
      }else{
        if(!fake)throw Error('not initialized');
        if(op==='accept-late'){
          if(fake.revoked||fake.owner!=='actions'||state.owner!=='actions'||state.active?.stages.desec!=='reserved'||fake.sinks.desec.pending||fake.sinks.desec.committed)throw Error('not admitted');
          // Only the authenticated synthetic admin can model a late send.
          state=transition(state,'actions',{op:'begin-stage',epoch:state.epoch,
            stage:'desec',source:state.active.plan.source}).state;
          storage.kv.put('apex-v1',state);
          fake.sinks.desec.pending=1;
        }else if(op==='revoke'){
          if(fake.revoked||fake.owner!==state.owner)throw Error('not admitted');
          fake.revoked=true;
        }else if(op==='old-attempt'||op==='current-attempt'){
          // Dry authorization decision only; no arbitrary writes.
          const presented=op==='old-attempt'?(fake.prior??fake.grants):fake.grants;
          if(fake.revoked||fake.owner!==state.owner||SINKS.some(s=>presented[s]!==fake.grants[s]))throw Error('grant denied');
          return {admitted:true,state,fake,ledger,instance:this.#instance};
        }else if(op==='settle'){
          if(!fake.revoked||fake.sinks.desec.pending!==1)throw Error('no pending fixture');
          fake.sinks.desec={pending:0,value:H('8'),committed:true};
        }else if(op==='propose'){
          if(state.owner!==null||!ledger.handoff||!fake.revoked||fake.proposed||SINKS.some(s=>fake.sinks[s].pending))throw Error('cannot enroll');
          fake.proposed=grants(other(fake.owner));
        }else throw Error('unknown fixture op');
      }
      storage.kv.put('operator-fake-v1',fake);
      return {state,fake,ledger,instance:this.#instance};
    });
    if(op==='evidence')return {body:await evidence(result.state,result.fake,Date.now(),crypto.randomUUID().replaceAll('-',''))};
    return result;
  }
  async fixtureHandoff(token,envelope){
    if(!testWindow(this.env)||!adminAuth(token,this.env)||!exact(envelope,['body','approval','verification']))return {accepted:false};
    const storage=this.ctx.storage, read=()=>({state:storage.kv.get('apex-v1')??initialState(),
      fake:storage.kv.get('operator-fake-v1')??null,ledger:storage.kv.get('operator-ledger-v1')??defaults()});
    const before=storage.transactionSync(read);
    const admitted=await verifyHandoff(envelope,this.env,before.state);
    if(!admitted||!before.fake)return {accepted:false};
    // Only exact evidence actually produced by this synthetic sink may reach
    // the gate. Signatures alone cannot fabricate test sink truth.
    const expected=await evidence(before.state,before.fake,admitted.body.stamp,admitted.body.nonce);
    if(snapshot(expected)!==snapshot(admitted.body))return {accepted:false};
    return storage.transactionSync(()=>{
      const live=read();
      if(!testWindow(this.env)||snapshot(live)!==snapshot(before))return {accepted:false};
      const result=applyHandoff(live.state,live.ledger,admitted,Date.now());
      if(result.ledger!==live.ledger)storage.kv.put('operator-ledger-v1',result.ledger);
      if(result.accepted){
        storage.kv.put('apex-v1',result.state);
        if(admitted.body.op==='activate'){
          live.fake.prior=live.fake.grants;live.fake.grants=live.fake.proposed;live.fake.proposed=null;
          live.fake.owner=result.state.owner;live.fake.revoked=false;storage.kv.put('operator-fake-v1',live.fake);
        }
      }
      return {accepted:result.accepted,state:result.state};
    });
  }
}
const response=(status,body)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
async function boundedJson(request){
  if(request.headers.get('content-type')!=='application/json'||!request.body)throw Error('body');
  const reader=request.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});let bytes=0,value='';
  try{while(true){const {done,value:chunk}=await reader.read();if(done)break;bytes+=chunk.byteLength;if(bytes>112*1024){await reader.cancel();throw Error('size');}
    value+=decoder.decode(chunk,{stream:true});}value+=decoder.decode();return JSON.parse(value);
  }finally{reader.releaseLock();}
}
export default {async fetch(request,env){
  if(!testWindow(env))return response(404,{error:'qualification_closed'});
  const url=new URL(request.url);
  if(url.pathname===PATH){
    const narrowed={APEX_ADMISSION_ACTIONS_KEY:env.APEX_ADMISSION_ACTIONS_KEY,APEX_ADMISSION_NORTHFLANK_KEY:env.APEX_ADMISSION_NORTHFLANK_KEY,
      APEX_WRITER_LOCK:{getByName(name){if(name!=='sam-apex-exclusive-writer-v1')throw Error('not fixture');return env.SHADOW_LOCK.getByName(OBJECT);}}};
    return writerGateway(request,narrowed);
  }
  if(![ADMIN,HANDOFF].includes(url.pathname)||url.search||request.method!=='POST')return response(404,{error:'not_found'});
  const auth=request.headers.get('Authorization')??'',token=auth.startsWith('Bearer ')?auth.slice(7):'';
  if(!adminAuth(token,env))return response(401,{error:'unauthorized'});
  const stub=env.SHADOW_LOCK.getByName(OBJECT);
  if(url.pathname===HANDOFF){
    try{const result=await stub.fixtureHandoff(token,await boundedJson(request));return response(result.accepted?200:409,result);}
    catch{return response(409,{error:'rejected'});}
  }
  const op=request.headers.get('X-SAM-Fixture-Op');
  if(!OPS.includes(op)||!['0',null].includes(request.headers.get('content-length'))||request.headers.get('transfer-encoding'))return response(400,{error:'invalid_fixture_op'});
  if(request.body)await request.body.cancel();
  try{return response(200,await stub.fixtureAdmin(token,op));}catch{return response(op==='restart'?503:409,{error:'fixture_rejected'});}
}};
