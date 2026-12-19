import {commitWriterRequest} from './writer_transaction.mjs';
// Isolated signed transport qualification only. Not the production gateway.
// This legacy fixture retains simulated stage commands; the broker-only
// candidate rejects them on its general writer channel.
import { ApexWriterCoordinator } from './writer_worker.mjs';
import { initialState, transition } from './state.mjs';
import { writerGateway, verify, PATH } from './writer_admission.mjs';
const OBJECT='qualification-signed-v1';
const ADMIN='/v1/signed-fixture-admin';
const H=x=>x.repeat(64);
const BASE=Object.freeze(Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}])));
const CP={digest:H('a'),records:['192.0.2.10','2001:db8::10']};
const NEXT={digest:H('c'),records:['192.0.2.20','2001:db8::20']};
const HASH={recovery:H('1'),desec:H('2'),cloudflare:H('3')};
const STAGES=Object.keys(HASH);
const OPS=['status','activate-actions','activate-northflank','freeze','recover','restart'];
function exact(o,keys){return o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));}
function canon(o){if(Array.isArray(o))return o.map(canon);if(o&&typeof o==='object')return Object.fromEntries(Object.keys(o).sort().map(k=>[k,canon(o[k])]));return o;}
function equal(a,b){return JSON.stringify(canon(a))===JSON.stringify(canon(b));}
function testWindow(env){const end=Number(env.SHADOW_TEST_EXPIRES_MS);return Number.isSafeInteger(end)&&Date.now()<end;}
function adminAuth(token,env){const key=env.SHADOW_SIGNED_ADMIN_KEY;if(typeof token!=='string'||!(/^[a-f0-9]{64}$/).test(token)||typeof key!=='string'||!(/^[a-f0-9]{64}$/).test(key)||key===env.APEX_ADMISSION_ACTIONS_KEY||key===env.APEX_ADMISSION_NORTHFLANK_KEY)return false;let d=0;for(let i=0;i<64;i++)d|=token.charCodeAt(i)^key.charCodeAt(i);return d===0;}
function vector(value){return exact(value,['4','25','32'])&&Object.values(value).every(v=>exact(v,['mode','revision'])&&['START','STOP'].includes(v.mode)&&typeof v.revision==='string'&&/^2000-01-01T00:00:[0-5][0-9]Z$/.test(v.revision));}
function commandStages(c){if(c.kind==='ordinary-normal'&&c.issue===null&&c.mode===null)return ['recovery','desec'];if(c.kind==='switch'&&['4','25','32'].includes(c.issue)&&['START','STOP'].includes(c.mode))return c.issue==='32'?['recovery','cloudflare','desec']:['cloudflare','desec'];return null;}
function synth(c){
  if(c.op==='status')return true;
  if(c.op==='observe')return vector(c.control);
  if(!Number.isSafeInteger(c.epoch)||c.epoch<0)return false;
  if(c.op==='reserve'){
    const stages=commandStages(c);if(!stages||!vector(c.control)||![CP.digest,NEXT.digest].includes(c.previousOrdinaryCheckpoint))return false;
    const ordinary=c.kind==='ordinary-normal'||c.issue==='32';
    const expected={source:H('b'),targets:Object.fromEntries(stages.map(s=>[s,HASH[s]])),ordinaryCheckpoint:ordinary?NEXT:null,
      journal:{before:{'192.0.2.10':['fixture-id',{content:'192.0.2.10'}]},initial:{A:{records:['192.0.2.10'],ttl:900},AAAA:null},targets:Object.fromEntries(stages.map(s=>[s,{fixture:s}])),detail:{test:'signed-admission'}}};
    return equal(c.plan,expected);
  }
  if(['begin-stage','guard'].includes(c.op))return STAGES.includes(c.stage)&&c.source===H('b');
  if(c.op==='receipt')return STAGES.includes(c.stage)&&(c.readback===null||c.readback===HASH[c.stage]);
  if(c.op==='complete')return c.source===H('b');
  return c.op==='cancel-unstarted';
}
export {synth,testWindow};
export class ApexCoordinator extends ApexWriterCoordinator {
  #instance=crypto.randomUUID();
  async writerRequest(envelope){
    if(!testWindow(this.env))return {accepted:false};
    const admitted=await verify(envelope,this.env);
    if(!admitted||!synth(admitted.command))return {accepted:false};
    // Legacy synthetic protocol tests only. No production grants or routes.
    return commitWriterRequest(this.ctx.storage,admitted,Date.now());
  }
  fixtureAdmin(token,op){
    if(!testWindow(this.env)||!adminAuth(token,this.env)||!OPS.includes(op))throw new Error('fixture denied');
    if(op==='restart'){this.ctx.abort('signed synthetic fixture restart');throw new Error('restart requested');}
    const storage=this.ctx.storage;
    return storage.transactionSync(()=>{
      const current=storage.kv.get('apex-v1')??initialState();
      if(op==='status')return {instance:this.#instance,state:current};
      let cmd;
      if(op==='activate-actions'||op==='activate-northflank'){
        const control=current.observed??BASE;
        if(!vector(control))throw new Error('not fixture');
        cmd={op:'activate',owner:op==='activate-actions'?'actions':'northflank',epoch:current.epoch,control,ordinaryCheckpoint:current.ordinaryCheckpoint??CP,evidence:H('e')};
      } else if(op==='freeze')cmd={op:'freeze',epoch:current.epoch,evidence:H('e')};
      else cmd={op:'recover-to-frozen',epoch:current.active?.epoch,evidence:H('e')};
      const {state,result}=transition(current,'operator',cmd);
      storage.kv.put('apex-v1',state);return {instance:this.#instance,state,result};
    });
  }
}
const response=(status,body)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
export default {async fetch(request,env){
  if(!testWindow(env))return response(404,{error:'qualification_closed'});
  const url=new URL(request.url);
  if(url.pathname===PATH){
    // Fixed separate synthetic object; no client-selectable object names.
    const narrowed={APEX_ADMISSION_ACTIONS_KEY:env.APEX_ADMISSION_ACTIONS_KEY,APEX_ADMISSION_NORTHFLANK_KEY:env.APEX_ADMISSION_NORTHFLANK_KEY,APEX_WRITER_LOCK:{getByName(name){if(name!=='sam-apex-exclusive-writer-v1')throw new Error('not fixture');return env.SHADOW_LOCK.getByName(OBJECT);}}};
    return writerGateway(request,narrowed);
  }
  if(url.pathname!==ADMIN||url.search||request.method!=='POST')return response(404,{error:'not_found'});
  const auth=request.headers.get('Authorization')??'';
  const token=auth.startsWith('Bearer ')?auth.slice(7):'';
  if(!adminAuth(token,env))return response(401,{error:'unauthorized'});
  // Admin operation comes from a tiny fixed header, not a client JSON command.
  const op=request.headers.get('X-SAM-Fixture-Op');if(!OPS.includes(op)||!['0',null].includes(request.headers.get('content-length'))||request.headers.get('transfer-encoding'))return response(400,{error:'invalid_fixture_op'});
  if(request.body)await request.body.cancel();
  try{return response(200,{fixture:true,...await env.SHADOW_LOCK.getByName(OBJECT).fixtureAdmin(token,op)});}catch{return response(op==='restart'?503:409,{error:'fixture_rejected'});}
}};
