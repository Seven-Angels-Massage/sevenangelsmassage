// Offline cross-process test only. The two private signing keys never cross stdin/stdout.
import {createInterface} from 'node:readline';
import {observerChannel} from './observer_channel.mjs';
import {refresh} from './signed_observer.mjs';
import assert from 'node:assert/strict';

const io=createInterface({input:process.stdin});
const lines=io[Symbol.asyncIterator]();
const receive=async()=>JSON.parse((await lines.next()).value);
const send=data=>console.log(JSON.stringify(data));
const {pin,auditPin,control,cp,initial,before,fault}=await receive();
const broker=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
const brokerPin=Buffer.from(await crypto.subtle.exportKey('raw',broker.publicKey)).toString('hex');
const applied=structuredClone(control);
applied['25'].mode='STOP';
const rows=new Map([['routine-checkpoint-v1',cp],['apex-v1',{observed:control,applied,epoch:1,owner:'actions',active:null}],
  ['globalping-budget-v1',{lastNow:1,minutes:{0:220}}]]);
const store={kv:{get:k=>rows.get(k),put:(k,v)=>rows.set(k,v)},transactionSync:fn=>fn()};
let late,now=100;
const binding={async observe(message,charge){
  send({brokerPin,message});
  for(;;){
    const m=await receive();
    if(m.done)return m.response;
    late=()=>charge(m);
    if(fault==='expired')now+=30001;
    try{
      const ack=await charge(m);
      send({ack});
    }catch{send({held:true});}
  }
}};
const channel=await observerChannel({binding,key:broker.privateKey,pin,auditPin,brokerPin,clock:()=>now});
const pending=refresh(store,{kind:'switch',issue:'25',mode:'START',epoch:1,control,initial,before},channel,()=>now);
let desired=null;
try{desired=(await pending).desired;}catch{ /* expected only for injected failures */ }
await assert.rejects(late());
send({desired,used:rows.get('globalping-budget-v1').minutes[0]});
io.close();
