// Broker side of one private, two-way observation. The only reverse capability
// is a signed debit for this challenge. No endpoint or secret in the message.
import {check,exact} from './native_inventory.mjs';
import {privateObserver} from './signed_observer.mjs';
import {sha256} from './operator_handoff.mjs';

const bytes=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const binary=(s,n)=>{
  check(typeof s==='string'&&s.length===n*2&&/^[a-f0-9]+$/.test(s));
  return Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
};

export async function observerChannel({binding,key,pin,brokerPin,auditPin,clock=Date.now}){
  check(typeof binding?.observe==='function');
  const verifier=await crypto.subtle.importKey('raw',binary(pin,32),'Ed25519',false,['verify']);
  const channel=await privateObserver({key,pin,brokerPin,auditPin,binding:{
    async observe(message,reserve){
      const q=JSON.parse(message.body).challenge;
      const request=await sha256(message.body);
      let open=true,sequence=0,busy=false,timer;
      function remaining(){
        const age=clock()-q.at;
        check(open&&Number.isSafeInteger(age)&&age>=0&&age<30000);
        return 30000-age;
      }
      async function charge(frame){
        remaining();
        check(!busy);
        busy=true;
        try{
          check(q.scope!=='4'&&exact(frame,['sequence','count','signature'])&&
            Number.isSafeInteger(frame.count)&&frame.count>=1&&frame.count<=4&&
            frame.sequence===sequence+1&&frame.sequence<=250);
          const {count}=frame;
          const body=[request,frame.sequence,count].join('\n');
          check(await crypto.subtle.verify('Ed25519',verifier,binary(frame.signature,64),
            bytes('sam-apex-debit-v1\n'+body)));
          remaining();
          // No await from this point until the durable transaction commits.
          check(reserve(count)===true);
          sequence++;
          const signature=hex(await crypto.subtle.sign('Ed25519',key,bytes('sam-apex-debited-v1\n'+body)));
          remaining();
          return {signature};
        }catch{
          open=false;
          throw Error('observation debit held');
        }finally{busy=false;}
      }
      try{
        const deadline=new Promise((_,reject)=>{
          timer=setTimeout(()=>reject(Error('observation expired')),remaining());
        });
        const result=await Promise.race([deadline,binding.observe(message,charge)]);
        remaining();
        check(!busy);
        return result;
      }finally{open=false;clearTimeout(timer);}
    }
  }});
  return channel;
}
