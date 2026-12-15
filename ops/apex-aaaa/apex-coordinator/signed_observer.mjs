// Private adapter only. No public fetch or transport chosen by a controller.
import {check,digest,exact,same} from './native_inventory.mjs';
import {recordObservation,localEvidence} from './native_policy.mjs';
const bytes=s=>new TextEncoder().encode(s);
const hex=a=>Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');
function binary(value,length){
  check(typeof value==='string'&&value.length===length*2&&/^[0-9a-f]+$/.test(value));
  return Uint8Array.from(value.match(/../g),x=>parseInt(x,16));
}
export async function verifyObservation(pin,challenge,response,now){
  check(exact(response,['body','signature'])&&typeof response.body==='string'&&
    bytes(response.body).length<=65536&&Number.isSafeInteger(challenge.at)&&
    now>=challenge.at&&now-challenge.at<=30000);
  const key=await crypto.subtle.importKey('raw',binary(pin,32),'Ed25519',false,['verify']);
  check(await crypto.subtle.verify('Ed25519',key,binary(response.signature,64),
    bytes('sam-apex-observation-v1\n'+response.body)));
  const decoded=JSON.parse(response.body);
  check(exact(decoded,['challenge','result'])&&same(decoded.challenge,challenge));
  return decoded.result;
}
export async function refresh(storage,input,{pin,exchange},clock=Date.now){
  check(input.kind==='routine'||input.kind==='switch'&&input.mode==='START'&&['4','25'].includes(input.issue));
  const at=clock(),owner=storage.kv.get('apex-v1').owner;
  await recordObservation(storage,input,async(i,cp,reserve)=>{
    const q={nonce:hex(crypto.getRandomValues(new Uint8Array(32))),at,owner,
      epoch:i.epoch,generation:cp.generation,checkpoint:await digest(cp.payload),
      control:await digest(['4','25','32'].map(k=>[k,i.control[k]])),source:await digest(i.before),initial:await digest(i.initial),
      scope:i.kind==='routine'?i.scope:i.issue};
    let open=true;
    try{
      const response=await exchange(structuredClone(q),count=>{
        const t=clock();
        check(open&&t>=at&&t-at<=30000&&(q.scope==='25'||i.kind==='routine'));
        return reserve(count);
      },i.kind==='routine'?structuredClone(i.initial):undefined,
        i.kind==='routine'?structuredClone(i.before):undefined);
      return await verifyObservation(pin,q,response,clock());
    }finally{open=false;}
  },clock);
  return localEvidence(storage,input,clock());
}

// Private request framing only. The transport and broker key are injected at
// construction by the operator. Neither a URL nor a key comes from a wake.
export async function privateObserver({binding,key,pin,brokerPin,auditPin}){
  for(const p of [pin,brokerPin,auditPin])binary(p,32);
  check(new Set([pin,brokerPin,auditPin]).size===3&&key.type==='private'&&
    key.algorithm.name==='Ed25519'&&!key.extractable&&typeof binding.observe==='function');
  const verifier=await crypto.subtle.importKey('raw',binary(brokerPin,32),'Ed25519',false,['verify']);
  return {pin,async exchange(challenge,reserve,initial,sample){
    const routine=['routine','bunny'].includes(challenge.scope);
    check(routine?(!!initial&&!!sample):(initial===undefined&&sample===undefined));
    const body=JSON.stringify({challenge,initial:initial??null,sample:sample??null});
    check(bytes(body).length<=524288);
    const raw=bytes('sam-apex-observer-request-v1\n'+body);
    const sig=await crypto.subtle.sign('Ed25519',key,raw);
    check(await crypto.subtle.verify('Ed25519',verifier,sig,raw));
    // Reserve must confirm a durable debit before any paid-budget probe.
    // refresh closes the capability after this one exchange.
    return binding.observe({body,signature:hex(new Uint8Array(sig))},reserve);
  }};
}
