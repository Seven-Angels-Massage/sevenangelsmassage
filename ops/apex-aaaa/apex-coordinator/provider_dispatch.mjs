// Private adapter for an already-claimed operation. The store reconstructs
// the request and checks an independent permit. No HTTP or timer entry.
import {DNS_TTL,check,digest,domain,exact,inventory,pair,protectedAddresses,rrsets,same,types,view} from './native_inventory.mjs';
import {batch} from './native_plan.mjs';
import {cf,ds} from './provider_binding.mjs';

function validatedRows(rows){
  const records=Object.entries(rows).map(([ip,[id,r]])=>{
    check(ip===r.content&&types.includes(r.type));
    return {...r,id};
  });
  check(records.length<=500&&same(inventory(records),rows));
}
export async function providerOperation(input){
  check(exact(input,['claim','before','initial','target','role','grant']));
  const {claim,before,initial,target,role,grant}=input;
  check(exact(claim,['epoch','actor','source','target','stage'])&&
    ['enrollment','rollback'].includes(role)&&['cloudflare','desec'].includes(claim.stage)&&
    ['actions','northflank'].includes(claim.actor)&&Number.isSafeInteger(claim.epoch)&&claim.epoch>0&&
    typeof grant==='string'&&/^[a-f0-9]{64}$/.test(grant)&&!/^0+$/.test(grant));
  validatedRows(before);
  check(await digest(before)===claim.source&&await digest(target)===claim.target);
  if(claim.stage==='cloudflare'){
    check(initial===null);
    const next=inventory(Object.values(target).map((r,i)=>({...r,id:i.toString(16).padStart(32,'0')})));
    check(same(view(next),target)&&Object.keys(next).length<=500);
    for(const [ip,[,r]] of Object.entries(before))if(target[ip])check(same(r,target[ip]));
    const body=batch(before,target);
    check(Object.keys(body).length>0);
    return {url:cf+'/batch',method:'POST',body};
  }
  function validate(sets){
    check(exact(sets,types)&&protectedAddresses.every(ip=>sets.A?.records.includes(ip)));
    const rows=types.filter(k=>sets[k]!==null).map(type=>{
      const set=sets[type];
      check(exact(set,['ttl','records'])&&set.ttl===DNS_TTL&&set.records.length<=500);
      return {domain,subname:'',type,...set,touched:'validated'};
    });
    check(same(pair(rrsets(rows)),sets));
  }
  validate(initial);validate(target);
  const body=types.filter(k=>!same(initial[k],target[k])).map(type=>({subname:'',type,...(target[type]??{records:[]})}));
  check(body.length>0);
  return {url:ds,method:'PATCH',body};
}

// The installer supplies the trusted claim ledger and transport, never
// the controller. A missing permit, partial response or timeout is terminal.
export function privateDispatch({role,identify,consume,submit,allowOrdinary=false}){
  check(['enrollment','rollback'].includes(role)&&[identify,consume,submit].every(x=>typeof x==='function'));
  return async input=>{
    const request=structuredClone(input);
    const {scope,...operation}=request;
    if(Object.hasOwn(request,'scope'))check(allowOrdinary===true&&scope==='ordinary');
    const op=await providerOperation(operation),{claim,grant}=request;
    const identity=await identify();
    check(role===request.role&&identity.role===role&&identity[claim.stage]===grant);
    const seal=await digest(request);
    check(await consume(seal,structuredClone(claim))===true);
    const res=await submit(claim.stage,grant,op);
    check(res instanceof Response&&!res.redirected&&!res.headers.has('link'));
    if(res.status===429)return new Response(null,{status:429,headers:{'retry-after':res.headers.get('retry-after')??''}});
    check(claim.stage==='cloudflare'?res.status===200:[200,201,204].includes(res.status));
    const data=res.status===204?null:await res.json();
    if(claim.stage==='cloudflare')check(data?.success===true);
    return Response.json({seal,receipt:await digest({seal,status:res.status,data})});
  };
}

export async function submitClaim(service,role,grant,claim,before,initial,target,permits,ordinary=false){
  const message=structuredClone({...(ordinary?{scope:'ordinary'}:{}),role,grant,claim,before,initial:claim.stage==='desec'?pair(initial):null,target});
  const seal=permits?await permits.arm(message):await digest(message);
  const response=await service.dispatch(message);
  check(response instanceof Response&&!response.redirected);
  if(permits)check(permits.spent(seal,message.claim));
  if(response.status===429)return response;
  check(response.status===200);
  const proof=await response.json();
  check(exact(proof,['seal','receipt'])&&proof.seal===seal&&typeof proof.receipt==='string'&&/^[a-f0-9]{64}$/.test(proof.receipt));
  return Response.json(proof);
}
