// Private broker interface. A controller cannot select a store, URL or token.
// The installer pins the two credential fingerprints alongside the Vault.
import {check,domain,exact,same,inventory,rrsets,managedSource,managedTarget} from './native_inventory.mjs';
import {reviewedRecoveryGrant} from './recovery_binding.mjs';

const pin=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)&&!/^0+$/.test(v);
export async function identifyStore(env,clock=Date.now){
  const role=env.APEX_RECOVERY_ROLE,service=env.APEX_PROVIDER_SERVICE;
  check(!Object.hasOwn(env,'APEX_PRIVATE_CLOUDFLARE')&&!Object.hasOwn(env,'APEX_PRIVATE_DESEC')&&
    (env.APEX_PRIVATE_ADMISSION==='disabled'||env.APEX_PRIVATE_ADMISSION==='enabled'&&
      typeof service?.dispatch==='function')&&typeof service?.identify==='function'&&
    typeof service?.read==='function');
  const recovery=await reviewedRecoveryGrant(role,env.APEX_RECOVERY_KEY_PIN);
  const proof=structuredClone(await service.identify());
  const full=env.APEX_ORDINARY_ADMISSION==='enabled';
  check(exact(proof,['role','domain','expires','cloudflare','desec',...(full?['ordinary']:[])])&&
    (!full||proof.ordinary===true)&&proof.role===role&&proof.domain===domain&&
    Number.isSafeInteger(proof.expires)&&proof.expires>clock()&&
    [proof.cloudflare,proof.desec].every(pin)&&new Set([proof.cloudflare,proof.desec,recovery]).size===3);
  return Object.freeze({cloudflare:proof.cloudflare,desec:proof.desec,recovery});
}

// These are the complete read operations. New destinations require code review.
export const cf='https://api.cloudflare.com/client/v4/zones/71c82fe983658e4aea213fc38acfe425/dns_records';
export const ds='https://desec.io/api/v1/domains/'+domain+'/rrsets/';
const paths=Object.freeze({
  apex:cf+'?name='+domain+'&per_page=500&page=1',
  source:cf+'?name='+managedSource+'&per_page=500&page=1',
  mirror:ds+'?subname='
});
export async function storeReader(env,pins,clock=Date.now){
  const ids=await identifyStore(env,clock);
  check(Object.keys(ids).every(k=>ids[k]===pins[k]));
  const service=env.APEX_PROVIDER_SERVICE,role=env.APEX_RECOVERY_ROLE;
  return async(stage,url,method,body)=>{
    const op=Object.keys(paths).find(k=>paths[k]===url);
    check(op&&method==='GET'&&body===undefined&&stage===(op==='mirror'?'desec':'cloudflare'));
    const response=await service.read({op,role,grant:ids[stage]});
    check(response instanceof Response&&!response.redirected);
    return response;
  };
}
export function storePath(op){
  check(typeof op==='string'&&Object.hasOwn(paths,op));
  return paths[op];
}

// A read-only provider capability. The same signed input is independently
// checked before and after the private baseline without granting a writer.
export async function reviewStore(env,input,clock=Date.now){
  if(!Object.hasOwn(env,'APEX_PROVIDER_SERVICE'))return;
  check(env.APEX_PRIVATE_ADMISSION==='disabled');
  const pins=await identifyStore(env,clock);
  const read=await storeReader(env,pins,clock);
  const [cfRows,source,dsRows]=await Promise.all(['apex','source','mirror'].map(async op=>{
    const res=await read(op==='mirror'?'desec':'cloudflare',paths[op],'GET');
    check(res.status===200&&!res.headers.has('link'));
    const data=await res.json();
    if(op==='mirror')return rrsets(data);
    const {result,result_info:info}=data;
    check(data.success===true&&Array.isArray(result)&&result.length<=500&&
      info.page===1&&info.total_pages===1&&info.total_count===result.length&&info.count===result.length);
    return result;
  }));
  check(same(inventory(cfRows),inventory(input.cloudflare))&&!cfRows.some(x=>x.type==='CNAME')&&
    same(dsRows,rrsets(input.desec)));
  const rows=source.filter(x=>['CNAME','A','AAAA'].includes(x.type));
  check(rows.length===1&&rows[0].name===managedSource&&rows[0].type==='CNAME'&&
    rows[0].content===managedTarget&&rows[0].proxied===true);
  check(same(await identifyStore(env,clock),pins));
}
