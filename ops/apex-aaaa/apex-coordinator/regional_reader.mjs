import {address,check,domain,family,types} from './native_inventory.mjs';
const source='sam-apex-redirect.b-cdn.net', base='https://api.globalping.io/v1/measurements';
// Kiki and Coco via the corresponding delegated CDN names.
export const bunnyAuthorities=Object.freeze(['ns3.bunnydns.com','ns2.bunnydns.com']);
export const bunnyBackup='ns1.bunnydns.com';
const servers=[...bunnyAuthorities,bunnyBackup];
const secure='https://www.'+domain+'/';
function validTLS(tls,now){
  const parse=s=>typeof s==='string'&&/(Z|[+-]\d\d:\d\d)$/.test(s)?Date.parse(s):NaN;
  const alt=tls?.subject?.alt;
  return tls?.authorized===true&&!tls.error&&['TLSv1.2','TLSv1.3'].includes(tls.protocol)&&
    typeof alt==='string'&&!/["\\\r\n]/.test(alt)&&alt.split(',').some(x=>x.trim().toLowerCase()==='dns:'+domain)&&
    parse(tls.createdAt)<=now&&now<parse(tls.expiresAt);
}
export function redirectStatus(row,ip,https,now){
  if(row?.resolvedAddress!==ip||!['finished','failed'].includes(row.status))return 'unknown';
  if(row.status==='failed')return https?'fail':'unknown';
  if(!row.headers||typeof row.headers!=='object'||Array.isArray(row.headers))return 'fail';
  const raw=Object.entries(row.headers),h=Object.fromEntries(raw.map(([k,v])=>[k.toLowerCase(),v]));
  if(raw.length!==Object.keys(h).length)return 'fail';
  if(!https)return row.statusCode===301&&h.location==='https://'+domain+'/'?'pass':'fail';
  const sts=h['strict-transport-security'];
  if(row.statusCode!==301||h.location!==secure||!validTLS(row.tls,now)||typeof sts!=='string')return 'fail';
  const parts=sts.toLowerCase().split(';').map(s=>s.trim()),age=parts.filter(x=>x.startsWith('max-age'));
  return age.length===1&&/^max-age\s*=\s*\d{1,12}$/.test(age[0])&&Number(age[0].split('=')[1])>=31536000&&
    ['includesubdomains','preload'].every(k=>parts.filter(x=>x===k).length===1)?'pass':'fail';
}
function dnsAnswer(row,k){
  const flags=/^;; flags: ([^;\r\n]+);/m.exec(row.rawOutput)?.[1]?.split(/\s+/);
  if(row.status==='finished'&&row.statusCode===3&&flags?.includes('aa')&&!flags.includes('tc'))return [];
  check(row.status==='finished'&&row.statusCode===0&&flags?.includes('aa')&&!flags.includes('tc')&&
    Array.isArray(row.answers)&&row.answers.length<=16);
  // A complete empty answer vetoes a START even when two other servers agree.
  if(!row.answers.length)return [];
  const ips=row.answers.map(a=>{
    check(a.type===k&&a.name===source+'.');
    return address(a.value,k);
  });
  check(new Set(ips).size===ips.length);
  return ips.sort();
}
// Only invoked after a signed pre-spend acknowledgement. A poll cannot
// create another measurement. A failed POST is never retried.
export function regionalReader({send=fetch,clock=Date.now,delay=ms=>new Promise(r=>setTimeout(r,ms))}={}){
  async function json(url,signal,body){
    check(!signal.aborted);
    const r=await send(url,{method:body?'POST':'GET',signal,redirect:'manual',
      headers:body?{'content-type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
    check(!r.redirected&&[200,202].includes(r.status));
    const raw=await r.text();check(raw.length<=262144);
    return JSON.parse(raw);
  }
  async function measure(type,target,measurementOptions,regions,signal){
    const request={type,target,limit:regions.length,locations:regions.map(magic=>({magic})),measurementOptions};
    const {id}=await json(base,signal,request);
    check(typeof id==='string'&&/^[A-Za-z0-9]{1,64}$/.test(id));
    for(const gap of [750,1250,2200,3500]){
      await delay(gap);
      const reply=await json(base+'/'+id,signal);
      check(reply.id===id&&reply.type===type&&reply.target===target);
      if(reply.status==='in-progress')continue;
      check(reply.status==='finished'&&reply.results?.length===regions.length);
      const remaining=new Set(regions);
      return reply.results.map(({probe,result})=>{
        const place=({AS:'Asia',EU:'Europe',NA:'North America'})[probe.continent];
        const region=remaining.has(probe.city)?probe.city:place;
        check(remaining.delete(region)&&result&&
          (region!=='Manila'||probe.country==='PH')&&(region!=='Singapore'||probe.country==='SG'));
        return result;
      });
    }
    throw Error('regional evidence expired');
  }
  const dns=async(k,ns,locations,signal)=>{
    check(types.includes(k)&&servers.includes(ns));
    const rows=await measure('dns',source,{query:{type:k},resolver:ns},locations,signal);
    return rows.map(r=>dnsAnswer(r,k));
  };
  return {
    async edges(k,signal){
      check(types.includes(k)&&!signal.aborted);
      const url='https://api.bunny.net/system/edgeserverlist'+(k==='AAAA'?'/ipv6':'');
      const r=await send(url,{method:'GET',redirect:'manual',signal,headers:{accept:'application/json'}});
      check(r.status===200&&!r.redirected);
      const raw=await r.text();
      check(raw.length<=1048576);
      const rows=JSON.parse(raw);
      check(Array.isArray(rows)&&rows.length>0&&rows.length<=20000);
      return new Set(rows.map(ip=>{
        if(k==='AAAA'){
          check(typeof ip==='string'&&/^[0-9a-fA-F:]{2,39}$/.test(ip));
          ip=new URL('https://['+ip+']/').hostname.slice(1,-1);
        }
        return address(ip,k);
      }));
    },
    async manila(k,ns,signal){
      try{return (await dns(k,ns,['Manila'],signal))[0];}
      catch{check(!signal.aborted);return null;}
    },
    async survey(k,signal){
      // Manila was just observed by the mandatory per-family check.
      const sets=await dns(k,servers[0],['Singapore','Europe','North America'],signal);
      return [...new Set(sets.flat())].sort();
    },
    async health(ip,signal){
      address(ip,family(ip));
      const checks=await Promise.all(['HTTPS','HTTP'].map(async protocol=>{
        const rows=await measure('http',ip,{protocol,request:{host:domain,method:'HEAD',path:'/'}},['Asia','Europe'],signal);
        return rows.map(r=>redirectStatus(r,ip,protocol==='HTTPS',clock()));
      }));
      const results=checks.flat();
      if(results.includes('unknown'))return 'unknown';
      return results.every(x=>x==='pass')?'pass':'fail';
    },
    async bunnyRedirect(ip,signal){return await this.health(ip,signal)==='pass';}
  };
}
