// Cloudflare Durable Object only. No Node imports or controller-selected URLs.
import {sha256,snapshot} from './operator_handoff.mjs';
export const DNS_TTL=60;
export const domain='sevenangelsmassage.com', protectedA='75.2.60.5';
export const managedSource='cloudflare.'+domain, managedTarget='public.r2.dev';
export const protectedAddresses=Object.freeze([protectedA,'99.83.231.61']);
export const types=['A','AAAA'];
export const labels={'4':{A:'SAM managed apex IPv4 backup',AAAA:'SAM managed apex IPv6 backup'},
  '25':{A:'IPv4 apex redirect via Bunny',AAAA:'IPv6 apex redirect via Bunny'}};
export const same=(a,b)=>snapshot(a)===snapshot(b);
export function check(ok){if(!ok)throw Error('private inventory or authority mismatch');}
export const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&same(Object.keys(o).sort(),k.slice().sort());
// Match Python json.dumps(sort_keys=True, separators=(',',':'), ensure_ascii=True).
export const encode=o=>snapshot(o).replace(/[\x7f-\uffff]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
export const digest=o=>sha256(encode(o));

// Only discard historical discovery samples on the private working copy.
// Published health, authority, reservation history and queued alerts are mandatory.
export function fitCandidateCache(payload,seen=[]){
  const size=v=>new TextEncoder().encode(JSON.stringify(v)).length;
  const limit=32*1024;
  let bytes=size(payload);
  if(bytes<=limit)return;
  const b=payload.bunny,cache=b.candidates;
  const keep=new Set([...seen,...Object.keys(b.published),
    ...[b.manila,b.confirmed,b.reported_publication].flatMap(g=>Object.values(g??{}).flat())]);
  const ips=Object.keys(cache);
  const optional=ips.filter(ip=>!keep.has(ip)&&cache[ip].last_seen!==b.checked_at).sort((a,b)=>
    Date.parse(cache[a].last_seen)-Date.parse(cache[b].last_seen)||(a<b?-1:a>b?1:0));
  let count=ips.length;
  for(const ip of optional){
    // JSON object member plus the separator, except for the last member.
    bytes-=size({[ip]:cache[ip]})-2+(count>1?1:0);
    delete cache[ip];
    count--;
    if(bytes<=limit)break;
  }
  check(size(payload)<=limit);
}
export const family=ip=>ip.includes(':')?'AAAA':'A';
export function address(ip,type){
  check(typeof ip==='string'&&ip.length<=39&&types.includes(type)&&family(ip)===type);
  if(type==='A'){
    const parts=ip.split('.').map(Number),[a,b,c]=parts;
    check(parts.length===4&&parts.join('.')===ip&&parts.every(x=>Number.isInteger(x)&&x>=0&&x<=255));
    check(a>0&&a<224&&a!==10&&a!==127&&!(a===100&&b>=64&&b<=127)&&!(a===169&&b===254)&&
      !(a===172&&b>=16&&b<=31)&&!(a===192&&(b===168||b===0&&[0,2].includes(c)||b===88&&c===99))&&
      !(a===198&&([18,19].includes(b)||b===51&&c===100))&&!(a===203&&b===0&&c===113));
  }else{
    check(/^[23][a-f0-9:]+$/.test(ip)&&new URL('https://['+ip+']/').hostname==='['+ip+']'&&
      !/^(2001:db8:|2002:|3fff:0{0,1}:)/.test(ip));
  }
  return ip;
}
export function ordinary(r){
  return !protectedAddresses.includes(r.content)&&!Object.values(labels).some(o=>Object.values(o).includes(r.comment));
}
function normalize(r){
  check(r.name===domain&&r.ttl===DNS_TTL&&r.proxied===false);
  const x={name:domain,type:r.type,content:address(r.content,r.type),ttl:DNS_TTL,proxied:false};
  if(r.comment!=null){check(typeof r.comment==='string');if(r.comment)x.comment=r.comment;}
  if(r.tags!==undefined){
    check(Array.isArray(r.tags)&&r.tags.every(t=>typeof t==='string'));
    if(r.tags.length)x.tags=[...r.tags].sort();
  }
  if(r.settings!==undefined){
    check(r.settings&&typeof r.settings==='object'&&!Array.isArray(r.settings)&&
      Object.entries(r.settings).every(([k,v])=>['ipv4_only','ipv6_only'].includes(k)&&typeof v==='boolean'));
    if(Object.keys(r.settings).length)x.settings=r.settings;
  }
  return x;
}
export function inventory(rows){
  const out={},ids=new Set();
  for(const r of rows){
    check(r.name===domain&&typeof r.type==='string');
    if(!types.includes(r.type))continue;
    const v=normalize(r);
    check(typeof r.id==='string'&&/^[a-f0-9]{32}$/.test(r.id)&&!ids.has(r.id)&&!out[v.content]);
    ids.add(r.id);out[v.content]=[r.id,v];
  }
  for(const ip of protectedAddresses)check(out[ip]&&!Object.values(labels).some(o=>Object.values(o).includes(out[ip][1].comment)));
  return out;
}
export const view=rows=>Object.fromEntries(Object.entries(rows).map(([ip,[,r]])=>[ip,r]));
export const pair=rows=>Object.fromEntries(types.map(k=>[k,rows[k]?{ttl:rows[k].ttl,records:rows[k].records}:null]));
export function rrsets(rows){
  check(Array.isArray(rows)&&rows.length<=500);
  const pair={A:null,AAAA:null};
  for(const r of rows){
    check(r.domain===domain&&r.subname===''&&typeof r.type==='string');
    if(!types.includes(r.type))continue;
    check(!pair[r.type]&&r.ttl===DNS_TTL&&typeof r.touched==='string'&&r.touched&&
      Array.isArray(r.records)&&r.records.length&&new Set(r.records).size===r.records.length);
    pair[r.type]={ttl:r.ttl,touched:r.touched,records:r.records.map(ip=>address(ip,r.type)).sort()};
  }
  check(protectedAddresses.every(ip=>pair.A?.records.includes(ip)));
  return pair;
}
export function recovery(v){
  check(exact(v,['version','phase','closed_at','records','retired'])&&v.version===3&&
    (v.phase==='active'?v.closed_at===null:v.phase==='paused'&&timestamp(v.closed_at)));
  const seen=new Set();
  for(const list of [v.records,v.retired]){
    check(Array.isArray(list)&&list.length<=128);
    let prev='';
    for(const r of list){
      check(same(normalize(r),r)&&ordinary(r)&&r.content>prev&&!seen.has(r.content));
      seen.add(r.content);prev=r.content;
    }
  }
  return v;
}
export const timestamp=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)&&
  new Date(s).toISOString()===s.replace('Z','.000Z');
export async function blobSha(bytes){
  const prefix=new TextEncoder().encode('blob '+bytes.length+'\0');
  const buf=new Uint8Array(prefix.length+bytes.length);
  buf.set(prefix);buf.set(bytes,prefix.length);
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-1',buf)),x=>x.toString(16).padStart(2,'0')).join('');
}
