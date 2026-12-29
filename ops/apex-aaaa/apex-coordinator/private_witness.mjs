// Draft only. Closed service address, separate observer-side identity.
// No downloaded Google service account key, DNS writer or generic proxy.
// These proposed pool/provider and principal names are NOT provisioned by code.
import {validateDeployment} from './regional_observer.mjs';
import {check,exact,digest,types,domain,address,family,same,managedSource} from './native_inventory.mjs';

const service='https://sam-apex-ipv6-witness-796339105798.us-central1.run.app';
const provider='//iam.googleapis.com/projects/796339105798/locations/global/workloadIdentityPools/sam-apex-observer/providers/sam-private-observer';
const invoker='sam-apex-observer-invoker@backup-proxy-483015.iam.gserviceaccount.com';
const issuer='https://sevenangelsmassage.com/apex-private-observer';
const subject='sam-apex-private-observer-v1';
const sts='https://sts.googleapis.com/v1/token';
const identity='https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/'+invoker+':generateIdToken';
const audience='https:'+provider;
// Pin the production tag separately from the Google ID-token audience.
// Unknown production releases must never fall through to the default route.
function endpointFor(deployment){
  if(!deployment?.release?.startsWith('sam-apex-ipv6-witness-prod-'))return service+'/v1/cloudflare';
  check(deployment.version===1);
  if(deployment.release==='sam-apex-ipv6-witness-prod-04')
    return 'https://prod04---sam-apex-ipv6-witness-796339105798.us-central1.run.app/v1/cloudflare';
  if(deployment.release==='sam-apex-ipv6-witness-prod-03')
    return 'https://prod03---sam-apex-ipv6-witness-796339105798.us-central1.run.app/v1/cloudflare';
  check(deployment.release==='sam-apex-ipv6-witness-prod-02');
  return 'https://prod---sam-apex-ipv6-witness-796339105798.us-central1.run.app/v1/cloudflare';
}
const bytes=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
function binary(value,n){
  check(typeof value==='string'&&value.length===n*2&&/^[a-f0-9]+$/.test(value)&&!/^0+$/.test(value));
  return Uint8Array.from(value.match(/../g),v=>parseInt(v,16));
}
const jwtPart=o=>b64(bytes(JSON.stringify(o)));
const algorithm={name:'ECDSA',hash:'SHA-256'};

export async function witnessProfile(config){
  const direct=config.authority===2;
  const d=config.deployment;
  if(d){check(direct);validateDeployment(d);}
  check(exact(config,['observer','witness','jwk',...(direct?['authority']:[]),...(d?['deployment']:[])]));
  const {observer,witness,jwk}=config;
  binary(observer,32);binary(witness,32);
  check(observer!==witness&&exact(jwk,['kty','crv','x','y','kid','alg','use'])&&
    jwk.kty==='EC'&&jwk.crv==='P-256'&&jwk.alg==='ES256'&&jwk.use==='sig'&&
    [jwk.x,jwk.y].every(v=>typeof v==='string'&&/^[\w-]{43}$/.test(v))&&
    typeof jwk.kid==='string'&&/^[\w-]{1,64}$/.test(jwk.kid));
  await crypto.subtle.importKey('jwk',jwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const endpoint=endpointFor(d);
  return digest({version:d?3:direct?2:1,...(d?{deployment:d}:{}),endpoint,provider,issuer,subject,invoker,audience,observer,witness,jwk});
}

async function post(send,url,body,signal,token){
  check(!signal.aborted);
  const headers={'content-type':'application/json'};
  if(token!==undefined){
    check(typeof token==='string'&&token.length>=16&&token.length<=16384&&/^[A-Za-z0-9._~+/-]+=*$/.test(token));
    headers.authorization='Bearer '+token;
  }
  // Never follow a redirect with credentials. Only an unredirected 200 is valid.
  const res=await send(url,{method:'POST',headers,body:JSON.stringify(body),signal,redirect:'manual'});
  check(res.status===200&&!res.redirected&&/^application\/json(?:;|$)/i.test(res.headers.get('content-type')??''));
  const reader=res.body.getReader(), decoder=new TextDecoder('utf-8',{fatal:true});
  let total=0,text='';
  try{
    while(true){
      const {value,done}=await reader.read();
      if(done)break;
      total+=value.byteLength;
      check(!signal.aborted&&total<=65536);
      text+=decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  }finally{await reader.cancel();}
}

function hsts(raw){
  check(typeof raw==='string');
  const parts=raw.toLowerCase().split(';').map(v=>v.trim());
  const age=parts.filter(v=>v.startsWith('max-age'));
  check(age.length===1&&/^max-age\s*=\s*\d{1,12}$/.test(age[0])&&Number(age[0].split('=')[1])>=31536000&&
    ['includesubdomains','preload'].every(k=>parts.filter(v=>v===k).length===1));
}
function validate(result,request,at,now,mode){
  if(mode){
    const pub=mode==='publication';
    const names=['hazel.ns.cloudflare.com','nick.ns.cloudflare.com'];
    if(pub)names.push('ns1.desec.io','ns2.desec.org');
    check(same(result.authority,{mode,...(pub?{}:{host:managedSource}),rounds:mode==='start'?4:1,names}));
    delete result.authority;
  }
  check(exact(result,['request','at','started','finished','A','AAAA','results'])&&
    result.request===request&&result.at===at&&[result.started,result.finished].every(Number.isSafeInteger)&&
    at<=result.started&&result.started<=result.finished&&result.finished<=now&&
    result.finished-result.started<12000&&now-result.finished<5000&&now-at<30000);
  const sets={};
  for(const k of types){
    const ips=result[k];
    check(Array.isArray(ips)&&ips.length>0&&ips.length<=(mode==='publication'?64:8)&&new Set(ips).size===ips.length);
    sets[k]=ips.map(ip=>address(ip,k)).sort();
  }
  if(mode==='publication'||mode==='source'){check(same(result.results,[]));return sets;}
  const pending=new Set([...sets.A,...sets.AAAA]);
  check(Array.isArray(result.results)&&result.results.length===pending.size);
  for(const row of result.results){
    const {ip,forced_http:clear}=row;
    check(pending.delete(ip));
    for(const r of [row,clear]){
      check(r.label==='cloudflare'&&r.ip===ip&&r.passed===true&&r.peer===true&&r.curl_exit===0&&
        Number.isFinite(r.curl_ms)&&r.curl_ms>=0&&r.curl_ms<=6000&&typeof r.remote==='string');
      check(/^[0-9a-fA-F:.]{1,45}$/.test(r.remote));
      const peer=family(ip)==='A'?r.remote:new URL('https://['+r.remote+']/').hostname.slice(1,-1);
      check(peer===ip);
    }
    check(row.tls===true&&row.http===301&&row.location==='https://www.'+domain+'/'&&
      clear.tls===null&&clear.http===301&&clear.location==='https://'+domain+'/');
    hsts(row.hsts);
  }
  check(!pending.size);
  return sets;
}

// No key is exported and no caller can select a service, scope or candidate.
// A Google identity and the signed receipt have separate trust roots.
export async function privateWitness({config,identityKey,key,clock=Date.now,send=fetch,diagnostics}){
  const pins=structuredClone(config);
  const profile=await witnessProfile(pins);
  const endpoint=endpointFor(pins.deployment);
  const verify=await crypto.subtle.importKey('jwk',pins.jwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const ed=v=>crypto.subtle.importKey('raw',binary(v,32),'Ed25519',false,['verify']);
  const observer=await ed(pins.observer),witness=await ed(pins.witness);
  check([key,identityKey].every(k=>k.type==='private'&&!k.extractable)&&key.algorithm.name==='Ed25519'&&
    identityKey.algorithm.name==='ECDSA'&&identityKey.algorithm.namedCurve==='P-256');
  const nonce=crypto.getRandomValues(new Uint8Array(32));
  for(const [alg,privateKey,publicKey] of [[algorithm,identityKey,verify],['Ed25519',key,observer]]){
    const signature=await crypto.subtle.sign(alg,privateKey,nonce);
    check(await crypto.subtle.verify(alg,publicKey,signature,nonce));
  }
  return Object.freeze({profile,direct:pins.authority===2,
    async confirm({request,at,signal,publication=false,source=false},discover,recordReplica){
    check(!(publication&&source));
    const mode=pins.authority===2?(publication?'publication':source?'source':'start'):undefined;
    // Only the signed, direct Hazel/Nick witness may supply its own set.
    // Publication always needs an independently supplied inventory.
    const directOnly=discover===undefined;
    check(!directOnly||mode==='start'||mode==='source');
    check(!publication||mode==='publication');
    check(!source||mode==='source');
    binary(request,32);
    const start=clock();
    check(Number.isSafeInteger(at)&&start>=at&&start-at<30000);
    check(!signal.aborted);
    const controller=new AbortController(),stop=()=>controller.abort();
    const cancel=new Promise((_,reject)=>controller.signal.addEventListener('abort',()=>reject(Error('held')),{once:true}));
    signal.addEventListener('abort',stop,{once:true});
    const timer=setTimeout(stop,Math.min(14000,at+30000-start));
    const call=(url,data,token)=>post(send,url,data,controller.signal,token);
    async function collect(){
      const iat=Math.floor(start/1000);
      const unsigned=jwtPart({alg:'ES256',typ:'JWT',kid:pins.jwk.kid})+'.'+jwtPart({
        iss:issuer,sub:subject,aud:audience,iat,exp:iat+60,jti:crypto.randomUUID()});
      const sig=await crypto.subtle.sign(algorithm,identityKey,bytes(unsigned));
      const token=await call(sts,{audience:provider,grantType:'urn:ietf:params:oauth:grant-type:token-exchange',
        requestedTokenType:'urn:ietf:params:oauth:token-type:access_token',
        subjectTokenType:'urn:ietf:params:oauth:token-type:jwt',subjectToken:unsigned+'.'+b64(sig),
        scope:'https://www.googleapis.com/auth/cloud-platform'});
      check(typeof token.access_token==='string'&&token.token_type==='Bearer');
      const identityResult=await call(identity,{audience:service,includeEmail:true},token.access_token);
      check(typeof identityResult.token==='string');
      const body=JSON.stringify({request,at,mode});
      const signature=hex(await crypto.subtle.sign('Ed25519',key,bytes('sam-apex-witness-request-v1\n'+body)));
      const proof=await call(endpoint,{body,signature},identityResult.token);
      check(exact(proof,['body','signature'])&&typeof proof.body==='string'&&bytes(proof.body).length<=32768);
      check(await crypto.subtle.verify('Ed25519',witness,binary(proof.signature,64),
        bytes('sam-apex-witness-result-v1\n'+proof.body)));
      const result=JSON.parse(proof.body);
      check(JSON.stringify(result)===proof.body);
      return result;
    }
    try{
      const [result,expected]=await Promise.race([cancel,Promise.all([collect(),directOnly?undefined:discover(controller.signal)])]);
      check(!controller.signal.aborted&&clock()>=start);
      let instance;
      if(pins.deployment){
        const {release,version}=pins.deployment;
        const receipt=result.replica;
        check(exact(receipt,['release','version','instance'])&&receipt.release===release&&receipt.version===version&&
          typeof receipt.instance==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(receipt.instance));
        instance=receipt.instance;
        delete result.replica;
      }
      if(Object.hasOwn(result,'failures')){
        const {started,finished,failures}=result,now=clock();
        const valid=/^(A|AAAA)_(HTTP_TRANSPORT|HTTP_PEER|HTTP_UPGRADE|HTTPS_TRANSPORT|HTTPS_PEER|TLS|HTTPS_301|HTTPS_METRICS|HSTS)$/;
        check(!source&&!publication&&exact(result,['request','at','started','finished','failures'])&&
          result.request===request&&result.at===at&&[started,finished].every(Number.isSafeInteger)&&
          at<=started&&started<=finished&&finished<=now&&finished-started<12000&&now-finished<5000&&now-at<30000&&
          Array.isArray(failures)&&failures.length>0&&failures.length<=16&&
          failures.every(x=>typeof x==='string'&&valid.test(x))&&same(failures,[...new Set(failures)].sort()));
        const k='last-signed-endpoint-hold-v1';
        if(diagnostics&&!(diagnostics.get(k)?.finished>finished))diagnostics.put(k,{finished,failures});
        throw Error('endpoint held');
      }
      const confirmed=validate(result,request,at,clock(),mode);
      if(!directOnly)check(same(expected,confirmed));
      if(instance&&mode==='start')recordReplica(instance);
      return confirmed;
    }catch{throw Error('independent dual-stack evidence held');}
    finally{clearTimeout(timer);signal.removeEventListener('abort',stop);stop();}
  }});
}

