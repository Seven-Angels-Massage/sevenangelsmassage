// Restricted to one push of the private-link workflow. No controller wake path.
const issuer='https://token.actions.githubusercontent.com';
const repo='Seven-Angels-Massage/sevenangelsmassage', ref='refs/heads/dns/northflank-warm-preflight';
const endpoint='https://sam-apex-actions-gateway.sevenangelsmassage.workers.dev/v1/private-readiness';
const buf=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const binary=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),v=>v.charCodeAt(0));
const json=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(binary(s)));
function check(ok){if(!ok) throw Error('denied');}
const open=e=>e.APEX_PRIVATE_ADMISSION==='disabled'&&/^[a-f0-9]{40}$/.test(e.REVIEWED_HEAD)&&Date.now()<Number(e.CHECK_END);
export async function authenticate(body,token,e,mark=()=>{}){
  mark("format");
  check(open(e)&&typeof body==='string'&&body.length<320&&typeof token==='string'&&token.length<8192&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token));
  const {op,sha,run,nonce}=JSON.parse(body);
  check(op==='check-disabled'&&sha===e.REVIEWED_HEAD&&typeof run==='string'&&/^\d{6,16}$/.test(run)&&
    typeof nonce==='string'&&/^[a-f0-9]{48}$/.test(nonce)&&body===JSON.stringify({op,sha,run,nonce}));
  mark('digest');
  const digest=hex(await crypto.subtle.digest('SHA-256',buf(body)));
  const [a,b,c]=token.split('.'), header=json(a), claims=json(b);
  check(header.alg==='RS256'&&typeof header.kid==='string'&&header.kid.length<=128&&!header.crit);
  mark('claims');
  const required={iss:issuer,aud:endpoint+'/'+digest,repository:repo,repository_id:'1123555108',
    repository_owner_id:'235253333',ref,event_name:'push',sha,workflow_sha:sha,
    workflow_ref:repo+'/.github/workflows/sam-private-link.yml@'+ref,
    run_attempt:'1',run_id:run,runner_environment:'github-hosted'};
  check(Object.entries(required).every(([k,v])=>claims[k]===v));
  mark('clock');
  const {exp,nbf,iat}=claims, now=Math.floor(Date.now()/1000);
  check([exp,nbf,iat].every(Number.isSafeInteger)&&iat<=now+5&&now-iat<=100&&exp>now&&nbf<=now+5);
  mark('issuer-request');
  // This Workers compatibility date supports manual redirects. Never follow them.
  const cancel=new AbortController(),timer=setTimeout(()=>cancel.abort(),6000);
  let jwks;
  try{
    jwks=await fetch(issuer+'/.well-known/jwks',{redirect:'manual',signal:cancel.signal});
  }finally{clearTimeout(timer);}
  mark('issuer-status');
  check(jwks.status===200&&!jwks.redirected);
  mark('issuer-key');
  const keys=(await jwks.json()).keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&k.use==='sig');
  check(keys.length===1);
  mark('public-key');
  const key=await crypto.subtle.importKey('jwk',keys[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  mark('signature');
  check(await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,binary(c),buf(a+'.'+b))&&open(e)&&exp*1000>Date.now());
  return digest;
}
export {open,hex,buf,binary,check,endpoint};
