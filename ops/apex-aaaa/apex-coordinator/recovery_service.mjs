// Private recovery service only. No HTTP listener, token-returning RPC,
// general signing method or caller-selected URLs. Never bind to a controller.
import {app as primary,installation as primaryInstallation,repository,owner,name,path,recoveryGrant,reviewedIdentity,reviewedRecoveryGrant} from './recovery_binding.mjs';
import {check,exact,same,encode,recovery,blobSha} from './native_inventory.mjs';
const bytes=new TextEncoder();
const toHex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const part=x=>b64(bytes.encode(JSON.stringify(x)));
const algorithm='RSASSA-PKCS1-v1_5';
const readScope={contents:'read',metadata:'read'};
const installed={contents:'write',metadata:'read'};
const oid=s=>typeof s==='string'&&/^[a-f0-9]{40}$/.test(s)&&!/^0+$/.test(s);
const mutation=`mutation Replace($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit { oid parents(first: 2) { totalCount nodes { oid } } }
  }
}`;
const file='/repos/'+name+'/contents/'+path;
const validRepo=r=>r?.id===repository&&r.full_name===name&&r.owner?.id===owner&&
  r.private===false&&r.archived===false&&r.disabled===false&&r.fork===false&&r.default_branch==='main';
const single=rows=>Array.isArray(rows)&&rows.length===1&&validRepo(rows[0]);
const held=()=>{throw Error('recovery service held');};

export async function recoveryService({key,publicKey,role,clock=Date.now,send=fetch,allowWrite=false,expectedHead,expectedBlob,
    settle=()=>new Promise(resolve=>setTimeout(resolve,5000))}){
  check(typeof allowWrite==='boolean'&&(!allowWrite||oid(expectedHead)&&oid(expectedBlob)));
  let attempted=false,unsettled=false;
  const permissions=allowWrite?installed:readScope;
  check(key?.type==='private'&&!key.extractable&&key.algorithm.name===algorithm&&
    key.algorithm.hash.name==='SHA-256'&&key.algorithm.modulusLength>=2048&&same(key.usages,['sign'])&&
    publicKey?.type==='public'&&publicKey.algorithm.name===algorithm);
  const pin=toHex(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',publicKey)));
  const {app,installation}=role===undefined?{app:primary,installation:primaryInstallation}:reviewedIdentity(role,pin);
  const base='/app/installations/'+installation;
  const id=role===undefined?await recoveryGrant(pin):await reviewedRecoveryGrant(role,pin);
  const challenge=bytes.encode('sam-recovery-key-check-v1\n'+crypto.randomUUID());
  check(await crypto.subtle.verify(algorithm,publicKey,await crypto.subtle.sign(algorithm,key,challenge),challenge));
  let lease,last=0,closed=false,busy=false;
  function now(){
    const n=clock();
    check(Number.isSafeInteger(n)&&n>0&&n>=last);
    return last=n;
  }
  async function request(route,auth,method='GET',data,status=200){
    const response=await send('https://api.github.com'+route,{method,redirect:'manual',cache:'no-store',
      signal:AbortSignal.timeout(8000),headers:{Authorization:'Bearer '+auth,
        Accept:'application/vnd.github+json','User-Agent':'SAM-Apex-Recovery-Writer',
        'Cache-Control':'no-store',...(data?{'Content-Type':'application/json'}:{})},
      body:data?JSON.stringify(data):undefined});
    check(!response.redirected&&response.status===status);
    if(status===204||status===401)return;
    const body=await response.json();
    // Capture a returned token for retirement even when the grant is malformed.
    if(method==='POST'&&response.headers.get('link'))return {token:body?.token};
    check(!response.headers.get('link'));
    return body;
  }
  async function retire(){
    if(!lease)return;
    const previous=lease;
    // A lost response must never trigger a second DELETE or a replacement grant.
    lease=undefined;unsettled=true;
    // On a clock error still attempt revocation, then hold the service.
    let expired=false,invalid=false;
    try{expired=now()>=previous.expires;}catch{invalid=true;}
    if(!expired)await request('/installation/token',previous.token,'DELETE',undefined,204);
    // Confirm denial on a token-only endpoint even after local expiry.
    // Keep the proof separate from the earlier scope GET. No POST/DELETE retries.
    if(!expired)await settle();
    await request('/installation/repositories?per_page=1',previous.token,'GET',undefined,401);
    check(!invalid);unsettled=false;
  }
  async function authorize(){
    if(lease&&now()+300000<lease.expires)return lease.token;
    await retire();
    const start=Math.floor(now()/1000);
    const payload=part({alg:'RS256',typ:'JWT'})+'.'+part({iat:start-60,exp:start+300,iss:String(app)});
    const jwt=payload+'.'+b64(await crypto.subtle.sign(algorithm,key,bytes.encode(payload)));
    const info=await request(base,jwt);
    check(info.app_id===app&&info.id===installation&&info.account?.id===owner&&
      info.target_type==='Organization'&&info.suspended_at===null&&
      info.repository_selection==='selected'&&same(info.permissions,installed));
    const result=await request(base+'/access_tokens',jwt,'POST',{repository_ids:[repository],permissions},201);
    check(typeof result.token==='string'&&result.token.length>=20&&result.token.length<=4096&&!/\s/.test(result.token));
    const expires=Date.parse(result.expires_at);
    // Hold even a malformed grant for best-effort revocation on failure.
    lease={token:result.token,expires:Infinity};
    check(typeof result.expires_at==='string'&&expires>now()+300000&&expires<=now()+3660000&&
      same(result.permissions,permissions)&&single(result.repositories));
    const page=await request('/installation/repositories?per_page=2',lease.token);
    check(page.total_count===1&&single(page.repositories)&&now()+300000<expires);
    lease.expires=expires;
    return lease.token;
  }
  async function use(grant,operation){
    check(grant===id&&!closed&&!busy);
    busy=true;
    try{return await operation();}
    catch{
      closed=true;
      try{await retire();}catch{}
      held();
    }finally{busy=false;}
  }
  async function head(token,expected){
    const ref=await request('/repos/'+name+'/git/ref/heads/main',token);
    check(ref.ref==='refs/heads/main'&&ref.object?.type==='commit'&&ref.object.sha===expected);
  }
  async function readFile(token,ref){
    const r=await request(file+'?ref='+ref,token);
    check(r.type==='file'&&r.path===path&&r.encoding==='base64'&&!r.submodule_git_url&&
      typeof r.content==='string'&&r.content.length<=140000);
    const content=r.content.replace(/[\r\n]/g,'');
    const data=atob(content);
    check(data.length<=98304&&encode(recovery(JSON.parse(data)))===data&&await blobSha(bytes.encode(data))===r.sha);
    return {type:'file',path,encoding:'base64',content,sha:r.sha};
  }
  const rpc=Object.freeze({
    identify:async()=>{check(!closed);return id;},
    read:grant=>use(grant,async()=>{
      const token=await authorize();
      if(expectedHead===undefined)return readFile(token,'main');
      check(oid(expectedHead)&&oid(expectedBlob));
      await head(token,expectedHead);
      const result=await readFile(token,expectedHead);
      check(result.sha===expectedBlob);
      await head(token,expectedHead);
      return result;
    }),
    replace:(grant,input)=>use(grant,async()=>{
      check(allowWrite===true&&exact(input,['sha','content']));
      const {sha,content}=input;
      check(typeof sha==='string'&&/^[a-f0-9]{40}$/.test(sha)&&typeof content==='string'&&content.length<=131072);
      const data=atob(content);
      check(btoa(data)===content&&encode(recovery(JSON.parse(data)))===data);
      const expected=await blobSha(bytes.encode(data));
      check(expected!==sha);
      check(!attempted&&sha===expectedBlob);
      attempted=true;
      const token=await authorize();
      await head(token,expectedHead);
      check((await readFile(token,expectedHead)).sha===sha);
      // GitHub compares the branch tip atomically. Never fall back to
      // replacing by blob alone, even if a concurrent edit kept its bytes.
      const change={branch:{repositoryNameWithOwner:name,branchName:'main'},expectedHeadOid:expectedHead,
        message:{headline:'Update ordinary apex inventory'},fileChanges:{additions:[{path,contents:content}]}};
      const response=await request('/graphql',token,'POST',{query:mutation,variables:{input:change}});
      const commit=response.data?.createCommitOnBranch?.commit;
      check(!Object.hasOwn(response,'errors')&&oid(commit?.oid)&&commit.oid!==expectedHead&&
        commit.parents?.totalCount===1&&same(commit.parents.nodes,[{oid:expectedHead}]));
      await head(token,commit.oid);
      const actual=await readFile(token,commit.oid);
      check(actual.sha===expected&&actual.content===content);
      await head(token,commit.oid);
      return {content:{path,sha:expected},commit:commit.oid};
    })
  });
  // Keep shutdown out of the broker binding. This covers only this instance.
  return {rpc,async close(){
    check(!busy);closed=true;
    try{await retire();check(!unsettled);return {retired:true};}catch{held();}
  }};
}

// Installer-side qualification only. Always request read scope. The caller
// supplies the independently reviewed public key pin and checkpoint blob.
// Never return the service, file, JWT, key or access token to a controller.
export async function qualifyRecoveryRead({key,publicKey,expectedPin,expectedBlob,send,clock,settle}){
  check(typeof expectedBlob==='string'&&/^[a-f0-9]{40}$/.test(expectedBlob));
  const grant=await recoveryGrant(expectedPin);
  for(let i=0;i<2;i++){
    const {rpc,close}=await recoveryService({key,publicKey,send,clock,settle,allowWrite:false});
    try{
      check(await rpc.identify()===grant);
      const oid=s=>typeof s==='string'&&/^[a-f0-9]{40}$/.test(s)&&!/^0+$/.test(s);
const mutation=`mutation Replace($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit { oid parents(first: 2) { totalCount nodes { oid } } }
  }
}`;
const file=await rpc.read(grant);
      check(file.sha===expectedBlob);
    }finally{await close();}
  }
  return Object.freeze({repository,sha:expectedBlob,contents:'read',cycles:2});
}
