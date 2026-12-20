import {enrollActions} from './first_enrollment.mjs';
import {transferCustody} from './private_custody.mjs';
import {sha256,snapshot} from './operator_handoff.mjs';
import {reviewRegionalEnrollment} from './regional_enrollment.mjs';
import {observerIdentity,prepareObserver,observerRuntime} from './observer_runtime.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {generateKeyPairSync,randomBytes,verify,sign} from 'node:crypto';
import {handler,signedWitness,publicV4,provision} from '../cloud-run-witness/probe.cjs';
import {isolatedObserver} from './observer_binding.mjs';
import {recoveryGrant,isolatedRecoveryGrant} from './recovery_binding.mjs';
import {prepareCustody,reviewCustody,boundObserver} from './native_custody.mjs';
import {refresh} from './signed_observer.mjs';
import {prepareBaseline} from './initial_baseline.mjs';
import {reviewPrivateBaseline} from './private_baseline.mjs';
import {blobSha,digest,domain,encode,labels,protectedA} from './native_inventory.mjs';
import {enrollmentReview} from './enrollment_review.mjs';
import {temporaryOperators} from './operator_test_keys.mjs';

const pair=()=>generateKeyPairSync('ed25519');
const der=k=>k.privateKey.export({type:'pkcs8',format:'der'}).toString('base64');
const raw=k=>Buffer.from(k.publicKey.export({format:'jwk'}).x,'base64url').toString('hex');
const random=()=>randomBytes(32).toString('hex');
const desired={A:['104.21.65.87','172.67.189.179'],AAAA:['2606:4700:3034::6815:4157']};
const service='https://sam-apex-ipv6-witness-796339105798.us-central1.run.app';
const decode=v=>JSON.parse(Buffer.from(v,'base64url'));
function database(){
  const rows=new Map();
  return {kv:{get:k=>structuredClone(rows.get(k)),put:(k,v)=>rows.set(k,structuredClone(v))},transactionSync:f=>f()};
}
const reviewedPins={enrollment:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2',
  rollback:'550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23'};
function fixtureStore(env,role,getData){
  delete env.APEX_PRIVATE_CLOUDFLARE;
  delete env.APEX_PRIVATE_DESEC;
  const identity={role,domain,expires:Date.now()+120000,cloudflare:random(),desec:random()};
  if(env.APEX_ORDINARY_ADMISSION==='enabled'){
    identity.ordinary=true;
    env.APEX_RECOVERY_SERVICE={identify:()=>isolatedRecoveryGrant(env),read(){assert.fail();},
      replaceClaim(){assert.fail();},terminal(){assert.fail();}};
  }
  env.APEX_PROVIDER_SERVICE={
    terminal(){assert.fail();},
    identify:()=>structuredClone(identity),
    read({op,role:requested,grant}){
      assert.equal(requested,role);
      assert.equal(grant,identity[op==='mirror'?'desec':'cloudflare']);
      if(op==='mirror')return Response.json(getData().desec);
      const result=op==='apex'?getData().cloudflare:[
        {type:'CNAME',name:'cloudflare.'+domain,content:'public.r2.dev',proxied:true}];
      return Response.json({success:true,result,result_info:{page:1,total_pages:1,count:result.length,total_count:result.length}});
    }
  };
}

async function scenario(t,fault='',owner='actions',paired=false){
  let now=Date.now(),lookups=0,curls=0,discovery=0,source=0,posts=0,auth=0,replay;
  const clock=()=>now;
  const incident=fault.startsWith('authority-incident');
  const desired=incident?{A:['172.64.80.1'],AAAA:['2606:4700:130:436c:6f75:6466:6c61:7265']}:
    {A:['104.21.65.87','172.67.189.179'],AAAA:['2606:4700:3034::6815:4157']};
  const [broker,observer,witness,audit]=[pair(),pair(),pair(),pair()];
  const identity=generateKeyPairSync('ec',{namedCurve:'P-256'});
  const jwk={...identity.publicKey.export({format:'jwk'}),kid:'qualification',alg:'ES256',use:'sig'};
  const v2=fault.startsWith('authority');
  const regional=fault.startsWith('authority-regional');
  const deployment=regional?{resolver:random(),revision:'1'.repeat(40),release:'sam-apex-ipv6-witness-test',version:2}:undefined;
  const config={...(regional?{deployment}:{}),observer:raw(observer),witness:raw(witness),jwk,...(v2?{authority:2}:{})};
  const common={APEX_REQUEST_PUBLIC_KEY:raw(broker),APEX_OBSERVER_PUBLIC_KEY:raw(observer),
    APEX_AUDIT_PUBLIC_KEY:raw(audit),APEX_WITNESS_PROFILE:JSON.stringify(config)};
  const witnessFn=signedWitness({deployment,observer:raw(observer),signer:witness.privateKey,pin:raw(witness),now:clock,
    authoritative:async mode=>{
      lookups++;
      assert.equal(mode,'start');
      return {...desired,authority:{mode,
        ...(fault==='authority-unlabelled'?{}:{host:(fault==='authority-www'?'www.':'cloudflare.')+domain}),
        rounds:fault==='authority-round'?3:4,
        names:fault==='authority-name'?['other','nick.ns.cloudflare.com']:['hazel.ns.cloudflare.com','nick.ns.cloudflare.com']}};
    },
    lookup:async()=>{
      lookups++;
      if(fault==='private')return {...desired,A:['10.0.0.1']};
      if(fault==='empty')return {...desired,AAAA:[]};
      if(fault==='many')return {...desired,A:Array.from({length:9},(_,i)=>'104.21.65.'+(1+i))};
      if(fault==='duplicate')return {...desired,A:[desired.A[0],desired.A[0]]};
      return {...desired,A:desired.A.slice().reverse()};
    },
    run:(name,args,opts,done)=>{
      curls++;
      assert.equal(name,'curl');
      assert.deepEqual(Object.keys(opts.env).sort(),['LANG','PATH']);
      assert.ok(!args.includes('-k')&&!args.includes('-L')&&args.includes('--head'));
      const clear=args.at(-1).startsWith('http:');
      const addr=args[args.indexOf('--resolve')+1];
      const prefix=domain+':'+(clear?'80':'443')+':';
      assert.ok(addr.startsWith(prefix));
      const ip=addr.slice(prefix.length).replace(/^\[|\]$/g,'');
      assert.ok(args.includes(ip.includes(':')?'-6':'-4'));
      const failed=incident&&ip.includes(':')&&!clear;
      const peer=failed&&fault.endsWith('peer')?'2606:4700::1':fault==='peer'&&!ip.includes(':')?'1.1.1.1':ip;
      const tls=failed&&fault.endsWith('tls')?'1':fault==='tls'&&ip.includes(':')&&!clear?'1':'0';
      const status=failed&&fault.endsWith('301')?'302':incident&&ip.includes(':')&&clear&&fault.endsWith('upgrade')?'308':fault==='http'&&clear?'200':clear&&fault==='upgrade308'?'308':'301';
      const target=clear&&fault!=='skip-apex'?domain:'www.'+domain;
      const sts=failed&&fault.endsWith('hsts')?'':fault==='hsts'?'':'strict-transport-security: max-age=31536000; includeSubDomains; preload\r\n';
      done(failed&&fault.endsWith('transport')?{code:28}:null,'HTTP/2 '+status+'\r\nlocation: https://'+target+'/\r\n'+sts+'\r\n\nSAM_METRICS:'+status+'|'+tls+'|'+peer+'|0.025\n');
    }});
  const server=createServer(handler(undefined,undefined,witnessFn));
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  t.after(()=>new Promise(r=>server.close(r)));
  const local='http://127.0.0.1:'+server.address().port+'/v1/cloudflare';
  const send=async(url,opts)=>{
    const body=JSON.parse(opts.body);
    assert.equal(opts.redirect,'manual');
    assert.equal(opts.method,'POST');
    if(url==='https://sts.googleapis.com/v1/token'){
      auth++;
      const [header,payload,sig]=body.subjectToken.split('.');
      assert.equal(decode(header).alg,'ES256');
      assert.equal(decode(header).kid,jwk.kid);
      const claims=decode(payload);
      assert.equal(claims.aud,'https:'+body.audience);
      assert.equal(claims.exp-claims.iat,60);
      assert.equal(claims.sub,'sam-apex-private-observer-v1');
      assert.ok(verify('sha256',Buffer.from(header+'.'+payload),{key:identity.publicKey,dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64url')));
      if(fault==='sts-redirect')return Response.redirect('https://example.invalid/',307);
      if(fault==='sts')return Response.json({},{status:403});
      return Response.json({access_token:'synthetic-access-token',token_type:'Bearer'});
    }
    if(url.startsWith('https://iamcredentials.googleapis.com/')){
      assert.ok(url.endsWith('/sam-apex-observer-invoker@backup-proxy-483015.iam.gserviceaccount.com:generateIdToken'));
      assert.equal(opts.headers.authorization,'Bearer synthetic-access-token');
      assert.deepEqual(body,{audience:service,includeEmail:true});
      if(fault==='iam-redirect')return Response.redirect('https://example.invalid/',307);
      if(fault==='iam')return Response.json({},{status:403});
      return Response.json({token:'synthetic-identity-token'});
    }
    assert.equal(url,service+'/v1/cloudflare');
    assert.equal(opts.headers.authorization,'Bearer synthetic-identity-token');
    assert.deepEqual(Object.keys(JSON.parse(body.body)),v2?['request','at','mode']:['request','at']);
    const post=++posts;
    if(fault==='service-redirect')return Response.redirect('https://example.invalid/',307);
    if(fault==='request')body.signature='0'.repeat(128);
    const deliver=()=>fetch(local,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    replay=deliver;
    const res=await deliver();
    if(!res.ok)return res;
    const proof=await res.json();
    if(regional){
      // The local HTTP server has one process. Sign a second process
      // identity in the fixture, or simulate an old / misconfigured replica.
      const result=JSON.parse(proof.body);
      if(post%3===2&&fault!=='authority-regional-single')result.replica.instance=crypto.randomUUID();
      if(post===2&&fault==='authority-regional-version')result.replica.version--;
      if(post===2&&fault==='authority-regional-release')result.replica.release+='-old';
      if(post===3&&fault==='authority-regional-final')delete result.replica;
      proof.body=JSON.stringify(result);
      proof.signature=sign(null,Buffer.from('sam-apex-witness-result-v1\n'+proof.body),witness.privateKey).toString('hex');
    }
    if(incident&&fault.includes('invalid')){
      const broken=JSON.parse(proof.body);
      if(fault.includes('signature'))proof.signature='0'.repeat(128);
      if(fault.includes('stale'))now+=5001;
      if(fault.includes('field')||fault.includes('nonce')){
        if(fault.includes('field'))broken.failures=['AAAA_arbitrary-text'];
        else broken.request=random();
        proof.body=JSON.stringify(broken);
        proof.signature=sign(null,Buffer.from('sam-apex-witness-result-v1\n'+proof.body),witness.privateKey).toString('hex');
      }
    }
    if(fault==='tamper')proof.body+=' ';
    if(fault==='stale')now+=5001;
    if(fault==='substitution'||fault==='wrong-peer'){
      const result=JSON.parse(proof.body);
      if(fault==='substitution')result.request=random();
      else result.results[0].remote='1.1.1.1';
      proof.body=JSON.stringify(result);
      proof.signature=sign(null,Buffer.from('sam-apex-witness-result-v1\n'+proof.body),witness.privateKey).toString('hex');
    }
    return Response.json(proof);
  };
  const storage=database();
  let epoch=1;
  const initial={A:{records:[protectedA,'99.83.231.61'],ttl:900,touched:'fixture'},AAAA:null};
  const before={'99.83.231.61':['f'.repeat(32),{content:'99.83.231.61',type:'A',name:domain,ttl:900,proxied:false}],
    [protectedA]:['1'.repeat(32),{content:protectedA,type:'A',name:domain,ttl:900,proxied:false}]};
  const applied=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'STOP',revision:'2026-01-01T00:00:00Z'}]));
  const control=structuredClone(applied);
  control['4'].mode='START';
  const cp={generation:1,payload:{A:{},AAAA:{},bunny:{published:{}}}};
  storage.kv.put('apex-v1',{owner,epoch,observed:control,applied,active:null});
  storage.kv.put('routine-checkpoint-v1',cp);
  const read={
    context:()=>({owner,epoch,control,cp}),
    sourceReady:()=>++source===1||fault!=='eligibility',
    discover(){discovery++;return {ns:['synthetic']};},
    authoritative:k=>({dns:fault!=='dns',tlsFailure:fault==='local-tls',
      records:fault==='mismatch'&&k==='A'?['1.1.1.1']:desired[k]})
  };
  const observerEnv={...common,SAM_OBSERVER_PKCS8:der(observer),SAM_WIF_PKCS8:der(identity)};
  if(fault==='writer')observerEnv.APEX_PRIVATE_DESEC='synthetic';
  if(fault==='key')observerEnv.SAM_OBSERVER_PKCS8=der(audit);
  const observerStore=database();
  let binding;
  if(regional){
    const id=random(),ctx={id:{toString:()=>id,equals:x=>x===ctx.id},storage:database()};
    ctx.storage.getAlarm=async()=>null;
    ctx.storage.kv.list=()=>[];
    ctx.storage.sql={exec:()=>({toArray:()=>[]})};
    const local={...observerEnv,APEX_OBSERVER_STORE:{idFromName:()=>ctx.id},
      APEX_OBSERVER_MODE:'prepare',APEX_REVIEWED_REVISION:deployment.revision,
      APEX_REGIONAL_STORE:{idFromName:()=>deployment.resolver,get(){return {lookup(q){
        discovery++;
        const answers=structuredClone(desired);
        if(fault==='authority-regional-eof')throw Error('Quad9 EOFError');
        if(fault==='authority-regional-drift')answers.AAAA=['2606:4700::1'];
        return {...q,finished:clock(),answers};
      }};}}};
    await prepareObserver(ctx,local,await observerIdentity(ctx,local));
    local.APEX_OBSERVER_MODE='enabled';
    await assert.rejects(observerRuntime(ctx,{...local,APEX_REGIONAL_STORE:undefined}));
    await assert.rejects(observerRuntime(ctx,{...local,APEX_PRIVATE_CHAT:'fixture'}));
    const runtime=await observerRuntime(ctx,local,{clock,send});
    binding={attest:runtime.attest,observe:(m,c)=>runtime.observe(m,c,read.context,read.sourceReady,()=>assert.fail())};
  }else binding=await isolatedObserver({env:observerEnv,storage:observerStore,read,clock,send});
  const objectId=random(),operators=await temporaryOperators();
  const env={...common,APEX_OPERATOR_OBJECT_ID:objectId,APEX_PRIVATE_BROKER:{idFromName:()=>objectId},...operators.pins,APEX_PRIVATE_ADMISSION:'disabled',
    APEX_REQUEST_SIGNING_PKCS8:der(broker),APEX_PRIVATE_OBSERVER:binding,APEX_REVIEWED_REVISION:'1'.repeat(40),
    APEX_OPERATOR_ACCESS_BINDING:random(),APEX_OPERATOR_EVIDENCE_BINDING:random(),
    APEX_ADMISSION_ACTIONS_KEY:random(),APEX_ADMISSION_NORTHFLANK_KEY:random(),APEX_ACTIONS_WAKE_KEY:random(),
    APEX_PRIVATE_ISSUE_READER:random(),APEX_PRIVATE_CLOUDFLARE:random(),APEX_RECOVERY_KEY_PIN:random(),
    APEX_RECOVERY_SERVICE:{identify:()=>isolatedRecoveryGrant(env),read(){assert.fail();},replace(){assert.fail();}},APEX_PRIVATE_DESEC:random(),
    APEX_PRIVATE_CHAT:'https://chat.googleapis.com/v1/spaces/mock/messages?key=mock&token=mock',
    APEX_PRIVATE_HEARTBEAT:'https://sm.hetrixtools.net/hb/?s=mock'};
  if(paired)Object.assign(env,{APEX_RECOVERY_ROLE:'enrollment',APEX_RECOVERY_KEY_PIN:reviewedPins.enrollment});
  let sample;
  if(paired==='full')env.APEX_ORDINARY_ADMISSION='enabled';
  if(['store','full'].includes(paired))fixtureStore(env,'enrollment',()=>sample);
  if(fault==='broker-key')env.SAM_WIF_PKCS8=der(identity);
  if(fault==='profile')env.APEX_WITNESS_PROFILE=JSON.stringify({...config,witness:raw(pair())});
  const {grants,custody}=await prepareCustody(env);
  const oldGrants=Object.fromEntries(Object.keys(grants).map(k=>[k,random()]));
  await reviewCustody(env,{grants,custody,oldGrants});
  assert.equal(auth,0);
  if(fault==='removed')delete custody.access.witness;
  storage.kv.put('native-custody-v1',custody);
  const client=await boundObserver(env,custody.roles);
  async function review(){
    const t=Math.floor(now/60000);
    const reviewed={...env,APEX_PRIVATE_BROKER:{idFromName:()=>objectId}};
    const input={control:applied,cloudflare:Object.values(before).map(([id,r])=>({...r,id})),
      desec:[{...initial.A,domain,subname:'',type:'A'}],saved:{version:3,phase:'paused',records:[],retired:[],closed_at:applied['32'].revision},
      payload:{A:{desec_managed:[],providers:{cloudflare:[],desec:[protectedA,'99.83.231.61']}},
        AAAA:{desec_managed:[],providers:{cloudflare:[],desec:[]}},
        bunny:{eligibility_version:3,published:{},reported_publication:{},probe_minutes:{}},alerts:[]}};
    const probeHistory={scope:'globalping-all-reservations-v1',at:now,receipt:random(),
      minutes:Object.fromEntries(Array.from({length:64},(_,i)=>[t-i,i===0?130:0]))};
    const options={env:reviewed,input,objectId,oldGrants,probeHistory,drained:now,clock};
    const report=await enrollmentReview(options);
    assert.equal(report.installed,false);assert.equal(report.reserved,130);
    assert.equal(report.admission,'disabled');
    await assert.rejects(enrollmentReview({...options,oldGrants:grants}));
    await assert.rejects(enrollmentReview({...options,env:{...reviewed,APEX_PRIVATE_ADMISSION:'enabled'}}));
    await assert.rejects(enrollmentReview({...options,objectId:random()}));
    delete probeHistory.minutes[t-1];
    await assert.rejects(enrollmentReview(options));
  }
  // Only the synthetic observer clock advances during the stale evidence test.
  const input={kind:'switch',issue:'4',mode:'START',epoch,before,initial,control};
  const execute=()=>refresh(storage,input,client,clock);
  let reads=0;
  async function stage(change=()=>{},install){
    const managed=structuredClone(desired);
    if(fault==='authority-drift')managed.AAAA=[desired.AAAA[0].slice(0,-1)+'8'];
    const sets={A:[...managed.A,protectedA,'99.83.231.61'].sort(),AAAA:[...managed.AAAA]};
    const cloudflare=Object.values(before).map(([id,r])=>({...r,id}));
    const desec=[],payload={bunny:{eligibility_version:3,published:{},reported_publication:{}},alerts:[]};
    for(const type of ['A','AAAA']){
      for(const content of managed[type])cloudflare.push({type,name:domain,content,ttl:900,proxied:false,
        id:random().slice(0,32),comment:labels['4'][type]});
      desec.push({type,domain,subname:'',ttl:900,touched:'fixture',records:sets[type]});
      payload[type]={desec_managed:managed[type],providers:{cloudflare:managed[type],desec:sets[type]}};
    }
    if(regional)payload.bunny.probe_minutes={};
    cp.payload=payload;
    const saved={version:3,phase:'paused',records:[],retired:[],closed_at:control['32'].revision};
    const data={control,cloudflare,desec,payload,saved};
    sample=structuredClone(data);
    const baseline=await digest((await prepareBaseline(data)).manifest);
    const blob=await blobSha(new TextEncoder().encode(encode(saved)));
    const pins={baseline,blob,admission:'disabled',epoch,generation:cp.generation,
      recoveryPin:env.APEX_RECOVERY_KEY_PIN,profile:config};

    const reader={identify:()=>isolatedRecoveryGrant(env),async read(id){
      assert.equal(id,await isolatedRecoveryGrant(env));
      assert.equal(++reads,1);
      return {type:'file',encoding:'base64',path:'ordinary-apex-state.json',content:btoa(encode(saved)),sha:blob};
    },replace(){assert.fail();}};
    const opts={input:data,pins,reader,observer:client,readControls:()=>structuredClone(control),clock};
    if(regional){
      const t=Math.floor(now/60000);
      const probeHistory={scope:'globalping-all-reservations-v1',at:now,receipt:random(),
        minutes:Object.fromEntries(Array.from({length:64},(_,i)=>[t-i,i===0?130:0]))};
      const prior=[{version:1,release:deployment.release+'-old',witness:random()}];
      const options={env,input:data,objectId,oldGrants,probeHistory,drained:now,clock};
      const {manifestDigest}=await enrollmentReview(options);
      const batch={...options,reader,pins,readControls:opts.readControls,readHistory:()=>prior,
        expected:{manifestDigest,history:await digest(prior)}};
      if(install){
        const manifest={...(await prepareBaseline(data)).manifest,objectId,grants,custody,oldGrants,probeHistory};
        return install({batch,manifest,operators,prior,advance:(to,n)=>{owner=to;epoch=n;},tick:n=>now+=n});
      }
      change(batch);
      const result=await reviewRegionalEnrollment(batch);
      assert.equal(reads,1);
      assert.equal(result.proposedHistory,await digest([...prior,{version:deployment.version,
        release:deployment.release,witness:config.witness}]));
      return result;
    }
    change(opts);
    const result=await reviewPrivateBaseline(opts);
    assert.equal(reads,1);
    assert.equal(storage.kv.get('native-eligibility-v1:4'),undefined);
    return result;
  }
  return {execute,review,stage,hold:()=>observerStore.kv.get('last-signed-endpoint-hold-v1'),reads:()=>reads,stats:()=>({lookups,curls,discovery,source,posts,auth}),replay:()=>replay(),
    proof:()=>storage.kv.get('native-eligibility-v1:4')};
}
for(const actor of ['actions','northflank'])test(actor+' signed broker to dual-stack witness and back',async t=>{
  const f=await scenario(t,'',actor);
  assert.deepEqual((await f.execute()).desired,desired);
  assert.equal((await f.replay()).status,403);
  assert.deepEqual(f.stats(),{lookups:1,curls:6,discovery:1,source:2,posts:1,auth:1});
});
for(const fault of ['sts-redirect','iam-redirect','service-redirect','private','empty','many','duplicate','tls','peer','http','hsts','sts','iam','request','stale',
    'upgrade308','skip-apex','tamper','substitution','wrong-peer','removed','mismatch','local-tls','dns','eligibility']){
  test('hold without retry on '+fault,async t=>{
    const f=await scenario(t,fault);
    await assert.rejects(f.execute());
    assert.equal(f.proof().desired,undefined);
    if(['local-tls','dns'].includes(fault)){
      // If discovery fails before the async signature finishes, cancellation
      // prevents even the first token exchange.
      assert.ok(f.stats().auth<=1);
      assert.equal(f.stats().posts,0);
    }else assert.equal(f.stats().auth,1);
    assert.ok(f.stats().posts<=1);
    if(fault.endsWith('-redirect'))assert.equal(f.stats().posts,fault==='service-redirect'?1:0);
    if(['sts-redirect','iam-redirect','service-redirect','private','empty','many','duplicate','sts','iam','request'].includes(fault))assert.equal(f.stats().curls,0);
  });
}
for(const fault of ['writer','key','broker-key','profile'])test('deny enrollment on '+fault,async t=>{
  await assert.rejects(scenario(t,fault),/private inventory or authority mismatch/);
});
test('legacy mode retains disabled route and excludes private IPs',()=>{
  assert.equal(provision({}),null);
  for(const ip of ['127.0.0.1','100.64.1.1','169.254.169.254','192.168.1.1','0.0.0.0','224.0.0.1','::1'])assert.equal(publicV4(ip),false);
});

test('v2 signs exact authoritative rounds and review cannot enroll or install',async t=>{
  const f=await scenario(t,'authority');
  await f.review();
  assert.equal(f.stats().auth,0);
  assert.deepEqual((await f.execute()).desired,desired);
  assert.equal(f.stats().posts,1);
});
for(const fault of ['authority-name','authority-round','authority-www','authority-unlabelled'])test('hold on signed '+fault,async t=>{
  const f=await scenario(t,fault);
  await assert.rejects(f.execute());
  assert.equal(f.stats().posts,1);
});

test('private review binds a retired inventory read to signed v2 dual-stack evidence without admission',async t=>{
  const f=await scenario(t,'authority');
  const result=await f.stage();
  assert.deepEqual(Object.keys(result).sort(),['admission','baseline','finished','installed','proof']);
  assert.equal(result.installed,false);
  assert.equal(result.admission,'disabled');
  assert.match(result.proof,/^[0-9a-f]{64}$/);
  assert.equal(f.stats().posts,1);
  assert.equal((await f.replay()).status,403);
});
for(const [label,change,posts] of [
  ['active',o=>o.pins.admission='enabled',0],
  ['baseline',o=>o.pins.baseline=random(),0],
  ['mismatched blob',o=>o.pins.blob='0'.repeat(40),0],
  ['unretired',o=>o.reader.read=async()=>{throw Error('private details');},0],
  ['wrong file',o=>{const read=o.reader.read;o.reader.read=async id=>({...await read(id),content:''});},0],
  ['tampered proof',o=>{const exchange=o.observer.exchange;o.observer.exchange=async(...args)=>
    ({...await exchange(...args),signature:'0'.repeat(128)});},1],
  ['scope change',o=>{let n=0;const read=o.readControls;o.readControls=()=>++n===1?read():{};},1],
  ['expired',o=>{const start=o.clock();let n=0;o.clock=()=>start+(++n>2?30000:0);},0],
]){
  test('hold private baseline on '+label,async t=>{
    const f=await scenario(t,'authority');
    await assert.rejects(f.stage(change),/^Error: Private baseline review held$/);
    assert.equal(f.stats().posts,posts);
  });
}
for(const fault of ['authority-round','authority-drift'])test('reject signed evidence on '+fault+' during private review',async t=>{
  const f=await scenario(t,fault);
  await assert.rejects(f.stage(),/Private baseline review held/);
  assert.equal(f.stats().posts,1);
});

test('regional enrollment binds two preflight replicas, one retired read and fresh evidence to the disabled review',async t=>{
  const f=await scenario(t,'authority-regional');
  const r=await f.stage();
  assert.equal(r.admission,'disabled');
  assert.equal(r.installed,false);
  assert.equal(r.owner,'actions');
  assert.equal(r.reserved,130);
  assert.match(r.receipt,/^[a-f0-9]{64}$/);
  assert.equal(f.stats().discovery,0);
  assert.equal(f.stats().posts,3);
  assert.equal(f.proof(),undefined);
});
test('a regional cache split cannot veto two direct signed preflights or the final check',async t=>{
  const f=await scenario(t,'authority-regional-drift');
  assert.equal((await f.stage()).installed,false);
  assert.equal(f.stats().discovery,0);
  assert.equal(f.stats().posts,3);
});
for(const fault of ['single','version','release','final']){
  test('hold regional review on '+fault+' without retry',async t=>{
    const f=await scenario(t,'authority-regional-'+fault);
    await assert.rejects(f.stage(),/^Error: Regional enrollment review held$/);
    assert.equal(f.reads(),fault==='final'?1:0);
    assert.equal(f.stats().posts,fault==='final'?3:2);
  });
}
for(const [name,change,reads] of [
  ['extra credential',b=>b.env.SAM_RECOVERY_PKCS8=random(),0],
  ['unknown binding',b=>b.env.EXTRA=random(),0],
  ['admission',b=>b.env.APEX_PRIVATE_ADMISSION='enabled',0],
  ['revision',b=>b.env.APEX_REVIEWED_REVISION='a'.repeat(40),0],
  ['manifest',b=>b.expected.manifestDigest=random(),0],
  ['history',b=>b.expected.history=random(),0],
  ['clock',b=>{const now=b.clock();b.clock=()=>now+30000;},0],
  ['history drift',b=>{const h=b.readHistory;let n=0;b.readHistory=()=>++n===1?h():[];},0],
  ['post-read grant drift',b=>{const read=b.reader.read;b.reader.read=async g=>{
    const file=await read(g);b.env.APEX_PRIVATE_DESEC=random();return file;
  };},1],
]){
  test('regional enrollment refuses '+name,async t=>{
    const f=await scenario(t,'authority-regional');
    await assert.rejects(f.stage(change),/^Error: Regional enrollment review held$/);
    assert.equal(f.reads(),reads);
  });
}

async function regionalInstallation(t,paired=false){
  const scenarioUnderTest=await scenario(t,'authority-regional','actions',paired);
  return scenarioUnderTest.stage(undefined,async({batch,manifest,operators,prior,advance,tick})=>{
    const {env,input,clock,pins,reader,readControls,readHistory,expected,objectId}=batch;
    const storage=database(),{kv}=storage;
    storage.getAlarm=async()=>null;
    storage.sql={exec:()=>({toArray:()=>[]})};
    kv.list=()=>kv.get('apex-v1')?[['apex-v1',{}]]:[];
    const ctx={storage,id:{equals:id=>id===objectId,toString:()=>objectId}};
    const state=()=>kv.get('apex-v1'),ledger=()=>kv.get('operator-ledger-v1');
    const map=fn=>Object.fromEntries(['cloudflare','desec','recovery'].map(k=>[k,fn(k)]));
    const evidence=()=>({at:clock(),receipt:random()});
    const {control,ordinaryCheckpoint,seedDigest,baselines,custody}=manifest;
    async function signOp(op,from,to,oldGrants,grants,edit){
      const first=op==='enroll-actions',activate=op==='activate';
      const body={version:1,scope:'apex-a-aaaa-only',op,from,to,...(!first&&from===to?{purpose:'actions-maintenance-v1'}:{}),stamp:clock(),nonce:random().slice(0,32),
        drain:{writer:from,schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
        fences:map(k=>({scope:'apex-a-aaaa-only',oldGrant:oldGrants[k],oldGrantDenied:true,
          newGrant:grants?.[k]??null,newGrantScoped:!!grants,evidence:evidence()})),
        settlement:map(k=>({stage:'not-in-plan',terminal:true,pending:0,disposition:'settled',
          baseline:baselines[k],readback:baselines[k],evidence:evidence()})),
        ...(first?{manifestDigest:expected.manifestDigest}:{epoch:state().epoch,
          stateDigest:await sha256(snapshot(state())),control:activate?control:null,
          ordinaryCheckpoint:activate?ordinaryCheckpoint:null,...(activate?{seedDigest}:{})})};
      if(edit)edit(body);
      return operators.sign(JSON.stringify(body),custody.accounts);
    }
    const first=await signOp('enroll-actions','actions','actions',manifest.oldGrants,manifest.grants);
    const dependencies={pins,reader,readControls,readHistory,expected};
    const install=(r=dependencies)=>enrollActions(ctx,env,manifest,first,clock,input,r);
    const {version,release}=pins.profile.deployment;
    const history=[...prior,{version,release,witness:pins.profile.witness}];
    async function freeze(to,edit){
      const from=state().owner,old=ledger().enrolled.grants;
      const frozen=await signOp('freeze',from,to,old,undefined,edit);
      if(edit)return transferCustody(storage,frozen,env,clock);
      assert.equal(await transferCustody(storage,frozen,env,clock),true);
      assert.equal(state().owner,null);
      for(const k of ['APEX_PRIVATE_CLOUDFLARE','APEX_PRIVATE_DESEC','APEX_RECOVERY_KEY_PIN'])env[k]=random();
      if(paired)Object.assign(env,{APEX_RECOVERY_ROLE:'rollback',APEX_RECOVERY_KEY_PIN:reviewedPins.rollback});
      if(['store','full'].includes(paired))fixtureStore(env,'rollback',()=>input);
      const {grants}=await prepareCustody(env);
      const auth=await signOp('activate',from,to,old,grants);
      const next=state().epoch+1,pin=env.APEX_RECOVERY_KEY_PIN;
      advance(to,next);
      let used=false;
      const regional={readControls,readHistory:()=>history,pins:{...pins,epoch:next,recoveryPin:pin},
        reader:{identify:()=>isolatedRecoveryGrant(env),async read(id){
          assert.equal(id,await isolatedRecoveryGrant(env));assert.equal(used,false);used=true;
          return {type:'file',encoding:'base64',path:'ordinary-apex-state.json',
            content:btoa(encode(input.saved)),sha:pins.blob};
        }}};
      return {env,regional,used:()=>used,activate:(r=regional)=>transferCustody(storage,auth,env,clock,input,r)};
    }
    return {kv,storage,install,freeze,ledger,state,tick,dependencies,history,reads:scenarioUnderTest.reads};
  });
}
test('regional enrollment and reverse transfer collect fresh evidence for each owner with policy off',async t=>{
  const f=await regionalInstallation(t);
  assert.equal(await f.install(),true);
  assert.equal(await f.install(),false);
  assert.equal(f.reads(),1);
  assert.equal(f.state().owner,'actions');
  const budget=f.kv.get('globalping-budget-v1'),receipts=new Set();
  for(const actor of ['actions','northflank','actions']){
    if(receipts.size){
      const move=await f.freeze(actor);
      assert.equal(await move.activate(),true);
      assert.equal(move.used(),true);
      assert.equal(await move.activate(),false);
    }
    assert.equal(f.state().owner,actor);
    const proof=f.ledger().regional;
    assert.equal(proof.authorization,f.state().handoff.evidence);
    assert.equal(proof.history,await digest(f.history));
    receipts.add(proof.receipt);
    assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
    assert.deepEqual(f.kv.get('globalping-budget-v1'),budget);
  }
  assert.equal(receipts.size,3);
});
for(const [name,alter,reads] of [
  ['absent',()=>null,0],['historical receipt',()=>({receipt:random()}),0],
  ['manifest drift',d=>({...d,expected:{...d.expected,manifestDigest:random()}}),0],
  ['clock override',d=>({...d,clock:Date.now}),0],
  ['alarm before', (d,f)=>{f.storage.getAlarm=async()=>1;return d;},0],
  ['alarm during', (d,f)=>{let n=0;f.storage.getAlarm=async()=>n++?1:null;return d;},1],
  ['deadline at commit',(d,f)=>{let n=0;f.storage.getAlarm=async()=>{if(n++)f.tick(30000);return null;};return d;},1],
  ['unretired',d=>({...d,reader:{...d.reader,async read(){throw Error('lease held');}}}),0]
])test('regional install leaves owner and ledger absent on '+name,async t=>{
  const f=await regionalInstallation(t);
  assert.equal(await f.install(alter(f.dependencies,f)),false);
  assert.equal(f.reads(),reads);
  assert.equal(f.state(),undefined);assert.equal(f.ledger(),undefined);
  assert.equal(f.kv.get('globalping-budget-v1'),undefined);
});
for(const [name,alter,used] of [
  ['missing evidence',()=>null,false],['old epoch',r=>({...r,pins:{...r.pins,epoch:1}}),false],
  ['rotation reset',r=>({...r,readHistory:()=>[]}),false],
  ['unverified recovery',r=>({...r,reader:{...r.reader,async read(){throw Error();}}}),false],
  ['drift after read',r=>{const read=r.reader.read;r.reader.read=async g=>{
    const file=await read(g);return {...file,sha:random()};
  };return r;},true],
  ['late result',(r,f)=>{const read=r.reader.read;r.reader.read=async g=>{
    const file=await read(g);f.tick(30000);return file;
  };return r;},true]
])test('regional rollback remains frozen on '+name,async t=>{
  const f=await regionalInstallation(t);
  assert.equal(await f.install(),true);
  assert.equal(await (await f.freeze('northflank')).activate(),true);
  const move=await f.freeze('actions'),before=f.ledger();
  assert.equal(await move.activate(alter(move.regional,f)),false);
  assert.equal(move.used(),used);
  assert.equal(f.state().owner,null);assert.deepEqual(f.ledger(),before);
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
});
test('supervised Actions maintenance returns to Actions with fresh grants and no standby promotion',async t=>{
  const f=await regionalInstallation(t);
  assert.equal(await f.install(),true);
  const old=f.ledger().enrolled.grants;
  const move=await f.freeze('actions');
  assert.equal(f.state().owner,null);
  assert.equal(await move.activate(null),false);
  assert.equal(f.state().owner,null);
  assert.equal(await move.activate(),true);
  assert.equal(f.state().owner,'actions');
  assert.equal(f.state().epoch,3);
  for(const [sink,grant] of Object.entries(old)){
    assert.ok(f.kv.get('retired-grant-v1:'+grant));
    assert.notEqual(f.ledger().enrolled.grants[sink],grant);
  }
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
  assert.equal(await move.activate(),false);
});
for(const [label,edit] of [
  ['implicit maintenance',b=>delete b.purpose],
  ['unknown purpose',b=>b.purpose='other'],
  ['different successor',b=>b.to='northflank'],
  ['undrained automation',b=>b.drain.runningJobs=1],
  ['unconfirmed prior grant',b=>b.fences.desec.oldGrantDenied=false]
])test('Actions maintenance refuses '+label,async t=>{
  const f=await regionalInstallation(t);
  assert.equal(await f.install(),true);
  const ledger=f.ledger();
  assert.equal(await f.freeze('actions',edit),false);
  assert.equal(f.state().owner,'actions');assert.deepEqual(f.ledger(),ledger);
});

test('paired Vault rollback binds both reviewed grants with Actions still disabled',async t=>{
  const f=await regionalInstallation(t,true);
  assert.equal(await f.install(),true);
  assert.equal(f.ledger().enrolled.grants.recovery,'ae486a953b5797b4106ca4958742446b9c650b0da72155afae30592abbda5f6a');
  const move=await f.freeze('actions');
  assert.equal(f.state().owner,null);
  assert.equal(await move.activate(),true);
  assert.equal(move.used(),true);
  assert.equal(f.state().owner,'actions');
  assert.equal(f.ledger().enrolled.grants.recovery,'36a0fef89f8da7d30b9dec1d6f2e3d907ad67d32a500f47176d1ae9cc19515fa');
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
  assert.equal(await move.activate(),false);
});
for(const [name,alter] of [
  ['missing role',m=>delete m.env.APEX_RECOVERY_ROLE],
  ['wrong role',m=>m.env.APEX_RECOVERY_ROLE='enrollment'],
  ['primary pin',m=>m.env.APEX_RECOVERY_KEY_PIN=reviewedPins.enrollment],
  ['legacy digest',m=>m.regional.reader.identify=()=>recoveryGrant(reviewedPins.rollback)],
  ['unexpected binding',m=>m.env.EXTRA='x']
])test('paired maintenance stays frozen before any recovery read on '+name,async t=>{
  const f=await regionalInstallation(t,true);
  assert.equal(await f.install(),true);
  const move=await f.freeze('actions');alter(move);
  assert.equal(await move.activate(),false);
  assert.equal(move.used(),false);
  assert.equal(f.state().owner,null);
});
test('paired rollback is unavailable for a controller promotion',async t=>{
  const f=await regionalInstallation(t,true);
  assert.equal(await f.install(),true);
  const move=await f.freeze('northflank');
  assert.equal(await move.activate(),false);
  assert.equal(move.used(),false);
  assert.equal(f.state().owner,null);
});


test('paired private stores complete disabled enrollment and rollback without DNS tokens on the broker',async t=>{
  const f=await regionalInstallation(t,'store');
  assert.equal(await f.install(),true);
  const before=f.ledger().enrolled.grants;
  const move=await f.freeze('actions');
  assert.equal(f.state().owner,null);
  assert.equal(await move.activate(),true);
  for(const k of ['cloudflare','desec','recovery'])
    assert.notEqual(f.ledger().enrolled.grants[k],before[k]);
  assert.equal(f.state().owner,'actions');
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
  assert.equal(await move.activate(),false);
});
for(const [name,alter] of [
  ['mixed access',e=>e.APEX_PRIVATE_CLOUDFLARE=random()],
  ['unbound store',e=>delete e.APEX_PROVIDER_SERVICE],
  ['incomplete provider snapshot',e=>e.APEX_PROVIDER_SERVICE.read=()=>Response.json([])],
  ['wrong store role',e=>{const get=e.APEX_PROVIDER_SERVICE.identify;e.APEX_PROVIDER_SERVICE.identify=()=>({...get(),role:'enrollment'});}]
])test('paired private store refuses '+name+' before standby token use',async t=>{
  const f=await regionalInstallation(t,'store');
  assert.equal(await f.install(),true);
  const move=await f.freeze('actions');
  alter(move.env);
  assert.equal(await move.activate(),false);
  assert.equal(move.used(),false);
  assert.equal(f.state().owner,null);
});

test('exceptional authoritative pair still needs both pinned hops for each IP',async t=>{
  const f=await scenario(t,'authority-incident');
  assert.deepEqual((await f.execute()).desired,{A:['172.64.80.1'],AAAA:['2606:4700:130:436c:6f75:6466:6c61:7265']});
  assert.equal(f.stats().curls,4);
  assert.equal(f.hold(),undefined);
});
for(const [fault,code] of Object.entries({upgrade:'HTTP_UPGRADE',peer:'HTTPS_PEER',tls:'TLS',
  '301':'HTTPS_301',hsts:'HSTS',transport:'HTTPS_TRANSPORT'})){
  test('signed IPv6 hold identifies '+code+' and cannot authorize either family',async t=>{
    const f=await scenario(t,'authority-incident-'+fault);
    await assert.rejects(f.execute());
    assert.deepEqual(f.hold().failures,['AAAA_'+code]);
    assert.deepEqual(Object.keys(f.hold()).sort(),['failures','finished']);
    assert.equal(f.proof().desired,undefined);
  });
}
for(const fault of ['signature','field','nonce','stale']){
  test('invalid '+fault+' cannot install a failure diagnostic',async t=>{
    const f=await scenario(t,'authority-incident-invalid-'+fault+'-tls');
    await assert.rejects(f.execute());
    assert.equal(f.hold(),undefined);
    assert.equal(f.proof().desired,undefined);
  });
}

test('regional recursive EOF cannot disqualify signed direct observations',async t=>{
  const f=await scenario(t,'authority-regional-eof');
  assert.equal((await f.stage()).installed,false);
  assert.equal(f.stats().discovery,0);
});
test('both groups enroll disabled and reverse under the standby claim-only Vault',async t=>{
  const f=await regionalInstallation(t,'full');
  assert.equal(await f.install(),true);
  const before=f.ledger().enrolled.grants;
  const move=await f.freeze('actions');
  assert.equal(await move.activate(),true);
  for(const k of ['cloudflare','desec','recovery'])assert.notEqual(before[k],f.ledger().enrolled.grants[k]);
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
});
