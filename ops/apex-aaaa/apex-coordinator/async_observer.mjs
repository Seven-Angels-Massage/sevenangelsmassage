import {bunnyAuthorities,bunnyBackup} from './regional_reader.mjs';
// Private Worker capability. Only locally provisioned readers can supply
// observations. No fetch handler, provider tokens, mutable plan or URL input.
import {DNS_TTL,address,check,digest,exact,family,fitCandidateCache,inventory,labels,rrsets,same,types,domain,timestamp} from './native_inventory.mjs';
import {sha256} from './operator_handoff.mjs';

const bytes=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
function binary(s,n){
  check(typeof s==='string'&&s.length===2*n&&/^[0-9a-f]+$/.test(s));
  return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
}
const verifier=pin=>crypto.subtle.importKey('raw',binary(pin,32),'Ed25519',false,['verify']);
async function verify(key,raw,sig){
  check(await crypto.subtle.verify('Ed25519',key,binary(sig,64),bytes(raw)));
}
function claim(storage,q,now){
  storage.transactionSync(()=>{
    const key='observer-claims-v1', prior=storage.kv.get(key)??{last:0,entries:[]};
    check(prior.last<=now);
    const entries=prior.entries.filter(e=>e.until>=now);
    check(entries.length<256&&!entries.some(e=>e.nonce===q.nonce));
    entries.push({nonce:q.nonce,until:q.at+30000});
    storage.kv.put(key,{last:now,entries});
  });
}
function normalized(initial,sample){
  check(exact(initial,types)&&Object.keys(sample).length<=500);
  const rows=Object.entries(sample).map(([ip,[id,r]])=>{
    check(r.content===ip);
    return {...r,id};
  });
  check(same(inventory(rows),sample));
  const pair=types.filter(k=>initial[k]!==null).map(k=>{
    check(exact(initial[k],['ttl','records','touched'])&&initial[k].ttl===DNS_TTL);
    return {domain,subname:'',type:k,...initial[k]};
  });
  check(same(rrsets(pair),initial));
}
function addresses(values,k){
  check(Array.isArray(values)&&values.length>0&&values.length<=128&&new Set(values).size===values.length);
  return values.map(ip=>address(ip,k)).sort();
}

// Independent Manila replies. A disjoint answer requires passing endpoints
// from at least two authorities, never just two IPs from one authority.
async function bunnyStart(read,payload,spend,signal){
  const groups=await Promise.all(types.map(async k=>{
    const [listed,group]=await Promise.all([
      read.edges(k,signal),
      select(k)
    ]);
    check(group.ips.every(ip=>listed.has(ip)));
    return group;
  }));
  async function select(k){
    const query=async ns=>{
      await spend(1);
      const reply=await read.manila(k,ns,signal);
      return reply===null?null:addresses(reply,k);
    };
    // Empty authoritative answers throw before fallback. Only replace
    // a missing reply, at most once per family, before testing endpoints.
    const replies=(await Promise.all(bunnyAuthorities.map(query))).filter(Boolean);
    if(replies.length===1)replies.push(await query(bunnyBackup));
    check(replies.length===2&&replies.every(Boolean));
    const all=[...new Set(replies.flat())].sort();
    const common=all.filter(ip=>replies.filter(r=>r.includes(ip)).length>=2);
    return {k,replies,ips:common.length?common:all,rotating:!common.length};
  }
  // Check both families and quarantine before spending on HTTPS.
  for(const {ips} of groups)for(const ip of ips){
    const health=payload.bunny.published[ip];
    check(!health||(health.incident===false&&health.failures===0));
  }
  return Object.fromEntries(await Promise.all(groups.map(async({k,replies,ips,rotating})=>{
    const passed=(await Promise.all(ips.map(async ip=>{
      await spend(4);
      return await read.bunnyRedirect(ip,signal)===true?ip:null;
    }))).filter(Boolean);
    check(rotating?replies.filter(r=>r.some(ip=>passed.includes(ip))).length>=2:passed.length===ips.length);
    return [k,passed];
  })));
}

async function cloudflareStart(read,payload,signal,corroborate){
  if(corroborate){
    // The signed dual-stack service performs four direct rounds and
    // both pinned endpoint probes. Routine DNS-only samples cannot qualify.
    if(read.signedSource)return corroborate();
    // Independent local direct readers still have veto authority.
    return corroborate(async stop=>{
      const seed=await read.discover(stop);
      return Object.fromEntries(await Promise.all(types.map(async k=>{
        const a=await read.authoritative(k,payload[k],structuredClone(seed),stop);
        check(a.dns===true&&a.tlsFailure===false);
        return [k,addresses(a.records,k)];
      })));
    });
  }
  // One event-local discovery. The adapter must independently validate
  // each family's authoritative rounds, pinned TLS and redirect evidence.
  const bootstrap=await read.discover(signal);
  return Object.fromEntries(await Promise.all(types.map(async k=>{
    const answer=await read.cloudflare(k,payload[k],structuredClone(bootstrap),signal);
    check(answer.dns===true&&answer.https===true&&answer.redirect===true);
    return [k,addresses(answer.records,k)];
  })));
}

async function evidence(read,q,initial,sample,control,cp,spend,signal,corroborate,publication,sourceSample){
  const result={sourceReady:true,publicationVerified:true,verified:{},retirementVerified:{}};
  const needsSource=q.scope==='4'||q.scope==='routine'&&control['4'].mode==='START';
  // Steady-state DNS discovery needs no source configuration API read. Check the source
  // before managed qualification and again before accepting any change.
  let source;
  const ready=()=>source??=Promise.resolve(read.sourceReady(signal)).then(ok=>check(ok===true));
  const trials=new Map();
  const start=issue=>{
    check(['4','25'].includes(issue)&&control[issue].mode==='START'&&(q.scope!=='bunny'||issue==='25'));
    if(!trials.has(issue))trials.set(issue,issue==='4'?ready().then(()=>cloudflareStart(read,cp.payload,signal,corroborate)):
      bunnyStart(read,cp.payload,spend,signal));
    return trials.get(issue);
  };
  const mark=(ip,issue)=>{result.verified[ip]={issue,dns:true,https:true,redirect:true,quarantined:false};};
  let changing=true;
  if(['4','25'].includes(q.scope)){
    check(control[q.scope].mode==='START');
    result.desired=await start(q.scope);
    for(const ip of Object.values(result.desired).flat())mark(ip,q.scope);
  }else{
    // The routine planner is an independent trusted reader, never a wake parameter.
    const plan=structuredClone(await read.plan(q.scope,structuredClone({initial,sample,control,cp}),spend,signal,start,sourceSample));
    check(exact(plan,['add','retire','mirror','checkpoint'])&&plan.checkpoint.generation===q.generation);
    const {add,retire,mirror}=plan;
    check([add,retire,mirror].every(Array.isArray)&&add.every(r=>mirror.includes(r.content)));
    const group=ip=>{
      const row=sample[ip]?.[1]??add.find(r=>r.content===ip);
      const issue=Object.keys(labels).find(n=>labels[n][family(ip)]===row?.comment);
      check(issue&&control[issue].mode==='START'&&(q.scope!=='bunny'||issue==='25'));
      return issue;
    };
    for(const ip of retire){
      check(sample[ip]&&group(ip));
      result.retirementVerified[ip]=true;
    }
    // A plan describes future writes. Only the existing inventory can
    // be attested by this challenge. Reuse one signed response for both.
    const b=plan.checkpoint.payload?.bunny;
    const observed=Object.fromEntries(types.map(k=>[k,Object.keys(sample)
      .filter(ip=>sample[ip][1].type===k&&sample[ip][1].comment===labels['25'][k]).sort()]));
    const pending=publication&&b&&control['25'].mode==='START'&&
      types.every(k=>observed[k].length)&&!same(observed,cp.payload.bunny.reported_publication);
    if(publication&&(retire.length||pending)){
      check(types.every(k=>same(initial[k]?.records??[],Object.keys(sample)
        .filter(ip=>sample[ip][1].type===k).sort())));
      await publication();
      if(pending){
        b.reported_publication=observed;
        fitCandidateCache(plan.checkpoint.payload);
      }
    }
    else if(retire.length)await Promise.all(types.map(async k=>{
      check(await read.publication(k,initial[k]?.records??[],signal)===true);
    }));
    const groups=new Set(mirror.map(group));
    for(const issue of groups){
      const confirmed=await start(issue);
      for(const ip of mirror.filter(ip=>group(ip)===issue)){
        check(confirmed[family(ip)].includes(ip));
        mark(ip,issue);
      }
    }
    changing=!!(retire.length||add.length||mirror.length);
    if(changing&&needsSource)await ready();
    if(changing)check(await digest(await read.confirmChange(signal))===q.source);
    result.routine=plan;
  }
  if(needsSource&&changing)check(await read.sourceReady(signal)===true);
  return result;
}

export async function asyncObserver({storage,key,pins,read,clock=Date.now,witness=null}){
  check(exact(pins,['observer','broker','audit'])&&new Set(Object.values(pins)).size===3);
  binary(pins.audit,32);
  check(key.type==='private'&&!key.extractable&&key.algorithm.name==='Ed25519');
  const broker=await verifier(pins.broker), observer=await verifier(pins.observer);
  async function sign(raw){
    const signature=hex(await crypto.subtle.sign('Ed25519',key,bytes(raw)));
    await verify(observer,raw,signature);
    return signature;
  }
  await sign('sam-apex-observer-self-test-v1\n'+crypto.randomUUID());
  if(witness)binary(witness.profile,32);
  return {async attest(nonce){
    binary(nonce,32);
    check(witness);
    return sign('sam-apex-observer-profile-v1\n'+nonce+'\n'+witness.profile);
  },async observe(message,charge){
    const abort=new AbortController(),{signal}=abort;
    let timer;
    try{
      check(exact(message,['body','signature'])&&typeof message.body==='string'&&bytes(message.body).length<=524288);
      const {body,signature}=message;
      await verify(broker,'sam-apex-observer-request-v1\n'+body,signature);
      const data=JSON.parse(body);
      check(exact(data,['challenge','initial','sample'])&&JSON.stringify(data)===body);
      const {challenge:q,initial,sample}=data;
      check(exact(q,['nonce','at','owner','epoch','generation','checkpoint','control','source','initial','scope'])&&
        ['actions','northflank'].includes(q.owner)&&['4','25','routine','bunny'].includes(q.scope)&&
        [q.epoch,q.generation,q.at].every(n=>Number.isSafeInteger(n)&&n>0));
      binary(q.nonce,32);
      let last=q.at;
      function current(){
        const now=clock();
        check(!signal.aborted&&Number.isSafeInteger(now)&&now>=last&&now-q.at<30000);
        return last=now;
      }
      claim(storage,q,current());
      const deadline=new Promise((_,reject)=>{
        timer=setTimeout(()=>{abort.abort();reject(Error('expired'));},q.at+30000-current());
      });
      async function run(){
        normalized(initial,sample);
        check(await digest(initial)===q.initial&&await digest(sample)===q.source);
        async function fresh(){
          current();
          const {owner,epoch,control,cp}=structuredClone(await read.context(signal));
          check(owner===q.owner&&epoch===q.epoch&&cp.generation===q.generation&&
            await digest(cp.payload)===q.checkpoint&&exact(control,['4','25','32']));
          const vector=['4','25','32'].map(k=>[k,control[k]]);
          check(vector.every(([,v])=>exact(v,['mode','revision'])&&['START','STOP'].includes(v.mode)&&timestamp(v.revision))
            &&await digest(vector)===q.control);
          current();
          return {control,cp};
        }
        const {control,cp}=await fresh();
        const hash=await sha256(body);
        let tail=Promise.resolve(),seq=0,spent=0,open=true;
        // Serialize authorizations only. I/O can overlap after each signed ack.
        function spend(count){
          check(open&&!signal.aborted);
          const op=tail.then(async()=>{
            current();
            check(q.scope!=='4'&&Number.isSafeInteger(count)&&count>=1&&count<=4&&spent+count<=250);
            // Includes the independent two-authority and HTTPS checks
            // invoked from the planner. Manual START retains its own limit.
            if(['routine','bunny'].includes(q.scope)&&cp.healthRoom!==undefined)
              check(Number.isSafeInteger(cp.healthRoom)&&spent+count<=Math.max(2,cp.healthRoom));
            spent+=count;
            const sequence=++seq,raw=[hash,sequence,count].join('\n');
            const signature=await sign('sam-apex-debit-v1\n'+raw);
            current();
            const ack=await charge({sequence,count,signature});
            check(exact(ack,['signature']));
            await verify(broker,'sam-apex-debited-v1\n'+raw,ack.signature);
            current();
            return true;
          });
          tail=op;
          return op;
        }
        let replica;
        const corroborate=witness?(discover=>witness.confirm({request:hash,at:q.at,signal},discover,
          id=>{check(!replica);replica=id;})):null;
        const publication=witness?async()=>{
          const expected=Object.fromEntries(types.map(k=>[k,initial[k]?.records??[]]));
          await witness.confirm({request:await sha256('publication:'+hash),at:q.at,signal,publication:true},()=>expected);
        }:null;
        let round=0;
        const sourceSample=witness?.direct?async()=>{
          check(q.scope==='routine'&&++round<=4);
          current();
          return witness.confirm({request:await sha256('source:'+round+':'+hash),at:q.at,signal,source:true});
        }:undefined;
        const result=await evidence(read,q,initial,sample,control,cp,spend,signal,corroborate,publication,sourceSample);
        if(replica)result.replica=replica;
        if(witness)result.witnessProfile=witness.profile;
        open=false;
        await tail;
        await fresh();
        const response=JSON.stringify({challenge:q,result});
        check(bytes(response).length<=65536);
        const proof=await sign('sam-apex-observation-v1\n'+response);
        current();
        return {body:response,signature:proof};
      }
      return await Promise.race([run(),deadline]);
    }catch{throw Error('private observation held');}
    finally{abort.abort();clearTimeout(timer);}
  }};
}
