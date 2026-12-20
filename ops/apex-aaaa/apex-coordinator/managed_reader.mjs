import {address,check,domain,family,fitCandidateCache,labels,managedSource,same,types,view} from './native_inventory.mjs';
import {regionalReader,bunnyAuthorities,bunnyBackup} from './regional_reader.mjs';

const owned=(rows,id,k)=>Object.values(rows).filter(r=>r.type===k&&r.comment===labels[id][k]).map(r=>r.content).sort();
const byType=(ips,k)=>ips.filter(ip=>family(ip)===k).sort();
const addRow=(id,k,ip)=>({type:k,name:domain,ttl:900,proxied:false,comment:labels[id][k],content:address(ip,k)});
const unique=xs=>[...new Set(xs)].sort();
function safePair(pair){
  for(const k of types){
    const ips=pair[k];
    check(Array.isArray(ips)&&ips.length>0&&same(ips,unique(ips)));
    for(const ip of ips)address(ip,k);
  }
  return pair;
}
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
// Routine only. A disjoint singleton replacing multiple managed A or AAAA records
// must survive independent ticks. This is never evidence authorizing a write.
const candidateKey='observer-cloud-candidate-v1';
function stableCandidate(kv,identity,now){
  const prior=kv.get(candidateKey);
  if(!identity){
    if(prior)kv.delete(candidateKey);
    return true;
  }
  if(!prior||!same(prior.identity,identity)||now<prior.last||now-prior.last>95000){
    kv.put(candidateKey,{identity,first:now,last:now,count:1});
    return false;
  }
  // Overlapping wakes must not advance the streak or extend a stale sample.
  if(now-prior.last<40000)return false;
  const count=Math.min(6,prior.count+1);
  kv.put(candidateKey,{identity,first:prior.first,last:now,count});
  return count===6&&now-prior.first>=300000;
}
export function managedReader({context,sourceReady,confirmChange,observations,send=fetch,clock=Date.now,delay=pause,
  resolve,regional=regionalReader({send,clock,delay})}){
  return {
    context,sourceReady,confirmChange,signedSource:true,
    edges:(...args)=>regional.edges(...args),
    manila:(...args)=>regional.manila(...args),
    bunnyRedirect:(...args)=>regional.bunnyRedirect(...args),
    async plan(scope,{initial,sample,control,cp},spend,signal,confirm,sourceSample=resolve){
      check(['routine','bunny'].includes(scope));
      const payload=structuredClone(cp.payload),b=payload.bunny,rows=view(sample);
      const now=clock(),stamp=new Date(now).toISOString();
      const add=[],retire=[],mirror=[];
      const seen=new Set();
      const prior=Object.keys(rows);
      for(const k of types){
        const expected=byType(prior,k);
        check(same(initial[k]?.records??[],expected)&&(!expected.length||initial[k].ttl===900));
      }
      function reconcile(id,desired){
        safePair(desired);
        for(const k of types){
          const old=owned(rows,id,k),next=desired[k];
          const plus=next.filter(ip=>!old.includes(ip));
          // Publish additions before a later signed overlap can retire old peers.
          if(plus.length){
            for(const ip of plus){
              check(!rows[ip]&&!mirror.includes(ip));
              add.push(addRow(id,k,ip));mirror.push(ip);
            }
          }else retire.push(...old.filter(ip=>!next.includes(ip)));
        }
      }
      async function cloud(){
        if(scope!=='routine')return;
        if(control['4'].mode!=='START'){
          if(observations)stableCandidate(observations,null,now);
          check(types.every(k=>!owned(rows,'4',k).length));return;
        }
        let seed;
        try{seed=safePair(await sourceSample(signal));}
        catch(e){if(observations)stableCandidate(observations,null,now);throw e;}
        const prior=Object.fromEntries(types.map(k=>[k,owned(rows,'4',k)]));
        const collapse=types.some(k=>prior[k].length>1&&seed[k].length===1&&!prior[k].includes(seed[k][0]));
        let streak;
        if(collapse){
          check(observations);
          const {owner,epoch}=await context();
          check(!signal.aborted);
          if(!stableCandidate(observations,{host:managedSource,owner,epoch,control:control['4'],prior,seed},now))return;
          streak=observations.get(candidateKey);
        }else if(observations)stableCandidate(observations,null,now);
        if(types.some(k=>!same(owned(rows,'4',k),seed[k]))){
          // Routine changes retain four observations with five-second gaps.
          // Explicit START never enters the timer path.
          try{
            for(let i=1;i<4;i++){
              await delay(5000);check(!signal.aborted&&same(seed,safePair(await sourceSample(signal))));
            }
            const desired=await confirm('4');
            check(!signal.aborted&&same(seed,desired)&&(!streak||same(streak,observations.get(candidateKey))));
            reconcile('4',desired);
          }catch(error){
            // A failed final round must not prime the next wake. Preserve a
            // newer observation if another wake has already replaced ours.
            if(streak&&same(streak,observations.get(candidateKey)))observations.delete(candidateKey);
            throw error;
          }
        }
        for(const k of types)payload[k].source=seed[k];
      }
      async function bunny(){
        const current=types.flatMap(k=>owned(rows,'25',k));
        check(b.eligibility_version===3);
        const changed=cp.control&&!same(cp.control['25'],control['25']);
        if(!changed)check(same(current.slice().sort(),Object.keys(b.published).sort()));
        if(changed){
          b.confirmed={};b.manila={};b.surveyed_at=null;
          b.published=Object.fromEntries(current.map(ip=>[ip,b.published[ip]??{failures:0,incident:false}]));
        }
        if(control['25'].mode!=='START'){check(!current.length&&scope==='routine');return;}
        const due=b.surveyed_at===null||now-Date.parse(b.surveyed_at)>=600000;
        check(b.surveyed_at===null||Date.parse(b.surveyed_at)<=now);
        let used=0;
        const reserve=async n=>{
          // An unstable answer can trigger additional rounds every minute.
          // Bound those too, before issuing any measurement.
          check(Number.isSafeInteger(cp.healthRoom)&&used+n<=Math.max(2,cp.healthRoom));
          used+=n;await spend(n);
        };
        for(const ip of current)seen.add(ip);
        const one=async(k,ns)=>{
          await reserve(1);
          const list=await regional.manila(k,ns,signal);
          if(list===null)return null;
          check(list?.length&&same(list,unique(list)));
          for(const ip of list)seen.add(address(ip,k));
          return list;
        };
        const readings=await Promise.all(types.map(async k=>{
          const pair=[...bunnyAuthorities];
          const sample=async i=>{
            let result=await one(k,pair[i]);
            if(result===null&&!pair.includes(bunnyBackup)){
              pair[i]=bunnyBackup;
              result=await one(k,bunnyBackup);
            }
            check(result!==null);
            return result;
          };
          const first=await sample(0);
          if(!same(first,owned(rows,'25',k))||!same(first,b.confirmed[k])){
            for(const slot of [1,0,1]){
              await delay(5000);check(!signal.aborted&&same(first,await sample(slot)));
            }
          }
          return [k,first];
        }));
        b.manila=Object.fromEntries(readings);b.checked_at=stamp;b.probe_minutes={};
        const desired=structuredClone(b.manila);
        const rotating=types.some(k=>!same(desired[k],owned(rows,'25',k)));
        if(rotating){
          // The signed two-authority START checks also verify both protocols.
          // Never infer a replacement from disjoint or incomplete answers.
          check(same(desired,await confirm('25')));
          reconcile('25',desired);
        }else if(due&&cp.healthRoom-used>=4*current.length){
          // Defer as a group if the entire survey cannot fit. Preserve
          // the old survey timestamp, health and incidents until observed.
          await Promise.all(types.map(async k=>{
            const feed=await regional.edges(k,signal);
            check(desired[k].every(ip=>feed.has(ip)));
          }));
          const checks=await Promise.all(current.map(async ip=>{
            await reserve(4);
            return [ip,await regional.health(ip,signal)];
          }));
          const health=Object.fromEntries(checks);
          for(const [ip,status] of checks){
            const record=b.published[ip],incident=record.incident;
            check(['fail','pass','unknown'].includes(status));
            record.failures=status==='fail'?Math.min(2,record.failures+1):0;
            record.incident=record.failures===2||incident&&status!=='pass';
            if(record.incident!==incident)payload.alerts.push({rrtype:family(ip),kind:record.incident?'https_failure':'https_recovery',
              records:[ip],added:[],removed:[]});
          }
          for(const k of types){
            const gone=desired[k].filter(ip=>b.published[ip].failures===2&&health[ip]==='fail');
            const peers=desired[k].filter(ip=>!gone.includes(ip));
            if(gone.length&&peers.length&&peers.every(ip=>health[ip]==='pass')){
              desired[k]=peers;delete b.confirmed[k];
            }
          }
          reconcile('25',desired);
          // Do not spend optional probes against a stale peer count.
          if(!changed&&cp.headroom-used>=6)await Promise.all(types.map(async k=>{
            await reserve(3);
            for(const ip of await regional.survey(k,signal))seen.add(address(ip,k));
          }));
          b.surveyed_at=stamp;
          for(const [ip,status] of checks){
            b.candidates[ip]??={first_seen:stamp};
            Object.assign(b.candidates[ip],{https:status,checked_at:stamp});
          }
        }
        for(const ip of seen){
          b.candidates[ip]??={first_seen:stamp,checked_at:null,https:'unknown'};
          b.candidates[ip].last_seen=stamp;
        }
        for(const k of types)if(same(desired[k],b.manila[k]))b.confirmed[k]=desired[k];
        const retained=new Set([...seen,...Object.values(b.reported_publication??{}).flat()]);
        const extra=Object.keys(b.candidates).filter(ip=>!retained.has(ip))
          .sort((x,y)=>b.candidates[y].last_seen.localeCompare(b.candidates[x].last_seen));
        const pinned=Object.keys(b.candidates).length-extra.length;
        check(pinned<=256);
        for(const ip of extra.slice(256-pinned))delete b.candidates[ip];
      }
      await Promise.all([cloud(),bunny()]);
      check(!signal.aborted&&payload.alerts.length<=64);
      const target={...rows};
      for(const ip of retire)delete target[ip];
      for(const row of add)target[row.content]=row;
      const published=types.flatMap(k=>owned(target,'25',k));
      b.published=Object.fromEntries(published.map(ip=>[ip,b.published[ip]??{failures:0,incident:false}]));
      // Only the signed witness can advance reported_publication.
      // Keep the last confirmed values across an addition or retirement.
      if(scope==='routine')for(const k of types){
        const managed=owned(target,'4',k),all=byType(Object.keys(target),k);
        const p=payload[k];
        p.desec_managed=managed;
        p.providers={cloudflare:managed,desec:all};
        p.control=control['4'].mode==='START'?'open':'closed';
        if(p.control==='closed')p.source=null;
        p.baseline=all.filter(ip=>!managed.includes(ip));
        p.known_desec=unique([...(p.known_desec??[]),...managed]);
        if(k==='A'&&(add.length||retire.length))p.publication_verified=false;
      }
      fitCandidateCache(payload,seen);
      add.sort((a,b)=>a.content<b.content?-1:1);
      return {add,retire:retire.sort(),mirror:mirror.sort(),checkpoint:{generation:cp.generation,payload}};
    }
  };
}
