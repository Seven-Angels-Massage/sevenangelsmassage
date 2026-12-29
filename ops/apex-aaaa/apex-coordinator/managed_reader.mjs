import {DNS_TTL,address,check,domain,family,fitCandidateCache,labels,managedSource,same,types,view} from './native_inventory.mjs';
import {regionalReader,bunnyAuthorities,bunnyBackup} from './regional_reader.mjs';

const owned=(rows,id,k)=>Object.values(rows).filter(r=>r.type===k&&r.comment===labels[id][k]).map(r=>r.content).sort();
const byType=(ips,k)=>ips.filter(ip=>family(ip)===k).sort();
const addRow=(id,k,ip)=>({type:k,name:domain,ttl:DNS_TTL,proxied:false,comment:labels[id][k],content:address(ip,k)});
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
// Only the automatic planner can build a streak. Its witnesses are still
// required on promotion. An overlap changes prior, so retirement starts over.
const cloudKey='observer-cloud-candidate-v1',bunnyKey='observer-bunny-candidate-v1';
function stableCandidate(kv,candidateKey,identity,now){
  const prior=kv.get(candidateKey);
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
        check(same(initial[k]?.records??[],expected)&&(!expected.length||initial[k].ttl===DNS_TTL));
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
      const inventory=id=>Object.fromEntries(types.map(k=>[k,owned(rows,id,k)]));
      function clear(key,expected){
        const current=observations?.get(key);
        if(current&&(!expected||same(current,expected)))observations.delete(key);
      }
      const own=new Map();
      async function guard(key,id,prior,seed,reason){
        check(observations);
        const {owner,epoch}=await context();
        check(!signal.aborted&&['actions','northflank'].includes(owner)&&Number.isSafeInteger(epoch)&&epoch>0);
        const identity={host:id==='4'?managedSource:'manila',owner,epoch,control:control[id],prior,seed,reason};
        // Time the completed observation, not when the wake began.
        const at=clock();
        check(Number.isSafeInteger(at)&&at>=now);
        const ready=stableCandidate(observations,key,identity,at);
        const record=observations.get(key);
        own.set(key,record);
        return ready?record:null;
      }
      function finish(key,streak,id,desired){
        check(!signal.aborted&&same(streak,observations.get(key)));
        clear(key,streak);
        reconcile(id,desired);
      }
      async function cloud(){
        if(scope!=='routine')return;
        const prior=inventory('4');
        if(control['4'].mode!=='START'){
          clear(cloudKey);
          check(types.every(k=>!prior[k].length));return;
        }
        const seed=safePair(await sourceSample(signal));
        if(same(prior,seed))clear(cloudKey);
        else{
          const streak=await guard(cloudKey,'4',prior,seed,'rotation');
          if(!streak)return;
          for(let i=1;i<4;i++){
            await delay(5000);check(!signal.aborted&&same(seed,safePair(await sourceSample(signal))));
          }
          const desired=await confirm('4');
          check(same(seed,desired));
          finish(cloudKey,streak,'4',desired);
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
        if(control['25'].mode!=='START'){clear(bunnyKey);check(!current.length&&scope==='routine');return;}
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
          return {k,first,sample};
        }));
        const prior=inventory('25');
        b.manila=Object.fromEntries(readings.map(({k,first})=>[k,first]));
        b.checked_at=stamp;b.probe_minutes={};
        const desired=structuredClone(b.manila),rotating=!same(desired,prior);
        let quarantined=false;
        const rotation=rotating&&await guard(bunnyKey,'25',prior,desired,'rotation');
        if(!rotating||rotation)await Promise.all(readings.map(async({k,first,sample})=>{
          if(!same(first,prior[k])||!same(first,b.confirmed[k])){
            for(const slot of [1,0,1]){
              await delay(5000);check(!signal.aborted&&same(first,await sample(slot)));
            }
          }
        }));
        // Survey evidence can start a quarantine timer. A cached failure
        // can maintain that proposal, but can never authorize a removal.
        function quarantine(health){
          const target=structuredClone(prior);
          for(const k of types){
            const gone=prior[k].filter(ip=>b.published[ip].failures===2&&health[ip]==='fail');
            const peers=prior[k].filter(ip=>!gone.includes(ip));
            if(gone.length&&peers.length&&peers.every(ip=>health[ip]==='pass'))target[k]=peers;
          }
          return target;
        }
        async function survey(){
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
          // Do not spend optional probes against a stale peer count.
          if(due&&!changed&&Math.min(cp.headroom,cp.healthRoom)-used>=6)await Promise.all(types.map(async k=>{
            await reserve(3);
            for(const ip of await regional.survey(k,signal))seen.add(address(ip,k));
          }));
          b.surveyed_at=stamp;
          for(const [ip,status] of checks){
            b.candidates[ip]??={first_seen:stamp};
            Object.assign(b.candidates[ip],{https:status,checked_at:stamp});
          }
          return quarantine(health);
        }
        if(rotating){
          if(rotation){
            check(same(desired,await confirm('25')));
            finish(bunnyKey,rotation,'25',desired);
          }
        }else{
          const room=cp.healthRoom-used>=4*current.length;
          const fresh=due&&room;
          const proposal=fresh?await survey():quarantine(Object.fromEntries(current.map(ip=>{
            const c=b.candidates[ip];
            return [ip,c?.checked_at===b.surveyed_at?c?.https:'unknown'];
          })));
          if(same(proposal,prior)||due&&!room)clear(bunnyKey);
          else{
            const streak=await guard(bunnyKey,'25',prior,proposal,'quarantine');
            if(streak){
              if(room&&(fresh||same(proposal,await survey()))){
                finish(bunnyKey,streak,'25',proposal);quarantined=true;
                for(const k of types)if(!same(proposal[k],prior[k]))delete b.confirmed[k];
              }else clear(bunnyKey,streak);
            }
          }
        }
        for(const ip of seen){
          b.candidates[ip]??={first_seen:stamp,checked_at:null,https:'unknown'};
          b.candidates[ip].last_seen=stamp;
        }
        if(!quarantined&&(!rotating||rotation))for(const k of types)b.confirmed[k]=desired[k];
        const retained=new Set([...seen,...Object.values(b.reported_publication??{}).flat()]);
        const extra=Object.keys(b.candidates).filter(ip=>!retained.has(ip))
          .sort((x,y)=>b.candidates[y].last_seen.localeCompare(b.candidates[x].last_seen));
        const pinned=Object.keys(b.candidates).length-extra.length;
        check(pinned<=256);
        for(const ip of extra.slice(256-pinned))delete b.candidates[ip];
      }
      async function observe(key,run){
        try{await run();}
        catch(error){
          // Do not erase a newer independent wake when a delayed sample fails.
          if(own.has(key))clear(key,own.get(key));
          else if(observations?.get(key)?.last<=now)clear(key);
          throw error;
        }
      }
      await Promise.all([observe(cloudKey,cloud),observe(bunnyKey,bunny)]);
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
