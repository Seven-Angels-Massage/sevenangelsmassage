import {routineOperation} from './routine_store.mjs';
// Only private, independently validated observations may populate these
// records. No controller method can supply, write or refresh them.
import {DNS_TTL,labels,address,check,digest,family,same,types} from './native_inventory.mjs';
function published(bunny){
  const entries=bunny.published;
  check(entries&&typeof entries==='object'&&!Array.isArray(entries));
  return Object.entries(entries).map(([ip,status])=>{
    check(Number.isInteger(status.failures)&&status.failures>=0&&status.failures<=2&&
      typeof status.incident==='boolean');
    return address(ip,family(ip));
  });
}
function history(cp,issue){
  const p=cp.payload;
  const values=issue==='4'?types.flatMap(k=>p[k].desec_managed??[]):
    [...published(p.bunny),...Object.values(p.bunny.reported_publication).flat()];
  return [...new Set(values.map(ip=>address(ip,family(ip))))];
}
export async function localEvidence(storage,input,now=Date.now()){
  const kv=storage.kv;
  if(input.kind==='auxiliary'){
    const c=input.command;
    if(['checkpoint-seed','checkpoint-save','notification-import','notification-monthly'].includes(c.op)){
      const proof=kv.get('native-approved-v1:'+c.op);
      return !!proof&&proof.epoch===input.state.epoch&&proof.owner===input.state.owner&&
        Number.isSafeInteger(proof.at)&&proof.at<=now&&now-proof.at<=30000&&proof.digest===await digest(c);
    }
    return /^(notification-|report-|routine-report-|cycle-)/.test(c.op);
  }
  const cp=kv.get('routine-checkpoint-v1');
  check(cp&&Number.isSafeInteger(cp.generation)&&cp.generation>0);
  // A manual STOP uses last verified ownership without a discovery delay.
  if(input.kind==='switch'&&input.mode==='STOP')return {history:history(cp,input.issue)};
  const id=input.kind==='routine'?(input.scope==='bunny'?'bunny':'routine'):input.issue;
  const proof=kv.get('native-eligibility-v1:'+id);
  check(proof&&proof.owner===kv.get('apex-v1').owner&&proof.epoch===input.epoch&&proof.generation===cp.generation&&
    Number.isSafeInteger(proof.at)&&proof.at<=now&&now-proof.at<=30000&&
    same(proof.control,input.control)&&proof.source===await digest(input.before)&&
    proof.initial===await digest(input.initial));
  if(input.kind==='routine'){
    check(proof.scope===id&&proof.routine.checkpoint.generation===cp.generation);
    if(id==='bunny'){
      const {retire,add,mirror,checkpoint}=proof.routine;
      const bunny=r=>r&&r.comment===labels['25'][r.type];
      const owned=Object.values(input.before).map(([,r])=>r).filter(bunny).map(r=>r.content);
      const next=owned.filter(ip=>!retire.includes(ip)).concat(add.map(r=>r.content));
      check(same(owned.sort(),published(cp.payload.bunny).sort())&&
        same(next.sort(),published(checkpoint.payload.bunny).sort())&&
        types.every(k=>input.initial[k]?.ttl===DNS_TTL&&same(input.initial[k].records,
          Object.keys(input.before).filter(ip=>input.before[ip][1].type===k).sort())));
      check(input.control['25'].mode==='START'&&types.every(k=>same(checkpoint.payload[k],cp.payload[k]))&&
        retire.every(ip=>bunny(input.before[ip]?.[1]))&&add.every(bunny)&&
        mirror.every(ip=>bunny(input.before[ip]?.[1]??add.find(r=>r.content===ip))));
    }
  }
  return input.kind==='routine'?proof.routine:{desired:proof.desired};
}

// Private observer adapter only. Never expose as a controller RPC.
// The observer is responsible for DNS, endpoint and publication probes.
export async function recordObservation(storage,input,observe,clock=Date.now){
  const {kv}=storage, cp=kv.get('routine-checkpoint-v1'), start=clock();
  const {epoch,control,before,initial,issue,kind,scope}=structuredClone(input);
  const id=kind==='routine'?scope:issue;
  const current=()=>{
    const s=kv.get('apex-v1');
    check(s.owner&&s.active===null&&s.epoch===epoch&&same(s.observed,control)&&
      same(cp,kv.get('routine-checkpoint-v1'))&&cp.generation>0);
    if(kind==='routine')check(['routine','bunny'].includes(scope)&&same(s.applied,control));
    else check(kind==='switch'&&input.mode==='START'&&['4','25'].includes(issue)&&
      control[issue].mode==='START'&&!same(s.applied[issue],control[issue]));
    return s.owner;
  };
  const owner=current();
  // A failed refresh must not leave a previous approval usable.
  const key='native-eligibility-v1:'+id;
  const marker=crypto.randomUUID();
  kv.put(key,{pending:marker});
  let spent=0;
  const reserve=count=>storage.transactionSync(()=>{
    check(current()===owner&&kv.get(key)?.pending===marker&&clock()-start<=30000);
    const result=routineOperation(kv,kv.get('apex-v1'),{op:'probe-reserve',epoch,control,
      scope:kind==='routine'?'routine':'start',count},owner,clock());
    check(result?.reserved===true);
    spent+=count;
    return true;
  });
  const result=structuredClone(await observe(structuredClone(input),structuredClone(cp),reserve));
  const proof={epoch,owner,generation:cp.generation,control,source:await digest(before),initial:await digest(initial),at:start};
  check(result.sourceReady===true&&result.publicationVerified===true);
  if(id==='25'||kind==='routine'&&control['25'].mode==='START')check(spent>0);
  const verify=(ip,type,group)=>{
    address(ip,type);
    const v=result.verified[ip];
    check(v?.issue===group&&v.dns===true&&v.https===true&&v.redirect===true&&v.quarantined===false);
  };
  if(kind==='switch'){
    for(const k of types){
      const ips=result.desired[k];
      check(Array.isArray(ips)&&ips.length&&new Set(ips).size===ips.length);
      for(const ip of ips)verify(ip,k,id);
    }
    proof.desired=result.desired;
  }else{
    proof.scope=id;
    proof.routine=result.routine;
    const {add,retire,mirror,checkpoint}=result.routine;
    check(checkpoint.generation===cp.generation);
    for(const row of add){
      const group=Object.keys(labels).find(k=>labels[k][row.type]===row.comment);
      check(group&&mirror.includes(row.content)&&control[group].mode==='START');
      verify(row.content,row.type,group);
    }
    for(const ip of retire)check(result.retirementVerified?.[ip]===true);
    for(const ip of mirror){
      const r=before[ip]?.[1];
      if(r&&!initial[r.type]?.records.includes(ip)){
        const group=Object.keys(labels).find(k=>labels[k][r.type]===r.comment);
        check(group);verify(ip,r.type,group);
      }
    }
  }
  storage.transactionSync(()=>{
    const now=clock();
    check(kv.get(key)?.pending===marker&&current()===owner&&now>=start&&now-start<=30000);
    kv.put(key,proof);
  });
}
