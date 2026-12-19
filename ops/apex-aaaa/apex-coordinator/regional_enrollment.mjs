// Private broker-side dry run. No installer, grant replacement, persistent
// write, signing-host secret, HTTP endpoint or activation path.
import {reviewStore} from './provider_binding.mjs';
import {check,digest,exact,same} from './native_inventory.mjs';
import {enrollmentReview} from './enrollment_review.mjs';
import {boundObserver,pinnedRoles,reviewCustody} from './native_custody.mjs';
import {reviewPrivateBaseline} from './private_baseline.mjs';
import {enrollmentGrant} from './recovery_binding.mjs';
import {actionsMaintenance} from './operator_handoff.mjs';
import {validateDeployment} from './regional_observer.mjs';

const brokerKeys=[
  'APEX_REQUEST_PUBLIC_KEY','APEX_OBSERVER_PUBLIC_KEY','APEX_AUDIT_PUBLIC_KEY',
  'APEX_WITNESS_PROFILE','APEX_OPERATOR_OBJECT_ID','APEX_PRIVATE_BROKER',
  'APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY',
  'APEX_PRIVATE_ADMISSION','APEX_REQUEST_SIGNING_PKCS8','APEX_PRIVATE_OBSERVER',
  'APEX_REVIEWED_REVISION','APEX_OPERATOR_ACCESS_BINDING','APEX_OPERATOR_EVIDENCE_BINDING',
  'APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY','APEX_ACTIONS_WAKE_KEY',
  'APEX_PRIVATE_ISSUE_READER','APEX_PRIVATE_CLOUDFLARE','APEX_RECOVERY_KEY_PIN',
  'APEX_RECOVERY_SERVICE','APEX_PRIVATE_DESEC','APEX_PRIVATE_CHAT','APEX_PRIVATE_HEARTBEAT'
];
function reviewHost(env,role){
  const labelled=Object.hasOwn(env,'APEX_RECOVERY_ROLE');
  const isolated=Object.hasOwn(env,'APEX_PROVIDER_SERVICE');
  const keys=isolated?[...brokerKeys.filter(k=>!['APEX_PRIVATE_CLOUDFLARE','APEX_PRIVATE_DESEC'].includes(k)),
    'APEX_PROVIDER_SERVICE']:brokerKeys;
  if(Object.hasOwn(env,'APEX_ORDINARY_ADMISSION')){
    check(isolated&&labelled&&env.APEX_ORDINARY_ADMISSION==='enabled'&&
      typeof env.APEX_RECOVERY_SERVICE?.replaceClaim==='function'&&
      typeof env.APEX_RECOVERY_SERVICE?.terminal==='function'&&
      typeof env.APEX_PROVIDER_SERVICE?.terminal==='function');
    keys.push('APEX_ORDINARY_ADMISSION');
  }
  check((!isolated||labelled)&&exact(env,labelled?[...keys,'APEX_RECOVERY_ROLE']:keys)&&
    (labelled?role!==undefined&&env.APEX_RECOVERY_ROLE===role:role===undefined&&env.APEX_RECOVERY_ROLE===undefined));
}
const hash=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x)&&!/^0+$/.test(x);

// The operator independently pins the full ordered history for one secret.
// Empty history is explicit first use. Never infer it from a failed read.
// Only propose the next digest. Committing it requires supervised turnover.
export async function rotationReview(history,expected,profile){
  const rows=structuredClone(history),{deployment:d,witness}=structuredClone(profile);
  validateDeployment(d);
  check(Array.isArray(rows)&&rows.length<1024&&hash(expected)&&await digest(rows)===expected);
  const candidate={version:d.version,release:d.release,witness};
  if(!same(rows.at(-1),candidate))rows.push(candidate);
  let version=0;
  const keys=new Set(),releases=new Set();
  for(const row of rows){
    check(exact(row,['version','release','witness'])&&hash(row.witness)&&
      row.version>version&&!keys.has(row.witness)&&!releases.has(row.release));
    validateDeployment({...d,version:row.version,release:row.release});
    keys.add(row.witness);releases.add(row.release);version=row.version;
  }
  return digest(rows);
}

export async function reviewRegionalEnrollment({env,input,objectId,oldGrants,probeHistory,drained,
  pins,expected,readHistory,reader,readControls,clock=Date.now}){
  try{
    const start=clock(),review=structuredClone(pins),anchors=structuredClone(expected);
    const role=env.APEX_RECOVERY_ROLE;
    check(role===undefined||role==='enrollment');
    const stage=structuredClone({input,objectId,oldGrants,probeHistory,drained});
    let last=start;
    function current(){
      const t=clock();
      check(Number.isSafeInteger(t)&&t>=last&&t>=stage.drained&&t-stage.drained<30000&&
        Math.floor(t/60000)===Math.floor(stage.probeHistory.at/60000));
      return last=t;
    }
    check(exact(anchors,['manifestDigest','history'])&&Object.values(anchors).every(hash)&&
      Number.isSafeInteger(start)&&start>=stage.drained&&review.epoch===1&&review.generation===1);
    function guard(){
      current();
      reviewHost(env,role);
      check(env.APEX_PRIVATE_ADMISSION==='disabled'&&
        same(review.profile,JSON.parse(env.APEX_WITNESS_PROFILE))&&
        review.profile.deployment.revision===env.APEX_REVIEWED_REVISION&&
        review.recoveryPin===env.APEX_RECOVERY_KEY_PIN&&
        !Object.values(pinnedRoles(env)).includes(review.profile.witness));
    }
    async function inspect(){
      guard();
      const history=structuredClone(await readHistory());
      const next=await rotationReview(history,anchors.history,review.profile);
      const otherPins=[...Object.values(pinnedRoles(env)),review.recoveryPin];
      check(!otherPins.includes(review.profile.witness)&&history.every(row=>!otherPins.includes(row.witness)));
      const report=await enrollmentReview({...stage,env,clock:current});
      check(report.manifestDigest===anchors.manifestDigest);
      guard();
      return {next,report};
    }
    const initial=await inspect();
    await reviewStore(env,stage.input,current);
    const observer=await boundObserver(env,pinnedRoles(env));
    const baseline=await reviewPrivateBaseline({input:stage.input,pins:review,recoveryRole:role,observer,readControls,
      clock:current,reader:{identify:()=>reader.identify(),async read(grant){
        // Recheck custody and rotation after preflight, before the only read.
        check(same(initial,await inspect()));
        return reader.read(grant);
      }}});
    await reviewStore(env,stage.input,current);
    check(same(await readControls(),stage.input.control)&&same(initial,await inspect()));
    const receipt=await digest({anchors,next:initial.next,baseline});
    guard();
    return Object.freeze({...initial.report,receipt,proposedHistory:initial.next,finished:last});
  }catch{throw Error('Regional enrollment review held');}
}

// Frozen handoff only. The existing budget stays in the broker. Validate the
// same pinned release and history without importing a second probe ledger.
export async function reviewRegionalTransfer({env,input,regional,manifest,history,body,
  authorization,generation,clock}){
  check(exact(regional,['pins','reader','readControls','readHistory'])&&hash(history));
  const pins=structuredClone(regional.pins),data=structuredClone(input);
  const {reader,readControls,readHistory}=regional;
  const drained=body.drain.evidence.at;
  const role=env.APEX_RECOVERY_ROLE;
  const paired=manifest.oldGrants.recovery===await enrollmentGrant();
  // Only the signed, frozen Actions maintenance path can select standby.
  if(paired||role!==undefined){
    check(paired&&role==='rollback'&&body.op==='activate'&&actionsMaintenance(body));
  }
  let last=drained;
  function current(){
    const t=clock();
    check(Number.isSafeInteger(t)&&t>=last&&t-drained<30000);
    return last=t;
  }
  async function inspect(){
    current();
    reviewHost(env,role);
    check(env.APEX_PRIVATE_ADMISSION==='disabled'&&
      pins.epoch===body.epoch+1&&pins.generation===generation&&
      same(pins.profile,JSON.parse(env.APEX_WITNESS_PROFILE))&&
      pins.recoveryPin===env.APEX_RECOVERY_KEY_PIN);
    const rows=structuredClone(await readHistory());
    check(await rotationReview(rows,history,pins.profile)===history&&
      rows.every(r=>![...Object.values(pinnedRoles(env)),pins.recoveryPin].includes(r.witness)));
    await reviewCustody(env,manifest);
    current();
  }
  await inspect();
  await reviewStore(env,data,current);
  const observer=await boundObserver(env,pinnedRoles(env));
  const baseline=await reviewPrivateBaseline({input:data,pins,recoveryRole:role,observer,readControls,
    owner:body.to,clock:current,reader:{identify:()=>reader.identify(),async read(grant){
      await inspect();
      return reader.read(grant);
    }}});
  await reviewStore(env,data,current);
  check(same(await readControls(),data.control));
  await inspect();
  const receipt=await digest({authorization,history,baseline,owner:body.to,epoch:pins.epoch,generation});
  return {authorization,history,receipt,finished:current()};
}
