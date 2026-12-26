// Read-only installer checks. Do not bind to a Worker or a controller.
// Supply an independently reviewed commit, public pins and actual readbacks.
// No token issuance, deployment, storage initialization or traffic changes.
import {check,digest,same,exact} from './native_inventory.mjs';
import {sha256} from './operator_handoff.mjs';
import {reviewedPin} from './recovery_binding.mjs';
import {witnessProfile} from './private_witness.mjs';
import {rotationReview} from './regional_enrollment.mjs';
import {empty} from './first_enrollment.mjs';
import {observerIdentity} from './observer_runtime.mjs';

const sourceHash='886ecb09be0bf2d7249afe25eced17a8c11efe74c98b794c2fdae1c189ce3def';
const release='sam-apex-ipv6-witness-prod-04';
const hash=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)&&!/^0+$/.test(s);
export async function maintenancePlan({revision,profile,source}){
  const config=structuredClone(profile);
  check(typeof source==='string'&&await sha256(source)===sourceHash&&
    config.deployment?.release==='sam-apex-ipv6-witness-prod-03'&&config.deployment.version===1);
  await witnessProfile(config);
  config.deployment={...config.deployment,release,revision};
  const identity=await witnessProfile(config);
  const common={APEX_REVIEWED_REVISION:revision,APEX_WITNESS_PROFILE:JSON.stringify(config),
    APEX_OBSERVER_PUBLIC_KEY:config.observer};
  const broker=role=>({...common,APEX_PRIVATE_ADMISSION:'disabled',
    APEX_RECOVERY_ROLE:role,APEX_RECOVERY_KEY_PIN:reviewedPin(role)});
  const plan={enrollment:broker('enrollment'),rollback:broker('rollback'),observer:common,
    regional:{APEX_REVIEWED_REVISION:revision},identity,
    witness:{revision,release,sourceHash,tag:'prod04',region:'us-central1',requestBased:true,
      service:{min:0,max:2},instances:{min:0,max:2},concurrency:1,
      traffic:{'sam-apex-ipv6-witness-00001-tk7':100,'sam-apex-ipv6-witness-prod-02':0,
        'sam-apex-ipv6-witness-prod-03':0,[release]:0},
      tags:{prod:'sam-apex-ipv6-witness-prod-02',prod03:'sam-apex-ipv6-witness-prod-03',prod04:release},
      env:{SAM_DUAL_WITNESS:'enabled',SAM_AUTHORITY_DNS:'enabled',SAM_WITNESS_VERSION:'1',
        SAM_OBSERVER_PIN:config.observer,SAM_WITNESS_PIN:config.witness}}};
  return {plan,digest:await digest(plan),installed:false};
}

// A plan digest identifies the public projections. A matching projection
// alone says nothing about capacity, IAM, eligibility or replica placement.
export async function reviewMaintenance(input,actual,expected){
  const observed=structuredClone(actual);
  const result=await maintenancePlan(input);
  check(result.digest===expected&&same(observed,result.plan));
  return {digest:expected,installed:false};
}

// Local to the intended object. Require a complete history from an
// independent source and its separate operator pin. Never synthesize [].
export async function inspectEnrollment(ctx,env,{readHistory,historyPin,profile}){
  const {storage}=ctx,config=structuredClone(profile);
  const guard=()=>check(env.APEX_PRIVATE_ADMISSION==='disabled'&&
    ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1'))&&
    hash(env.APEX_OPERATOR_OBJECT_ID)&&ctx.id.toString()===env.APEX_OPERATOR_OBJECT_ID&&
    config.deployment.release===release&&env.APEX_REVIEWED_REVISION===config.deployment.revision&&
    same(config,JSON.parse(env.APEX_WITNESS_PROFILE)));
  guard();await witnessProfile(config);
  const proposed=await rotationReview(await readHistory(),historyPin,config);
  check(await storage.getAlarm()===null);
  guard();check(empty(storage));
  return {proposed,installed:false};
}

// A revision change also changes the observer identity. Review in place.
// No prepareObserver, SQL mutation, replay reset or replacement namespace.
export async function inspectObserver(ctx,current,next,pin){
  const old=await observerIdentity(ctx,current),proposed=await observerIdentity(ctx,next);
  const prior=JSON.parse(current.APEX_WITNESS_PROFILE),future=JSON.parse(next.APEX_WITNESS_PROFILE);
  check(old===pin&&future.deployment.release===release&&
    same({...prior,deployment:{...prior.deployment,revision:next.APEX_REVIEWED_REVISION,release}},future)&&
    current.APEX_REQUEST_PUBLIC_KEY===next.APEX_REQUEST_PUBLIC_KEY&&
    current.APEX_AUDIT_PUBLIC_KEY===next.APEX_AUDIT_PUBLIC_KEY&&await ctx.storage.getAlarm()===null);
  const {kv}=ctx.storage,claims=kv.get('observer-claims-v1');
  check(kv.get('observer-installation-v2')===old&&!kv.get('apex-v1')&&!kv.get('native-pins-v1')&&
    exact(claims,['last','entries'])&&Number.isSafeInteger(claims.last)&&claims.last>=0&&
    Array.isArray(claims.entries)&&claims.entries.length<=256&&
    new Set(claims.entries.map(e=>e.nonce)).size===claims.entries.length&&
    claims.entries.every(e=>exact(e,['nonce','until'])&&hash(e.nonce)&&Number.isSafeInteger(e.until)&&e.until>0));
  return {proposed,replayDigest:await digest(claims),installed:false};
}
