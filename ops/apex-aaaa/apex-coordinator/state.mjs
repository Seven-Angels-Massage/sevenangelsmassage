// Durable apex-only admission state machine. No DNS, secrets, timers or I/O.
// All calls are private and require an authenticated/admitted actor at the
// future transport boundary. "operator" is NOT an externally trusted claim.
const ISSUES = ["4", "25", "32"];
const WRITERS = ["actions", "northflank"];
const HASH = /^[a-f0-9]{64}$/;
const REV = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
function requireThat(ok, reason) { if (!ok) throw new Error(reason); }
function hash(value) { return typeof value === "string" && HASH.test(value); }
function writer(actor) { return WRITERS.includes(actor); }
// The trusted planner supplies normalized ordinary records independently of
// the mutable recovery inventory. Keep exact ownership data in the lock;
// digest alone cannot reconstruct a deletion after the storage sink wins.
function checkpoint(value) {
  requireThat(exactKeys(value, ["digest","records"]) && hash(value.digest)
    && Array.isArray(value.records) && value.records.length <= 128, "invalid ordinary checkpoint");
  const records = value.records.map(r => {
    requireThat(typeof r === "string" && r.length <= 45 && /^[0-9a-f:.]+$/.test(r),
      "invalid ordinary address evidence");
    return r;
  });
  requireThat(new Set(records).size === records.length, "duplicate ordinary address evidence");
  return {digest:value.digest,records:records.sort()};
}
function revision(s) {
  return typeof s === "string" && REV.test(s) && Number.isFinite(Date.parse(s))
    && new Date(s).toISOString() === s.replace("Z", ".000Z");
}
function exactKeys(o, keys) {
  return o !== null && typeof o === "object" && !Array.isArray(o)
    && Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o,k));
}
function control(value) {
  requireThat(exactKeys(value, ISSUES), "complete issue vector required");
  return Object.fromEntries(ISSUES.map(k => {
    const v = value[k];
    requireThat(exactKeys(v, ["revision","mode"]) && revision(v.revision)
      && ["START","STOP"].includes(v.mode), "invalid issue revision");
    return [k, {revision:v.revision, mode:v.mode}];
  }));
}
function equal(a,b) { return JSON.stringify(a) === JSON.stringify(b); }
function advance(previous, next) {
  for (const k of ISSUES) {
    requireThat(next[k].revision >= previous[k].revision, "stale issue vector");
    requireThat(next[k].revision !== previous[k].revision || next[k].mode === previous[k].mode,
      "conflicting issue revision");
  }
}
export function initialState() {
  return {version:1, epoch:0, owner:null, observed:null, applied:null,
    active:null, last:null, handoff:null, ordinaryCheckpoint:null};
}
function nextEpoch(s) {
  requireThat(Number.isSafeInteger(s.epoch) && s.epoch < Number.MAX_SAFE_INTEGER, "epoch overflow");
  return ++s.epoch;
}
// Private caller must verify live provider settlement and stopped/fenced
// previous writer before submitting the operator's evidence. Digest is an
// audit reference, NOT proof by itself.
function operator(actor) { requireThat(actor === "operator", "operator only"); }
function active(s, actor, epoch) {
  requireThat(writer(actor) && s.owner === actor && s.active?.epoch === epoch
    && s.active.actor === actor, "exclusive reservation required");
  return s.active;
}
function fresh(s, a) {
  requireThat(equal(a.control, s.observed), "operation superseded by issue change");
}
function pending(s,k) { return !equal(s.observed[k], s.applied[k]); }
function stages(kind, issue, mode) {
  if (kind === "ordinary-normal") return ["recovery","desec"];
  // Existing managed switch/routine may write both providers; each stage
  // is a grouped verified result, not authority to bypass provider guards.
  if (kind === "routine") return ["cloudflare","desec"];
  if (issue === "32") return mode === "STOP"
    ? ["recovery","cloudflare","desec"] : ["cloudflare","desec","recovery"];
  return ["cloudflare","desec"];
}
// Only these ordering dependencies are introduced; START/STOP never invoke
// the independent normal-operation fan-out executor. Keep existing provider
// concurrency, with recovery snapshot first on STOP and finalize last on START.
function dependencies(a, stage) {
  if (a.kind !== "switch" || a.issue !== "32") return [];
  if (a.mode === "STOP" && stage !== "recovery") return ["recovery"];
  if (a.mode === "START" && stage === "recovery") return ["cloudflare","desec"];
  return [];
}
function getPlan(input, expected) {
  const hasJournal = input !== null && typeof input === "object" && Object.hasOwn(input,"journal");
  requireThat(exactKeys(input, ["source","targets","ordinaryCheckpoint",...(hasJournal ? ["journal"] : [])])
    && hash(input.source) && exactKeys(input.targets, expected)
    && (input.ordinaryCheckpoint === null || typeof input.ordinaryCheckpoint === "object"),
    "invalid intent");
  // Exact target hashes are for normalized full provider readbacks, including
  // metadata and both families. The private adapter can include the exact
  // bounded journal; legacy synthetic fixtures supply hashes only.
  const targets = Object.fromEntries(expected.map(k => {
    requireThat(hash(input.targets[k]), "invalid target digest");
    return [k,input.targets[k]];
  }));
  const plan = {source:input.source, targets, ordinaryCheckpoint:input.ordinaryCheckpoint === null ? null : checkpoint(input.ordinaryCheckpoint)};
  if (hasJournal) {
    // Private adapter only. Bound exact recovery intent; no credentials
    // or external request bodies outside the validated apex plan.
    requireThat(exactKeys(input.journal, ["before","initial","targets","detail"])
      && exactKeys(input.journal.targets,expected)
      && exactKeys(input.journal.initial,["A","AAAA"])
      && new TextEncoder().encode(JSON.stringify(input.journal)).length <= 48*1024,
      "invalid or oversized exact recovery journal");
    plan.journal = structuredClone(input.journal);
  }
  return plan;
}
// A denial, matching GET or signed assertion cannot close an outstanding
// DNS or inventory operation. Only a verified stage or one never begun is eligible.
export function providerStagesClear(activePlan) {
  return ['cloudflare','desec','recovery'].every(k=>{
    const expected=Object.hasOwn(activePlan.plan.targets,k);
    const present=Object.hasOwn(activePlan.stages,k);
    return expected===present && (!present || ['reserved','verified'].includes(activePlan.stages[k]));
  });
}

export function transition(previous, actor, command) {
  requireThat(previous?.version === 1 && command && typeof command === "object", "invalid state or command");
  const s = structuredClone(previous);
  const {op, epoch} = command;
  let result = {};
  switch (op) {
    case "status":
      requireThat(writer(actor) || actor === "operator", "unknown actor");
      return {state:previous,result:structuredClone(s)};
    case "activate": {
      operator(actor);
      requireThat(s.owner === null && s.active === null && epoch === s.epoch, "not frozen or stale epoch");
      requireThat(writer(command.owner) && hash(command.evidence),
        "verified enrollment evidence required");
      const baseline = control(command.control);
      if (s.observed) advance(s.observed, baseline);
      s.owner = command.owner;
      s.observed = baseline;
      s.applied = structuredClone(baseline);
      s.ordinaryCheckpoint = checkpoint(command.ordinaryCheckpoint);
      s.handoff = {to:s.owner, evidence:command.evidence};
      result.epoch = nextEpoch(s);
      break;
    }
    case "freeze":
      operator(actor);
      requireThat(s.owner !== null && !s.active && epoch === s.epoch && hash(command.evidence),
        "active or unverified writer cannot be frozen");
      s.handoff = {from:s.owner,evidence:command.evidence};
      s.owner = null;
      result.epoch = nextEpoch(s);
      break;
    case "observe": {
      requireThat(writer(actor) && s.owner === actor && s.observed, "not admitted owner");
      const observed = control(command.control);
      advance(s.observed, observed);
      // An in-flight operation stays reserved, but later guards will reject.
      if (equal(s.observed,observed)) return {state:previous,result:{epoch:s.epoch}};
      s.observed = observed;
      result.epoch = s.epoch;
      break;
    }
    case "reserve": {
      requireThat(writer(actor) && actor === s.owner && s.active === null && epoch === s.epoch,
        "writer busy, not owner or stale epoch");
      const c = control(command.control);
      requireThat(equal(c,s.observed), "stale issue vector");
      const {kind,issue,mode} = command;
      requireThat(["switch","routine","ordinary-normal"].includes(kind), "unknown operation");
      if (kind === "switch") {
        requireThat(ISSUES.includes(issue) && c[issue].mode === mode && pending(s,issue),
          "switch already applied or superseded");
      } else {
        requireThat(issue === null && mode === null && ISSUES.every(k => !pending(s,k)),
          "routine waits for pending switch");
      }
      if (!(kind === "switch" && mode === "STOP"))
        requireThat(!ISSUES.some(k => pending(s,k) && c[k].mode === "STOP"), "pending STOP takes priority");
      if (kind === "ordinary-normal")
        requireThat(c["32"].mode === "START" && s.ordinaryCheckpoint, "ordinary not confirmed active");
      const expected = stages(kind,issue,mode);
      const plan = getPlan(command.plan,expected);
      requireThat((kind === "ordinary-normal" || (kind === "switch" && issue === "32"))
        ? plan.ordinaryCheckpoint !== null && command.previousOrdinaryCheckpoint === s.ordinaryCheckpoint.digest
        : plan.ordinaryCheckpoint === null, "ordinary ownership mismatch");
      const id = nextEpoch(s);
      s.active = {epoch:id, actor, kind, issue, mode, control:c, plan,
        stages:Object.fromEntries(expected.map(k => [k,"reserved"]))};
      result.epoch = id;
      break;
    }
    case "begin-stage": {
      const a = active(s,actor,epoch);
      fresh(s,a);
      requireThat(command.source === a.plan.source && a.stages[command.stage] === "reserved",
        "source changed or stage already admitted");
      requireThat(dependencies(a,command.stage).every(k => a.stages[k] === "verified"),
        "transition recovery order");
      a.stages[command.stage] = "in-flight";
      result.admitted = true;
      break;
    }
    case "guard": {
      const a = active(s,actor,epoch);
      fresh(s,a);
      requireThat(command.source === a.plan.source && a.stages[command.stage] === "in-flight",
        "source or mutation admission mismatch");
      return {state:previous,result:{admitted:true}};
    }
    case "receipt": {
      const a = active(s,actor,epoch);
      const stage = command.stage;
      requireThat(a.stages[stage] === "in-flight", "no in-flight stage");
      // Record results even if superseded; no later complete on stale vector.
      // A timeout/unknown response is permanently held for operator recovery.
      a.stages[stage] = command.readback === a.plan.targets[stage] && hash(command.readback)
        ? "verified" : "uncertain";
      result.status = a.stages[stage];
      break;
    }
    case "complete": {
      const a = active(s,actor,epoch);
      fresh(s,a);
      requireThat(command.source === a.plan.source && Object.values(a.stages).every(v=>v === "verified"),
        "incomplete or uncertain readbacks");
      if (a.kind === "switch") s.applied[a.issue] = structuredClone(a.control[a.issue]);
      if (a.plan.ordinaryCheckpoint) s.ordinaryCheckpoint = a.plan.ordinaryCheckpoint;
      s.last = {...a, outcome:"verified"};
      s.active = null;
      result.epoch = nextEpoch(s);
      break;
    }
    case "cancel-unstarted": {
      const a = active(s,actor,epoch);
      requireThat(Object.values(a.stages).every(v=>v === "reserved"), "mutation may have started");
      s.last = {...a,outcome:"cancelled-unstarted"};
      s.active = null;
      result.epoch = nextEpoch(s);
      break;
    }
    case "recover-to-frozen": {
      operator(actor);
      requireThat(s.active?.epoch === epoch && hash(command.evidence), "exact held operation and evidence required");
      requireThat(providerStagesClear(s.active), "unresolved DNS or inventory stage");
      // Only an independent, privileged operator may invoke this after
      // positively draining/fencing the previous writer and resolving every
      // ambiguous provider write. No timeout, retries, or automatic takeover.
      s.last = {...s.active,outcome:"operator-recovered",evidence:command.evidence};
      s.handoff = {from:s.owner,evidence:command.evidence};
      s.active = null;
      s.owner = null;
      result.epoch = nextEpoch(s);
      break;
    }
    default: throw new Error("unknown command");
  }
  return {state:s,result};
}
