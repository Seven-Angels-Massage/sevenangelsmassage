# Apex cutover and recovery — offline candidate only

No production adapter, route, grant or change of owner is provisioned here.
Run from this directory: `node --test custody_rehearsal.test.mjs`. This uses
temporary SQLite files, disposable signatures, and simulated providers only.
A database close/reopen is not a power-loss test. The coordinator must have
one authoritative durable store; copying or resetting a live store is unsafe.

## Custody

- Controllers: distinct admission identities, no provider mutation credentials.
  Expose only the signed dispatch method of this candidate, not the private
  recovery handle. Keep direct writer/receipt routes off. Read-only monitors
  have no dispatch, operator or provider-write access.
- Private broker: fixed adapters for Cloudflare, deSEC bulk A+AAAA and inventory.
  Inject capabilities through trusted bootstrap only; never accept target
  URLs, payloads, grant IDs or receipts from a controller. Isolate credentials
  at the service boundary. A grant label is not proof of scope. Enforce exact
  apex record scope in the broker independently of zone-level provider rights.
- Separate approval and verification roles sign freeze and activation. The
  rehearsal simulates controller-grant turnover, not real provider revocation.

## Before a supervised handoff (not authorization)

1. Confirm exact deployed revision and current owner, control revisions, recovery
   inventory, both provider baselines, and rollback readiness. Inventory every
   legacy writer and shared secret consumer. Block if any are unknown.
2. Stop new admissions, drain jobs and processes, and independently confirm
   old direct grants cannot write. Revocation does not settle prior requests.
   Resolve every stage below before authorizing any new writer.
3. Freeze with two independent approvals. Re-read durable state, provider
   baselines and inventory. If anything changed, stay frozen. Activate only
   the named successor with fresh evidence. Verify previous and standby
   identities cannot mutate; verify monitoring and alert delivery separately.
4. Rollback uses the same drain, verification, freeze, and new authorization
   in reverse. Never re-enable a direct writer or reuse a prior authorization.

## Interrupted operation

- Reserved, no stage started: cancel only through the existing unstarted
  transition; re-read controls and replan. Never infer this from elapsed time.
- In flight, positive terminal response already logged: the private broker
  can call recoverAcknowledged(stage). It checks actor, epoch, source,
  target, stage and grant, reads back without resending, then rechecks state
  transactionally. Only a matching read can finish that stage. A superseded
  operation cannot complete normally. Recovery does not choose an owner.
- No logged acknowledgment (including a crash before sending), stale grant,
  mismatched receipt, uncertain stage or ambiguous response: HOLD. Preserve
  journal and ownership; do not retry a write, force a takeover, or overwrite
  inventory. If a read is unavailable, only a future read may be attempted.
  A mismatched read marks uncertainty. Escalate to the provider/operator;
  no automatic unlock or time-based exception exists.
- Acknowledgments rely on private adapters validating actual terminal success,
  not an accepted/queued response. Store only opaque digests in trusted storage.
  Matching GET, token denial, and a signed assertion alone are insufficient.

Production blockers: independent grant and drain evidence, real terminal receipt
semantics, protected durable storage, restricted transport, and a separately
approved supervised comparison. Do not use synthetic passes as cutover proof.

## Enrollment continuity and benchmark hold points

Use the private transferCustody transaction, not a controller RPC or the
fixture bootstrap. A reviewed initial enrollment must already exist. An
empty ledger, an old ledger without grant bindings, or a partially migrated
freeze must stay blocked. Never manufacture enrollment from a controller
name, workflow secret name, read-only GET or a fixture. A drifted baseline
requires investigation and separate reconciliation, not automatic rebasing.

- Persist the operator ledger and apex state together. Freeze binds the old
  three grant identifiers and three settled readbacks. Activation requires
  fresh matching observations of those same baselines and distinct new
  per-sink identifiers. Later freeze must deny the exact enrolled grants.
- Enforce the entire enrolled bundle on dispatch and recovery, including
  after a restart. Identifiers are not evidence that real credentials were
  loaded correctly. Independent credential inventory, revocation evidence,
  and actual external enforcement remain mandatory.
- Before timing live operations, prove that direct DNS secrets are no longer
  available to any client, including historical workflow reruns, preview,
  publication, scheduler and issue paths. Remove repository contents-write
  from clients and independently protect the recovery branch. Check external
  writers separately; source inspection cannot establish provider denial.
- Compare the same ordinary, Cloudflare and Bunny STOP/START pairs in that
  order, one owner at a time. Use the same control revision semantics, TTL,
  provider baselines and probe budget. Measure issue event to both API
  confirmations, inventory persistence, authoritative visibility and alert
  delivery separately. Verify restoration after every pair; stop on ambiguity,
  incomplete settlement, new controls, or drift. Do not infer resolver cache
  convergence from API confirmation. Synthetic timings are not live results.
