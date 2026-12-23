# Apex cutover and recovery — private Cloudflare broker candidate

> [SAM Apex Control Map v1.0 RC2](../RC2-WITNESSES.md) governs new development. Only the active controller starts checks. The VM backs up native IPv4 and supplies primary IPv6. Private Cloud Run checks IPv6 in parallel. Earlier witness and bypass descriptions below are historical. Release remains on hold.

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
3. Freeze with both managed signatures. Re-read durable state, provider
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

## Broker-only draft wiring (do not merge or enable yet)

The proposed Actions workflow is deliberately incompatible with the direct
writer. It must not replace main before a reviewed private receiver is running.
No live URL, secrets, grants, or first enrollment are supplied here. An absent
receiver is a failure, never permission to fall back to direct writes.

| Boundary | Required inputs | Explicit exclusions |
| --- | --- | --- |
| Actions wake client | APEX_ACTIONS_WAKE_KEY (dedicated random 32 bytes as lowercase hex), APEX_BROKER_ORIGIN (reviewed HTTPS origin), APEX_BROKER_ACTIONS_ENABLED opt-in, existing mode/owner gates | no provider grants, repository writes, operator keys or target payload |
| Actions publication and preview | existing Cloudflare and deSEC observers, existing alert settings | no admission or DNS writer grants |
| Private receiver | exact enrolled main SHA, independent protected admission material, durable one-time run and nonce consumption, fresh independent policy/control checks | no provider credentials in request or response |
| Private Cloudflare broker | cloudflare, desec, recovery credentials injected by protected bootstrap, separate identity/scope attestation for each | no controller environment fallback, no shared session or user-selected URL |

The three private provider credentials must remain outside both controller
deployments. Use a dedicated zone DNS grant constrained further by exact apex
scope compilation, an exact default-deny apex A+AAAA bulk grant, and an
independent protected inventory writer limited to the state repository and
branch by external controls. A repository contents grant alone is not a
branch boundary. Never substitute an operator, monitor, or WWW credential.

Use native_worker.mjs with private ingress and a single SQLite Durable
Object. Its native_providers.mjs adapters run within Cloudflare. The earlier
Python provider process and provider_authority.mjs are comparison fixtures.
Never deploy them as an additional service or failover path. Neither
controller needs Northflank to reach the broker. No controller or client
can select a provider URL. The broker still depends on GitHub issue and
inventory availability, Cloudflare and deSEC.

Use actions_bridge.receive on its fixed POST path only, with bounded bodies,
server-side policy checks, and authenticated responses. Reject redirect,
replay, stale revisions, mismatched issue evidence and unknown results. Do
not bootstrap from a request. Bind runtime_executor to the Actions actor,
not Northflank. The separate Bunny-only callback must not run a full cycle.
The regular routine includes Bunny once. The switch artifact is released
only on exact API proof. No automatic rerun of ambiguous events.

Before retiring the current workflow, qualify the receiver, durable nonce
store, coordinator and grant binding together. Verify the dedicated Bunny
path, scheduled and external wakeups, issue supersession, recovery inventory,
artifact delivery, monthly summaries, alert retries, heartbeat ownership and
witness identity. Ensure no double delivery from the receiver and GitHub
observers. The previous push-triggered observation is not a broker wake;
use explicit read-only preview. Keep the incumbent on main until the approved
cutover. If a preflight fails, do not merge. After grant turnover use the
signed reverse handoff with fresh grants, never just restore an old YAML file.

The private receiver can bind consumeWake from broker_boundary.mjs over a
trusted internal call. It uses the same operator/owner store and a separately
provisioned actions-wakes-v1 ledger (last Unix second and bounded entries).
It refuses missing state and repeated nonce/run during the signature window.
It is not long-term job deduplication: require one authorized initial run,
current control and durable claim checks even after expiry. Never install
signed_fixture.mjs in production: it is an isolated legacy protocol emulator.

## Initial enrollment and Cloudflare execution

Keep the installer outside the controller RPC surface. An independent operator
must first establish that the namespace is new and the designated object has
never been used or restored. Never wipe an existing store to pass this check.
Run first_enrollment.enrollActions before broker construction or table setup.
Pin a manifest from independent observations of the object ID, old and new
grant IDs, three settled baseline digests, the complete issue vector and the
ordinary recovery checkpoint. Verify denial of every old grant, scope of each
new credential, scheduler drain, pending requests and terminal settlement at
the source. An ID may represent a verified bundle of incumbent permissions.
Use stable identities for the actual credentials across handoffs. A new alias
for the same secret is not a new grant.

Before signing, run baseline_preflight.prepare on a private copy of the
complete apex-only Cloudflare and deSEC A/AAAA snapshots, saved recovery,
control and independently validated managed payload. Use keys cloudflare,
desec, saved, control and payload. Reuse the existing settlement observations.
Never use reconstructed provider rows as production evidence. Stop on missing,
stale, partial or inconsistent data. The offline tool checks consistency only.
Merge the returned manifest fields including seedDigest into the pinned
manifest. Supply the same snapshot as the sixth argument of enrollActions.
The one-shot transaction installs ownership, mirror, checkpoint and probe
budget together. Checkpoint verification awaits an independent observation.
No switch is inferred.

## Initial Globalping budget

The project ceiling remains 250 units across both controllers. Routine
reservations may bring the rolling total to 220. Only a pending Bunny
START may draw on the final 30 units. START may also use unused routine
capacity. All debits, including previous switches and imported history,
count against both thresholds. A switch does not refill the reserve.
A request crossing its threshold is declined in full before dispatch.
Ordinary operations and STOP never need this reserve. The Python budget
also applies these limits locally. Only the shared durable ledger can
enforce them across processes and transfers. The deployed legacy workflow
does not gain that guarantee from changes in this draft.

A cold
installation with unknown spend holds new reservations through minute
bucket 63 inclusive. Bucket 64 permits the first new debit if capacity
remains. Allow 63–64 minutes in this case. This affects Bunny START and
checks requiring new probes. STOP history remains locally available.

For an immediate start with known spend, independently account for **all**
producers before signing, including START, scheduled work, reserved but
unconfirmed requests, and any other usage sharing the allowance. Drain all
producers and keep them stopped. Use the original UTC reservation minutes.
Do not infer missing minutes from the ordinary Bunny checkpoint. It retains
only 61 buckets and a process can stop before saving its latest activity.

Supply history, drained and now as keyword arguments to baseline_preflight.prepare.
Times are integer Unix milliseconds. The private history object contains

- scope equal to globalping-all-reservations-v1
- at, the capture time after the last drain, no more than 30 seconds old
- receipt, the lowercase SHA-256 digest of independently reviewed evidence
- minutes, a map of all 64 consecutive UTC Unix minute numbers ending with
  floor(at / 60000) to nonnegative integer units. Include explicit zeroes
  only where the evidence establishes zero usage.

Both operator roles must verify the source evidence and sign the manifest
including probeHistory. The code checks coverage, freshness, amounts, the
checkpoint lower bound and both signatures. It cannot establish the truth
or completeness of the external accounting. No live source is enrolled.
A contradictory or malformed report blocks installation. If history is
unavailable, omit it before signing and use the conservative path. Never
inject a zero balance, clear a running budget, or import again at handoff.

The offline native_check fixture starts with 130 synthetic units already
spent and exercises all six switches through signed wakes, a managed update,
an ordinary change, idle monitoring and a two-way transfer on the same
SQLite database. Separate tests model lost responses, denied dispatch,
restarts, interrupted enrollment, replay and fallback expiry. These are
synthetic qualification results only.

## Transfer with a saved baseline

For a native activation, rerun the private preflight on independently
settled snapshots. Both roles must sign seedDigest in the activation body.
Pass the snapshot to transferCustody as argument five. The three settlement
digests must match the prior freeze, with fresh evidence. Any pending issue
revision, changed recovery inventory or conflicting managed checkpoint holds
activation for explicit reconciliation. Never discard an intervening switch.
The new epoch, mirror, checkpoint and grant ledger commit together. Restart
and confirm the new actor is enrolled, the old wake is denied and the first
scheduled check verifies the checkpoint before declaring readiness. Preserve
the existing budget and minute sample guard. Transfers do not reset either.
The GitHub wake remains Actions-only. Select the scheduler actor only inside
the trusted adapter after authentication. No Northflank ingress is enabled
by this offline rehearsal.

Both operator roles sign the same enroll-actions evidence including the
SHA-256 of the canonical manifest. Check the resulting owner, epoch 1, control
vector, checkpoint and grant bundle before admitting wakes. If the result is
unknown, inspect storage first. Never retry initialization on a used object.
For all subsequent changes use transferCustody, which retains retired grant
IDs across epochs. A reverse handoff needs a new bundle.

## Native deployment checks

- Only bind the private gateway to reviewed authenticated ingress. Keep
  previews, workers.dev, public routes and automatic deployments disabled.
  The default admission flag is off. Never enable a legacy writer gateway
  on the same object. Keep the installer separate from normal request code.
- Require four distinct private bindings for Cloudflare DNS, deSEC apex
  A/AAAA, GitHub recovery and issue reads. After external scope verification
  pin their SHA-256 fingerprints in native-pins-v1 under cloudflare, desec,
  recovery and issues. The three writer fingerprints must match the signed
  enrollment. Keep tokens out of durable records, logs and command payloads.
- Use native_policy.mjs with independently verified local evidence. Never
  copy a controller proposal into the eligibility store. Managed START and
  routine changes require the exact revision vector, epoch, checkpoint
  generation and provider snapshots. Test stale observations, active STOP
  supersession and control drift. Reject a missing or unverified checkpoint.
  Do not activate before the independent evidence producer is connected.
- Only ordinary sibling stages may overlap. When in flight together they
  can share a source read and issue checks for the same actor and epoch.
  Each stage still obtains its own terminal response and fresh readback.
  Never retry a failed send. After a switch compare both providers and the
  recovery blob to the signed baseline before moving on.
- Run python -m unittest test_native_broker from ops/apex-aaaa to generate
  real Python controller reservations against mock inventories. The native
  fixture is test-only. Never include its keys, mocks or initialization in
  the production bundle. Check quota and latency with real traffic separately.

## Ownership and Actions switching

Exclusive ownership is an internal check in the private Cloudflare broker.
One SQLite Durable Object holds the active controller, epoch, in-flight
operation, credential fingerprints and replay records. No second service
or additional network hop is needed to resolve ownership. During a frozen
handoff neither controller may write. A standby cannot self-promote.

The native Actions switch handler accepts only the existing signed switch
wake. It checks the pinned revision in native-actions-policy-v1, fresh run
and nonce, current owner and independent live issue evidence. START also
requires allowStart. It reconstructs a reservation from the provider reads
and returns a signed receipt after durable completion and provider readback.
Provision the wake key separately from all provider and admission secrets.
No automatic policy installation or fallback to another controller.

## Private scheduled qualification

The same authenticated receiver handles routine and bunny wakes only when
allowRoutine or allowBunny respectively is explicitly true. Both require a
null event, the approved revision, matching active owner and settled controls.
Leave both off until live observation, delivery permissions, provider budgets
and the full free-tier request count have been verified.

recordObservation is a private adapter for an independent local observer.
It must receive fresh broker snapshots and an observer that actually performs
the approved DNS, HTTPS, redirect, publication and quarantine checks. Reserve
Bunny probes before spending them. Do not expose it to a controller or take
its input from a wake. The test fixture supplies synthetic observations.
The production Worker has no live observation implementation connected yet.
Missing or stale evidence holds managed START and routine work. A manual
STOP has no dependency on new discovery.

Bunny-only work requires previously matching provider baselines and exact
Bunny ownership. It cannot modify the Cloudflare-managed checkpoints or
issue the scheduled heartbeat. The full routine drains up to 16 queued
notices per batch via the existing claim ledger. An uncertain delivery
requires review. Do not automatically retry. Private Chat and heartbeat
bindings must be separately enrolled. No secrets belong in the repository.
The full routine currently reads both providers even on a no-change cycle.
Measure the request cost before enabling schedules. Verify signed responses
using python -m unittest test_native_broker and run the Node tests.

## Total Cloudflare outage procedure — offline qualification only

The owner selected GitHub Actions alone for emergency control. This draft
creates no workflow, standing emergency token, permission or trigger.
A broker timeout alone cannot prove that the broker has stopped writing.

1. Require explicit operator activation. Freeze normal wake sources where
   reachable. At deSEC revoke the broker's apex write authority and verify
   all other apex write paths are fenced. Drain or resolve in-flight changes.
   If exclusion cannot be confirmed, hold writes.
2. Compare a fresh deSEC snapshot with an independently available approved
   inventory. Preserve unrelated records and the protected address. Never
   reconstruct a missing pool from guesses or depend on Cloudflare KV.
3. Only after fencing, issue a temporary deSEC grant limited to the apex
   A and AAAA record sets for one protected Actions job. Require fresh live
   controls, stable snapshots and readback. No Northflank fallback grant,
   www, DNSSEC, nameserver edits or Cloudflare writes. Never claim that both
   providers are synchronized during this mode.
4. On recovery stop emergency jobs, revoke the grant and verify it is unusable.
   Reconcile both inventories and outstanding changes with operator review.
   Enroll fresh broker authority and resume one owner only after validation.
   Never auto-failback on the first healthy response.

The bypass covers only deSEC apex records. A Cloudflare outage can still
affect www, other hosting, or cached DNS answers. GitHub must be available.

## Emergency rehearsal boundaries

Run python -m unittest test_emergency_desec from ops/apex-aaaa.
emergency_desec.py has no production entry point. The test double supplies
all identity and authorization evidence. The candidate design uses two
distinct pinned signing keys, a manual main-branch dispatch, one signed
command per run, a fresh independent deSEC audit and an approved external
inventory. Managed START requires separate current eligibility for the exact
group. The test limits of 120 seconds for a ticket, 15 seconds for the audit
and 15 minutes for the grant are proposals for operator review.

A real deployment needs independently verified runner identity, a durable
atomic ledger shared across jobs outside the Cloudflare failure domain,
an approved offline inventory of all three address groups, independent
provider evidence and restricted transport. A local SQLite file is only
a rehearsal. No new service is selected. Never map manual workflow inputs
to trusted audit flags. A lost response leaves an unresolved claim. Review
provider state before resolving it. Handback never restores permissions.

## Signing key custody for pre-production review

No production identities are provisioned by this design. Keep normal DNS
execution inside the private Cloudflare broker. Never expose private key
bytes through RPC, status, logs, workflow outputs or recovery artifacts.

| Purpose | Exclusive holder and permission | Verifier |
|---|---|---|
| Controller admission | Separate per-controller admission keys. Keep the Actions wake key distinct from both. | Private broker checks the enrolled actor, revision, nonce and epoch. |
| Observer challenge | Broker-only Ed25519 signing handle imported as non-extractable at runtime. | Independent observer pins the broker public key. |
| Observation result | Dedicated Ed25519 signing handle inside the read-only observer. Neither controller nor the requesting broker receives it. | Broker pins the observer public key and matches the exact challenge. |
| Enrollment and transfer | The owner confirms one action through Cloudflare Access. An isolated service independently checks the same action and signs only after verification. | Private installer checks both approvals in the transaction. |
| Emergency decision | Distinct operator and verifier Ed25519 keys held outside the controllers and Cloudflare. | Manual Actions job verifies the two public pins and exact ticket. |
| Ledger audit | Independent auditor outside the Cloudflare failure domain, with a distinct Ed25519 signing handle and read-only evidence sources. | The emergency job verifies the pinned audit key and fresh decision-bound challenge. |
| Emergency GitHub App | Isolated grant issuer only. Keep the App private key separate from the audit signer and emergency runner. | Runner receives only a short-lived installation token scoped to the isolated ledger after authorization. |

### Cloudflare Access for enrollment and handoff

This draft replaces the GitHub and Google OAuth trial and the desktop and
laptop practice procedure. Do not provision OAuth clients, personal signing
files or USB backups. Leave the Google network witness on its separate
verification path. The administrator reviews enrollment, freeze, recovery
or activation. Routine synchronization and manual START/STOP do not pass
through this sign-in flow. Keep the incumbent writer until separate approval.

1. Place the review Worker behind a dedicated Access application with one
   Worker destination, one email-PIN provider and a single allow rule for
   the owner. Require independent MFA on this application. Enabling the
   capability in the organization requires prior approval. Keep all-app
   enforcement off and preserve other applications and organization settings.
   Confirm that the owner can reach the team's Access App Launcher and its
   MFA device enrollment page before testing the Worker. A disabled launcher,
   an email login or a configured policy alone cannot prove TOTP enrollment.
   Test a fresh MFA challenge and confirm the exact owner, app and successful
   Worker response. Check anonymous denial before binding any signer.
   Protect first-factor recovery and initial MFA registration independently.
2. Supply the native Worker context to account_review.mjs. Check ctx.access.aud,
   getIdentity() email and user_uuid at entry, preview and confirmation.
   Source the expected identity independently of the incoming request.
   Use a separate trusted read-only observer for complete authenticated
   organization, application, rule and provider settings and expected Worker ID.
   Timestamp at the start of collection. Reject incomplete or paginated partial
   reads. accessPolicy checks the raw configuration, including a 30-minute
   application session and a 0- or 5-minute independent MFA setting.
   Observations expire after 30 seconds. Configuration alone cannot demonstrate
   a fresh MFA interaction. Verify real challenges and session reuse in the
   isolated trial. Never infer MFA from an email or browser header.
3. Pin APEX_OPERATOR_ACCESS_BINDING via accessBinding (origin, audience, email,
   user ID, policy digest, approval public key and broker object ID). Pin
   APEX_OPERATOR_EVIDENCE_BINDING via evidenceBinding (verification public key,
   approval public key, evidence source digest and broker object ID). Bind the
   reviewed revision as well. Native custody version 4 rejects mixed and old
   bindings. Keep both signing handles isolated from each other, controllers,
   broker, DNS credentials and the browser. The broker receives public pins.
4. Route one opaque session to one instance for at most five minutes. Disable
   body and cookie logging. Expire abandoned sessions. GET / starts a review.
   POST /preview loads the trusted server's pending operation. Only an explicit
   same-origin POST /confirm with matching session, CSRF token and digest can
   approve it. The exact action expires after 30 seconds. Cancel or restart
   if the details differ. Check the broker receipt after an uncertain result.
5. Deliver the approval privately. The isolated evidenceVerifier must verify
   its signature and independently fetch and validate the exact body against
   the pinned evidence source, including drain, fences, settlement and current
   inventory as applicable. At every stage, each provider's terminal receipt
   must be at least as recent as both the writer drain and that provider's
   grant denial. Collect fresh evidence if either changed. Never echo
   caller-supplied evidence or acceptance.
   Only then add the verification signature. account_pair.mjs pairs both
   roles for the same digest. The broker still enforces operation validation,
   durable replay rejection and exclusive ownership.

These are adapters. The tests use simulated identities, policies, evidence
and disposable keys. Production requires independently qualified hosting,
session routing, evidence sources, key isolation, private delivery and
rollback. Do not deploy account_test_fixture.mjs. If identity, policy or
signer continuity is uncertain, hold the transfer and independently review
recovery. No automatic rebinding or emergency permission is included.

### Live comparison preparation

The comparator in ../compare_switches.py makes no network requests or DNS
changes. Supply independently validated completed receipts from an approved
run. It cannot establish provenance or approve a switch. Keep actual and
simulated samples separate. Begin with all three groups on. Exercise ordinary
32, Cloudflare 4 and Bunny 25 in order, STOP then START, restoring the
inventory after each pair. Stop on ambiguity, mismatched restoration, failed
eligibility or unexpected provider drift. Complete the incumbent Actions
cycle before exclusive transfer to Northflank. Use fresh grant bundles and a
separately authorized rollback. Never have both controllers writing at once.

Pass compare(samples) twelve rows in that order. Each row holds actor,
event_at from the verified issue event, receipt (the versioned provider
receipt) and cloudflare_seconds (null for ordinary, measured from the same
event through signed Hazel and Nick confirmation for managed). Preserve
durable ordinary checkpoint evidence. Require signed receipts from the
broker or authenticated incumbent results, check matching controls, record
any background deSEC lag separately and reject superseded events before
comparison. Do not use a webhook arrival, test tick or CI time as end-to-end
performance. Timings cannot by themselves select a production owner.

### Authority checks before preparing a production grant

- The incumbent uses sevenangelsmassage on dns/ordinary-apex-state. The
  candidate broker uses only Seven-Angels-Massage/sam-apex-recovery (repository
  ID 1499844047), main, ordinary-apex-state.json. The issue reader remains on
  sevenangelsmassage. Keep the emergency ledger separate. Never give the
  recovery writer access to either of those other repositories.
- Before the first cutover, independently verify the repository ID and owner,
  Actions disabled, only main, no tags, and the single regular inventory file.
  Check active rules with no bypasses on all branches (no creation, deletion
  or force push) and tags (no creation, update, deletion or force push).
  GitHub Contents write permits other paths on main. The fixed broker adapter
  restricts the path. Check the external grant and effective selection for
  only this repository, with contents write and metadata read.
- The initial public copy is a snapshot. During the supervised drain compare
  both inventories again, including phase, retired entries and Git blob SHA.
  Stop on drift. Never reset from DNS while paused. Reconcile a changed copy
  only after review, then repeat the checks. Both broker controllers must use
  the isolated copy after enrollment. Before returning to a legacy workflow,
  freeze the broker and reconcile the incumbent branch with the last verified
  inventory. Never automatically fall back to a stale copy or an old grant.
- Before granting any update exception, run recovery_preflight.review_locked
  outside the broker. Use administrator-visible ruleset details including the
  bypass lists. Check history rule 29742927, tag rule 29742970 and the separate
  update lock 29743826. Capture the complete branch and tag lists, Actions
  permissions and the tree at the reviewed main commit. Supply the raw file
  bytes from that commit and the incumbent state branch. Recheck both tips
  before using the result. A locked result cannot authorize any write.
- Review inherited apps separately. An installation with administration write
  access can change rules. Do not change organization-wide permissions as part
  of enrollment. Separately check the dedicated installation and credential
  via recovery_preflight.review_selection, using independently reviewed IDs,
  the administrator's full selection and the issued credential's effective
  repository list and permissions. A narrowed token alone cannot prove scope.
  Keep the app key outside the broker. A short-lived installation token cannot
  serve as the broker's static credential pin. Qualify its issuer, renewal and
  revocation before enabling it. Keep the lock until a separately approved
  writer exception is independently verified. No exception to history or tags.
- Verify a default deny plus exact apex A and AAAA permissions for deSEC. Reject
  administrative grants and broad allow policies. Cloudflare's zone DNS grant
  must be isolated behind the fixed apex-only adapter. Recheck live permissions
  and identities independently before revocation.
- Prepare witness v2 with a separately pinned production signing key, observer
  pin and private invocation policy. Match the packed source SHA-256 and image
  digest. A previous zero-traffic revision with a disabled test secret is
  evidence of a rehearsal only. Never reuse test identity material. Keep the
  serving witness on its current revision until a separate approved change.
- Keep the broker disabled and the operator device tool out of every image.
  Missing protections, divergent observations or an unverified grant are a hold.
  Keep the actual drain and signed 64-minute history for the approved window.

### Custody checks before enrollment

- Treat anyone able to replace signer code or read its backing secret as
  having signing authority. Never use a controller-controlled process as
  its own independent verifier. A non-extractable runtime handle alone
  cannot isolate a key from code with access to its original secret.
- Enrollment, freeze, recovery and activation require two Ed25519 signatures.
  Configure APEX_OPERATOR_APPROVAL_PUBLIC_KEY and APEX_OPERATOR_VERIFIER_PUBLIC_KEY
  with distinct, independently verified raw public pins (64 lowercase hex
  characters each). Never copy old symmetric bindings or private seeds into
  those slots. The old operator HMAC format is rejected.
- Use operator_signer.mjs in each independent signing context with its own
  non-extractable key and reviewed public pin. Each signer independently
  checks the evidence and exact serialized body. Sign the UTF-8 string
  `sam-apex-access-ed25519-v1`, LF, role (`approval` or `verification`),
  LF, snapshot(accountContext(env)), LF and lowercase SHA-256 hex of the
  original UTF-8 body, no final newline. Use signedBytes for this encoding.
  Preserve body bytes through assembly. Each signature is 128 lowercase
  hex characters. Keep both keys separate from admission, observer, audit,
  emergency tickets and App keys. Test helpers combine disposable roles
  only for simulation. They do not establish production key isolation.
- The optional remote network fixture expects separate disposable test_signers
  (approval and verification seeds in hex) in its local input only. Only
  public operator pins go into the fixture coordinator configuration.
- Pin public keys and their roles through a reviewed deployment. Verify
  the private issuer can sign a test challenge and the other roles reject
  it. Controllers cannot select pins, signing algorithms or destinations.
  Verify grant fingerprints match native-pins-v1 and the current operator
  ledger after each transfer before accepting wakes.
- On rotation, stop affected admissions, settle outstanding requests,
  verify the replacement out of band, update the relevant pin, and reject
  the old key in a fresh challenge. Preserve nonce and probe histories.
  If a key may be exposed, revoke it and hold that path through review.
- Keep the emergency writer disabled until the App, independent readers,
  key locations, deployment privileges and fail-closed behavior have been
  verified. Test the emergency path with Cloudflare unavailable. Require
  independent proof of fencing and drain before issuing any emergency grant.

### Bunny START readiness

For the current draft, reserve six DNS measurement units plus four per
candidate address checked. Two candidates require 14 units, four require
22 and six require 30. Rotating answers can change this count. Check the
complete rolling ledger and allow for concurrent work. A positive remaining
balance alone does not prove START readiness. Never create probe credit by
discarding an earlier minute or treating a missing interval as zero.

## Private enrollment preparation (no activation)

Use an independently verified fresh broker object with exclusive installer
access. Keep every other entry point disabled, including alarm handlers.
The installer checks for pending alarms before opening the write transaction.
After that wait it rechecks proof freshness, empty KV and the SQLite schema.
Only Cloudflare's internal _cf_KV and _cf_METADATA tables are allowed.
Clearing a cleanup alarm can leave the metadata table behind. Never delete
data or cancel an unknown alarm to make a store pass this check.

1. Review the exact draft revision, deployment authority, scope evidence for
   each grant and the audit of all workflow paths. Separately verify the
   current owner, administrative access and every credential consumer. Compare
   issuer-side permissions with effective permissions. A digest cannot prove
   rights or revocation. Keep production on Actions until supervised cutover.
2. Pin five independent raw Ed25519 public keys in the private installer and
   broker. Use the two operator pins above, APEX_REQUEST_PUBLIC_KEY for the
   broker, APEX_OBSERVER_PUBLIC_KEY for the read-only observer and
   APEX_AUDIT_PUBLIC_KEY for the external emergency auditor. The broker holds
   only its own Ed25519 request signer (APEX_REQUEST_SIGNING_PKCS8, base64 DER
   secret). The temporary decoded bytes are cleared after non-extractable
   import. Anyone with access to the backing secret or arbitrary deployment
   privileges may still be able to sign. Never put any signer in a workflow.
3. In the private installer, with APEX_PRIVATE_ADMISSION set to disabled, use
   prepareCustody(env) to obtain the grants and custody fields for the manifest.
   Pin the reviewed Actions revision, both admission credentials, the Actions
   wake credential, issue reader, chat and heartbeat destinations and the
   three independent provider grants. Review the resulting fingerprints out
   of band. Keep the manifest private. Combine with the object, retired grant
   fingerprints, validated baseline and optional complete probe history before
   both signers approve its digest. Do not pass a draft SHA as the final
   Actions revision without checking the actual deployed workflow.
4. Independently qualify the private binding, replay store, signed debit
   acknowledgement, reporting and actual grant restrictions before enrollment.
   reviewCustody checks local key possession and binding shape only. In a
   supervised drain, verify old grants are denied and all sends settled.
   Missing history uses the conservative 64-bucket hold. Never truncate it.
5. The installer atomically saves the pinned profile, grant fingerprints,
   owner, replay state, mirror, budget and disabled Actions policy. A legacy
   rehearsal without that profile cannot start the native Worker. Reopen and
   compare every fingerprint. Neither installation nor a handoff enables
   ingress. A separate reviewed release must set the policy and admission
   gates. Stop on drift. Do not reset the object or restore retired secrets.
   Freeze retains the previous pins. Activation checks the replacement grant
   fingerprints against the dual-signed fences and preserves the original
   signing identities and budget. Restart with the new grants before use.

## Independent evidence and Git history — qualification only

The privateObserver adapter signs the exact request body with a broker-only
Ed25519 key. private_observation.Receiver verifies the pinned broker key
before invoking its replay store or planner. A timeout consumes the nonce.
The SQLite replay store is for local qualification. Production requires
durable atomic claims shared by all replicas, bounded execution and an
authenticated private transport that confirms each budget debit synchronously.
The private runtime adapter expects APEX_PRIVATE_OBSERVER.observe(message,
charge) on a trusted binding. The observer must await each clearance before
a probe. BoundReceiver expects a blocking charge adapter. A real runtime
must bridge asynchronous replies and enforce cancellation. The disposable
pipe test exercises this contract across two processes. No host, public
endpoint, persistent signer, remote binding or observer deployment is created.

For each charge, sign the request body SHA-256 hex, decimal sequence (from
1), and count (1 to 4), separated by LF. Prefix with sam-apex-debit-v1 and
LF. The broker verifies the observer signature and durably reserves before
signing the same fields with the sam-apex-debited-v1 prefix. Lost replies
remain charged. The capability closes on return or deadline. Never retry
a debit or let callers choose the origin, signing keys or budget scope.

Keep distinct public pins for broker requests, observer responses and
emergency audit signatures. Construct RoleSigner in each independent process
with just its own protected signing handle. Pass the audit role's sign method
to emergency_audit.Auditor. Keep audit custody available outside Cloudflare.
Never place any private signing material in controller inputs, code, logs,
the public ledger or artifacts. Hold on unavailable keys or pin mismatch.

The private signed_observer adapter challenges an independent read-only
observer with a fresh nonce and hashes of the issue vector, checkpoint,
source inventory and both deSEC revisions. The observer validates the
broker's signed START or routine snapshots, independently checks control and
checkpoint freshness, runs discovery and signs that specific response.
Confirmed routine changes keep the source drift guard. There is no observer
provider reread for unchanged checks or START over this channel. Its key must be inaccessible to the controllers.
The trusted planner factory must bind its budget to the same broker reservation
callback as the probe supervisor. Do not pass arbitrary workflow data as
observations or accept a supplied signing key. The challenge lifetime is
30 seconds including discovery. Never dispatch a cold CI workflow for each
switch without first qualifying that deadline. STOP and ordinary operations
do not wait for discovery. The real private transport and production key
remain unprovisioned. No new service, public route or provider host.

The Python Bunny checkpoint maps each published IP to its failure count
and incident state. Preserve the map. Match addresses by key and retain
reported publication history during STOP. Bunny-only observation uses
its own DNS and endpoint probes independently of the www target.

Use main of Seven-Angels-Massage/sam-apex-emergency-ledger only.
Leave the original website ledger branch locked. Pin the exact genesis and
two rule IDs in emergency_git.py. Both rules currently deny bypass. The
read-only emergency_audit.locked check must never authorize an operation.

Before enabling any writer, independently verify the installation selection
with an administrator reader and the effective token scope with its own
installation reader. Do not derive both from one narrowed token. Provide
fresh complete responses to emergency_audit.Auditor via trusted adapters.
Keep the signing key outside both controllers and the repository. The auditor
signs a fresh challenge for each check, including the decision and status.
No production signer, installation or grant is provisioned in this draft.
Any future exception requires review and must apply to the update rule only.
Never bypass deletion, linear history or force-push restrictions.
The public history shows timing, phase, status, serial and opaque digests.
A hash does not conceal a guessable identifier. Never commit tickets,
provider responses, grant IDs, credentials, control vectors or signatures.

Each claim and completion is a distinct single-parent Git commit. A conflict
or lost push acknowledgement holds the incident. Never rebase or force a
claim. A new runner cannot complete an abandoned claim. Independently audit
the provider and reconcile by a reviewed procedure before any further action.
The rehearsal reads full history and stops at 4096 existing commits. Qualify
latency and plan reviewed archival well before that limit. Never use a CI
cache or ephemeral filesystem as the authoritative record.

Run python -m unittest test_independent_observer test_emergency_git
test_emergency_audit test_baseline_preflight as one command from
ops/apex-aaaa. All Git test remotes are disposable local bare repositories.

### Isolated operational identities on the draft

Provisioning and a live test each require separate authorization. Keep
admission disabled and the recovery update lock intact during qualification.

- Keep the approval and verification services in separate deployments with
  separate private stores and independent access to evidence. The installer
  in account_custody.mjs creates one non-extractable Ed25519 key per empty
  role store. This direct-storage path is incompatible with Cloudflare
  Durable Objects. Use it only where CryptoKey storage was independently
  verified. Record only its public pin outside the store. Never expose
  installRole or a generic sign operation. Verify a cold reopen on the
  actual host with the reviewed pin before accepting either signer. If the
  storage backend cannot persist the handle securely, stop. No replacement
  key on restart or fallback to an exported key. Keep administrators and
  code deployment permissions in the custody review.
- Use ownerSession for the Access review and verificationSession only on
  the independent evidence service. The second service obtains its own
  observations. No signer, private app key, grant installer or token issuer
  belongs in GitHub Actions, Northflank, the Google witness or the broker.
- SAM Apex Recovery Vault uses app 6264634 and installation 194116681.
  Verify the full installation selection independently of any narrowed token
  at every turnover. It must still include only repository 1499844047.
  Stop on any change to the approved permissions, key, rules or selection.
  Qualify the GitHub-issued RSA key inside a separate private service.
  Use a non-extractable signing handle and pin the SHA-256 of its public
  SPKI DER as APEX_RECOVERY_KEY_PIN. Do not copy private key material or
  lease data to the broker. Restrict APEX_RECOVERY_SERVICE to the broker's
  private binding and expose only identify, read and replace from the RPC
  object in recovery_service.mjs. Identity readback checks consistency
  within the trusted binding. It cannot establish real GitHub access.
- The broker rejects the old static recovery token and pins the derived
  app grant. The service requests a token restricted to this repository and
  permissions. It checks the effective list, caches only in memory and
  renews on demand in the final five minutes. No idle polling. Require a
  singleton owner for the lease. Unknown responses hold the service. A
  failed write must go through journal reconciliation, never repeat the PUT.
  File replacement requires both service-side allowWrite and a separately
  approved GitHub exception. The service defaults to read only.
- For rollback, stop admissions, drain operations, disable the old issuer
  and close its known lease. Independently verify old app key revocation
  and denial or expiry of every outstanding lease, including any lost on
  restart. A successful close is insufficient evidence. Freeze and compare
  the inventory and both provider sets. Reconcile any drift before switching.
  A new owner requires a distinct key pin and fresh grants. Do not remove
  the update lock or grant history and tag bypasses to recover from a hold.

The automated tests use temporary keys, cloned storage and simulated GitHub
responses. A live witness, hosted key persistence, real installation scope,
actual denial of retired grants and live rollback need independent proof.

### Cloudflare signer storage qualification, December 17, 2026

Both isolated objects rejected persistence of a CryptoKey with DataCloneError.
Do not deploy account_custody.mjs as a Durable Object signer. No automatic
fallback is allowed. The separate wrapped_custody.mjs candidate has different
custody requirements and needs explicit review before real provisioning.

The candidate generates an initially extractable Ed25519 key inside the
installer so WebCrypto can wrap it directly with AES-256-GCM. Only ciphertext,
a fresh IV and public metadata are stored. The role, target broker ID and
public signing pin are authenticated. Every reopen checks the independent
pin, imports a non-extractable signing handle and verifies a random challenge.
Use wrappedOwnerSession and wrappedVerificationSession on different hosts.
Keep each wrapping key outside its store, outside the broker and outside the
other role's administration. Never expose installWrapped or openWrapped by RPC.
A party controlling a wrapping key and the ciphertext could recover the key.
Require independent custody, rotation and disaster recovery evidence first.

A single private qualification Worker used two disposable wrapping keys and
two test objects. Each object confirmed a new instance after restart, verified
a signature and rejected the wrong role and key. Test keys were discarded.
This checks storage compatibility only. Separate host administration, real
key recovery and production authority have not been demonstrated.

### Separate signing processes and recovery read qualification

Use signing_hosts.mjs to construct one role per trusted host. Supply only
a read-only store adapter, a non-extractable AES-256-GCM handle with only
unwrapKey usage, the reviewed public settings and the callbacks for that role.
The approval handler receives its Access context from the runtime. The private
verifier checks the owner's proof against an independent evidence source.
Never expose the fixture, constructor, store, wrapping handle or a generic
signing operation. Keep the installer outside both serving deployments.
It needs wrap and unwrap privileges for a readback challenge. Withhold the
public pin on any readback failure and quarantine the occupied store.
Recheck on a fresh host against an independently held pin.

The separate-process test uses synthetic identity and evidence. Passing it
does not prove host isolation. Before provisioning, check who can read secrets
or replace code on each service. Reject shared deployment credentials or any
controller, broker or witness that can exercise either signer. Preserve the
single-owner Access flow. Keep disabled trial Workers with old bindings out
of both roles.

For a separately authorized read trial, compare the full installation selection,
all rules and both repository tips first. Verify the SPKI fingerprint against
the key issuer's record. Keep the GitHub App's RSA material in its own private
issuer. No personal key storage, chat, repository or CI secret is part of this
procedure. If a protected import is unavailable, leave the App without a key.
The App installation can write code. A read trial can only request Contents
read and Metadata read on the pinned repository. Use review_selection with
read_trial=True for that limited token. Its result cannot authorize a write.

Call qualifyRecoveryRead privately with the reviewed public fingerprint and
checkpoint blob. It performs two separate issue, read, revoke and denial cycles.
Require HTTP 204 for revocation of a live token and 401 on the authenticated
installation endpoint before proceeding. A public file read cannot prove
revocation. Treat an ambiguous result as a hold. Reconcile all outstanding
leases before retrying, including leases lost across crashes. Reissuance
does not prove timed renewal. Verify actual renewal separately before use.
Keep the update lock, operator admission and provider execution closed
throughout qualification. No automatic switch or branch exception is allowed.

### One-time import check in the isolated recovery issuer

Use recovery_import.mjs only within a trusted Node 24 recovery issuer process
during an approved, read-only qualification. No listener, browser redirect,
vault, enrollment or key creation is included. This code is separate from
the DNS broker, signers, witness, application builds and operator devices.

1. Verify the complete GitHub installation selection and its permissions,
   ensure no inherited administrator can change the rules, verify the lock
   and compare the protected main blob with the incumbent branch. Keep
   all writes disabled. An unsigned browser payload is insufficient.
2. Compare the reviewed app, installation and repository IDs with the pinned
   constants. Obtain the public SHA-256 fingerprint in standard padded base64
   from an independent reviewer of the GitHub key page. A newly registered app
   requires a reviewed revision of the pins and preflight checks. Never learn
   the expected fingerprint or repository ID from the incoming secret.
3. A separate protected source must supply a single disposable Buffer containing
   GitHub's PKCS#1 PEM key. The host calls qualifyImportedRecovery with that
   buffer and a trusted record containing app, installation, repository,
   fingerprint and blob. Do not accept an HTTP request, a filesystem path,
   a command-line argument or an environment variable as that record or key.
   Never copy private material through chat, a repository or a workflow.
4. The function clears the input Buffer before the first network operation,
   including on parse failure. This cannot erase copies in the source, the
   runtime or native memory. End the short-lived process after the check.
   Non-extractable WebCrypto usage is defense in depth. Control of the host
   or its deployment still confers signing authority.
5. Require both scoped reads and denial cycles. The receipt describes a test
   only. On any uncertainty, stop, account for possible outstanding tokens
   and verify retirement separately before proceeding. Do not replay a
   request that may have issued a token. Timed renewal, actual vault custody
   and supervised credential turnover still require independent evidence.

For a later supervised window, check the signed witness immediately in the
receiving service. With authority v2 the result must be under five seconds
old, complete in under twelve seconds and match the original request within
thirty seconds. Never turn a prior diagnostic result into an enrollment grant.

### Option B · Direct registration of a separate private GitHub App

The registration receiver is recovery_intake.mjs. Deploy it alone in an
isolated Worker with Node crypto compatibility and a new SQLite Durable
Object. The only object class is RecoveryIntake. No production controller
or user-facing website needs this module. Keep all preview addresses,
logs, schedules and custom routes disabled. Keep the workers.dev address
disabled until the separate Worker-level Access policy is verified.

The deployment needs one STORE binding, the reviewed workers.dev ORIGIN,
the actual Access application AUD, the sole owner email in the OWNER
secret, an independent random 32-byte base64 WRAP secret, a hard stop
UNTIL in Unix milliseconds and a MODE of test or register. Restrict the
Access policy to the exact owner with email PIN and independent TOTP.
No DNS tokens, existing GitHub private keys or Google grants belong here.
Never store WRAP with the SQLite data. Anyone who can replace this Worker's
code can change what happens to its secrets. Restrict deployment rights
and review this trust boundary before selecting durable production custody.

1. Obtain approval before deploying or enabling the endpoint. Keep MODE
   at test unless preparing registration was separately approved. In both
   modes the owner must first store an encrypted random sample, reopen it
   and remove it. No GitHub request occurs in this check.
2. With specific registration approval, use the same signed-in browser to
   review SAM Apex Recovery Vault and open the GitHub organization form.
   The registration request is private, requests Contents write and Metadata
   read, and disables the webhook and user authorization on installation.
   Creating the app requires the owner's explicit click at GitHub.
3. Complete the return within 15 minutes and before the hard stop. Never
   copy the callback URL or log the request. Check the Access session,
   per-browser cookie and state. Claim the attempt atomically before the
   one-time server exchange. Ambiguity after claim requires manual review
   of the app and credentials. Never replay the code or submit a second
   registration blindly.
4. Only the RSA private key is retained as AES-GCM ciphertext. The returned
   OAuth client secret and webhook secret are discarded, which does not
   revoke them at GitHub. Review the unused credentials separately. Verify
   the displayed public fingerprint independently against GitHub, the
   private setting, webhook status, app owner and actual permissions. The
   receiver has no API to retrieve plaintext or issue installation tokens.
   Disable the address and previews after the supervised window even on
   failure. The hard stop closes application handling but is not a routing
   change. Preserve the wrapping secret and encrypted store if sealed.
5. Leave the original app untouched. A new registration does not install
   the app. With separate approval, select only sam-apex-recovery. Review
   both new IDs before changing the locked recovery references and validate
   the effective grant again. Keep the update rule and all other bypass
   lists unchanged. Obtain an independently approved design for using the
   sealed key inside the issuer before any genuine token qualification.

Do not treat a local fixture, a storage test or registration success as
permission to activate the broker or to transfer writing authority.

### Vault installation and partial recovery review, 17 December 2026

The selected installation for recovery is now SAM Apex Recovery Vault
6264634 / 194116681 on repository 1499844047 only. Reject the old app,
the old installation and mixed pairs. Both branch protections remain
required. Installation and a matching copy grant no production authority.

The offline issuer adapter in recovery_sealed_review.mjs has no route,
schedule or broker binding. It requires a separately reviewed fingerprint,
blob and short window. It consumes a durable one-shot claim before decrypting.
It attempts two read-only leases sequentially, verifying the selected
inventory and retiring each grant before proceeding. On a lost response,
leave the claim held and independently establish denial or expiration.
Never reset that claim to retry automatically. This is a Node qualification
fixture. Verify the actual host crypto and storage interfaces before any
supervised use. Keep the intake disabled and keep credentials on the host.

The resident control loop distinguishes a retained managed family from a
failed run. A settled checkpoint can attest controller progress while the
local readiness endpoint remains unavailable for a family on hold. No
recovery event is emitted on partial evidence. Clear an incident only on
a complete subsequent cycle with its own accepted heartbeat. Do not infer
an outage or public DNS publication from a heartbeat. Manual switch timing,
the running Actions workflow and provider reads are unchanged.

### Private startup and Northflank release review, 18 December 2026

This draft does not activate a writer. The intake, issuer, private signing
coordinator, key holders, broker and resident controller have separate duties.

1. Supply each signing host with one read-only store and an unwrap-only key.
   Route the approval host's deliver callback over a private channel to
   signingChannel.deliver. Supply the channel with public pins, its own
   independently selected review, the private verificationHost binding, a
   persistent transaction journal and the broker submission callback. No
   keys or provider credentials belong in the journal. The channel verifies
   both proofs and claims the nonce before asking the second service to sign.
   A lost response leaves the nonce consumed. Reconcile broker state before
   reviewing a new request. Never reuse a nonce or clear a claim to retry.
2. Construct privateRecoveryReader only on the sealed storage host using
   private-read mode and an independently reviewed, short-lived manifest.
   Require the verified two-cycle v2 receipt for the exact blob. Its 12
   phase/status checks include both 204 revocations followed by 401 denials.
   The earlier v1 claim remains intact. The private reader exposes identify,
   one pinned read and a refusing replace method. It verifies retirement
   before returning data. A stale blob or an unresolved lease blocks a new
   read. Requalify a changed baseline before use. Never bind this staging
   reader as an active recovery writer. The five-second proof interval is
   part of retirement and must not be added to manual transfer commands.
3. Use stage_private in the trusted startup adapter with the private HTTPS
   origin, actor-specific admission key, fresh pinned-issue reader, expected
   epoch, ordinary inventory digest and independent checkpoint digest. It
   authenticates status and checkpoint requests only. Missing, changing or
   incomplete state holds startup. Its receipt does not prove a new signed
   IPv6 witness observation, a heartbeat or permission to dispatch. Default
   command-line startup stays disabled. Only the isolated resident fixture
   uses its own synthetic seed to exercise the same startup checks.
4. The warm-image job reviews four runs on the exact local image before the
   existing publication gate. The shadow entry point is loopback-only.
   A successful review does not publish a package or deploy a service.
   Review the candidate registry manifest against the qualified local config
   ID after a separately authorized publication. Capture the existing
   Northflank service manifest before a change. Use compare_manifests with
   trusted registry and service receipts, retain the distinct digest-pinned
   rollback reference and never infer a registry digest from a local ID.
   Keep the free profile at one instance, 0.1 CPU and 256 MB. No production
   credentials, DNS permissions or live issue events belong on that shadow.

Production enrollment requires independently provisioned signing hosts and
policy evidence, fresh signed dual-stack results, an approved exclusive writer
and supervised turnover. Retain the current controller until those checks
and explicit approvals are complete. No real switch is part of this build.

### Combined private baseline rehearsal

Use reviewPrivateBaseline in private_baseline.mjs only in an isolated
installer with admission disabled. Pass the validated snapshot used by
prepareBaseline. Independently pin its manifest digest, recovery key pin,
Git blob, authority v2 profile, staged Actions epoch and checkpoint generation.
Supply a fresh pinned issue reader, a one-use privateRecoveryReader and an
authenticated observer channel. The observer needs a separate read-only
copy of the staged context and its own source checks. Never seed a production
object for this review. Keep all signing keys on their respective hosts.

The review checks all three controls, reads the exact ordinary inventory
once and awaits the reader's retirement proof before requesting signed
Cloudflare A and AAAA evidence. It checks the issue revisions again and
withholds the result on drift or after 30 seconds. No Bunny probe debit,
DNS write, enrollment or grant transfer is available. A failed review can
consume the one-use read and observer nonce. Preserve both claims and
investigate before issuing a new review. A successful digest is an audit
reference only. Repeat the actual checks with fresh evidence at enrollment.

The resident fixture loads managed probe processes before its startup
inspection. The startup adapter reads all three issue revisions on both
sides of the checkpoint comparison. This extra issue read is confined to
startup. Do not add it to manual commands or routine reconciliation.

### Regional observer and witness rotation rehearsal

The regional profile is opt-in and restricted to private qualification.
Keep the broker disabled. No infrastructure or accounts are created here.

1. Run regionalHost in a separate credential-free Worker with only its
   APEX_REGIONAL_STORE namespace and APEX_REVIEWED_REVISION. Expose only
   lookup over private object RPC. Bind that namespace to the observer.
   Pin the ID of sam-apex-recursive-enam-v1 independently. The enam hint
   requests initial placement. It cannot prove a physical location.
   Refuse drift, stale replies or disagreement with signed authority.
   Never query another region to find a matching answer.
2. Add deployment to the authority 2 witness profile. Pin resolver (object
   ID), revision (reviewed source SHA), release (full Cloud Run revision)
   and version (positive integer). This changes the observer installation
   digest and broker custody manifest. Use separate isolated test storage.
   Never reset old replay claims or reinstall over an existing object.
3. For the private witness use SAM_WITNESS_VERSION, the two public pins and
   the enabled dual and authority flags. Mount only the matching numeric
   secret version as 48-byte Ed25519 PKCS8 DER at /var/run/sam-witness/N,
   replacing N with that version. Verify the service account, mount mapping,
   runtime environment allowlist and private invoker policy independently.
   The signer loads once per process. Its signed receipt binds K_REVISION,
   the configured version and a process UUID. A receipt proves key use.
   It cannot certify IAM scope, underlying hardware or old-key denial.
4. In the isolated broker, reviewRegionalEnrollment takes the existing
   enrollmentReview inputs, private baseline pins, one-use recovery reader,
   control reader, readHistory and expected manifestDigest and history
   digests from independent review. Use the same validated checkpoint and
   stage the observer binding with its own read-only context. Supply a
   complete ordered array of version, release and witness public pin records
   for one secret. Only a separately pinned empty array permits first use.
   Permit exact current rechecks or a higher version with a new key and
   release. Preserve retired pins. Never reset history to roll back.
5. Two parallel signed challenges must identify distinct processes before
   the single inventory read. If both reach one process, hold. After verified
   retirement require a third fresh signed observation. Recheck the disabled
   broker manifest, history, reservation minute and controls within the same
   30 seconds from drain. Keep this work off manual START and STOP.
   An earlier receipt cannot authorize a later installation. Independently
   verify retirement, rollback, account separation and approvals before
   any supervised change to trusted pins.

### Supervised regional enrollment and Actions maintenance

The regional installer runs the check itself. Pass pins, reader, readControls,
readHistory and expected as the final private argument to enrollActions.
The review reuses the signed drain time, exact manifest and history anchors.
The installer stores the receipt, authorization digest, completion time and
accepted history digest in the same transaction as the disabled policy.
Keep a separate durable copy of the public history including the accepted
release. The old authority-only fixtures do not qualify a regional service.

For maintenance without a standby promotion, sign freeze and activate
separately with purpose `actions-maintenance-v1` and both roles set to
`actions`. Only a regional native enrollment supports this operation.
Keep external admissions closed throughout. Freeze requires the original
grant denials and settlement. Activation needs fresh grants for all three
sinks. Neither a direct writer nor a retired credential is a fallback.

For any regional activation, including a return to Actions, provide pins,
a new one-use reader, readControls and readHistory to transferCustody. Stage
a separate observer context with the approved successor, frozen epoch plus
one and current checkpoint generation. Keep the same accepted witness
history and current release. Do not import another budget. The new evidence
must fit within 30 seconds of the signed drain. A held activation leaves
the object frozen and cannot turn on the prior policy. Inspect the ledger
and outstanding claims before considering a fresh authorization.

These functions require independently provisioned production services.
Before pausing any job, verify the incumbent and rollback paths, both sets
of replacement grants, the live reservation record and isolated signers.
A read-only Vault test does not establish write capability. Preserve the
branch protections, allowing only the approved Vault app through the main
update lock during the authorized window. No live issue toggle is required.
