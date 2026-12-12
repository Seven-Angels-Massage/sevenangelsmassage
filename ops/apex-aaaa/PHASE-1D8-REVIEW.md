# Phase 1D.8 isolated integration review

Date: December 12, 2026 (Asia/Manila)

Baseline: PR #41, `9436feb36ecb778285e8adae7fabc5776efc7e72`. The remote main ref was checked again before this review.

## Verified offline

- All three switches use the same event-bound publication receipt and message renderer. The receipt includes exact provider A/AAAA target sets, additions, withdrawals and API verification elapsed time. Incomplete, mismatched and non-finite receipts fail closed.
- The observer emits a pending state when the first operational DNSSEC probe is incomplete, records operational verification independently of NS2, warns at 60 seconds and escalates at 300 seconds. Chat delivery and an early recursive sample run outside the observation loop; a later sample refreshes recursive visibility. It makes no DNS writes.
- Both Cloudflare source families use certificate-validated, SNI-pinned HTTPS, exact HTTPS 301 location, and one valid HSTS policy with max-age of at least 31536000, includeSubDomains and preload. Explicit START rechecks a previously confirmed source candidate even on the unchanged-source path. Routine unchanged-source fast-path semantics and nameserver trust checks are retained. The legacy single-family controller's separately documented prefix policy remains unchanged.
- Removed artificial address-count limits in the dual source, provider sets, ordinary recovery journal and relevant checkpoint validation. Cloudflare inventory can follow multiple pages; contradictory counts, duplicate IDs and incomplete pages are held. Rotating Bunny START checks all returned disjoint candidates and requires passing HTTPS evidence covering at least two independent source authorities. The existing shared-answer quorum, API/probe budgets and ownership rules remain.
- The ordinary switch withdrew and restored 140 simulated ordinary records, 70 of each family, without changing Netlify. Separate tests exercised 101 records across two Cloudflare pages, malformed and missing receipts, IPv4 and IPv6 TLS/HSTS checks, and two passing Bunny addresses from only one authority (held).
- Regression: 342 Python apex tests, 21 independent DNSSEC monitor tests, 19 HTTP routing tests, total **382**. No live DNS writes, live notifications, scheduler changes, switches or deployment in these tests.

## Measured isolation timing

Ten repetitions of the actual atomic switch entry test per control/direction.
Providers, candidate lookups, GitHub events and receipt sinks are mocked. Values
measure only locally executed orchestration through API verification, not real
provider calls or operational authoritative publication.

| Control | START median | STOP median |
| --- | ---: | ---: |
| #4 Cloudflare | 3.0 ms | 3.0 ms |
| #25 Bunny | 2.5 ms | 2.5 ms |
| #32 Ordinary | 2.0 ms | 2.0 ms |

Observed per-operation range: 2–18 ms. Do not compare these milliseconds to
historical production latency. The engineering target remains 10 seconds
event-to-operational-authoritative verification (interim managed 30, ordinary 15).

## Remaining release gates

1. Provisioned by Nathan on his own computer using the scoped helper: its
   final policy and GitHub secret-name checks passed, and no DNS writes were
   issued. Independently refreshed deSEC and Actions dashboards confirm the
   dedicated named token, disabled administrative flags, new secret name
   `DESEC_APEX_BULK_TOKEN`, and the two intact legacy credentials. Dashboard
   metadata does not reveal the credential value or full RRset policies; the
   exact policy evidence comes from the owner's local API helper. An
   end-to-end authenticated bulk capability check from the runner is still
   pending; do not use a live write merely to demonstrate permission. Atomic
   and routine activation flags remain inactive in production.
2. A live read-only attempt from this development environment did not obtain an
   authenticated parent-DS quorum or trusted nameserver discovery. Obtain
   authoritative DNSSEC evidence from an approved network/runner. No production
   publication duration, direct IPv6 HTTPS reachability or live Chat delivery
   is verified by these tests.
3. A request already submitted when a STOP arrives cannot be recalled by GitHub
   or by Python. Bounded readback is not proof of final settlement when still
   mismatched/unavailable. Obtain definitive provider settlement or a suitable
   isolation/fencing mechanism before permitting conflicting live mutations.
   GitHub admission is not preemptible STOP priority. Existing closed issues
   that predate receipt-based priority need a safe activation baseline.
4. The read-only observer is event-relative; an unrelated later routine writer
   can legitimately change the complete target. It is not a global serialization
   fence. Production acceptance needs to verify this behavior, cancellation,
   notification resume/deduplication, and observer timing.
5. Routine A/AAAA consolidation has been integrated into the actual
   `apex_ipv4.run` and `dual_controller.run` functions. The independently
   gated `routine_atomic.py` entry point joins both families, preserves their
   ownership and state artifacts, verifies exact Cloudflare targets before
   one changed-set deSEC PATCH, and verifies both API readbacks. An unchanged
   healthy tick performs zero deSEC requests. If either family fails planning,
   ownership or fresh source checks, the joined write is held; if the other
   family has drifted from an unchanged checkpoint, invalidate that checkpoint.
   There is no split-write fallback when the new routine flag is enabled.
   The workflow retains its shared writer lock and existing notification,
   heartbeat, journal and artifact steps. The candidate requires explicit
   atomic, routine and distributed-priority flags. The production schedule
   and flags have not changed.

   **Review before rollout:** The legacy automatic DNS-down branch can withdraw
   managed deSEC values while retaining Cloudflare's records. The new joined
   source-of-truth path instead holds the bulk write if either family's Cloudflare
   state cannot be verified or does not match the target. This is a deliberate
   fail-closed candidate behavior, not a change to deployed policy. Decide how
   to preserve that emergency withdrawal behavior safely before activation.
   Routine Cloudflare per-family operations may still finish independently;
   an already accepted Cloudflare change is not undone when deSEC holds.
   Existing IPv4 publication verification still runs inside the routine
   writer lock. Real provider latency and settlement remain unverified.

## Credential and routine integration evidence — December 12, 2026 (PHT)

- Regression: **404 passed** (364 apex Python, 21 independent DNSSEC monitor,
  19 HTTP routing). Thirteen new tests exercise the actual joined reconciliation,
  one request for both changed families, a one-family change, unchanged zero-call
  ticks, ownership holds, sibling drift, CF failure, stale issue state,
  ambiguous write readbacks, partial readback, the DNS-down safety hold, and
  the paired CLI restoring and persisting both existing controllers' checkpoints.
- Offline workflow inspection: YAML parsed; both shell scripts pass syntax
  checks. A failing atomic routine reaches no legacy writer, while the absent
  or disabled routine flag preserves the original sequential route. The IPv4
  step forwards the combined job's checkpoint output without a second write.
- No live DNS writes, notifications, issue switches, schedule updates,
  repository pushes or production activation were performed in this milestone.

## Rollback

The isolated branch can be discarded or the experimental commits reverted
before deployment. No production rollback is needed now. If a future rollout
is approved, review the current provider states and all held/uncertain events
before any write. Disable atomic/observer options only in an approved change;
do not treat disabling a flag as proof a previous provider request settled.
Retain the ordinary recovery journal and both existing family credentials.
Never rewrite merely because authoritative publication is delayed.

## Authorized read-only GitHub runner diagnostic — December 12, 2026 (PHT)

The owner authorized a dedicated isolated diagnostic branch, not activation.
The two branch-only runs were [initial](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/48881448948)
and [corrected](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/48881886716).
The remote branch `dns/apex-readonly-diagnostic-20261212` ended at
`e1829c1a315346d7b701d4c7fc005a2db279539d`. Its tree exactly matched
the reviewed local diagnostic source. Main still equals PR #41.

- The repository's dedicated bulk secret authenticated GET of the exact
  deSEC domain and both apex RRsets (HTTP 200). Read access is established,
  not an actual bulk mutation or definitive proof of write settlement.
  Both APIs returned matching 10 A and 8 AAAA values, TTL 900; deSEC
  minimum TTL was 900, all Cloudflare apex records were DNS-only and
  Netlify 75.2.60.5 was present. The second run's deSEC and Cloudflare
  API read times were 1.772 and 0.176 seconds respectively.
- Initial parent-DS quorum failed. The installed dnspython 2.9.2 lacks
  its optional httpx2 DoH transport in the pinned environment; current
  nameserver discovery already uses httpx HTTP/2. Replace publication
  DoH with fixed-resolver, TLS-verified binary GET using the existing
  httpx HTTP/2 dependency; keep dnspython message parsing and crypto,
  enforce exact response matching, AD, and authenticated DS quorum.
  Add per-resolver status and four transport regression tests.
- The corrected run passed: Google, Quad9 and OpenDNS all authenticated
  the same parent DS set (key tags 2371 and 41129). All four nameserver
  hostnames had three-of-three discovery quorum. Eight discovered IPv4
  authority endpoints (three Hazel, three Nick, NS1, NS2) had valid
  anchored DNSKEY and exact signed A and AAAA RRsets. All six recursive
  A/AAAA checks matched. This establishes a static operational and
  full-convergence snapshot, not event-to-publication performance.
  The public diagnostic took 1.678 seconds; it did not change any record.
- All 10 pinned IPv4 HTTPS connections met TLS/SNI, exact 301 location
  and HSTS. All 8 IPv6 TCP attempts reported errno 101 (network
  unreachable), before TLS. This is a runner reachability limitation,
  not evidence that those host addresses failed HTTPS externally.
  **Do not activate the new managed START path until it has an
  IPv6-capable verified probe route.** Do not bypass TLS/HSTS acceptance,
  replace it with IPv4 evidence or report IPv6 as tested successfully.
- Candidate regression after transport fix: 368 apex + 21 independent
  DNSSEC monitor + 19 HTTP routes = **408 passed**. Isolated diagnostic
  tests: 9 passed (including the four shared DoH transport tests).
- No live DNS write, secret change, production deployment, issue
  toggle, main merge, schedule or feature flag change occurred. The
  diagnostic branch only triggers on its own push, and has no recurring
  schedule. Keep it for evidence. Remaining gates include IPv6 probe
  reachability, emergency withdrawal semantics, true ambiguous provider
  settlement, preexisting closed-issue activation baseline, observer
  supersession/resume and real event-to-publication performance.

## Final HTTPS verification direction — December 12, 2026

Nathan clarified the apex acceptance contract: a trusted certificate and exact
direct HTTPS 301 to the canonical www homepage, with the required HSTS preload
header, are sufficient for the managed-address candidate gate. Do not introduce
a separate redirect-chain gate; www service health is independently monitored.
Use the existing pinned curl implementation, not an added Globalping fallback.
The experimental opt-in extension (487bdbe) was tested in isolation (412 tests
passed), then reverted at Nathan's direction. The credential-free branch-only
diagnostic run 48889433060 completed with no observations for the three sampled
public IPv6 addresses (unknown, not proof of an HTTPS failure). No remote
fallback is active or included in the candidate. Existing Bunny production
Globalping behavior remains unchanged. Direct IPv6 HTTPS is still unverified on
the runner because of the absent route; retain HOLD, do not weaken the gate.
No VM changes, production activation, DNS modifications or further measurements.

## Issue-history response sizing — December 12, 2026 PHT

Nathan confirmed fixed ordinary A/AAAA addresses are manually trusted: no
candidate discovery or HTTPS compatibility gate for ordinary START/STOP.
The real switch integration test asserts no managed candidate call on either
ordinary operation and on every STOP. Existing ownership, recovery journal,
protected Netlify address, provider API readback and publication verification
remain intact.

Production PR #41 scheduled gate was still failing on run 48890609450:
"Notification response exceeded the size limit". The 100-run GitHub listing
exceeded the existing 256 KiB bound. Both the routine gate and distributed
STOP gate now share 10-run pagination, at most 100 pages, early exit once
the required latest controls/receipts are found, with incomplete or changing
page counts held. Isolated synthetic large-payload tests reproduce the old
error with 100 records and verify the smaller pages, later-page failures,
invalid responses and exact closed-event receipts. Live read-only run
48891017125 reproduced the old error and found all three latest successful
switch runs on the first 10-row page (24 total), 0.522 seconds. The runner
used only the GitHub read-only token, no DNS provider credentials or writes.

A separate minimal hotfix branch based exactly on PR #41 makes the same
bounded history read without introducing newer controller architecture.
Hotfix: 285 apex + 21 DNSSEC + 19 routing = 325 tests pass.
Integrated candidate: 372 apex + 21 DNSSEC + 19 routing = 412 tests pass.
No change to main, issue states, production scheduling, credentials, or direct
curl policy. Separate production approval required for hotfix rollout.

## Atomic transactions at both providers — December 12, 2026 PHT

Nathan declined the separate PR #41 hotfix rollout: leave the live controller
unchanged and finish the replacement. Retain the bounded history fix in the
replacement. Nathan confirmed atomic A/AAAA additions and withdrawals for both
managed groups and ordinary records, and expects Cloudflare batching too.
Cloudflare documents a single database transaction for batch operations, but
not atomic propagation to all authoritative instances. This does not imply
cross-provider atomicity or instantaneous DNSSEC publication.

- Explicit issue #4 (Cloudflare), #25 (Bunny) and #32 (ordinary) already
  use one Cloudflare batch and one deSEC bulk PATCH for changed families.
  The actual six-direction switch integration test checks preserved groups,
  protected Netlify, exact API targets, and no legacy split writer. Ordinary
  and every STOP skip managed discovery and HTTPS acceptance.
- The actual A and AAAA routine controllers now rendezvous before Cloudflare
  writes as well as before deSEC writes. Construct a single batch for the
  changed Cloudflare-managed A/AAAA records, using verified owned identifiers
  and source state; confirm both family views before the deSEC barrier.
  Only changed sets are sent, and unchanged ticks send zero writes. The
  existing Bunny and ordinary Cloudflare controllers already batch both
  families for their respective groups. Their source changes are mirrored
  by the paired deSEC routine; distinct automatic group cycles are not one
  cross-group transaction. No production scheduling or feature flags changed.
- A missing protected Cloudflare address, conflicting IDs, stale source,
  failed guard, rejected or unresolved batch, and mismatched readback hold
  the joined write. A lost response with matching verified state is accepted
  without replay; an unconfirmed deSEC mutation invalidates a previously
  unchanged peer checkpoint. No automatic split or duplicate batch fallback.
- Preserve the existing confirmed DNS-down automatic withdrawal exception:
  Cloudflare's managed records are retained, and deSEC atomically removes
  only owned managed values while retaining ordinary/Bunny baseline values
  and Netlify. No additions, unrelated removals or TTL repairs in emergency
  mode. If the Cloudflare API is unavailable on a previously accepted
  transport/5xx error, require the cached ordinary baseline and exact
  previously verified deSEC snapshot. Missing/stale checkpoint, new baseline,
  authentication/configuration failure or unknown ownership holds. Explicit
  controlled recovery reuses the verified normal source path.
- The asynchronous publication observer now reads the current provider API
  targets before pending/delay alerts only, using existing scoped credentials
  and GET methods. A verified change to the receipt's target produces a
  distinct review alert, not an incorrect persistent-inconsistency diagnosis
  or claim of recovery. Unavailable API evidence cannot suppress the 60/300s
  alerts; immediate successful observation adds no API rechecks. The observer
  remains outside the shared writer lock. Workflow environment changes are
  isolated, not activated or new credential provisioning.
- Read-only GitHub issue inspection: #4, #25 and #32 are all open at this
  checkpoint. Require a fresh cutover check; no current need to invent
  historical STOP receipts for pre-existing closed issues.
- Regression: 394 apex Python, 21 independent DNSSEC monitor, 19 HTTP routing,
  **434 passed**. The 22 new tests include removal-only emergency handling,
  combined Cloudflare and deSEC writes, retained Bunny and ordinary baseline,
  single-family changes, unconfirmed provider outcomes, protected-address
  checks, unchanged-peer invalidation, and observer target-change behavior.
  Workflow YAML parsed; no remote changes or production test writes.
- Remaining release gates: direct IPv6 curl connectivity; definitive
  cross-run settlement/fencing if a submitted mutation remains ambiguous;
  fresh issue baseline at cutover; actual authorization of a bulk mutation,
  real publication timings and live notification delivery/resume. The
  10-second objective stands. No production approval is implied by this
  offline milestone.

### 2026-12-12 PHT — Ordinary fixed-address durable source of truth

Owner clarification: Cloudflare's manually entered ordinary apex A and AAAA
records are the source of truth. Learn new entries automatically during
routine reconciliation and immediately before a STOP/START. Ordinary
addresses remain manually trusted; do not run source discovery or curl
compatibility testing for them. Preserve the existing 10-second objective
from issue event to cryptographically verified operational publication.

Isolated implementation (opt-in `APEX_ORDINARY_DURABLE_STATE=true`):
- Store exact ordinary DNS-only records, including TTL, comment, tags and
  supported settings, in one AES-GCM authenticated encrypted file
  `ordinary-apex-state.json` on the dedicated `dns/ordinary-apex-state` branch.
  No cache expiry, 90-day artifact restore or artifact upload on this path.
  Stable, independently provisioned `ORDINARY_APEX_STATE_KEY` (32 random
  bytes, base64) is not derived from either DNS provider credential.
  GitHub GET uses the explicit branch; updates use the prior blob SHA,
  verify readback, and never retry an ambiguous write. Missing/invalid state
  holds; there is no automatic bootstrap or fallback to expired artifacts.
- Routine ticks learn manual input. Exact replacement (including deletions)
  requires the current open issue revision and a settled START writer
  receipt. A newly reopened issue without a verified matching receipt must
  preserve the old inventory and learn additions only. While closed, expected
  absence never erases saved addresses; any new manual ordinary records are
  saved before withdrawal. To intentionally remove a previously learned
  address, make the manual removal while START is settled and confirm the
  inventory was refreshed before STOP; otherwise absence is indistinguishable
  from a previous/partial withdrawal. An unrelated issue edit can invalidate
  exact-removal proof until a fresh START receipt. No unnecessary writes for
  unchanged inventory.
- Explicit issue #32 reads storage, Cloudflare and both deSEC families in
  parallel; after ownership/issue/revision checks, dispatches one Cloudflare
  batch and one atomic deSEC bulk PATCH concurrently, if changes are needed.
  Each provider still has its own readback, transport and priority guard.
  Both readbacks must succeed before an operational receipt; the existing
  DNSSEC publication observer remains required. Protected Netlify and managed
  groups remain untouched. Managed issue #4/#25 retain Cloudflare-first
  verified mirroring and strict pinned curl acceptance for newly discovered
  candidates. Separate providers are not a single atomic transaction.
- Routine manual additions during STOP are saved first, then withdrawn with
  the same parallel path. Unchanged stopped ticks do not write or invoke
  deSEC solely for inventory learning. The existing shared DNS writer
  concurrency group, distributed priority and routine admission gate remain.
  The opt-in routine refuses writes if its storage or atomic prerequisite
  step is missing or failed; legacy mode is not silently selected.
- Read-only live Cloudflare inventory validated offline through actual record
  classification and authenticated encryption roundtrip: 18 apex addresses,
  6 ordinary A and 5 ordinary AAAA; excluded all managed records and protected
  75.2.60.5. No stored live keys, file or branch created remotely; only a
  disposable locally generated test key used for the roundtrip.
- Before activation, review the proposed workflow contents:write permission
  (broader repository contents access; code restricts writes to the state
  branch) and protect main, initialize the dedicated branch/file while #32
  is confirmed START and settled, securely provision the stable encryption
  key, verify a decrypt/readback and compare with the exact live inventory.
  Leave the legacy recovery artifact available during migration. Do not
  enable either production flag or change credentials before approval.
- Regression tests exercise manual add/edit/deletion during verified START,
  preserving STOP records, additions during STOP, exact metadata, state
  tampering, missing state, conflicting revision, stale START receipt,
  readback, and provider partial rejection. Barrier-based actual-controller
  integration requires simultaneous request dispatch on both ordinary
  START and STOP. Production performance and definite provider settlement
  after ambiguity remain unproven. No production side effects.

Rollback before activation: discard local candidate changes; PR #41 is
unchanged. After a separately approved activation, disable new durable mode
only after confirming the current issue state and both provider RRsets,
decrypt and preserve the current durable inventory, and establish a valid
legacy recovery journal if #32 is closed; never blindly switch back to an
expired artifact or restore withdrawn records. Preserve the dedicated state
and key until rollback verification. Do not issue automatic compensating
DNS writes following uncertain provider settlement.

### 2026-12-12 PHT — Bidirectional durable manual inventory (supersedes v1)

Nathan confirmed manual additions AND removals of ordinary A/AAAA must
automatically update permanent storage; the Cloudflare inventory is the
manual source of truth. The prior v1 receipt-based deletion gate could
retain an intentionally deleted record if STOP happened before the next
routine tick, or after an unrelated issue edit.

The opt-in candidate replaces that gate with encrypted version 2 state:
- `phase=active` is established only by verified initialization or successful
  API readbacks from both providers on START. It permits exact inventory
  replacement of ordinary addresses/metadata on every routine tick, regardless
  of unrelated issue edits.
- At the first STOP, capture the exact live Cloudflare ordinary set before
  withdrawal, including deletions since the previous tick. Persist the
  inventory together with `phase=paused` and the closure timestamp using a
  verified compare-and-swap BEFORE any provider mutation. Therefore a
  subsequent STOP or partial withdrawal cannot infer deletions from expected
  absence. Retain stored values while paused and learn visible manual additions.
- START from paused restores only the newest retained inventory; mark active
  only after Cloudflare and deSEC both verify and the issue is still current.
  Routine ticks hold during an unresolved transition, including a reopened
  issue without a completed START. Explicit START when already active learns
  the exact current set, rather than resurrecting previous removals.
- Keep a separate authenticated retired-record list (not part of restoration)
  until deSEC readback confirms removal. This covers a Cloudflare manual
  removal that precedes deSEC mirroring or an immediate STOP. Both explicit
  STOP and START exclude these stale ordinary addresses from deSEC targets,
  while preserving protected Netlify, other live managed addresses, and
  unrelated deSEC-only records. Re-adding or reclassifying an address cancels
  the corresponding retirement. Normal routine deSEC mirroring is unchanged;
  clear retirement evidence on later verified reads.
- The lifecycle marker requires one verified storage update before first STOP
  and one after verified START, even if the addresses are unchanged. Stable
  routine ticks remain write-free and require no extra deSEC inventory calls
  solely for storage when there are no pending retired records. Provider
  requests remain concurrent on ordinary switches. Actual end-to-end
  timing needs production evidence; do not claim 10 seconds from mock results.
- Idempotent STOP preparation, all-ordinary removal, later re-addition,
  reclassification, changed issue state, stale deSEC removal, invalid v1
  format, independent-provider rejection and incomplete START are covered.
  There is no automatic fallback from v2 to v1 or the legacy artifact.
- Limit: an address that is already absent due to STOP cannot signal a new
  permanent manual deletion through Cloudflare alone. Change the inventory
  while active. Edits concurrent with an in-flight provider write are not
  atomic across systems; rechecks hold on observed conflicts rather than
  guessing intent. If the pre-withdrawal state update succeeded but the
  following operation is uncertain, preserve the inventory and require
  explicit verified recovery; do not infer manual subtraction from absence.
- Read-only GitHub repository review confirmed public repository, default
  main branch, admin connector access, and no matching durable state branch.
  GitHub Contents API requires repository contents:write (not branch-scoped
  by the permissions declaration); code only accesses a fixed branch/path
  and verifies SHA/readback. Actual main protection/organization rules still
  need inspection before opting in. Do not create the production state
  branch/key early: seed v2 with `ordinary_state.initial(records)` and encrypt
  with the stable separate key from a fresh, verified, settled START snapshot
  at separately approved cutover. Preserve the legacy rollback journal.
- No production branch, permissions, secrets, DNS records, issue state,
  workflows, schedules or VM changes made. No activation approved in this
  iteration. Retain the remaining IPv6/settlement/publication release gates.

### 2026-12-12 PHT — Combined routine deSEC reads, secure bootstrap and persistent settlement fence

Nathan clarified that the Python/dnspython controller should mirror ordinary
A and AAAA together during normal START operation, including manual additions
and deductions at Cloudflare, the source of truth. This is now exercised in
the actual paired routine controller and its bulk HTTP transport:

- When either family's checkpoint needs reconciliation, read the entire apex
  collection with GET `rrsets/?subname=` (one HTTP call per snapshot;
  only A/AAAA are parsed for mutation). Reject wrong domain/subname, duplicate
  families, invalid revisions/records/TTL and incomplete paginated results.
- Combine both family plans and verify ownership and priority before a
  single atomic PATCH of only the changed RRsets. Recheck the combined
  inventory before dispatch and read it back after dispatch. This gives the
  successful changed path three joined reads and one write, not six separate
  family reads or two writes; distinct domain minimum-TTL metadata checks
  remain where required. On healthy unchanged checkpoints no deSEC RRset
  reads or writes are performed. A pending retirement requires an additional
  combined apex read to retain/prune evidence safely; explicit STOP/START
  still has its established atomic provider transaction behavior.
- The integration test drives actual routines/transport with manual add AND
  remove/replace in both families, a subsequent unchanged tick, and a single
  family change. No Cloudflare write was made by these manual-mirroring
  cases; no ordinary discovery/HTTPS checks were added. Netlify remains
  protected. Atomicity is provider-transaction scope, not global publication.
- Official deSEC docs: https://desec.readthedocs.io/en/latest/dns/rrsets.html
  and https://desec.readthedocs.io/en/latest/dns/domains.html .
  The filtered collection read is documented; actual dedicated token access
  to the combined endpoint must still be confirmed before activation.

Secure initialization: `ordinary_bootstrap.py` defaults to read-only, checks
the already protected main and exact ruleset 29334046, state branch absence,
#32 START, both API inventories including TTL and Netlify, and full signed
authoritative convergence. Rechecks before any branch creation. In an
explicitly approved, serialized cutover only, it creates a root commit of
two authenticated encrypted files with no production history or secrets,
verifies blob/tree/root/ref and readback, and refuses an existing branch.
No remote ref or key was provisioned. Read-only GitHub inspection confirmed
main remained protected at 9436feb36ecb778285e8adae7fabc5776efc7e72,
#32 was open, and the proposed dns/ordinary-apex-state ref did not exist.
The candidate adds the Bunny job's repository contents:write for the fence;
no wider permissions have been activated. Main protection must be rechecked
before any actual initialization.

Uncertain write safety: `writer_fence.py` persists a non-expiring,
authenticated pending marker through cancellation or runner failure. Lazy
reservation before the first provider mutation, followed by a fresh priority
guard, serializes cooperative candidate writers under the existing shared
workflow lock. Only an unused reservation or a properly verified successful
operation is released. Timeout, malformed response or uncertain 5xx retains
the marker even when both API readbacks appear to match. Actual controller
lost-response test confirms no completion receipt and no repeated request;
later START, STOP, routine and Bunny writers are blocked. This is deliberately
conservative; a STOP cannot safely overtake an older unsettled provider write.
It is not a distributed provider transaction or a proof of eventual settlement.
A healthy no-change tick never writes the fence.

Recovery: use read-only `settlement_audit.py` to inspect the encrypted fence,
control states, both API inventories and full cryptographic publication.
Agreement alone is not terminal settlement evidence. Do not clear or disable
the fence, issue a compensating write, replay a request or bypass to the old
writer based solely on time or matching readback. Obtain definitive provider
settlement evidence for any in-flight request and verify the current intended
controls and stable API / signed DNS state before separately approved
serialized recovery. Preserve the encrypted state, key, legacy journal and
rollback evidence. Automatic fence recovery is not implemented.

Publication observer records deSEC's whole-zone published/touched timestamps
as an independent background diagnostic, not as proof of apex convergence.
Existing independent signed A/AAAA verification, operational vs full
convergence, 60s warning/300s escalation and asynchronous NS2/recursive
verification are preserved. No live timing or notification claim.

Validation: 441 apex-controller Python tests, 21 independent DNSSEC monitor
tests and 19 HTTP routing Node tests passed (481 total). Workflow YAML parsed
and shared writer lock / key and flag wiring checked. Fixed missing routine
enable variable on ordinary-tick and prevented a durable-mode split IPv4
fallback. All mutations in tests were mocked. Actual hosted-runner timing,
combined credential access, durable initialization under an approved
exclusive cutover, definite provider settlement after ambiguity, and live
publication/alert delivery remain release gates. The 10-second operational
objective is unchanged. The new safety marker adds repository round trips
only for changed writes; its real latency must be measured. No production
controller, DNS, control issue, credential, ref, schedule or WWW project
changes made in this iteration.

## 2026-12-12 PHT — frictionless ordinary switches and interruptible managed discovery

**Supersedes the preceding proposed storage-backed global writer fence.**
Owner clarified: ordinary A/AAAA is manually trusted; START/STOP must not
run address discovery, TLS, curl, HSTS, redirect or additional eligibility
tests. Learn exact manual additions **and removals** from Cloudflare while
START is active; preserve the stored addresses while STOP is active. The
ordinary sync/restore path performs API inventory reads, encrypted inventory
storage and readback, independent atomic provider batches concurrently,
then API readback. Unchanged routine ticks do not write storage or DNS.
The protected Netlify record, unrelated RRsets and the existing ordinary
legacy journal remain protected; authoritative cryptographic publication
verification and alerts are separate from the ordinary mutation path.

Historical 11 December Telegram messages show ordinary dual-family STOP
807 ms and START 838 ms, not proof of one provider transaction or issue
event-to-publication latency. Exact PR #41 baseline uses Cloudflare batch
POST followed by two separate deSEC PATCH requests; the reviewed Worker
notification aggregates observations, rather than proving atomic writes.
Candidate preserves Cloudflare batch and atomic deSEC bulk PATCH.

Removed the proposed indefinite encrypted global write marker, its tools
and tests, and Bunny's additional contents-write permission. The shared
writer lock and current-issue priority guard still apply at each API mutation.
Explicit atomic switches retry up to three attempts for eligible unconfirmed
API results: re-read both providers and control, rebuild only necessary
writes from current intent, do not retry auth denials/rate limits or stale
START. Routine combined deSEC transport can retry an ambiguous full-RRset
PATCH once, only after readback and unchanged source/control preconditions.
No rewrites merely for slow authoritative publication. An HTTP request
already accepted by a remote service cannot be recalled by cancelling a
local process. Bounded readback does not independently prove that all
previous remote requests have definitively settled; failed retry exhaustion
remains reported incomplete. No unsupported claim of simultaneous
cross-provider publication or a guaranteed 10s switch.

Managed discovery now executes in a separate read-only Linux process group,
without deSEC write credentials or webhooks, polling issue state while
running. New STOP terminates the Python probe and its curl/DNS descendants
and discards stale results; the current-control guard also runs before and
after the discovery. Explicit managed START always uses fresh discovery
and curl compatibility gate, not a cached eligibility decision. Ordinary
switches never launch this worker. A submitted provider mutation cannot be
cancelled by process termination; the shared writer lock is retained.

Read-only GitHub-hosted diagnostic run 48908913102, commit
60432542841bf33f7dd69c95102ad6e51b0c70a3: the dedicated
DESEC_APEX_BULK_TOKEN successfully read one combined apex collection;
matched independent A/AAAA records, TTL and touched metadata, A count 10,
AAAA count 8, 367 ms (one observation, not a publication benchmark).
Run 48909120495 independently reconfirmed the combined GET and found
issue #32 open, durable-state branch absent and CF/deSEC inventories equal.
Exact main ruleset metadata check did not pass in the read-only runner;
do not provision a production encryption key or state ref until fully verified.
The isolated diagnostic branch was the only remote branch edited.
No DNS write, activation, secret change, main change, live scheduling or WWW
failover change was made.

Validation: 436 apex-controller Python, 21 independent DNSSEC monitor,
and 19 Node HTTP routing tests passed (476 total). Removed obsolete tests
of the unactivated permanent fence and added real isolated probe-process
cancellation, ordinary no-probe assertion, partial provider failure/replan,
and current-intent bulk retries including changed source and late STOP.
YAML parsed; no split-write fallback. Candidate remains local and unactivated.

Protection follow-up: run 48909255824 confirmed main still at
9436feb36ecb778285e8adae7fabc5776efc7e72, protected true, ruleset 29334046
active, targeted exclusively to main with update/deletion/non-fast-forward
restrictions. GitHub withheld the bypass-actor field from the read-only
runner; the authenticated repository settings UI independently confirmed
the sole bypass actor is Repository admin (Always allow). No rules or
permissions changed. Read-only storage prerequisites now established;
the actual bootstrap's exact API check requires an appropriately
authorized administrative reader and a fresh exclusive cutover inventory.
Do not create the production key/state branch yet.

## 2026-12-12 PHT — parallel authoritative publication observer

The candidate now starts a read-only DNSSEC publication observer concurrently
with the issue-event writer rather than provisioning a second runner only
after the writer exits. The independent job has no writer lock and has
read-only GitHub permissions. It uses only the current run/attempt's
verified target receipt, checks repository, branch, commit, size, SHA-256,
single ZIP member and exact event, and never forwards GitHub authorization
to a signed download URL. A bounded 25-second wait and dependent fallback
preserve the previous observer path if early handoff cannot be verified.
A canceled workflow has no fallback. If the early observer acquired a
receipt but failed, a fallback re-audits without duplicating Chat messages;
delivery may still be missing and must not be reported as confirmed.
Webhook retries recheck current issue state before each send. All additional
work is read-only and outside the mutation path.

While operational publication is pending, the observer polls every second
within the 10-second engineering objective, every two seconds until the
15-second ordinary / 30-second managed interim boundary, and thereafter
at the existing 10-second cadence, clamped to the 60/300-second alert
deadlines. Actual probe duration and runner provisioning remain included
in the event-to-observation measurement. No DNS writes for pending
publication; managed fresh dig/curl and ordinary no-eligibility-probe
policy unchanged.

Live GitHub synthetic diagnostic (only the preexisting isolated diagnostic
branch changed): commit a4093c29245aa02623b35a0b3dab1240c6bafdb2, run
48912841785. Both jobs succeeded. Actual receipt handoff code verified its
synthetic ZIP in 7.503 seconds from observer start; producer was still
in_progress. No DNS provider credentials or DNS mutations used. This
verifies the transport and parallel topology, not DNS write/publication
timing, nor a guaranteed 10-second finish.

Regression: 448 apex Python tests, 21 independent DNSSEC monitor tests,
19 Node HTTP routing tests (488 total), workflow YAML and shared writer
queue assertions, and diff whitespace check. Includes strict receipt
binding, altered archive, redirect credential boundary, stale receipt,
timeout fallback, fast polling and superseded notification retry tests.
The readiness checklist below remains gated on separately authorized
production cutover.

### Controlled release sequence (not yet authorized or executed)

1. Before any production action, establish an IPv6-capable managed START
   execution path that can run the approved direct curl checks. Previous
   GitHub runner lacked a public IPv6 route; previous Windows PC proved a
   route and the existing VM did not. An IPv4 DNS transport can resolve
   AAAA but cannot establish direct IPv6 HTTPS compatibility. Do not
   weaken curl, add extra ordinary tests, change the WWW VM, or introduce
   a third-party probe without approval.
2. Confirm provider settlement semantics for a request whose response is
   lost. Public Cloudflare batch and deSEC bulk documentation establishes
   provider-local atomicity, not a cross-provider or per-request timeout
   settlement guarantee. Existing deSEC support correspondence remains
   unanswered at this checkpoint. Bounded retry reads/replans against
   current intent; accepted remote requests cannot be recalled locally.
   Do not describe this as verified definitive settlement.
3. Seek separate approval for the precise cutover, including production
   scheduling/ownership changes, state branch creation,
   merge and supervised live DNS test operations. Capture current main,
   ruleset, variable settings, provider ownership, issue control states,
   exact DNS inventories and rollback baseline. Reserve an exclusive
   handoff window; drain old apex writers with no in-flight ambiguous
   mutation, pause routine writers and prevent concurrent manual apex
   changes. Never alter the separate WWW failover project.
4. Verify main ruleset 29334046 using an administrative read context;
   require exactly the established repository-admin bypass. Confirm
   #32 START, Cloudflare/deSEC apex matching exact values and TTLs,
   protected Netlify, absent durable state branch, and the dedicated
   deSEC token's existing verified combined read and restricted grants.
5. Superseded by owner decision below: no permanent inventory encryption
   key is required. Run the actual ordinary_bootstrap.py with --publish
   --confirm-serialized-cutover only inside the exclusive window with
   authorized GitHub/context and existing scoped provider credentials.
   The bootstrap makes two matching snapshots and checks again before
   create-only dns/ordinary-apex-state; exact v3 JSON and Git blob
   readback before activation. Acknowledge public history and metadata
   visibility; never publish secrets. If response is ambiguous, inspect
   the existing ref and contents before any retry; never overwrite an
   existing state branch. Retain legacy journals and credentials.
6. Review and merge the tested candidate only with separate approval;
   enable opt-in variables APEX_ORDINARY_DURABLE_STATE,
   DESEC_APEX_ATOMIC_ENABLED and DESEC_APEX_ATOMIC_ROUTINE_ENABLED
   together with the existing exclusive writer configuration. Enable
   APEX_PUBLICATION_CHAT_ENABLED only with the approved notification
   setup. Confirm Worker no longer competes for apex writes, preserving
   its non-apex and independent monitoring responsibilities. Resume only
   explicitly approved scheduling.
7. Supervised acceptance: ordinary STOP then START, each managed STOP
   then START; test only one group at a time, protect Netlify, keep exact
   original state for restoration. API readback both providers; validate
   signed expected A/AAAA at Hazel, Nick, NS1, then NS2 and recursive
   follow-up. Record issue-event-to-operational publication, runner setup,
   API and observed provider publication timestamps, exact record changes,
   actual alert delivery and 60/300-second behavior if naturally observed
   (otherwise use isolated timing simulations). Confirm routine manual
   additions and removals while START persist and mirror; unchanged ticks
   write neither DNS nor storage. No discovery/curl for ordinary records.
   Do not claim the objective until real timings support it.
8. On any failed safety gate, stop enabling new writes, retain exact
   current provider/issue state and durable inventory, inspect ambiguity
   before restoration, and use separately authorized rollback to the
   recorded previous main/configuration if safe. Restore approved
   scheduling and writer ownership, not stale DNS. Never delete the
   durable state or recovery journal merely because rollback occurred.

At this checkpoint no production merge, secret provisioning, state branch
creation, live DNS writes, schedule changes or WWW changes were undertaken.

## 2026-12-12 PHT — ordinary storage timing and alternate hosted IPv6 paths

Owner reaffirmed that encrypted permanent ordinary inventory is acceptable
only if it remains frictionless: no discovery, endpoint eligibility,
curl/HSTS/TLS checks, extra DNS requests, or duplicate writes. AES-256-GCM
protects the non-expiring stored record metadata in the public repository;
the cipher itself does not call a network service. Benchmarked actual
seal/unseal (including serialization and validation) on synthetic
inventories, 300 iterations for each size. Median combined times:
11 records 0.172 ms (p95 0.256 ms), 64 records 0.908 ms (p95 1.067 ms),
256 records 3.539 ms (p95 3.951 ms). This is local processing, not a
production switch benchmark.

GitHub's read-only Ubuntu runner consumed an actual synthetic encrypted
fixture (only isolated test data, no production key/values). Actual Store
class direct GET timings of 191.228, 133.238, and 99.477 ms, with every
decryption/validation passing. Evidence run 48914722195, commit
b2ae8043fb9eb8782477d9b9ec935208d5eabde8; read-only diagnostic branch.
Synthetic storage branch dns/apex-storage-benchmark-20261212 contains one
test-only ciphertext file, encrypted under a public demo key, not the
production state branch. GitHub connector fixture creation commit
6ee11cddc9697b4831e6b6c51c1bf0e47bc5413c. Synthetic STOP update
28dab337e22fde8506f7d631248a99d2be9764b7 verified exact readback (6070 ms
connector update + 396 ms connector GET). START update
0dfcdaa2718ad1493b2541e88277ed41da623d60 verified exact readback (5835 ms
update + 490 ms GET). These durations include connector/tool overhead;
they do not establish actual hosted-runner PUT latency. An attempted
write-capable diagnostic workflow update did not take effect; instead
used connector CAS and read-only runner. No production key exposed or
created. Direct runner PUT/readback timing remains a cutover gate.

Implementation removes the unnecessary second HTTPS session/vault on
ordinary START: reuse the same Store from initial concurrent read until
the final verified active-state save. The STOP store save still occurs
before withdrawal; START save occurs after verified writes. Routine
unchanged operation remains write-free. Added per-method storage HTTP
latency diagnostics to the actual controller and summary without
additional API requests. All 488 repository tests passed (448 apex,
21 independent DNSSEC and 19 HTTP routing); actual switch tests assert
one Store per operation, no additional requests, concurrent provider
batches, and ordinary discovery remains unused.

Alternate free hosted runner matrix [run 48914310329], commit
455cb787e637a3e6139faababbffe88e8f4c6a93: macos-latest, windows-latest,
and ubuntu-slim all failed direct IPv6 curl (code 7, HTTP 000, no peer)
against the known public Cloudflare and Google IPv6 HTTPS endpoints.
All six connections failed; no TLS compatibility result was established.
This independently extends the earlier ubuntu-24.04 route finding;
the successful job status means the diagnostic completed, not that IPv6
worked. Existing WWW VM not re-tested or modified. IPv4 DNS lookups
still cannot substitute for direct IPv6 TLS. A different network path
for managed probes may be evaluated only within approved scope; user
previously specified curl as the verification method. No extra endpoint
eligibility check for ordinary addresses.

Rechecked the existing deSEC support inquiry: only the sent message,
no definitive provider settlement reply. Do not claim settlement
verified. Dedicated bulk credential combined GET remains verified;
no live write test yet. Secure state bootstrap and stable production key
still require an exclusive handoff/new approval before changing production;
never initialize while a prior write is ambiguous. 10-second objective
unchanged. No production main, DNS, key, live credential, issue,
scheduling, existing durable state, or separate WWW changes made.

## 2026-12-12 PHT — owner correction: keyless ordinary inventory and WARP

Owner supersedes the permanent encrypted inventory design: public DNS
addresses do not need confidentiality and encryption failure must not
gate ordinary START/STOP. Candidate uses non-expiring v3 canonical JSON
on the same dedicated state branch, no key or secret provisioning,
with authenticated HTTPS, exact Git blob identity, compare-and-swap,
schema and existing ownership/protected-address safeguards. This is
not an authenticity guarantee against an authorized compromised writer.
Existing main ruleset and repository write access remain essential.
Read-only Cloudflare review found 6 ordinary A and 5 ordinary AAAA,
DNS-only, three ordinary provider-label comments, no tags/settings.
Metadata and previously withdrawn addresses in Git history are public
if published; do not use private comments/tags or secrets. Actual
production plain inventory publication remains subject to cutover
approval. Retain the old legacy recovery journal unchanged for rollback.
The previous v2 encryption timings and key requirement are historical;
there is no existing initialized v2 production state assumed, and
bootstrap requires the target ref absent, never silently migrates it.

Actual ordinary_state.py, ordinary_bootstrap.py, apex_switch.py and
workflow updated; no ORDINARY_APEX_STATE_KEY reference remains in
the executable candidate. Keyless local 11-record synthetic 300-loop
encode/hash/decode/hash median 0.161 ms, p95 0.233 ms. Existing one
Store, parallel read/write, pre-STOP save, post-START save, no ordinary
curl/discovery, and write-free unchanged routine behavior preserved.
GitHub isolated synthetic fixture CAS update commit
0a712fcb7fffc6e532c22b3af537d840721874a0, branch
dns/apex-storage-benchmark-20261212, exact byte and blob SHA readback
46a75b1d133b29dcbfacadc09d2c3d13b37e8548. Only synthetic test addresses,
no live ordinary inventory. This establishes connector CAS, not direct
hosted-runner PUT timing. Apex 451 tests, independent DNSSEC 21, Node
HTTP routing 19 (491 total), YAML and key removal checked. Added wrong
Git blob, stale readback and bootstrap exact identity regression tests.

Owner expressly approved isolated Cloudflare WARP network transport
experiment, no alternative external HTTPS probe, no production credential,
deployment, VM or DNS edits. Official signed Ubuntu package installed
on disposable github-hosted ubuntu-24.04 with permissions: {}, no
checkout and no production secrets, cleanup disconnect/delete registration.
Baseline pinned public Cloudflare and Google IPv6 curl both exit 7.
First run 48916859487 failed dependency resolution (APT code 100);
full official Ubuntu indexes corrected it. Run 48917303507 at
fb3f675a6131ac4e9aff92910c1bed47aa3e7d42, WARP 2026.9.3927.0 MASQUE:
install 33.388 s, registration 0.828 s, connection 1.134 s,
cold-ready 35.514 s, all 8 pinned IPv6 HTTPS probes passed with exact
IPv6 peer and TLS verification; six warm probes 52.099–75.100 ms.
Run 48917536541, commit 8c21dc718db8d2dfc671dea2f11b5a5eda471ef0:
install 17.497 s, registration 0.873 s, connect 1.098 s,
cold-ready 19.718 s, all 8 control probes passed. Used exact existing
candidate_https.https_ok function (only domain constant standalone
for no-checkout test) in parallel against current public managed
Cloudflare IPv6 candidates and Bunny candidate. All 3 passed
certificate/TLS, pinned HTTPS HEAD, exact 301 to canonical HTTPS www,
HSTS >= 31536000 with includeSubDomains and preload; individual
258.347/575.137/952.108 ms, total parallel 952.926 ms. This verifies
actual managed candidate eligibility over WARP at observation time,
not DNS publication or START/STOP timing. No ordinary IP curl tests.
Cold provisioning alone exceeds ten seconds; do not install WARP on
each production START. An already-ready approved IPv6-capable transport
is needed for the 10-second goal; no new always-on host or production
WARP adoption authorized by this benchmark. No WARP on STOP/ordinary.

Remaining: direct hosted-runner inventory PUT/readback latency, suitable
already-ready managed execution path, definitive ambiguous provider
settlement (remote accepted writes cannot be recalled), exclusive
create-only v3 inventory init after fresh baseline and current ruleset
checks, supervised approved cutover/real timings/notifications. Do not
claim 10-second goal proved. No main, production DNS, credentials, key,
production state branch, issue, schedule or separate WWW changes.

## 2026-12-12 PHT — warm IPv6 readiness and actual storage write timing

Owner preference: reliability, availability and speed first; IPv6 transport
may stay online continuously, including while managed records are STOPPED.
The issue lifecycle must not start/stop or reinstall the transport, and
ordinary operations and managed STOP have no transport dependency.
Prefer native IPv6 on a dedicated always-ready host to an extra tunnel
if available within the separately approved cost and isolation boundaries.
Do not change the existing WWW failover VM or its network.

Actual GitHub-hosted isolated workflow run 48921335036, commit
d88e3e6ae14587eaa4dc00b936f712d2277f416a: official signed packages
cloudflare-mesh (headless) and cloudflare-warp, version 2026.9.3927.0,
separate Ubuntu 24.04 disposable runners, MASQUE. No provider tokens,
no checkout. Both pinned public IPv6 control curls failed natively
(code 7). Both passed via WARP. Four rounds of the same actual managed
candidate curl gate (three prior live managed IPv6 candidates, synthetic
standalone domain constant, five seconds of idle between rounds), then
disconnect/reconnect and another round. 15/15 checks per client,
30/30 total; exact TLS, canonical HTTPS 301, HSTS/includeSubDomains/
preload. Headless warm parallel rounds 962.868/777.847/960.145/
1023.631/749.171 ms, cold 21.094 s, same-registration reconnect
1.166 s. Standard rounds 896.815/934.543/743.298/911.446/894.299 ms,
cold 23.187 s, reconnect 1.399 s. Bounded experiment, not an SLA.

Headless daemon recovery run 48921598273, commit
dff4434b8173ea7405eb6a0b0530b81e4b2ff4d0: restart warp-svc on
disposable runner, no connect or registration command in recovery.
Verified route auto-recovered in 1.138 s, all three existing managed
curl checks passed in 978.475 ms afterward, 774.603 ms before.
Cold 35.395 s. Registration persisted across daemon restart; not a host
reboot or prolonged outage test. Keep background service warm; do not
install or wait for transport setup on ordinary/STOP critical path.

Actual direct storage transport benchmark in same run 48921335036,
storage job 150461017211. Exact ordinary_state.Store HTTP transport
and JSON/compare-and-swap logic, with fixture-only validation adapter
and fixed diagnostic file/branch. Only this job had temporary
contents:write; no DNS secrets or checkout. Initial GET 152.603 ms.
Synthetic STOP PUT 1155.865 + exact GET 135.218 = 1291.303 ms total;
START PUT 1089.091 + exact GET 132.430 = 1221.684 ms total.
Store restored original synthetic active bytes and blob SHA
46a75b1d133b29dcbfacadc09d2c3d13b37e8548; independently re-fetched and
verified. These timings exclude job provisioning and DNS write/publication.
Direct isolated runner write/readback gap cleared. Removed diagnostic
contents:write grant from the subsequent workflow source at
6db3e7024da7b7797f06a350e017ad4c291cc65a; current diagnostic remains
permissions:{}.

Native runner alternatives run 48921499568 on commit
6db3e7024da7b7797f06a350e017ad4c291cc65a: Ubuntu 24.04 ARM64,
Ubuntu 26.04 x64 and ARM64 all 0/2 pinned native IPv6 curls (code 7).
Earlier tested Ubuntu, macOS, Windows and slim all lacked direct route.
GitHub-hosted VM per job, six-hour job maximum: don't use chained
jobs as always-on hosting. Native IPv6 on Google Cloud requires
dual-stack/custom VPC subnet with external IPv6; external IPv6 addresses
are free, but free tier only covers one e2-micro VM equivalent and
existing WWW VM is not to be changed. Additional host cost/availability
requires separate authorization. Oracle Always Free idle reclamation
makes that option less predictable for light workload. Don't attach
persistent self-hosted runner directly to public website repo; GitHub
warns untrusted PRs may compromise the host. Dedicated isolated
always-ready execution platform is preferred; native direct pinned curl
if available and headless WARP as tested fallback, never bypass TLS.
If a persistent host is not approved/available, headless cold fallback
is known to work but is not an acceptable 10-second path.

Provider settlement: deSEC support thread checked again, only sent
10 Dec inquiry, no response. Official deSEC bulk atomicity and CF
single DB batch transaction verified; eventual distribution/late remote
request settlement not equivalent. No documented cancellation guarantee
or live write test; do not claim this remaining gate is cleared. Maintain
bounded reread/retry and current intent, no additional ordinary endpoint
checks. No production change, no new host, no expenses incurred by this
diagnostic; candidate executable source remains c749da24b011cf236061cd15b82919e3d2ab637d.
491 passing regression tests from prior source checkpoint remain evidence.

## 2026-12-12 PHT — STOP isolation and independent warm WARP network

Owner confirmed: controls manage DNS records, not the availability of
execution/verification infrastructure. STOP must cancel only conflicting
or superseded operations, including managed discovery and its curl children;
leave the controller and verification services available for the next START.
No managed eligibility check on STOP, no curl/discovery/HSTS gate on ordinary
operations; ordinary retains API/store confirmations. Requests already
accepted by a remote provider cannot be killed locally.

Added an actual-process regression in test_managed_discovery.py: late STOP
kills the managed probe process group, leaves a separate standby process
alive and able to accept the next START-ready request. Existing process-group
logic remains unchanged. Apex Python 452, independent DNSSEC monitor 21,
Node HTTP routing 19: 492 tests passed.

Isolated GitHub run 48924397745 (commit
e1332a0a9580b2963a7c9bb5952f8a2fccbf2f6e, job 150471222002)
succeeded. Official cloudflare-mesh 2026.9.3927.0 in an ephemeral Ubuntu
24.04 Docker container, bridge network, NET_ADMIN and /dev/net/tun only,
no host network, privileged mode, host mounts, exposed ports or provider
secrets. Native host IPv6 was unavailable; native IPv4 pinned Cloudflare
control curls continued passing concurrently (51.524–63.087 ms during
the experiment, TLS=0). WARP IPv6 pinned Cloudflare and Google control
curls passed with exact peers and TLS=0 (66.974 and 173.710 ms).
Three rounds of three actual managed pinned curl checks: 9/9 passed
(980.885, 982.577, 979.993 ms per parallel round). Host default routes,
IPv4/IPv6 routing policies and resolver configuration hash matched before,
during and after container cleanup. WARP registration removed and
disposable container deleted. This demonstrates namespace isolation and
concurrent host IPv4/WARP IPv6 operation, not simultaneous native IPv6
and WARP IPv6 on a permanent dual-stack host. Both standard and headless
WARP are the same transport; the independent paths should be native IPv6
and isolated headless WARP, not duplicate WARP clients.

Read-only Google Cloud console inspection: existing project has one
running VM reserved for WWW. Unsaved standard us-central1 e2-micro
configuration estimated USD 7.11/month (6.11 compute + 1.00 disk),
before variable/networking costs and free-tier credits. Form canceled;
no resources created. Current free compute allocation covers one VM
equivalent, so do not assume a second VM is free. Google Cloud Run docs
show IPv6 support in appropriate Direct VPC dual-stack/private-range
egress configurations, but warm minimum instances have billing and
scale-to-zero has an unmeasured cold-start penalty; not a verified
always-ready free host. See https://docs.cloud.google.com/run/docs/known-issues
and https://cloud.google.com/run/pricing. No new cloud service,
paid hosting, IAM or persistent runner provisioned. Separate explicit
spending approval required if a new paid host is selected.
Continue to prefer dedicated native IPv6 plus isolated headless WARP
fallback with standby readiness independent of record controls.
Provider settlement inquiry still has no reply as of this check.
No production changes, no activation, no real inventory initialization.
Original event-to-DNSSEC-operational-publication 10-second objective
remains unverified.

## 2026-12-12 PHT — managed STOP combined apex read and free-only host policy

Owner reconfirmed managed STOP (#4 and #25) must perform zero source
discovery, TLS/HTTPS/HSTS eligibility checks or warm-transport setup.
Continue to cancel conflicting managed probe processes with STOP priority,
not shut down the resident controller or independent services. Maintain
only current STOP intent, current ownership, protected Netlify and
provider read/write/readback safeguards. Authoritative DNSSEC verification
and notification remain independent/asynchronous; no publication waiting
before withdrawal.

Atomic managed STOP now selects the verified dedicated bulk credential,
reuses one requests.Session and one BulkTransport for initial combined
A/AAAA read, pre-mutation revision read, combined pre-deSEC-write read,
single bulk PATCH, and combined API readback. Thus the normal successful
changing STOP uses four combined GETs instead of eight per-family GETs
and no separate family credential initialization. Cloudflare batch
withdrawal/readback remains first; deSEC only mirrors its confirmed
target. The existing lock, current issue guard, ownership attribution,
Netlify protection, retry/replan, no split fallback, and 900 TTL
policy are preserved. A deSEC-only remainder requires historical
ownership read to distinguish known targets from unrelated records;
ordinary inventory storage is never opened on managed STOP. Local config
prerequisites remain intact. Failure of the initial combined read must
not send a write. No network/provider access in regression tests.

Actual integration tests for #4 and #25 assert exactly GET GET GET PATCH
GET through the bulk transport; no legacy clients, candidate discovery,
managed probe subprocess, ordinary store/journal, history (matching
inventories), or synchronous authoritative probe; both groups' withdrawals
subtract only owned values and preserve other groups and protected Netlify.
Combined-read HTTP 403 aborts before Cloudflare or deSEC writes, with no
legacy fallback. All six existing START/STOP cases still pass. 454 apex
Python, 21 independent DNSSEC and 19 Node routing = 494 passing tests.

Owner declines paid dedicated VM and reaffirms free-tier first.
Oracle Always Free is a candidate only if an actual free native IPv6
allocation is available and reliable. Official current quota: up to two
E2.1.Micro instances or Ampere A1 2 OCPU and 12 GB RAM total; 200 GB free
block volume storage, region/capacity constraints. Public dual-stack VCN
can provide direct internet IPv6 with appropriate route and security
rules. Idle instances are subject to possible reclamation based on
7-day CPU/network usage and A1 memory criteria. No artificial usage
to avoid reclamation. See
https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
and https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/ipv6.htm.
Cloudflare headless Mesh supports ARM64 but the documented Mesh node
minimum is 3 vCPU and 1 GB RAM; 2-core A1 free quota does not establish
a supported combined native+Mesh host. See
https://developers.cloudflare.com/mesh/guides/run-mesh-on-linux/.
Native-only OCI probe/controller is still plausible; keep isolated
GitHub WARP as a tested non-hot contingency if necessary. Oracle
account, capacity, actual routing, uptime and end-to-end latencies
not verified. Render idle cold start is approximately one minute;
Cloud Run warm is billable; do not purchase or create a new paid
host. Do not change the separate WWW VM or weaken managed START curl.
No new resources or costs, no production DNS, credentials, main,
state, schedule, issue, or WWW changes. 10-second event-to-signed
operational publication objective is unchanged and not yet proven.

## 2026-12-12 PHT — yield ambiguous-write retry waits to STOP; Oracle signup

Owner reconfirmed zero managed STOP eligibility checks and maximum speed.
A provider-accepted mutation cannot be canceled by terminating its local
caller. A lost acknowledgement is not proof of rejection; provider API
atomicity is not cross-provider ordering or remote settlement finality.
Do not hold a successful STOP for a synthetic settlement delay, and do
not blindly replay stale START requests. Retain shared writer ordering,
protected ownership, current-intent replan and routine reconciliation.

Actual candidate change: readback_matches accepts an optional before_retry
callback. On successful first readback, including an ambiguous response
whose target already matches, no extra check or sleep is added. Only an
unsuccessful ambiguous readback invokes the callback before each 1/2 s
retry delay and again before the next read. Explicit switch and routine
Cloudflare and atomic deSEC callers check current intent and distributed
STOP priority, preventing obsolete backoff/retry once supersession is
observed. An explicit switch retry also yields to the global STOP guard
before any rebuild, even if a different issue changed. Existing retry
safety, atomic writes and protected address behavior remain. If the STOP
arrives during a wait the next check occurs after that bounded delay;
already-running provider HTTP calls and accepted remote mutations are
not interruptible by this change. It is not a claim of final settlement
or a hard 10-second worst-case bound. No extra healthy-path checks.

Tests: successful first readback calls no exceptional guard; STOP already
pending skips backoff and further readback; STOP during delay prevents
the next read; same-group late STOP prevents old Cloudflare START from
attempting deSEC; other-group STOP preempts replan; current-intent deSEC
retry yields before delayed readback; healthy atomic write retains its
original two guards. 461 apex Python, 21 independent DNSSEC, 19 Node
HTTP routing = 501 passed. Offline only.

Owner has never used Oracle Cloud and is willing to create a Free Tier
account if needed. Official signup https://www.oracle.com/cloud/free/
(Start for free) / https://signup.oraclecloud.com. User handles account
registration, identity/card verification and region choice personally.
See https://docs.oracle.com/en-us/iaas/Content/GSG/Tasks/signingup_topic-Sign_Up_for_Free_Oracle_Cloud_Promotion.htm.
Home region is immutable and Always Free compute is restricted to home
region; inspect available signup choices and capacity constraints before
commitment. No Pay As You Go upgrade. Native Oracle IPv6 and independent
WARP remain logically possible in parallel on different hosts; do not
claim our 2-core free A1 meets Cloudflare's documented >=3-vCPU Linux
client minimum. Native-only OCI primary with isolated GitHub WARP
contingency is feasible to investigate; cold WARP on disposable CI remains
unqualified for 10 seconds. A second always-ready free transport has not
yet been established. Do not alter the WWW VM, incur costs, or create
resources before available free allocation and scope are verified.
No production activation, DNS, credentials, state, schedule, issue,
or main changes. Original target remains <=10 s to operational DNSSEC
publication for all controls.

### 12 Dec 2026 PHT — Close ambiguous first-read and same-state revision gaps

Supersedes only the earlier exceptional readback policy above: once a
provider response is uncertain, even the first readback is exceptional.
Check current intent before each read (including before the initial
read), before/after delayed retries, and after a matching readback,
before claiming API verification. Intent errors propagate rather than
being swallowed as read errors, even when both use the same exception
class. A pending STOP prevents further obsolete readback/retry and an
old START cannot treat an apparently matching ambiguous read as success
if STOP was detected during it. No extra API calls or delays for an
acknowledged successful write. Existing distributed write-boundary guards
remain in effect.

The explicit switch previously compared MaintenanceState with updated_at
excluded from dataclass equality during some preflight checks. Reuse
existing control reads and also compare the captured revision at switch
preflight, parallel ordinary preflight, and verified atomic adapter
guards. A close/reopen or newer revision observed before dispatch
invalidates the plan even when both observations are open. This is
conservative: a newer non-toggle issue edit can also invalidate an old
revision. No added control reads, eligibility checks or storage cipher.
No change to provider atomicity or manual trust/Netlify ownership.

Regression evidence: 467 apex Python (including six additional tests
against the previous 461), 21 independent DNSSEC and 19 HTTP routing
tests passed = 507. Tests cover a matching ambiguous Cloudflare accepted
START with STOP arriving during its readback (no deSEC write), matching
ambiguous deSEC bulk response superseded before acceptance, same-state
new revision before Cloudflare and atomic deSEC dispatch, no read when
STOP already pending, no stale success when STOP arrives during read,
and no additional guard on acknowledged success.

Remaining limitations: already accepted provider transactions and a
currently executing HTTP read cannot be recalled locally; detection of
STOP during a bounded sleep occurs at the next guard. Matching provider
readback is not proof of final remote settlement. GitHub shared writer
queue admits FIFO waiters, so routine nonmutation steps holding that
lock can still delay STOP; GitHub queue:max is not a priority scheduler.
A failed/unverified STOP also intentionally blocks automatic writes; do
not claim autonomous repair or guarantee ten seconds while this remains.
A dedicated always-ready writer with priority-aware admission and
independent verification is still a deployment candidate, not deployed.
No production DNS, state, credentials, schedule, issue, main or WWW
changes.

Owner asked to select Oracle home region in his actual signup tab.
Selected and verified Singapore (Singapore), available in the displayed
Free Tier menu, near the Philippines and complementary to US-based
monitoring. Form left unsubmitted; account creation/identity/payment
verification remains with owner. No capacity, IPv6 route, availability
or host provisioning yet verified. Home region immutable after signup;
free compute allocation is home-region/capacity dependent. Native IPv6
primary plus independently warm WARP fallback remains the goal; existing
GitHub WARP evidence does not qualify a second always-ready free route.

### 12 Dec 2026 PHT — WARP-first; remove nonmutating jobs from the writer queue

Owner reports Oracle registration failed and a customer support case is
pending. Do not retry registration or create another account. OCI native
IPv6 is deferred rather than a prerequisite; use the already verified
Cloudflare WARP transport initially, then qualify an independent native
IPv6 route when Oracle or another free provider is available. This is a
transport choice, not approval to activate production, provision paid
resources, or alter the separate WWW VM. WARP stays online independently
of managed DNS START/STOP; ordinary records and managed STOP never rely
on it. Prior warm isolated curl evidence is about one second; the
20–36-second cold WARP installation/connection is not suitable for the
ten-second goal. A continuously-ready isolated execution host is still
needed; hosted Actions jobs cannot share a persistent WARP daemon.

The shared GitHub job lock was also acquired by the read-only manual
dual-provider preview, and by the saved-token GET-only credential audit.
Candidate workflow now gives explicit dual preview its own job with
contents/read, issues/read, no Actions or contents write permission,
no shared writer concurrency group, no apply/prune command and no Chat
webhook or bulk write credential. Existing scoped provider credentials
remain restricted to the main ref for observation. A conflicting
dual_preview + bunny_watch combination previously selected the Bunny
writer; explicit preview now suppresses both routine and Bunny writer
jobs even with apply/external scheduler inputs. Publication observers
remain independent. Saved-token read-only audit is admitted under its
own group; manual token preparation retains the exact DNS writer
group, with its existing explicit prepare/confirmation gate. All DNS
mutations, mutation-related checkpoints, notifications sharing
serialized state, and token changes remain protected by existing
writer serialization. No job has cancel-in-progress enabled for
writes. This removes two unnecessary competitors, not routine writer
lock hold time, FIFO order, cold runner startup or remote settlement.

Offline validation: parsed actual workflow YAML and evaluated 512
local boolean admission configurations across events, preview/Bunny/
apply/external flags, paused status, main/non-main and repo privacy;
six audit/prepare configurations matched group selection to the actual
prepare command condition. Verified three DNS writer jobs retain the
same queue:max lock and no cancellation; preview/publication jobs
do not acquire that lock. No preview mutation command, broad GitHub
write permissions, Chat webhook or bulk credential. Full 467 apex
Python + 21 DNSSEC + 19 Node routing tests passed (507). This is local
structural/expression validation, not a hosted Actions workflow run.
No production changes, Github push, new credential, scheduling or
DNS mutations. Need real host readiness, provider settlement and
signed operational timings before claiming the ten-second objective.

### 12 Dec 2026 PHT — combined deSEC reads across all switch paths

Extended the dedicated atomic deSEC transport from managed STOP to all
explicit START/STOP paths and the exceptional ordinary routine
withdrawal. One combined GET covers A and AAAA at initial read,
preflight, atomic revision check and API readback. A healthy explicit
two-family change now uses four combined GETs plus one PATCH instead
of up to eight individual family GETs plus one PATCH. Managed STOP
already used this approach. No legacy single-family clients are opened
in these atomic paths. Separate persistent HTTP sessions isolate the
GitHub ordinary inventory and deSEC credentials/connections. Existing
legacy opt-out path is unchanged. An unchanged healthy ordinary tick
does not make a deSEC request or rewrite its storage. If only Cloudflare
requires a withdrawal, deSEC sends no unnecessary PATCH.

Actual controller integration tests exercised STOP and START on all
three control groups, durable ordinary provider concurrency, manual
inventory additions/removals, combined-read rejection on all six
explicit paths, preserved Netlify/unrelated records, and no discovery
for ordinary switches or managed STOP. Healthy durable ordinary switches
each performed one Cloudflare batch and exactly GET, GET, GET, PATCH,
GET on deSEC, with both independent provider writes meeting a
concurrency barrier. 468 apex Python + 21 independent DNSSEC Python +
19 Node HTTP-routing tests passed (508). This is offline evidence only.
The reduction is in request count, not a measured 50% latency reduction:
the old family GETs could run in parallel. The user retains all
existing safety and activation boundaries; no GitHub push, production
DNS, schedule, credential, issue, WWW VM or live configuration change.
Hosted runner startup, writer-queue contention, remote settlement
and real authoritative publication timing remain release gates.

### 12 Dec 2026 PHT — shared routine Cloudflare inventory and lazy Bunny persistence

User confirms ordinary START/STOP and managed STOP exclude eligibility
checks; managed routine should avoid unnecessary provider calls and saves.
The ordinary inventory preparation now executes in-process before the joined
A/AAAA routine, retaining exactly its original workflow admission condition.
The successfully validated complete Cloudflare apex listing is shared in
memory for initial family planning only, not persisted as a new cache.
Fresh provider revision, issue-priority and readback guards still apply
to mutations. An ordinary withdrawal returns no reusable pre-mutation
listing. Preparation failure prevents both managed controllers starting.
Legacy preparation and separate Bunny observation remain unchanged in
admission and ownership. The latter must observe a fresh inventory after
other writers, not reuse a pre-write snapshot.

Executed the actual joined routine CLI with real inventory parsing and
simulated provider/credential/state responses: on a healthy one-page tick,
one CF inventory GET instead of three (66.7% fewer), zero deSEC reads or
writes, zero ordinary inventory or managed checkpoint writes, assuming no
other metadata refresh due. Separate tests prove fresh prewrite revision
rejects a stale shared inventory and no pre-withdrawal rows are reused.
Bunny checkpoint upload now skips identical states, with a daily
retention refresh. Keep genuinely changed probe budgets, observations,
pending alerts and periodic safety/freshness metadata; these are not
unnecessary writes. A Bunny survey may still legitimately update its
evidence when the IP sets have not changed. Separate Bunny cycle still
needs a fresh Cloudflare inventory read to detect drift.

471 apex Python + 21 DNSSEC Python + 19 Node routing tests passed (511).
Parsed workflow YAML; exact original durable admission expression,
triggers, shared writer lock and all other jobs unchanged. Offline only;
no production inference or deployment. 10-second issue-to-verified-
publication goal unchanged; runner provisioning/queue, WARP warm host,
provider settlement and actual authoritative timing remain release gates.

### 12 Dec 2026 PHT — share explicit Cloudflare START checks; preserve source history through STOP

Explicit #4 START used two independent family checks, each listing
the complete apex and the identical proxied www CNAME configuration.
Both interruptible child and direct discovery paths now share one
complete apex listing and one www configuration listing, with the two
GET operations concurrent on separate sessions. Both original family
parsers still validate the complete listing; invalid A, AAAA or www
evidence holds before discovery. This is two rather than four
eligibility API requests for single-page responses, not a measured
50% reduction in end-to-end wall time. Parent mutation inventory,
fresh DNS quorum, curl acceptance, provider revision and readback
checks remain intact. Bunny START does not acquire new CF eligibility
queries; managed STOP and ordinary switches still never discover.

The atomic routine now retains last confirmed Cloudflare source
history while STOP remains active, instead of unnecessarily forgetting
it. Explicit #4 START may use the existing one-observation path ONLY
when freshly queried trusted DNS authorities agree with the saved set
and have healthy SOA, then must run fresh curl acceptance even for
previously known candidates. New/absent/changed source, disagreement
or unhealthy SOA does not use that path. The existing four-round
confirmation cadence (three five-second waits) is unchanged for new
sources, therefore those cases cannot be guaranteed within ten
seconds even in an always-ready runtime. Routine reentry from closed
state retains its previous full confirmation behavior; legacy STOP
still clears source state. History is not a restored DNS record,
eligibility result, or bypass around provider/issue guards.

Independent fresh GitHub issue revision and Cloudflare inventory reads
now overlap inside each managed deSEC prewrite guard and the final
ordinary prewrite recheck; no guard removed, no mutations added,
unchanged atomic provider order and exact latest-intent checks.
Concurrency barrier tests show both fresh reads overlap. Integration
tests exercise the actual child path with complete parsed API rows,
malformed family/source hold, no new Bunny query, retained history
on STOP, both A and AAAA explicit START fresh observation/curl for
same historical values, curl failure hold, changed-source four-round
confirmation, and no routine fast path solely from closed history.
477 apex Python + 21 DNSSEC Python + 19 Node routing tests passed (517).
Offline only. No workflow triggers, job locks, production DNS, issue,
schedule, credentials, GitHub main/push or WWW VM changes. Actual
runner readiness, provider settlement and signed publication latency
remain unverified release constraints. Original 10-second objective
retained; new-source observation cadence identified as an explicit
remaining time-budget constraint.

### 12 Dec 2026 PHT — overlap authoritative publication transport with parent trust

The actual issue publication observer now starts each discovered endpoint's
DNSKEY, A and AAAA queries concurrently and allows raw read-only responses
to arrive while the fresh parent DS quorum is still being authenticated.
It does not validate or mark any raw response verified until the DS quorum
and DNSKEY chain pass. Each family still requires its exact signed target
RRset or signed authenticated absence, expected TTL, correct response and
valid RRSIG. The operational nameserver list, asynchronous NS2/recursive
checks, current-intent checks, alert thresholds and provider API write
paths are unchanged. Failed parent trust or DNSKEY causes both families
to fail; an individual family failure prevents complete verification.

Barrier and event tests prove all three endpoint queries overlap the
parent lookup, including the actual authoritative entry point; separate
tests prove failed parent trust, failed key and failed individual query
cannot claim successful publication. Existing forged/expired/absence,
quorum and NS2 tests continue to pass.

Ten paired local repetitions against the preceding implementation,
with identical cryptographically signed fixtures and a fixed simulated
75 ms delay per DNS query, yielded median 152.60 ms before and 76.97 ms
after (ranges 152.43–152.92 and 76.74–83.49 ms). This isolates endpoint
query orchestration, not live DNS or event-to-publication time.
481 apex Python + 21 DNSSEC Python + 19 Node routing tests passed (521).
No new normal-path queries; failed parent/key cases may now have
read-only answer queries already in flight. This changes publication
verification only, not eligibility or the read/write/store-only ordinary
and managed STOP paths. No production activation or changes to the
repository remote, live DNS, credentials, issue state, schedules, WWW VM
or new-source confirmation cadence. Warm IPv6 and GitHub runner latency,
provider settlement and actual authoritative timing remain release gates.

### 12 Dec 2026 PHT — owner-approved fast healthy Cloudflare START cadence

Nathan explicitly approved testing the one-second confirmation interval
for genuinely new healthy Cloudflare-managed #4 START candidates.
The explicit A and AAAA entry points now use four fresh source observations
with three one-second gaps ONLY while all accumulated observations agree
on the same nonempty address set and both authoritative SOAs are healthy,
following a trusted nameserver discovery. A healthy unchanged historical
source still uses one fresh observation. Every candidate needs fresh
pinned TLS/HTTPS redirect/HSTS acceptance. If any observation disagrees,
is NODATA/down/unknown, or has an unhealthy SOA, any remaining gaps in the
series revert to five seconds; the entire inconsistent series cannot
authorize a positive update. An outage/NODATA series starts with and
retains five-second gaps, and an explicit START does not publish a
withdrawal decision. Discovery retry/fallback delays, routine four-round
confirmation, Bunny, ordinary switches, STOP preemption and all write
guards are unchanged. The deliberate waiting component in a successful
new-source explicit START is now three instead of fifteen seconds
(12 seconds saved, 80% reduction); this does not measure actual end-to-end
latency or include DNS, curl, runner, provider or publication delays.

The explicit #4 START also shares one fresh first nameserver discovery
between both families, running it concurrently with the two independent
checkpoint restores after CF eligibility is verified. Two nameservers
times three resolvers means six initial DoH requests rather than twelve.
Each family uses an independent copy of the same discovery diagnostics,
and if the initial discovery fails both families independently retry
at the original five-second cadence, retaining their separate fallback
history. All A/AAAA source records and SOA observations remain fresh
per family and curl results are not shared. No cross-event DNS cache.
This reduces duplicate requests, not a measured 50% wall-time saving.

Tests use the actual explicit START entry points and discovery child,
including unknown/new/retained address histories, fresh candidate curl
pass/fail, mismatched responses, unhealthy SOA, initial and later
NODATA/outage, authority disagreement, failed discovery followed by
fresh independent retries, and unchanged five-second routine cadence.
Existing preemption, ordinary STOP/START and deterministic replay tests
retained. 484 apex Python + 21 DNSSEC Python + 19 Node routing tests
passed (524). Local integration only; no production DNS, credentials,
issues, switches, schedules, workflow or remote GitHub/WWW VM changes.
Actual 10-second issue-to-verified-publication timing is still subject
to warm execution and IPv6 availability, GitHub admission/runner setup,
provider settlement and actual authoritative publication delay.

### 12 Dec 2026 PHT — live read-only healthy START cadence and host qualification

A single authorized branch-only public DNS diagnostic was run on the existing
isolated branch `dns/apex-readonly-diagnostic-20261212`. Commit
`622c97e62ad7221716e1898d7e8b4de9f7b4c39b` changes only the diagnostic
workflow; its fetched contents exactly match the submitted content.
[Actions run 48980171940](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/48980171940)
completed successfully. Checked the branch's actual source sampling,
SOA, common-record and decision functions against the candidate: same
AST; discovery differs by optional NS2 exclusion only (not used here).
The read-only diagnostic implemented the approved 1-second healthy
cadence around those functions. No provider API, issue mutation, curl
eligibility claim or production operation was performed; the job had
contents:read, pinned checkout/setup actions, no persisted checkout
credentials, no provider secrets and a single bounded four-round sample.

Runner public DNS evidence at 21:31 PHT: all three resolvers agreed on
each CF NS, three IPv4 endpoints returned per authority. Initial discovery
took 0.303 s. A: 0.025/0.037/0.018/0.024 s per round. AAAA:
0.024/0.034/0.020/0.021 s per round. Both families independently reached
DUAL_SYNC for identical nonempty source answers in all four rounds;
all SOA observations healthy. 3.408 s total including shared discovery
and three 1-second waits; 8/8 healthy family observations. No observed
throttling symptom in this bounded sample, not a guarantee of provider
limits, not a stress/load test. A direct DNS observation is not a provider
REST API call; timeout/REFUSED/inconclusive evidence cannot authorize a
healthy fast START under the tested candidate policy. Ordinary/routine
and STOP remain unchanged. Candidate source remains 8b65de9, 524 tests.

First runner-ready log 13:31:43.576 UTC, Python diagnostic start
13:31:48.323 UTC: 4.747 s for intervening checkout/setup/install;
DNS complete 13:31:51.731 UTC, about 8.155 s from runner-ready
marker, excluding queue/provisioning, actual managed curl, API
mutations, durable state and signed publication. This is not issue-to-
publication timing and does not clear the ten-second release gate.
GitHub main rechecked unchanged at PR #41. GitHub official docs confirm
fresh hosted runner for each job and discourage persistent self-hosted
runners for public repositories:
https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/choose-the-runner-for-a-job
https://docs.github.com/en/actions/reference/security/secure-use

Free warm host investigation: Oracle registration remains blocked awaiting
support; do not retry. Cloudflare Containers require Workers Paid, so
exclude under owner's no-paid-host policy. Northflank's published Sandbox
offers always-on compute with up to USD 20/month included resources,
two services/two jobs/one DB and requires a valid payment method.
https://northflank.com/pricing
Its managed-cloud networking documentation does not establish direct
native IPv6 egress or TUN/NET_ADMIN access required for WARP; plan capacity,
networking, real uptime and zero-cost suitability must be qualified before
reliance. It is a candidate, not a verified replacement or an authorized
paid purchase; no signup, account or deployment created. Owner asked
whether to investigate strictly free sandbox while Oracle remains deferred.
https://northflank.com/docs/v1/application/network/networking-on-northflank
https://developers.cloudflare.com/containers/platform/pricing/
Existing deSEC settlement inquiry rechecked in Gmail: only the outgoing
10 Dec message returned; no definitive provider settlement reply.
No changes to production main, DNS, issues, credentials, schedules or
separate WWW VM; only the isolated diagnostic branch was updated.

### 12 Dec 2026 PHT — 700 ms healthy START and Northflank qualification

Owner requested testing 700 ms gaps rather than 1 s for the approved
healthy explicit Cloudflare #4 START only. Updated the actual dual
controller constant to 0.7, with tests for both address families,
inconsistent observations, discovery retries and retained five-second
routine/outage behavior. All four fresh observations, trusted quorum,
healthy SOA, pinned TLS/301/HSTS validation, STOP preemption and
ownership/write guards remain intact. Three deliberate waits now total
2.1 s rather than 3 s (0.9 s saved; 86% lower than original 15 s).
484 apex Python + 21 DNSSEC Python + 19 Node routing tests passed (524).
The Python DNSSEC tests emitted existing dependency DSA deprecation
warnings, not test failures.

Read-only live diagnostic run:
https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/48984106360
Branch dns/apex-readonly-diagnostic-20261212, commit
9b28c7d2fbcb797d7435b62261f4220df85c0bb7, job 150663490620.
Only the existing diagnostic workflow was updated, retaining contents:read,
no persisted checkout credentials, no provider credentials/API calls,
one bounded four-observation sample per family and five-second fallback.
At 22:13 PHT, discovery 0.143 s (3/3 resolver votes for each authority).
A rounds 22/24/20/11 ms; AAAA 22/20/16/13 ms. All eight observations
healthy and both family decisions DUAL_SYNC; elapsed DNS phase 2.324 s.
No throttling symptoms observed in this sample (not a limit guarantee).
Runner ready 14:13:19.222 UTC, Python start 14:13:30.388 UTC:
11.166 s setup, 13.489 s from runner ready to DNS phase completion.
Excludes runner queue, curl, writes, readback and signed publication.
No actual event-to-publication benchmark.

Northflank investigation authorized free Sandbox only, no production
credentials or separate WWW VM changes. Actual team dashboard shows
Free; US Central Council Bluffs and London available, other regions
require upgrade. Selected US Central and staged an isolated deployment
service named sam-apex-ipv6-qualification with accessible public
docker.io/curlimages/curl:8.17.0, 0.1 shared vCPU/256 MB, one instance,
no ports, no credentials; no service submitted. Git provider page
explicitly reports no GitHub accounts linked; public image avoids VCS
permissions. Northflank requires owner to enter a valid card for free
account verification; form states this service will not be charged.
Runtime command override still needs completion before creating the
service. Native IPv6, WARP capability, sustained readiness and real
performance unverified. Sandbox pricing describes always-on/no-sleep
and up to USD 20/month included, with two services, two jobs and
one database: https://northflank.com/pricing . No paid upgrade or
payment method was entered by the assistant. Do not create the service
with default curl entrypoint; complete the bounded read-only probe
command first. Oracle deferred (support pending). Production activation
remains on hold; no live DNS/credential/issue/schedule/main/WWW change.

### 12 Dec 2026 PHT — Northflank Free live host qualification

Owner completed card verification and created the isolated service.
Dashboard confirmed Team Free, US Central Council Bluffs, one
nf-compute-10 (0.1 shared vCPU, 256 MB RAM, 1 GB ephemeral storage),
public curlimages/curl:8.17.0. Initial default curl entrypoint exited 2
and restarted. Corrected /bin/sh -c custom entrypoint and bounded
read-only pinned curl diagnostic, followed by idle sleep; no ports
configured, no secrets/credentials/GitHub integration added.
Latest deployment sam-apex-ipv6-qualification-5874489dcc showed 1/1
running, zero restarts, idle CPU <0.01%, memory 22/256 MB, billing page
no costs accrued at inspection. This is a point-in-time observation,
not long-term availability or future billing proof.

At 22:22 PHT, pinned direct curl (TLS verification enabled, no proxy,
no redirect following) to both CF managed IPv4 candidates:
104.21.65.87 0.389656 s, 172.67.189.179 0.275633 s; both HTTP/2 301,
TLS verify result 0, exact https://www.sevenangelsmassage.com/
location, HSTS max-age=31536000; includeSubDomains; preload, exit 0.
Both managed IPv6 candidates failed before connection (curl exit 7,
HTTP 000), not a TLS failure. /dev/net/tun absent; CapEff all zeros.

Independent controlled repeat at 22:24 PHT: IPv6 route lookups to
2001:4860:4860::8888 and 2606:4700:4700::1111 both kernel
RTNETLINK answers: Network unreachable; direct pinned curl IPv6
to both also exit 7, HTTP 000. Google DNS IPv4 8.8.8.8 HTTPS
HTTP 200, exit 0, 0.120849 s. Repeated managed IPv6 checks also failed.
Current free container lacks usable native IPv6. Official Linux
WARP minimum 3 vCPU/1 GB, beyond this container; no TUN/NET_ADMIN.
https://developers.cloudflare.com/warp-client/get-started/
No unsupported client, elevated privileges, paid plan, or security
bypass attempted. Service retained idle as read-only diagnostic host.
IPv4 curl qualified, dual-stack controller host not qualified.
https://app.northflank.com/t/nathanpadilla007s-team/project/default/services/sam-apex-ipv6-qualification
Oracle pending support; prior isolated GitHub WARP evidence retained.
No production DNS, secrets, issue, schedules, main or separate WWW
VM changes. Candidate executable and existing 524-test baseline
unchanged. 10-second issue-to-signed-publication goal not established.

### 13 Dec 2026 PHT — redundancy and Google Cloud IPv6 prequalification

Owner permits reconsidering the existing WWW VM strictly as a lightweight,
free-tier IPv6 verification witness, not as an apex DNS controller. No
continuous workload, service installation, production network change or
credential change is authorized by this conditional exception. Oracle
support/account registration remains pending.

Read-only live Google Cloud console inspection: backup-proxy project,
instance-20260101-153526 in us-central1-a, running Debian 12 e2-micro
(2 shared vCPUs/1 GB), IPv4-only nic0, default regional subnet and default
VPC in auto-subnet mode. No IPv6 address assigned. Google requires custom
mode for IPv6 subnet ranges; converting auto to custom preserves current
subnet names and ranges, but is irreversible. Do not convert the shared
production VPC, edit its subnet/NIC/firewall, attach a new NIC, restart,
or install WARP just for this optional witness. Existing WWW failover,
Uptime Kuma and cloudflared retain priority.

Assigned external IPv6 itself is not charged, but outbound traffic can
be. Billing report filtered to backup-proxy for Dec 1–12 PHT showed
2.51 GiB of Americas carrier-peering transfer, USD 0.20 net, SKU
984A-1F27-2D1F. Do not promise zero incremental cost. No new cloud
resource or network mutation performed.
https://cloud.google.com/vpc/network-pricing
https://docs.cloud.google.com/vpc/docs/subnets
https://docs.cloud.google.com/vpc/docs/create-modify-vpc-networks

Oracle Always Free documents 2 A1 OCPUs and 12 GB RAM total (1500
OCPU-hours and 9000 GB-hours monthly), allowing two one-OCPU A1
instances subject to actual free capacity/home region; 200 GB total
boot/block storage. Proposed primary and independent standby, each
initially 1 OCPU/2 GB RAM/50 GB boot, leaving quota headroom; verify
actual eligibility and sizing before provisioning. Separate availability
domains where available, otherwise separate fault domains if possible.
Same-tenancy/region and idle-reclamation risks remain. No duplicate
DNS writers: current GitHub workflow concurrency groups do not extend
to a VM. Before any external executor may write, require a shared
exclusive writer/intent authority, cancellation boundary, durable
receipt, reconciliation for uncertain remote requests, and proven
handoff covering GitHub and any VM. Do not let a recovered stale writer
publish after STOP. A duplicate read-only witness is safe by design;
native IPv6 and performance still require direct qualification.
https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm

Alternative candidate (not tested/provisioned): Google Cloud Run
on-demand credential-free read-only curl witness, separate from
existing VM. Google documents IPv6 for non-VPC endpoints when
vpc-egress=private-ranges-only and dual-stack Direct VPC support;
Serverless VPC Access connectors are IPv4-only. Use only native
public egress, no additional VPC connector/NAT, no production secrets,
private invocation/no public proxy, and finite exact candidate probes.
Request-based free tier published as 180000 vCPU-seconds, 360000
GiB-seconds, 2M requests/month; outbound internet allowance and
existing usage/registry/build costs need verification. Scale-to-zero
means cold-start latency; do not claim a warm path or 10-second target.
A test service/job would be a new resource, requiring separate scope
approval and explicit cost boundary. No such resource created.
https://docs.cloud.google.com/run/docs/known-issues
https://cloud.google.com/run/pricing

Existing executable baseline d7f3e52 remains unchanged: 524 prior offline
tests, live DNS phase 2.324 s at 700 ms intervals, prior isolated WARP
qualification and Northflank IPv4 evidence retained. No new production
DNS, credentials, main, issue, schedule, WWW VM or account changes.

Additional option identified in Google documentation: a removable IPv6-only
Dynamic NIC (VLAN subinterface) under IPv4 nic0, attached to a separate
custom VPC/subnet, does not require converting default or restarting VM.
2 vCPUs support one vNIC plus one Dynamic NIC. Requires guest OS VLAN
configuration/compatible guest agent (recommended 20251205.00 or later);
it shares parent bandwidth/queues and changes guest routing configuration.
Actual agent version/compatibility, isolation, cost and rollback are not
verified. Do not perform this on the production WWW VM under the current
conditional authorization. Prefer an independently hosted witness.
https://docs.cloud.google.com/vpc/docs/multiple-interfaces-concepts
https://docs.cloud.google.com/vpc/docs/add-dynamic-nics

### 13 Dec 2026 PHT — Cloud Run native IPv6 qualification (live, read-only)

Owner approved independent Cloud Run qualification while Oracle account
support remains pending, instead of modifying the production WWW VM.
Cloud Run Admin API enabled via its normal API Library action in
backup-proxy-483015. New dedicated service account
sam-apex-ipv6-qualification created without optional IAM grants or user
keys; no existing service account, role binding or production credential
changed. One disposable, unscheduled Cloud Run Job in us-central1:
sam-apex-ipv6-qualification, docker.io/curlimages/curl:8.17.0, gen2,
1 task, 1 vCPU, 512 MiB, timeout 60s, 0 retries, no VPC connection,
NAT, public service or secrets. Ready YAML confirmed resources and
identity before executing once.

Execution sam-apex-ipv6-qualification-tqzz7 created 02:29:51 PHT,
task started 02:30:31, ended 02:30:34, completed 02:30:35. Image
import 1.77s, approx. 40s before task start and 44s execution lifecycle.
Task exit 0; one succeeded, zero failed/running, no retries. Trigger
panel empty; no autonomous runs. Curl direct HEAD, no proxy, no TLS
bypass, 3s connect/5s total per request, no redirect following:

| Test | Remote IP | HTTP | TLS verification / exit | Curl total |
|---|---|---:|---|---:|
| Google IPv4 | 8.8.8.8 | 200 | 0 / 0 | 40.261ms |
| Google IPv6 | 2001:4860:4860::8888 | 200 | 0 / 0 | 20.352ms |
| Cloudflare IPv6 | 2606:4700:4700::1111 | 301 | 0 / 0 | 48.020ms |
| SAM apex IPv6 | 2a04:4e42:400::498 | 301 | 0 / 0 | 116.638ms |

Apex exact HTTPS redirect location https://www.sevenangelsmassage.com/;
HSTS max-age=31557600; includeSubDomains; preload. The last result is
one DNS-selected ordinary endpoint (not pinned managed candidates),
not automatic ordinary eligibility testing, whole-set validation or
DNSSEC publication verification. Native IPv6 connectivity is proven
for this Cloud Run execution, not ongoing availability or a 10s SLA.
Cloud Run cold job is unsuitable as a synchronous START/STOP gate;
retain it for on-demand independent read-only verification, no new
production dependency. Keep prior WARP capability and Northflank IPv4
warm diagnostic evidence. A private on-demand Cloud Run service with
scale-to-zero could be evaluated separately for latency/cost; do not
pin minimum instances or enable recurring requests without approval.
Oracle free dual-stack host remains a candidate for warm redundancy.
No changes to WWW VM, VPC, production DNS, credentials, main, controls,
schedules, or production deployment.

Cloud Run published jobs free allowance 240000 vCPU-s/450000 GiB-s
per billing account/month, subject to eligibility and shared usage;
1-minute minimum billing for this single task at 1 vCPU/512 MiB
implies approximately 60 vCPU-s/30 GiB-s, 0.025%/0.0067% of those
allowances, limited HEAD traffic. Dec 1–12 pre-run all-project billing
report had no Cloud Run usage line; no paid upgrade, connector, registry
or custom build introduced. Expected incremental charge zero within
free limits, not guaranteed until billing settles; account-wide egress
and logs count separately. No permanent paid/warm resource authorized.
https://cloud.google.com/run/pricing
https://docs.cloud.google.com/run/docs/known-issues
https://console.cloud.google.com/run/jobs/details/us-central1/sam-apex-ipv6-qualification/executions?project=backup-proxy-483015

Executable baseline d7f3e52 unchanged (524 prior passing repository
tests; not rerun for this docs-only measurement). 10s event-to-signed
publication still unverified. Remaining gates include actual pinned
managed endpoint and DNSSEC witness qualification, warm latency and
availability, provider settlement, safe writer handoff, live timing and
separate production authorization.

### 13 Dec 2026 PHT — authenticated Cloud Run request-based IPv6 witness

Owner-approved isolated follow-up to the cold Cloud Run job. Created
sam-apex-ipv6-witness in us-central1 in backup-proxy-483015, revision
sam-apex-ipv6-witness-00001-tk7, Ready, 100% traffic. Runtime identity
sam-apex-ipv6-qualification reused; no new IAM grants or production
credentials. Official Node 22 Bookworm image, resolved digest
sha256:d3f9b422a9bdb6b3fd243ea1965f668f136163d2df6c37ae2821302825c94e41.
Gen2, request billing, 1 vCPU, 512 MiB, min 0/max 1 instance,
concurrency 1, 15-second request timeout, no startup CPU boost,
no VPC/connector/NAT, no scheduler, no paid minimum allocation.
IAM-authenticated ingress; anonymous GET /probe denied (HTTP 403).
Source delivered as SAM_PROBE_SOURCE immutable revision environment
configuration; no secrets or caller-supplied targets. Node HTTP wrapper
invokes curl; only fixed GET routes, fixed managed source hostnames,
two fixed IPv6 controls; all discovered IPv6 endpoints probed in
parallel. This is a bounded diagnostic (8 answers per source), not a
new production discovery bound. Recursive source discovery here is
not the controller's authoritative quorum or DNSSEC publication check.
Local Node syntax and five tests passed; no controller code changed.

Live Cloud Shell client, five authenticated GET /probe requests,
all HTTP 200 with passed=true, same already-warm instance
cd8f7ac9-b23e-478e-81d6-5632610c836b. Each round performed 5 pinned
native IPv6 curls: Google/control, Cloudflare/control, both discovered
Cloudflare managed addresses (2606:4700:3034::6815:4157,
2606:4700:3035::ac43:bdb3), and Bunny managed address
2400:52e0:1a00::1029:1. 25/25 individual probes succeeded with exact
remote peer, verified TLS and curl exit 0. All 15 managed samples had
HTTP 301, Location https://www.sevenangelsmassage.com/, HSTS
max-age=31536000; includeSubDomains; preload. No ordinary address
eligibility checks in this service.

| Round | Instance age ms | Internal ms | Client seconds |
|---|---:|---:|---:|
| 1 | 172474 | 1013 | 1.995566 |
| 2 | 175278 | 676 | 1.625601 |
| 3 | 177780 | 643 | 1.614283 |
| 4 | 180209 | 490 | 1.436572 |
| 5 | 182522 | 507 | 1.513395 |

Client curl includes request/response and networking, not identity-token
minting; mean 1.6370834 seconds. Deployment-generated POST was rejected
(404); no stateful operations. First measured instance was already warm;
service cold-start timing, longer-term availability, exact authoritative
DNSSEC publication, production caller authentication, and actual
event-to-publication 10s timing remain unverified. Keep service outside
STOP and ordinary paths, and do not turn it into a mandatory serial
managed START prerequisite. No periodic keep-warm traffic or min
instances; runtime can scale to zero. Native witness is an optional
redundancy candidate alongside WARP, not a replacement for trusted
controller discovery. Oracle account support still pending.

Cloud Run request-based free allowances: 180000 vCPU-s, 360000 GiB-s,
2M requests/month per billing account, subject to shared usage and
eligibility. 5 measured requests total 3.329s internal processing;
actual billable startup/shutdown and other overhead differ. Small read-only
test expected to fit free tier; settled cost/egress/logs not verified.
No changes to production DNS, controls, workflow/schedules, main, WWW
VM/network, or existing credentials. Prior 524 repository tests retained
as historical evidence, not rerun for independent witness.

https://cloud.google.com/run/pricing
https://docs.cloud.google.com/run/docs/configuring/min-instances
https://console.cloud.google.com/run/detail/us-central1/sam-apex-ipv6-witness/revisions?project=backup-proxy-483015

### 13 Dec 2026 PHT — read-only witness corroboration and cold-start follow-up

Oracle incident 261211-002215 remains pending. Oracle directed a reply
in the original thread with existing contents preserved. Owner sent
the prepared follow-up (verified in Sent), requesting account-creation
assistance and status, not an account retry or payment.

Added isolated cloud-run-witness/evidence.py and test_evidence.py.
Advisory exact-set comparison only: canonical IPv6 equivalence, fixed
source identity, nonempty matching discovered and probed address sets,
no duplicates or unexpected addresses, exact remote peer, curl exit,
certificate verification, canonical HTTPS 301, strict HSTS. Failed
or missing witness evidence never overrides direct curl TLS failure or
becomes a mandatory eligibility check; unrelated managed group failure
does not invalidate corroboration of the selected group. Caller must
independently ensure authenticated and fresh response. No networking,
token storage, controller imports, writes or production wiring.

Reproduced 484 apex + 21 DNSSEC + 19 routing tests (524), plus
5 Node witness + 11 Python advisory comparator tests (16), totaling
540 passes. Python used existing local packages dnspython 2.9.2,
requests 2.34.2, httpx 0.28.1, cryptography 50.0.0; latter is not
the requirements-pinned 51.0.1, so this is not exact dependency-lock
qualification. No network/production operations in regression suites.
No controller or workflow source modified.

Authentication candidate if a future isolated CI caller is approved:
GitHub OIDC + Google Workload Identity Federation with a narrowly
restricted repository/ref/workflow identity, dedicated invoker account
and service-specific roles/run.invoker; issue short-lived service-audience
ID tokens only, avoid service account keys. Measure token-minting
latency separately; never put token provisioning, cold witness or
comparison on STOP/ordinary paths. Do not add IAM bindings or
production workflow privileges without distinct approval.
https://docs.cloud.google.com/run/docs/authenticating/service-to-service
https://github.com/google-github-actions/auth/blob/main/docs/EXAMPLES.md

Natural cold-start qualification: service log last prior successful GET
02:50:37.873 PHT. No keep-alive or configuration
change. Single bounded Cloud Shell command slept until 03:06:00 PHT,
then made two authenticated GET /probe requests. First response new
instance 828d8c14-0b68-4ff2-977d-da79c73290fc, request 1, age 52ms,
internal 714ms, HTTP 200, curl client 2.180435s. Second same instance,
request 2, age 2635ms, internal 608ms, HTTP 200, client 1.598400s.
Prior instance cd8f7ac9-b23e-478e-81d6-5632610c836b. New instance and
request sequence verify genuine post-idle cold sample; no SLA inferred.
10/10 curls passed native IPv6, exact peer, TLS validation, curl exit 0.
All six managed samples passed exact redirect and HSTS. Cloudflare
addresses unchanged: 2606:4700:3034::6815:4157 and
2606:4700:3035::ac43:bdb3. Bunny changed from prior
2400:52e0:1a00::1029:1 to 2400:52e0:1a00::1067:1; witness
comparator accepted both new response exact sets and rejected the
previous Bunny set in both rounds. This verifies observed results,
not independent trusted source consensus.

Cold 2.180s vs warm 1.598s is an encouraging single-pair sample;
client timing excludes gcloud identity-token minting. Total live
service curls 35/35 across 7 authenticated requests. No production
IAM, DNS, controller source, scheduling, main, or dedicated WWW
VM/network change; min=0, max=1, no paid keep-warm. Cloud Run remains
optional alongside WARP, never a serial dependency for STOP or ordinary
operations. Native witness HTTPS reachability is not cryptographic
DNSSEC publication verification. Cost settlement and repeat availability,
secure caller federation, provider settlement and full live timing
remain outstanding.
https://docs.cloud.google.com/run/docs/about-instance-autoscaling

### 2026-12-13 PHT — isolated GitHub OIDC / Cloud Run WIF qualification

Executed authorized, service-specific federation for the existing isolated
native IPv6 witness, not controller or production activation. Project
backup-proxy-483015 (796339105798); pool sam-apex-witness, provider
github-witness, dedicated account sam-apex-witness-invoker. Enabled IAM,
IAM Credentials and STS APIs. Provider ACTIVE; signed GitHub identity
requires repository ID 1123555108, owner ID 235253333, exact diagnostic ref
refs/heads/diagnostics/apex-ipv6-wif-20261213, exact workflow path and ref,
push event and github-hosted runner environment. Verified the provider's
condition and two IAM policies by independent gcloud readback. The pool's
specific repository principal set has roles/iam.workloadIdentityUser only
on the new account; that account has roles/run.invoker only on
sam-apex-ipv6-witness. No project-level direct roles or user-managed keys
were returned; no public invoker binding. No credential material retained.
The diagnostic job grants id-token:write alone and no checkout or secrets.
It directly uses standard-library HTTPS with redirects disabled.

Remote isolated branch diagnostics/apex-ipv6-wif-20261213, commit
fbd39fa4a48c7ba6b7e376bd6b4f30cff0c090bb, workflow blob
0299fb70cfe00440e4d884dc077dcb160327af22; remote file exactly matched
local github-wif-diagnostic.yml. Workflow run 49015470930 triggered only
the named diagnostic. Attempt 1: GitHub OIDC 200 in 0.301753s, STS 200 in
0.307211s, IAM generateIdToken 403 in 0.100104s. Retried only the failed
job after a propagation interval, without granting any broader permission.
Attempt 2, job 150764669179, succeeded at 03:21 PHT with the original
configuration; IAM propagation is a plausible explanation, not a proven
root cause. Successful timings (seconds):

| Stage | Seconds |
|---|---:|
| GitHub OIDC | 0.082488 |
| Google STS token exchange | 0.065793 |
| IAM Credentials generateIdToken | 0.092612 |
| Total auth | 0.240893 |
| First witness GET | 0.595615 |
| Auth + first GET | 0.836508 |
| Second GET | 0.664831 |
| Third GET | 0.542377 |

All 15 actual curl checks across three GETs passed, including managed
Cloudflare and Bunny addresses and two fixed controls each round.
Instance 828d8c14-0b68-4ff2-977d-da79c73290fc was already running
(no new cold sample); internal probe wall times 532/617/494ms.
Cloudflare candidates 2606:4700:3034::6815:4157 and
2606:4700:3035::ac43:bdb3; observed Bunny 2400:52e0:1a00::1233:1.
Anonymous GET 403 and unrelated token audience STS 400 confirmed.
KEYLESS_WITNESS_DIAGNOSTIC_PASS in actual runner logs; GitHub completed
success. No DNS writes or controller invocation. Previous 35 plus these
15 = 50 successful live curls, not an availability SLA. Runner queue and
cold startup are excluded from the successful warm timing. Authentication
and witness requests remain outside managed STOP and ordinary paths.

Local validation: workflow YAML and embedded Python AST parsed; remote
source equality and 5 Node probe + 11 Python comparator tests passed
again; no production controller change. Retain isolated identity and branch
only, with no production workflow permission or schedule. No WWW VM
change, production IAM permission, main branch change, production credential
use, keep-warm or paid upgrade. Service remains min=0/max=1; billing,
cold runner-to-witness timing, live provider settlement, full operational
publication and actual START/STOP performance gate remain unqualified.
Next isolated integration target: exact-set advisory witness evidence
for managed START, run alongside other validation, without imposing an
additional serial eligibility gate. Never substitute witness discovery for
the controller's approved trusted-source quorum or weaken curl validation.
https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/49015470930

## 2026-12-13 PHT — integrated IPv6 witness and release-candidate qualification

The actual managed START path now overlaps an optional authenticated, fixed
Cloud Run native curl request with local source discovery and A/AAAA checks.
The new `ipv6_witness.py` uses short-lived GitHub OIDC/STS/ID-token exchange,
HTTPS with redirects disabled, fixed service/audience, no supplied target,
bounded request budget and fresh per-event responses. It performs no DNS
mutation and holds no permanent credential. The kernel IPv6 UDP connect
check sends no packet; only positively identified lack of local routing can
use exact-set native curl evidence. If valid direct (native or WARP) routing
exists, the existing strict direct curl verdict wins without waiting for the
witness. A failed direct TLS/HTTP/HSTS check cannot be overridden. A stale,
different, malformed, failed or absent witness cannot admit an address.
Source discovery and original quorum remain mandatory.

The actual Cloudflare AAAA routine validator can use the same witness only
after a confirmed changed source and absent local routing. Ordinary records,
managed STOP, unchanged routine checks and IPv4 have no witness requests.
Bunny keeps its existing location-sensitive Manila authority/quorum and
regional eligibility checks; the US witness is advisory only for exact
matching already-qualified sets, never a replacement or added blocking gate.
The witness's Bunny address changed between observations, establishing why
a different-region set alone cannot qualify the Manila source.

The read-only managed discovery subprocess receives ephemeral OIDC request
credentials only for enabled managed START and Cloudflare AAAA discovery.
Existing process-group STOP cancellation still discards obsolete work;
independent WARP/Cloud Run infrastructure is not shut down. Candidate
workflow wiring is opt-in `APEX_IPV6_WITNESS_ENABLED=true`, only in main
managed START and applying routine jobs. Job-level id-token:write is staged
only in local candidate workflow; it is **not activated on main**. The
current live WIF trust intentionally accepts only the isolated diagnostic
branch/push, so the production issue/schedule/dispatch trust and repository
variable require separate approval and exact scoped policy verification.
No broader live IAM or new permanent key was provisioned.

Actual isolated runner qualification, first integrated helper run
https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/49016254033
(commit 4c7763c2a15b92199aa36a7b1fe957ee0ace4881, job 150766976400):
1.291046 s auth + probe, five successful live curls, both actual Cloudflare
candidate IPv6 kernel routes absent, exact recursive set matched.
Final helper run
https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/49016563139
(commit 959063e2a786b5e6db7ab8d3273ceb8f3438598e, job 150767973294):
1.044783 s auth + probe, server 572 ms, five successful curls,
confirmed absent kernel route for both Cloudflare candidates, exact runner
recursive observation matched, direct-failure and mismatched-set negative
checks held. Both runs used an already warm witness, not a runner provisioning
or complete controller latency measurement; 60 cumulative live witness
curls passed. The independent recursive observation is not the approved
trusted authoritative quorum. Remote helper, comparator and exact workflow
matched final local bytes. The entire production controller was tested in
isolation, not invoked on the live diagnostic branch.

All exact pinned top-level dependencies installed into isolated development
target: dnspython 2.9.2, requests 2.34.2, httpx 0.28.1, cryptography 51.0.1.
510 apex tests (including 15 newly added witness transport/controller tests
and the 11 existing comparator tests), 21 independent DNSSEC monitor tests,
19 website HTTP routing tests, 5 Node witness tests = **555/555**. Candidate
workflow YAML/condition and permissions checked; no PowerShell executable
in this local environment, so no new Windows helper regression run. No
live mutation in the full regression suite.

### Fresh live read-only baseline and approval boundary

Reran the previously authorized exact read-only production inventory and
public DNSSEC runner diagnostic at 03:28 PHT, original revision
e1829c1a315346d7b701d4c7fc005a2db279539d, run 48881886716 attempt 2,
job 150767216522.
https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/48881886716
Both API token GETs succeeded (deSEC 1.431 s, Cloudflare 0.184 s);
exactly 10 A + 8 AAAA equal, TTL 900, DNS-only, Netlify 75.2.60.5 intact.
Parent DS 3/3 authenticated resolvers key tags 2371/41129. All 4 authority
hostnames had three-of-three bootstrap quorum; 8 sampled IPv4 authority
endpoints x 2 families = 16/16 authenticated exact signed answers; 6/6
recursive visibility checks matched. Public static verification elapsed
1.323 s, operational and full-convergence snapshots true; writes_attempted=0,
performance_test=false. The diagnostic's previous static IPv4 curl checks
were 10/10 and all direct IPv6 TCP attempts failed with local errno 101.
These are not eligibility checks on ordinary START/STOP and are not live
withdrawal/addition publication times. The runner IPv6 limitation is
addressed by the isolated witness and previously tested WARP transport.

GitHub comparison verified main identical to
9436feb36ecb778285e8adae7fabc5776efc7e72. Issues #4, #25 and #32 all open.
Search found no dns/ordinary-apex-state branch. Previous main ruleset
29334046 has been inspected but must be freshly verified in the authorized
exclusive cutover window, along with current settings/writer activity.
The dedicated deSEC bulk combined GET was verified in prior isolated runner;
permission policy was verified by owner helper. No actual write or provider
settlement proof obtained merely by the GET. Gmail recheck of deSEC
settlement inquiry thread 1a25fafe469a9f92 returned outgoing 10 Dec message
only; no definitive reply. Official Cloudflare batch transaction is atomic
at database, not distributed propagation; deSEC bulk operations are atomic
within that provider, not across providers or proof of settlement ordering.
https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/
https://desec.readthedocs.io/en/latest/dns/rrsets.html

Development candidate is integrated, regression tested, and its isolated
witness transport and static live read-only baseline qualified. Do not
label it production-deployed or prove the 10-second target from static
checks. Production sequence requires separate explicit approval:
1. Verify main ruleset/admin bypass, exact live variables/scopes, writer
   drain, prior settled write outcomes, and current #4/#25/#32 states.
2. With exclusive writer handoff, capture current exact API/signed targets
   and initialize the create-only keyless ordinary JSON branch using
   ordinary_bootstrap.py; no stale or encrypted values, no overwrite.
3. Approve narrowly scoped production WIF trust (stable repo and owner IDs,
   exact main workflow ref and allowed events, service-specific invoker only)
   and staged opt-in flags; leave diagnostic federation isolated. Confirm
   selected warm transport, billing/free-tier capacity, no WWW VM changes.
4. Approve candidate main merge and controlled handoff of the apex writer
   only. Preserve Worker non-apex and independent DNSKEY/DS monitors,
   legacy journals/tokens, rollback baseline, and no changes to WWW project.
   No claim that a pending remote request can be canceled.
5. Supervised one-group-at-a-time STOP/START with real provider transactions,
   protected Netlify, exact provider API readback and signed expected
   publication: Hazel/Nick/NS1 operational; NS2/recursive follow-up.
   Timestamp issue event, admission, API, authoritative publication;
   measure against 10-second original and 30/15-second interim targets.
   Observe notifications and no-write unchanged routine; preserve evidence.
6. For ambiguous request with unresolved settlement, do not declare success
   or falsely infer remote cancellation; existing bounded current-intent
   retry/reconciliation applies. Provider settlement remains a release risk
   requiring decision/evidence before conflicting live mutations.

No production DNS changes, storage initialization, scope expansion, main
merge, production schedules, live notification sends, paid upgrade or WWW VM
changes were performed. The controller's healthy paths remain frictionless
by policy: no discovery/curl for ordinary or any STOP; only requisite
API/inventory/ownership operations and cryptographic publication evidence.

## 13 December 2026 PHT — controlled pre-cutover preparation

Fresh GitHub comparison: main is identical to PR #41; #4/#25/#32 open;
`dns/ordinary-apex-state` absent. Authenticated repository settings verify
ruleset 29334046 Active, targeting main only, repository admins sole always
bypass; restrict updates/deletions and block force pushes. Repository variables
`APEX_AAAA_DUAL_MODE=enabled`, `APEX_AAAA_MODE=apply`,
`APEX_AAAA_PAUSED=false`, `APEX_A_BACKUP_MODE=enabled`, both exclusive owner
flags true. No new feature flags present. Dedicated bulk secret present by
name alongside legacy tokens; no values read. Administrative protection and
scope must be verified again in exclusive cutover window.

Cloudflare connector GET audit of `cf-to-desec-sync`: latest listed deployment
f14660fc-be96-44b3-a32c-6961c0da2704, one version
626b11a6-7d83-4bb7-819b-38848c87df52 at 100%. Current script/settings readback
shows both `PAUSE_APEX_A_SYNC` and `PAUSE_APEX_AAAA_SYNC` true and
`excludeExternallyManaged()` removes both apex RRsets from desired/current
planning. No Worker mutation or WWW flag change. Existing GitHub live apex
writer remains active; `APEX_AAAA_PAUSED` does not suppress explicit STOP,
so pausing alone is insufficient for a genuinely exclusive bootstrap.

Read-only diagnostic run 48881886716, fresh job 150770908586: at 03:39 PHT,
exact 10 A + 8 AAAA, CF/deSEC API readbacks equal, TTL 900 and Netlify
protected. CF API 0.200 s, deSEC API 1.258 s; 16/16 signed expected authority
responses, all four nameservers and parent DS quorum, 6/6 recursive;
static publication sample 1.439 s, writes_attempted=0, performance_test=false.
Fresh direct Cloudflare connector listing matched the runner deSEC data.
Actual `ordinary.inventory_rows`, `ordinary.ordinary`, `ordinary_state.initial`,
`encode` and `decode` constructed and round-tripped the canonical v3 active
payload in memory (6 ordinary A, 5 ordinary AAAA; Netlify and managed
ownership excluded; no retired values). 1,310 bytes, Git blob
77d4dc80e6a329c554249e1855e3530ba6fcd7bc; preview only, not a durable snapshot
or a branch publication. No admin bootstrap credential available to this local
shell and no exclusive writer drain authorized yet; do not publish this stale
preview. The initializer requires a fresh two-snapshot check and protected
main verification during exclusive cutover.

Separated exact production/diagnostic identity profiles in candidate source;
main-only hosted runner with allowed issue/schedule/dispatch events targets a
separate proposed production WIF pool, provider and service-specific invoker.
No arbitrary profile selection or credential substitution; unknown context
performs zero witness requests. OIDC context only passes to eligible managed
children, no STOP/ordinary/routine-unchanged witness request. Existing isolated
cloud trust not modified. Live branch-only qualification commit
cf5603cb674a5c3283aa1aeaeb14989d4fe9ea65, run 49017699472, job 150771628539:
`DIAGNOSTIC_IDENTITY_PROFILE_PASS` and `CONTROLLER_WITNESS_TRANSPORT_PASS`,
0.906436 s auth + native probe, server 534 ms, all 5 curls passed, both local
Cloudflare IPv6 routes absent and recursive exact set matched. 65 cumulative
live witness curls. Production path tested with mocked tokens/claims only.

Exact pinned dependencies, full regression: 513 apex + 21 DNSSEC + 19
routing + 5 Node witness = 558/558. Local GCP console fallback returned
HTTP 403 twice; no local gcloud or authenticated gh CLI, so production WIF
resources have NOT been created or verified. Prepared exact administrator
staging/verification commands and exclusive handoff sequence in
CUTOVER-PREPARATION.md. No deSEC reply on recheck, unresolved definitive
settlement; no live DNS mutations, main merge, scheduling, feature flags,
state ref creation, paid upgrades, actual production WIF or WWW changes.
Real event-to-operational 10-second goal remains unverified.
