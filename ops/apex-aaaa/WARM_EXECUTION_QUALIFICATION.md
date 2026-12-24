# Warm execution qualification (draft, not deployed)

> [SAM Apex Control Map v1.0 RC2](RC2-WITNESSES.md) governs new development. Only the active controller starts checks. The VM backs up native IPv4 and supplies primary IPv6. Private Cloud Run checks IPv6 in parallel. Earlier witness and bypass descriptions below are historical. Release remains on hold.

Production main and scheduled reconciliation remain unchanged. The existing
warm receiver accepts authenticated events but cannot write DNS or issue
state. Synthetic admission and planning previews are not production timing,
and the current ephemeral receiver has no durable writer fencing.

## Ordinary records: source and independent sinks

For a verified active (#32 START) interval, a complete Cloudflare DNS
inventory is the ordinary source of truth. Copy the same exact ordinary
A/AAAA set, including writable metadata for recovery, independently to:

- ordinary recovery inventory (exact replacement, not append);
- the deSEC ordinary portion of the combined apex RRsets.

The deSEC calculation should not use the recovery storage as the source of
live ordinary values. The current scheduled routine captures Cloudflare and
storage in parallel, but awaits durable ordinary preparation before starting
the atomic routine. The offline `ordinary_fanout_preview.py` demonstrates
independent target planning. It is deliberately NOT wired to that routine,
has no API transport, and cannot write either target.

The durable release still needs an independently verified ordinary ownership
checkpoint so a deleted Cloudflare record can be subtracted without removing
unrelated deSEC-only, managed, or protected records. Preserve old ownership
until deSEC readback proves absence; do not discard the evidence when the
recovery sink succeeds first. Recheck the current control revision and
Cloudflare listing at the real mutation boundary. Both sink acknowledgments
must be recorded independently. A failed sink must not cause a stale
inventory to be accepted as live input. Keep both family updates under the
existing atomic apex writer and do not schedule a competing per-family or
ordinary-only overwrite. Test manual changes, partial outcomes, old ownership,
restart recovery, reassignment and an intervening STOP before activation.

For STOP, save a durable recoverable snapshot and paused fence before
withdrawing both providers. For START, use that saved snapshot to restore
both providers, confirm API results and only then mark the recovery state
active. Do not run managed discovery or DNSSEC publication checks for
ordinary switching. The independent DNSSEC monitor remains unchanged.

## Warm writer qualification gates

1. Authenticated and bounded event admission; reject tampering, stale
   issue revisions and duplicate semantic operations across restarts.
2. A single durable, apex-only ownership coordinator used by BOTH Actions
   and Northflank: monotonic operation identity, STOP priority, exclusive
   mutation admission, and persisted exact intent/receipt. A process-local
   lock, ephemeral filesystem or expiring lease alone is insufficient.
3. When a writer crashes or a provider response is uncertain, keep the
   ownership fence closed to other writers until independently verified
   provider state and the exact current control revision allow recovery.
   Never retry an unresolved write blindly. Recheck authorization at
   each actual provider request boundary.
4. Keep the existing ordinary journal and reconciliation/checkpoint
   semantics, alerts, heartbeat and both-family atomicity. Qualify them
   against mocked interrupted operations before introducing credentials.
5. Managed START requires the same two-region eligibility and trustworthy
   IPv6 verification. Existing GitHub-bound witness authorization cannot
   simply be reused by Northflank. Qualify a separate narrowly scoped
   identity before allowing it to request witness verification.
6. Compare a pinned warm candidate against the exact #43/#44 Actions
   baseline using matched event-to-API and inventory/foreground metrics.
   No real DNS writes, webhook activation, new privileges, service
   migration or main merge without separately approved cutover.

The independent WWW failover VM/coordinator is out of scope. No changes
to its credentials, endpoints, policies or resources are required.

## Candidate active sink executor

`ordinary_fanout.py` now implements the two independent sink calls, with
concurrent submission from the same validated Cloudflare snapshot. A
durable reservation must precede either call. Each verifies exact readback
and records its own outcome; only independently persisted verified outcomes
can complete the intent. A storage failure does not cancel the mirror and
a mirror failure does not cancel storage. An uncertain outcome keeps the
reservation and previously owned deletion evidence unresolved. Unchanged
targets must be no-ops in the eventual adapters.

This executor is called only by fixture tests. Its adapter contract does NOT
establish actual durable ownership yet, and has no live provider credentials,
API entry point, or routine workflow hookup. Before production integration,
implement and qualify the concrete apex-only durable coordinator, the two
real sink adapters (joined atomic A/AAAA deSEC writer), crash/uncertain-write
recovery and verified independent ordinary ownership. Do not bypass the
existing production STOP/START fence or add a competing writer.

The pinned prior draft qualified on the free running Northflank container
with 14 targeted tests and 150 fixture previews (25 per switch), without
network access during fixture execution. This is planner CPU timing only,
not provider mutation or DNS publication timing.

## Isolated apex ownership coordinator (candidate)

The approved ordinary fan-out applies ONLY to a confirmed normal active
interval. It is not the START or STOP execution path. START retains the
saved inventory, provider API confirmations, then active finalization;
STOP verifies the saved inventory and pause fence before withdrawing.
Existing provider concurrency is unchanged. Never send a switch through
the normal-operation executor.

The new `apex-coordinator/` state machine and private Durable Object RPC
adapter are candidates for a separate SQLite-backed namespace, not a
change to the WWW coordinator. The lock starts frozen without a writer.
An operator must first establish a verified baseline, then explicitly
enroll one writer. It stores monotonically increasing reservation epochs,
all three control revisions, exact expected source/readback digests,
per-stage admission and verification status, and the prior and proposed
ordinary address ownership sets. The caller must also persist its
recoverable exact provider plan in a durable journal, validate canonical
digests against the real provider payloads, and independently authenticate
all actors. The digest is not proof of provider state or of a drained
writer.

A normal ordinary reservation admits recovery and deSEC stages in either
order. Both are independently acknowledged, and old address ownership is
retained until both are durably verified. An ordinary STOP cannot admit
provider withdrawal before a verified recovery stage; ordinary START
cannot admit final recovery state before both verified provider stages.
These are grouped stage receipts, not permissions to skip existing
per-request guards or provider settlement. A changed issue revision
fences further mutations under the stale operation, and an unstarted
reservation can be cancelled to admit a pending STOP. A started or
uncertain reservation stays held until its outcomes are settled, even
after process restart. Operator recovery first freezes the coordinator;
activation must be separate. No expiry-based takeover.

Important deployment boundary: the private RPC adapter presently has a
404-only public handler; no credentials, public write route, service
binding configuration, deployment, or production workflow hookup. The
future authenticated gateway must bind the actor to a distinct identity
and independently verify the current three issue revisions, source and
provider receipts. Only the independently qualified operator identity may
enroll/freeze/recover. A distributed lock alone cannot fence a provider
request already sent; a previous writer must be positively drained and
its access fenced before new enrollment, and uncertain provider
settlement must be independently resolved. GitHub Actions remains the
sole production writer. Do not grant both writers unrestricted provider
credentials or use a time-based lease to bypass this gate.

The routine/ordinary-normal command variants must be integrated under a
single apex writer reservation, not independently scheduled competing
writers. The routine adapter must preserve all managed and protected
records, use the existing combined A+AAAA writer, and not introduce an
alternate ordinary write path.

`node --test ops/apex-aaaa/apex-coordinator/state.test.mjs` runs the
state machine against real local SQLite transactions, including database
close/reopen. This qualifies local persistence and state transitions;
it does not demonstrate Cloudflare runtime storage gates, deployed
authentication, provider settlement, latency, or live ownership. A
read-only hosted CI job repeats the local SQLite suite. Before any
isolated free-tier deployment, confirm Cloudflare runtime behavior,
available shared quota, and narrowly scoped test identity; no provider
credentials should be present in that environment.

### Shadow runtime preparation

The separate free-plan `sam-apex-coordinator-shadow` Worker has its own
SQLite `ApexCoordinator` namespace; it does not bind to the WWW namespace
or any DNS/provider token. The isolated shadow entrypoint and gateway
accept only deliberately synthetic issue timestamps and documentation-range
ordinary addresses, with fixed synthetic object identity, bounded bodies,
distinct test-only actor tokens, and an operator-only runtime restart.
There is no live provider transport or production switch endpoint. The
public workers.dev and preview URLs are disabled by default. Never publish
or leave the qualification gateway accessible without explicit scoped
approval; remove temporary token bindings and disable routing after test.

The qualification client (`qualify_shadow.py`) exercises authorized
identity separation, simultaneous reservations, all six simulated switch
receipts, ordinary normal independent admission, STOP priority, uncertain
write retention across an intentional Durable Object runtime reset with
changed instance ID, and simulated recovery to frozen before new enrollment.
It sends no requests to DNS providers or GitHub. Its timings measure HTTPS
coordinator requests, not real START/STOP, DNS publication, or actual GitHub
runner latency. The client requires three dedicated synthetic-only tokens
from its temporary environment; do not commit or print them, or invoke
against production. New gateway tests run offline under the existing
read-only CI job. A public test run must be separately authorized.

### 2026-12-13 PHT — actual isolated Northflank-to-Cloudflare qualification

User explicitly authorized a temporary authenticated workers.dev window.
Exact fixture client from draft head c6eb5fc230cae4730bd01653383da65248add13f
ran from the existing Free Northflank pod sam-apex-warm-shadow-5b566dfc6f-jt9zc
with a cleared environment and hidden one-time synthetic tokens. Cloudflare
shadow version fda78f49-50d2-41c3-9ee9-e9eb8f634304; SQLite namespace
4f782f5971ee4f1abef67a2b821f435c. No DNS, issue or live provider writes,
and no production workflow or WWW resource change.

**Nine qualification groups passed; process exit 0, final frozen true.**
Unauthorized/malformed/stale fixture requests rejected; starts frozen;
exclusive cross-identity race; independent ordinary-normal stages;
same-identity simultaneous reserve and replay rejection; six simulated
switch receipts plus switch replay rejection; pending STOP priority;
actual forced runtime reset (changed instance marker and exactly unchanged
persisted state, including prior ordinary ownership and uncertain stage);
separate privileged recovery-to-frozen and Northflank enrollment, then
freeze. Actions identity was simulated by a distinct token from the
Northflank client, not an actual GitHub-hosted runner.

Synthetic receipt elapsed milliseconds (real HTTPS coordinator calls, no
provider operations): #32 STOP 838.98, START 651.85; #4 STOP 567.89, START
480.99; #25 STOP 598.53, START 538.06. One sample per scenario, includes
fixture assertion/duplicate checks. Not end-to-end issue-to-DNS timings.

| Successful HTTPS operation | Samples | Min ms | Median ms | Max ms |
|---|---:|---:|---:|---:|
| status | 48 | 26.2 | 31.25 | 235.23 |
| reserve | 12 | 47.07 | 51.68 | 333.08 |
| begin-stage | 24 | 46.72 | 103.03 | 223.33 |
| receipt | 24 | 47.63 | 72.57 | 271.79 |
| complete | 10 | 47.15 | 52.70 | 75.75 |

Cleanup: workers.dev and previews verified disabled; deployed private
404-only handler, and explicitly removed all three test credentials after
upload preserved them (verified empty secrets list and sole SHADOW_LOCK
namespace binding). Private version 976e82b1-0e50-44a9-9acc-45947b8bdf20
100%; namespace unchanged. Cloudflare enumeration returned an empty
object list despite the client-observed successful restart and state
readback; do not use that list as persistence evidence. Northflank same
running pod, health 204, terminal echo restored, no permanent file,
dependency or service changes. Prior CI run 49044753871 passed.

Next: actual normal-operation and transition transport adapter wiring,
independent exact provider settlement/writer drainage, distinct qualified
managed IPv6 witness identity and supervised matched live performance
benchmark. No production authority delegated or cutover approved.

### Draft real-client adapter wiring

`warm_provider_adapters.py` uses the existing scoped Cloudflare client,
deSEC combined apex bulk transport and GitHub CAS inventory Store. No
production workflow imports it. The RPC and complete live issue-vector
reader remain injected; the production gateway, independently authenticated
admission, managed discovery/witness, foreground/background publication and
unified managed routine scheduling are not wired yet.

Normal active #32 creates both targets from a complete Cloudflare source
and the coordinator's independently verified prior ownership. The recovery
Store read/CAS runs independently of the deSEC apex PATCH/readback; deSEC
does not wait for the Store. Unknown or protected records are preserved.
The Store retains its exact CAS readback, with no redundant second GET.
An unchanged target makes no mutation. STOP captures and verifies the
paused snapshot before either provider withdrawal. START verifies both
providers before active inventory finalization. The managed switch adapter
consumes an already-qualified desired address set and keeps Cloudflare
before deSEC. It is not a managed eligibility or publication verifier.

The candidate private coordinator now optionally retains a bounded (48 KiB)
exact provider-plan journal in the active reservation and last receipt,
including source/initial revisions, normalized targets and prior recovery
information. The synthetic public gateway explicitly rejects this journal.
The adapter fences each mutation, records normalized verified readbacks,
and checks the entire issue vector/source before completion. No retry
or release on ambiguous writes, including when a fixture provider applied
the request before timing out; previous deletion ownership remains held.
Independent provider settlement, positive writer drainage/fencing, private
transport authentication and deployed runtime requalification are still
required. A coordinator digest is not independent provider proof.

Qualification uses actual client classes with mocked HTTP responses and the
exact JavaScript coordinator state machine. It is not live provider traffic
or a live performance benchmark. Existing GitHub Actions remains the sole
production writer. Northflank may become primary only after equivalent
qualified managed IPv6 verification and matched performance/safety tests;
GitHub Actions remains secondary, never simultaneously authorized to write.

### Keyless Northflank witness identity — live trust, draft integration

The isolated Free shadow workload was deliberately enrolled in Generic OIDC
with only its exact project/tag/service selector. The separately approved
Google trust is `sam-apex-northflank/northflank-shadow`, issuer
`https://api.northflank.com`, fixed subject `oidc:oidc:6b1d54a6ce24b66ebfcde15c`,
exact provider audience, and a dedicated `sam-apex-nf-witness-invoker` account.
Its sole newly granted account permission is `iam.serviceAccounts.getOpenIdToken`;
Cloud Run Invoker is scoped to the existing private witness, not the project.
Neither existing GitHub identity was changed; no service account keys or
DNS credentials were created. The workload's platform-managed token lasts
600 seconds. The selector is administered by Northflank, not an immutable
pod identifier. The Google STS validates the signed assertion and condition.

Actual shadow-pod qualification before this code integration: anonymous
`/probe` returned 403; the first authenticated STS exchange returned 200,
then IAM ID-token mint initially returned 403. After exact policy readback
and retry (no permission expansion), three complete exchange/mint/probe
samples passed in 1.220/0.619/0.669 seconds (mean 0.836s), with evidence for
both Cloudflare IPv6 candidates and one Bunny IPv6 candidate. The evidence
was checked against the witness's own discovery inventory, not the local
controller's independent candidate set. These are witness-only timings.

The draft transport now supports explicit `APEX_IPV6_WITNESS_ENABLED=true`
plus `APEX_IPV6_WITNESS_RUNTIME=northflank-shadow` and the platform-mounted
`OIDC_TOKEN_FILE`. The existing GitHub path remains the default when no
runtime selector is set. Mixed explicit identities and unknown selectors
are denied. The bounded regular-file read follows normal projected token
rotation but rejects malformed/expired/wrong-issuer/audience/subject tokens,
excessive lifetimes and unexpected algorithms before network transmission.
These local claim checks are not signature verification. Each event obtains
fresh evidence using fixed STS, ID-token and witness endpoints, no redirects,
no response or credential cache and no fallback to a different identity.
Existing 8s request budget, 5s receipt freshness and exact-set evidence checks
remain. This does not add a server-side cryptographic replay challenge.

The subprocess forwarding path carries identity configuration only for
Cloudflare AAAA discovery and managed #4/#25 START candidates. Ordinary
#32 START/STOP/normal sync, all STOPs, A discovery and Bunny routine receive
no new checks. Existing Cloudflare AAAA changed-candidate routine behavior
is preserved; Bunny START witness evidence is advisory and cannot replace
its Manila-sensitive discovery or HTTPS validation. Direct local curl
failures cannot be overridden. The existing managed child admission gate,
production workflow, writer credentials and shadow deployment are unchanged.

Six new regression tests cover profile/mixed-context denial, exact fixed
transport and rotated assertion reads, missing/expired/malformed claims,
auth failures with no retry/credential logging, stale/cross-event cache
isolation and exact-set/direct-failure boundaries, and eligible child env
forwarding. Local qualification: 569 apex + 21 DNSSEC Python + 25 JS tests
passed (615 total), including the six adapter switch fixtures. The earlier
live keyless test did not execute these exact newly integrated files. A
fresh shadow-only run of the integrated code and local independent candidate
comparison remains required; the browser connection was unavailable for
that step. No production writer transfer, permission changes, issue toggles,
DNS writes or PR merge. Next integrate authenticated private admission,
positive previous-writer drain/provider fencing and independent settlement,
then compare supervised real event-to-API and signed-authority timings.

### Exact integrated witness on real Northflank (2026-12-13 PHT)

Hosted CI 49049706344 passed at exact head
`dcf6d27efed976541f66c91f0b7f285ebe6b45ee`. Reconnected to the existing
Free shadow pod `sam-apex-warm-shadow-6878bc775d-6b7xs`, ran the exact
`ipv6_witness.py` and `witness_evidence.py` bytes in memory after SHA-256
verification (dbefda9341ec4645a7dd01567d85fc99f9f91760c1d9fe3f7b1ab078892c71e1
and aac21a3b2bc09637483fd9f30d1086420a780228416166f96614086b3e789f9d).
No files installed or credentials printed, no restart or configuration
change. Three complete fresh witness executions: 1.699, 1.321, 0.985s
(mean 1.335s); total with concurrent DNS lookups 1.700, 1.322, 0.986s.
Cloudflare internal evidence valid and exact two-record agreement with both
local system DNS and independent Google DoH in all three trials. Both groups
confirmed local IPv6 route absent; Bunny witness internal one-record evidence
valid but did NOT match either independent resolver's one-record answer on
any trial. This is expected to be possible under geographically varying
answers, not proof of the cause; never replace existing Manila discovery and
remote HTTPS validation. Local and Google recursive samples are independent
comparison evidence, not the existing production authoritative quorum.
Shadow health HTTP 204 afterward. No live switch or migration occurred.

### Private writer admission candidate (not deployed)

`writer_admission.mjs`, `writer_worker.mjs`, and `warm_admission.py` implement
an explicitly separate writer-only admission candidate. The new worker
entry point still returns 404 and has no operator method, no DNS bindings,
no public ingress, and no ability to enroll itself. The existing shadow
namespace/worker and WWW coordinator are untouched. Separate future 256-bit
HMAC keys for Actions and Northflank must be enrolled with dedicated scope;
only synthetic fixture keys are used now. The witness OIDC identity is not
reused for coordinator access. Canonical signatures bind version, fixed
POST/path, actor, timestamp, nonce and exact SHA-256 body digest. Gateway
and private DO verify independently. Reject invalid roles, operator ops,
unknown fields, missing exact plan journal, oversized bodies, tampering,
wrong keys, old/future requests. Fixed object and route; no redirects or
automatic RPC retry. The private DO persists nonce consumption and state
transition in one SQLite transaction; valid signed but rejected commands
also consume their nonce. Bounded 30s age, 5s future skew, 512 live nonce
limit. Persisted increasing clock floor prevents clock rollback replay
following expired-nonce pruning. Authentication is not provider authority:
only the current owner can reserve/begin/guard/complete; standby may observe
status and plan but cannot apply. No external operator activation route.

`control_vector` reads all three pinned GitHub issues using the existing
immutable identity-verifying GET client concurrently, rejects unknown,
missing or invalid revision and closure metadata, and derives control only
from GitHub API response (not webhook payload). It can supply the real-client
adapter's injected reader. `WriterRPC` uses enrollment-configured HTTPS
origin, thread-local sessions for normal-operation fan-out, no retries or
redirects, bounded response and signed exact JSON. No new production reader
token or admission key created. No caller configured in production; reader
and transport tested locally with mocked fixture responses, not live new RPC.

Do not enable the route/namespace or grant provider credentials yet. Next
qualify actual authenticated transport in a separate synthetic shadow
namespace and independent operator evidence for positive previous writer
termination, provider token fencing/revocation and independent settlement
of every old in-flight request, including ordinary inventory, before
activation of a new owner. No clock-only failover; frozen until independently
verified. Provider credentials still need separately authorized scope and
operator trust. No live production cutover until both runtime benchmarks
and exclusive writer safety are proven.

### Signed transport: actual isolated Northflank HTTPS qualification (2026-12-13 PHT)

At previous draft head `60079c8d44089010a573b449990076a4063cde85`,
hosted CI 49050652463 succeeded. The existing Free service/pod (0.1 vCPU,
256 MB, pod suffix 6b7xs) executed the independent Python stdlib fixture
client in memory. The exact drafted `writer_admission.mjs`,
`writer_worker.mjs` and `state.mjs` ran in the existing separate shadow
Worker using `signed_fixture.mjs`, a new fixed synthetic object within its
unchanged SQLite namespace, distinct temporary keys for each actor and
fixture admin, no DNS bindings, fixed documentation-address payloads and
a hard 15-minute expiry. The fixture-admin recovery is deliberately not
production operator admission. Both writer roles were simulated from the
same actual Northflank pod, not from separate live GitHub runners.
The independent stdlib client validates the protocol against the exact
server candidate; it does not execute the production Python WriterRPC class.

Two initial runs proved signature controls and the reservation race but
stopped at test-client errors (incorrect admin receipt unwrapping, then a
Python local variable shadowing next()). Public access was disabled between
runs. The corrected client cancelled only a verified all-reserved,
unstarted synthetic plan. Final run exited 0 with SIGNED_QUALIFICATION_OK 7
and FINAL_FROZEN True. Groups: unsigned/wrong actor/tamper/old/future/
operator rejection and replay; denied signed request replay after
activation and synthetic scope; overlapping reserve (exactly one admitted)
and concurrent independent normal stages; forced runtime restart with
different instance, identical durable active state and still-fresh nonce
replay denial; all six synthetic transitions with ordinary STOP/START
recovery-stage order; pending STOP priority; uncertainty hold and explicitly
authorized synthetic recovery/secondary handoff. No real provider writes
or production issue toggles. Local JS regression: 31/31.

Actual signed HTTPS coordination sequences, milliseconds (one sample each,
no live DNS/API/eligibility/publication work):

| Issue | STOP | START |
| --- | ---: | ---: |
| Ordinary #32 | 1014.690 | 1001.605 |
| Cloudflare #4 | 687.836 | 727.511 |
| Bunny #25 | 728.839 | 658.431 |

Successful signed RPC median: begin-stage 65.473 ms (25), guard 69.734 ms
(24), complete 65.025 ms (11), observe 71.838 ms (8), receipt 64.085 ms
(25), reserve 65.599 ms (12), status 68.496 ms (22). This is not a
GitHub Actions live latency comparison and does not prove the 10s target.

Cleanup verified via Cloudflare API: workers.dev disabled, previews
disabled, original private version `976e82b1-0e50-44a9-9acc-45947b8bdf20`
at 100%, zero active script secrets, only original SHADOW_LOCK binding
(namespace unchanged), expiry binding removed. Historical inactive
version records may remain; test credentials were never production
credentials, were used only in the isolated fixture and its original hard
expiry prevents later use of the temporary test version. The
production cf-to-desec-sync Worker modification timestamp remained
unchanged. No paid upgrade, new resource, WWW change, production authority
or DNS changes. Next: independent operator trust and positive previous
writer drain/provider fencing/settlement qualification; production
runtime integration and comparative supervised live benchmarks remain
separate gates. GitHub Actions remains sole production writer.

### Bunny direct authoritative ECS shadow discovery (2026-12-13 PHT)

Nathan suggested direct GeoDNS digs with Philippine EDNS Client Subnet (ECS)
and background comparison against the existing Manila/hostname results.
The current production source is already the exact hostname
`sam-apex-redirect.b-cdn.net`, queried via Globalping Manila against three
authoritative nameservers, with independent quorum and pinned HTTPS checks.
Confirmed actual recursive NS delegation `ns1.bunnydns.com`,
`ns2.bunnydns.com`, `ns3.bunnydns.com`; addresses 157.53.226.1,
109.104.147.1 and 91.200.176.1. Suggested kiki.bunny.net and coco.bunny.net
answered authoritatively but resolved to the latter two addresses,
respectively ns3/ns2; do not count as additional independent sources.

Two live, read-only rounds using the same existing Free Northflank pod
6b7xs and the exact stdlib `bunny_ecs_qualification.py` in memory; exit 0
each time. Each round queried A and AAAA using no ECS and all four
user-supplied hints (112.198.0.0/16, 49.144.0.0/16, 136.158.0.0/16,
2001:4450::/32) at all three authorities; also Google recursive ECS and
six Globalping Manila measurements in parallel. 48/48 ECS direct samples
had authoritative nontruncated NOERROR exact-owner addresses and matching
requested subnet/scope (16 or 32). No-ECS controls had different regional
responses; both A/AAAA can be queried with IPv4 or IPv6 subnet hints over
IPv4 transport. These are broad experimental hints, not proof of city or
ISP allocation. No native IPv6 connectivity is inferred.

| Sample | Direct ECS query wall range | Globalping end-to-end range |
| --- | ---: | ---: |
| 1 | 10.2–67.7 ms | 749.3–1870.9 ms |
| 2 | 10.4–111.8 ms | 840.8–1938.5 ms |

Globalping DNS wire/query times were 37–167ms across both rounds; end-to-end
includes measurement creation, assignment and polling. No total operation,
HTTPS or publication timing claimed. Globalping selected Manila PH ASN
136907 in all 12 samples, so this is not independent multi-ISP evidence.
The direct ECS answer sets rotated and did NOT reproduce all actual
Manila candidate sets. Round 1 Manila A union 84.17.38.232 / 169.150.207.212
(only first was in the direct ECS union); AAAA union
2400:52e0:1500::1022:1 / ::1095:1 / ::1092:1 (all observed in the direct
ECS union). Round 2 Manila A union 84.17.38.228 / 84.17.38.227 (only
second present in direct ECS union); AAAA union 2400:52e0:1500::1093:1 /
::1030:1 / ::1091:1 (only 1093 and 1091 matched the direct ECS union;
Google recursive ECS separately returned 1030). Union comparison is
diagnostic, not admission; never publish the ECS union.

Added separate unimported `bunny_ecs_shadow.py` candidate using pinned
dnspython, exact delegated three-authority identity, distinct IPv4 address
check, bounded one-shot direct nonrecursive UDP, exact response validation
(AA, nontruncated, NOERROR, question/id, exact ECS family/subnet and scope,
owner/type, public addresses), and independent per-authority comparison.
Seven mocked regression tests. Live two-round qualification used independent
stdlib wire parser, not this exact dnspython module. Next compare over
multiple time windows/ISP vantage points, then consider ECS-first candidate
prefetch (not publication) with existing Manila/signed HTTPS corroboration.
Do not replace Manila quorum or pinned TLS/SNI Host/301/HSTS validation,
reduce existing managed eligibility, or schedule extra probe traffic yet.
No provider, service, workflow or issue configuration changed.

### Independent operator handoff gate — local isolated qualification

Added separate unimported `operator_handoff.mjs`, NOT a deployed route.
Distinct approver and independent verifier HMAC identities, different
from both writer credentials, authenticate the exact evidence bytes
and scope, epoch, previous/current owner, snapshot digest and fresh
nonce. Durable transaction candidate rechecks exact preverified state,
freshness, replay ledger and persisted clock floor; freeze/recovery and
separate activation must bind the same previous grant identities,
frozen handoff digest and newly verified scoped grants. Reject stale
operator evidence, running or still-scheduled old writer, outstanding
client requests, missing/unfenced Cloudflare/deSEC/recovery sink, pending
or nonterminal provider operations, readback/baseline mismatch, wrong
stage/disposition, and stale or missing activation baseline. Ordinary
inventory checkpoint and complete issue vector remain mandatory.
Eight added local JS test groups including idle handoff/rollback,
crash-like serialized ledger continuation, and asynchronous mock sink:
revocation immediately prevents new old-grant requests but the accepted
old request can complete later; a matching GET during that window does
not authorize transfer; independent terminal settlement and new scoped
grant evidence required before new owner. No actual production fences,
operator trust or provider terminal-operation proof exist yet. Synthetic
signatures and references attest only simulated evidence, not provider
truth. Do not expose this gate. No automatic takeover or timeout-based
settlement.

Provider docs: Cloudflare DNS Write scope is zone-level
(https://developers.cloudflare.com/fundamentals/api/reference/template/);
deSEC documents per-RRset policies
(https://desec.readthedocs.io/en/latest/auth/tokens.html); GitHub
fine-grained tokens constrain repositories and permissions
(https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens).
Do not assume provider tokens themselves enforce apex-only CF or
one-file GitHub scope. Candidate workflow inspection confirms legacy
scheduled/issue-triggered actions use Cloudflare and three deSEC token
names plus per-job GitHub inventory credential. Map exact writers/scopes
and drain all old jobs before transfer; preserve separate WWW and other
writers. If actual provider record/file isolation unavailable, consider
a dedicated exclusive mutation broker with narrow operations and
independent credentials, subject to separate approval. Confirm terminal
settlement by positive provider evidence (or supervised recovery if
unavailable), not revocation alone. No real credential created, granted,
revoked, rotated or production workload disabled. Draft only.

Previous exact head 7a685dd1d723af14906b35c608718a596e95e4cf hosted CI
49052450927 succeeded. Current regression: 580 apex Python + 21 DNSSEC
Python + 39 JS = 640/640. Continue to actual private operator/sink fence
qualification using test-only credentials, then minimized real runtime
integration and the separately approved comparative live benchmark.

### Dashboard aliases and independent handoff fixture (2026-12-13)

The Bunny DNS dashboard assigns kiki.bunny.net and coco.bunny.net to the
SAM zone. The CDN hostname's delegated authorities remain ns1, ns2 and
ns3.bunnydns.com. The shadow ECS module now resolves both dashboard names
and all three delegated names, requires exact IPv4 address-set equivalence
(kiki = ns3, coco = ns2), and distinct authority address sets. It queries
these two preferred authorities first and retains ns1; aliases never count
as extra authorities. Alias drift fails closed. No production discovery
imports this module; no nameserver, delegation or eligibility change.

Actual Northflank shadow run: dnspython 2.9.2 installed in a temporary
directory and removed afterward; exact module SHA256
adb390a54c5e4c9d738d1e0c63a46e88831b6e551ea947e97c370eb98ca1d593.
Kiki/ns3 91.200.176.1, Coco/ns2 109.104.147.1, ns1 157.53.226.1.
All 24 ECS queries validated (12 A: 13.4–104.6 ms; 12 AAAA: 12.0–100.2 ms),
full matrix 1094.2 ms including authority checks. Six actual Manila
Globalping observations (same ASN 136907), 1871.7–2362.6 ms each. Neither
Manila IPv4 address (169.150.207.212, 84.17.38.227) overlapped the ECS
results; only 2400:52e0:1500::1030:1 overlapped for IPv6, with
2400:52e0:1500::1093:1 present only in the Manila sample. Three rounds
collectively: 72 direct DNS queries and 18 Globalping observations. These
are discovery timings, not end-to-end START timings. ECS-first candidate
prefetch remains promising, but the evidence does not justify replacing
Manila eligibility or existing HTTPS checks with background-only
observation. Qualify ECS-only candidates by pinned Host/SNI/TLS/redirect
from actual Manila, broader ISPs/time samples, and preserve current
production gate until equivalently safe. No recurring test traffic added.

The independent operator fixture and exact Northflank qualification client
are prepared. The fixture uses separate synthetic-only Durable Object
state, two writer principals, distinct approval and verification HMACs,
fixture-admin key, expiry, fixed mock provider sinks, durable pending late
write, simulated old-grant revocation, terminal settlement, and atomic
frozen-ledger evidence recheck. Two local full-wrapper tests plus existing
handoff/admission tests pass (41 JS total). A fixture-only disposition
label was corrected after a local failure; full regression subsequently
passed. Tests prove synthetic policy behavior, not actual provider grants
or terminal-operation evidence. The existing shadow Worker remains on
private baseline 976e82b1-0e50-44a9-9acc-45947b8bdf20, no secrets, no public
or preview route. Actual temporary authenticated HTTPS operator rehearsal
and cleanup await explicit approval; no production ownership transfer.

Prior exact head f7dd371591050935f9941ab5435c5daa9fd3d68f hosted CI
49053831366 succeeded. Current local regression: 582 apex Python tests
and 41 JS tests passed. No merge, live DNS update, issue toggle, WWW change,
credential change or paid upgrade.

### Live synthetic handoff and expanded ISP/edge qualification (2026-12-13)

Actual approved Northflank-to-Cloudflare rehearsal used exact
operator_fixture.mjs and qualify_operator_fixture.py on shadow version
4288a01e-fd51-42ad-a0ff-55995c4d7d54. Five distinct temporary 256-bit keys,
15-minute hard expiry, existing synthetic-only SQLite DO namespace,
private staging, temporarily enabled authenticated HTTPS only (previews
disabled). All six groups passed, including old-writer drain denial,
old-grant fencing with late accepted mutation blocking transfer, two
forced DO restarts preserving the ledger/pending reservation, dual
signatures, invalid/stale/replayed evidence rejection, exclusive
Northflank synthetic enrollment, and final drain/freeze. 28 successful
RPCs min/median/max 28.786/56.436/300.980 ms. OPERATOR_FIXTURE_OK 6
FINAL_FROZEN True; HANDOFF_EXIT=0. Synthetic sinks/signing principals
were exercised from one test process; not real independent operator
attestation, production credential fencing, settlement or START timing.
Verified cleanup: public/preview routes false, all five temporary keys
deleted, expiry binding removed, original active private baseline
976e82b1-0e50-44a9-9acc-45947b8bdf20 restored 100%, original DO binding
only, active secret count zero. Frozen synthetic ledger remains isolated;
inactive version history retains the hard-expired fixture. Production
cf-to-desec-sync modified_on still 2026-12-10T09:59:27.977586Z.

User confirmed mandatory Forced SSL (HTTP to HTTPS), valid TLS, HSTS
includeSubDomains/preload. Existing production pinned HTTPS check verifies
authorized TLS 1.2/1.3, exact 301 to https://www.sevenangelsmassage.com/,
HSTS max-age >=31536000, includeSubDomains and preload. New draft-only
checks independently observe plain HTTP 301/308 to HTTPS apex or HTTPS
www and exact HTTPS redirect with strict HSTS. No removal of current
global-pinned HTTPS or Manila gate. At this historical checkpoint the TTL was 900 seconds;
one-minute polling is distinct from DNS TTL. No nameserver IP literals
from screenshot hardcoded, authoritative alias equivalence still required.

Representative four-ISP ECS profiles (allocation/routing hints, not a
claim of exact Manila client geolocation):
PLDT 49.144.0.0/16 and 2001:4450::/32 (APNIC /29 allocation);
Globe 112.198.0.0/16 and 2001:fd8::/32;
Converge 136.158.0.0/16 and 2403:4c0::/32 (APNIC verified, not screenshot
2405:3b00::/32, which was not verified);
DITO 131.226.74.0/24 (within advertised 131.226.64.0/18, not oversized
screenshot /16) and 2405:8d40::/32. The latter belongs to DITO, not Globe.
Registration/RPKI context: APNIC WHOIS and bgp.he.net AS17639/AS139831.
Use IPv4 and IPv6 client hints for both RR types; 48 queries across
eight hints and three independent authoritative endpoints.

Shadow edge feed checks GET the exact HTTPS JSON endpoints
https://api.bunny.net/system/edgeserverlist and
https://api.bunny.net/system/edgeserverlist/ipv6 with normal TLS,
bounded size/time, no redirects and strict literal global-family
validation; feed unavailable/malformed remains unknown. Listed alone
does not show customer-facing health or geographic suitability. No
automatic union or production cache/writer. A future short-lived
cache (at most 15 minutes, fresh required for admission) needs separate
qualification; never use stale/missing feeds to approve new IPs.

Exact one-shot Northflank results (temporary dnspython 2.9.2 and all
four script files removed; exit 0). Exact sources SHA256:
bunny_ecs_shadow.py 922dd71a7b4dc762c34b3bc71cca684c6486d0d01064644b88df4d3b750ec7b3
bunny_edge_shadow.py 05305ba9155a0d7453e0836823e5ed2013531e815d2a02c50affe8fc7c40e2c2
qualify_bunny_edge_shadow.py a9f1e72f91aecf235c0b4143887f0070aae63dd70da3ada96d451400680a9a9b
Full matrix 1120.4 ms; 24/24 A (11.683–105.957 ms), 24/24 AAAA
(10.818–99.808 ms). 12 distinct IPv4, 10 IPv6 candidates, 22/22 present
in fresh Bunny API feeds (603 IPv4, 350 IPv6 entries). Manila DNS
6/6 same ASN 136907, 1200.9–2067.0 ms: all A observations
84.17.38.227/.229/.231 matched; AAAA shared
2400:52e0:1500::1022:1 and ::1093:1, missed ::1096:1.
Actual pinned Manila HTTP/HTTPS on sampled ECS-only IPv4 169.150.207.212:
301 to https://sevenangelsmassage.com/ over HTTP (1430.5 ms elapsed);
301 to https://www.sevenangelsmassage.com/ over HTTPS (1217.5 ms),
authorized TLS, HSTS max-age=31536000; includeSubDomains; preload.
Sampled ECS-only IPv6 2400:52e0:1500::1024:1 pinned Manila HTTP and HTTPS
both returned unknown (~298.6/298.7 ms); no conclusion about cause,
reachability, eligibility or regional coverage. Keep Manila/HTTPS
publication gates, prospective Globalping background only after further
IPv6 and multi-ISP proof. Cumulative 120 direct/24 Manila DNS queries;
additional four pinned probe attempts (two confirmed). Not a full
START timing or production-ready pool. No recurring probe schedule.

Local full 585 apex Python + 41 JS passed; previous exact PR head
605f2ebaf72aad173ef9740a11590af61fe0a365 hosted CI 49054663717 passed.
No production write, issue toggle, credential change, ownership change,
WWW controller change, paid upgrade, delegation/TTL change or merge.

### Additional Converge BGP correction (2026-12-13)

Nathan supplied the corrected BGP table. Both 2403:4c0::/32 and
2405:3200::/32 are observed under Converge AS17639, with valid ROAs:
https://bgp.he.net/AS17639 and https://bgp.he.net/net/2405%3A3200%3A%3A/32.
Retain both as representative ECS hints (not assumed Manila locations).
DITO AS139831 advertises 131.226.64.0/18 and 131.226.74.0/24
(https://bgp.he.net/AS139831); keep the previously tested /24, not
the screenshot's overly broad 131.226.0.0/16.
Next bounded matrix 54 direct queries (9 hints, 2 RR types, 3 authorities);
same maximum 6 Manila DNS and 4 pinned HTTP(S) observations. Twelve
focused shadow tests passed, including 54-query mock coverage and both
Converge prefixes. New exact profile not yet tested live; retained
previous 48-query live results as historical observations, not as proof
of the ninth hint. Prior head 52ec90c529e6f604e4b3c045d8dc1ee5ce94d2f6
hosted CI 49056501612 succeeded. No production changes.

### Narrowed four-ISP ECS profile comparison (2026-12-13)

Nathan requested a final independent double-check of the corrected
prefix table. A one-shot Northflank RIPE Stat network-info lookup for
each hint network address returned these containing observed routes
and origin ASNs (all nine matched the expected origin and contained the
entire hint as a CIDR). This is not proof of each subscriber's location
or of the absence of more-specific announcements within the subnet.

| ISP | ECS profile | Observed covering route | Origin |
| --- | --- | --- | --- |
| PLDT | 49.146.0.0/24 | 49.146.0.0/20 | 9299 |
| Globe | 112.198.0.0/24 | 112.198.0.0/16 | 4775 |
| Converge | 136.158.0.0/24 | 136.158.0.0/22 | 17639 |
| DITO | 131.226.64.0/24 | 131.226.64.0/22 | 139831 |
| PLDT | 2001:4450::/48 | 2001:4450::/32 | 9299 |
| Globe | 2001:fd8::/48 | 2001:fd8::/32 | 4775 |
| Converge | 2405:3200::/48 | 2405:3200::/36 | 17639 |
| Converge | 2403:4c0::/48 | 2403:4c0::/36 | 17639 |
| DITO | 2405:8d40:4400::/48 | 2405:8d40:4400::/42 | 139831 |

Source: https://stat.ripe.net/data/network-info/data.json, queried
from Northflank. Cross-check https://bgp.he.net/AS139831 and
https://bgp.he.net/AS17639. 2405:8d40:4400::/48 is NOT inside
2405:8d40:4000::/38 (which ends at 2405:8d40:43ff:ffff:ffff:ffff:ffff:ffff).
Do not use the oversized DITO 131.226.0.0/16 hint. /24 and /48 are
chosen sampling masks, not universal ECS requirements; RFC 7871 section
11.1 recommends IPv4 /24 and IPv6 /56 for resolver privacy. Neither
BGP nor WHOIS nor an echoed ECS option guarantees Manila localization.

One temporary Northflank read-only experiment, same lookup/validation
module with alternate allowlisted hints and 6 workers, consecutive
baseline and narrow rounds:
- Baseline 54/54 valid, 0.554 s, 12 A and 12 AAAA unique.
- Narrow 54/54 valid, 0.618 s, 13 A and 13 AAAA unique.
- Shared 12 A and 12 AAAA; neither baseline-only set had entries.
  Narrow-only 169.150.207.215 and 2400:52e0:1500::1096:1.
- Both added candidates appeared in the earlier 10:34:58 PHT
  qualification (54/54, 1.6002 s, 11 A and 11 AAAA, all 22 in fresh
  Bunny API feeds; pinned forced SSL and HTTPS/HSTS IPv4 from US
  Northflank and IPv6 from Singapore Globalping passed). That was a
  different sample/time. Manila IPv6 HTTP had no probes available;
  Singapore observations are not proof of Philippine IPv6 reachability.
- This sequential comparison does not establish that profile narrowing
  caused the additional results or is consistently better. No full
  fresh HTTPS/edge-feed gate was run for these two comparison pools.
- One-shot exit 0; temporary modules and dnspython 2.9.2 removed.

Add explicit allowlisted narrow profile to shadow-only discovery, retain
baseline as default and comparator. Qualification CLI accepts
`--profile narrow` or `--profile baseline`, with the same 54 direct
query limit per run. Both client IP families are tested for both RR
types. Keep forced SSL, exact HTTPS redirect, valid TLS and strict HSTS
preload requirements; retain production Manila gate and independent
IPv6 witness until qualification demonstrates safe equivalence.
No production changes, merges, issue toggles, paid upgrades, recurring
probes, TTL or delegation changes. No automatic DNS writes or union.

### Bunny-only recursive background comparison (2026-12-13, 11:01 PHT)

Nathan approved Google, Quad9 and Cloudflare (not OpenDNS) specifically
for Bunny's independent recursive comparison. This does NOT replace
the shared controller's Google/Quad9/OpenDNS DNSSEC/Cloudflare resolver
policy, or the existing Bunny apex inventory fallback. Foreground
Bunny discovery remains authoritative plus required regional and HTTPS
eligibility. Globalping is not background-only until qualified equivalent
regional evidence exists.

New standalone `bunny_recursive_shadow.py` has exact source hostname,
three fixed RFC 8484 DNS wire-format HTTPS endpoints, six parallel
queries (A/AAAA), ordinary RD without ECS, TLS-verified HTTP/2-capable
client using the repo's pinned httpx[http2] 0.28.1, no redirects or
environment proxy, bounded response size and connect/read timeouts.
Reject missing/wrong owner/type, private/wrong-family values, DNS errors,
truncation, unmatched query, missing recursion availability, transport
errors; unavailable response stays unknown, not absence. AD is only
reported, never treated as a local DNSSEC proof. No writer imports,
recurring schedule, alternate eligibility input, or production credential.

Sources: https://developers.google.com/speed/public-dns/docs/doh/migration,
https://docs.quad9.net/services/,
https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-wireformat/.

One-shot Northflank test used exact final shadow module and temporary
dnspython 2.9.2/httpx[http2] 0.28.1; 4 focused unit tests passed in
both environments. Initial HTTP/1.1-only experiment returned 4/6 valid,
Quad9 both HTTP 505 verified in two diagnostic requests. HTTP/2-capable
transport corrected the issue. Final round 6/6 recursive, all HTTP/2,
TTL 35, AD false; 54/54 direct ECS with 12 A + 12 AAAA; all six actual
Manila authoritative DNS measurements valid, 3 unique per family.
None of the 6 recursive answers overlapped either sampled ECS or
Manila records:

| Resolver | A | AAAA | A/AAAA request ms |
| --- | --- | --- | --- |
| Google | 185.93.1.249 | 2400:52e0:1a00::1070:1 | 2200.267 / 2201.094 |
| Quad9 | 169.150.236.98 | 2400:52e0:1a00::718:1 | 2300.39 / 2116.608 |
| Cloudflare | 185.93.1.251 | 2400:52e0:1a00::1069:1 | 2298.027 / 2233.666 |

Recursive matrix 2999.731 ms, direct 2704.512 ms, combined standalone
3002.787 ms including Manila; startup/dependency install excluded.
This is a comparison, not HTTPS tests, a full START timing or proof of
regional eligibility. US-central recursive egress/cache may differ from
Philippine clients. Separate observer must not block publication or
authorize addresses. All temporary dependencies/scripts removed; exit 0.
No production writes, schedule, merge, permission or resolver-policy changes.

### 13 December 2026 — Common forced-SSL policy, regional IPv6 breakthrough, runtime dispatcher

Nathan confirmed that forced SSL, valid TLS and HSTS with preload apply equally to
Cloudflare-managed #4 and Bunny-managed #25. Existing DNSSEC/source quorums,
Cloudflare signed Hazel/Nick foreground publication, deSEC NS1/NS2 background
publication, and ordinary #32 trusted fixed values stay unchanged.
Draft changes only: pin both HTTP port 80 and HTTPS port 443 to the candidate,
without redirect following; require same peer, permanent HTTP 301/308 to HTTPS
apex or WWW, HTTPS 301 exact WWW, valid TLS and one HSTS header with max-age
>=31536000, includeSubDomains and preload. Both requests run concurrently.
Existing native IPv6 witness source code and consumer now require distinct
forced_http evidence; legacy HTTPS-only witness responses fail closed. The
private deployed witness is NOT upgraded yet and the new consumer MUST NOT be
merged/activated until a separately approved, tested compatible witness release
is ready. Header eligibility is not a fresh browser preload-list lookup.
Bunny preserves existing Manila authority discovery and Asia/Europe eligibility,
adds explicit parallel forced HTTP checks, counts four tests per candidate
against the unchanged 250/hour budget and invalidates legacy cached eligibility
without deleting published inventory. This extra probe load and latency need
qualification; no change to routine production or schedule. No unconditional
claim that every currently published address satisfies newly explicit port 80 test.

One read-only Northflank experiment: Globalping /v1/probes listed 13 PH probes.
Manila-only selection had missed IPv6-capable Philippine networks elsewhere.
The first literal IPv6 request incorrectly included ipVersion and received HTTP
400; corrected by omitting it for a literal IPv6 target. Previously observed
Bunny edge 2400:52e0:1500::1092:1 (capability sample, no new ECS/edge-feed batch):
country PH selection reached Quezon City AS150749, HTTP 301 to HTTPS apex at
1.226 s, HTTPS 301 exact WWW authorized TLS with HSTS max-age=31536000;
includeSubDomains; preload at 1.341 s. Explicit country PH + ASN9299 reached
Taguig PLDT: HTTP 301 to HTTPS apex 1.932 s, HTTPS 301 exact WWW TLS1.3 authorized
and same HSTS at 1.762 s. ASN4775 and ASN17639 both returned 422 no matching
IPv6 probes for either protocol; DITO AS139831 absent from discovery list.
Actual confirmed reachability from two PH networks, not a full fresh
multi-ISP pool eligibility result. No DNS change or dependency installation.

New standalone regional shadow selection requires same Philippine ASN HTTP and
HTTPS evidence, fresh official edge feed, and two distinct direct authority
observations for each of nine hints (may be disjoint rotating addresses).
Select coverage-preserving candidates and remove demonstrably redundant ones;
hold if incomplete. Still not a production write gate. Keep existing
Globalping foreground until equivalent regional eligibility qualified. The
Globalping probe shortage means a strict all-ISP trial is still incomplete.

Draft warm runtime event/scheduled dispatcher integrates immutable issue
vector validation, authenticated webhook wake-up, coordinator ownership,
pending STOP priority, stale/duplicate event handling, discovery callback,
reserved real provider adapters and ordinary-only scheduled fan-out; tests
use exact JavaScript state and synthetic HTTP sinks, not production writers.
Managed START requires both families, no discovery for STOP/ordinary, new
issue revision after discovery supersedes before any provider mutation.
No listener, active scheduler, credential enrollment, automatic takeover,
complete managed periodic reconciliation, publication/alert/receipt wiring,
or real provider fencing yet. API-verified outcome is not end-to-end
operational publication. Existing GitHub Actions remains sole live writer.

### 13 December 2026 — Forced-SSL witness live shadow and routine/reporting seam

Confirmed free-tier-only policy, including Globalping's documented unauthenticated
250 tests/hour per IP (https://globalping.io/credits). Keep the existing conservative
probe reservation, no paid credits, no catch-up bursts, no new paid recurring
services. Use Bunny's published Manila PoP as the Philippine reference; do not
infer separate Cebu or Davao PoPs. Preserve independently qualified PH regional
eligibility and all existing resolver/DNSSEC/ordinary policies.

Qualified the exact probe.cjs SHA-256
cc037347eb8ae87ee3966beafa356fd6a5c5ee3116c06b85d9b194dcf37ff099
on the existing private sam-apex-ipv6-witness Cloud Run service using its existing
image digest, zero minimum instances, max one, request billing. Deployed
00002-bir with no traffic, temporary authenticated tag forced-ssl-qual.
100% production traffic explicitly pinned to incumbent 00001-tk7; no IAM,
credential, public-access or build changes. Authenticated native probe: 876 ms,
2 control IPv6 addresses and 2 Cloudflare + 1 Bunny discovered IPv6 targets,
all passed; same pinned peer, valid TLS, HTTPS 301 exact WWW, HSTS with
max-age=31536000/includesubdomains/preload and HTTP 301 HTTPS apex.
Northflank free existing pod projected identity, exact draft Python client
with only the final request URL temporarily redirected to tag (canonical
service audience unchanged): 1.039 seconds identity exchange + invocation,
745 ms server, both exact response-shape validators passed, all 5 checks
passed. The Bunny IPv6 answer rotated between calls; this US witness is not
Philippine geographic eligibility nor local source quorum. No Globalping tests
needed for this native witness qualification. Temporary Python files removed;
test tag removed, incumbent remained 100% and fresh old-schema test passed
(534 ms). New revision retained untagged with no traffic. Do NOT change traffic
to latest without a supervised compatible consumer/witness cutover. No new
billing tier, min instances or paid build; free allowance usage is aggregated
and account-wide charges were not independently audited.

Draft only: warm_scheduler.Scheduler fixes a 60-second monotonic cadence,
skips backlog bursts, invokes the same serialized/authenticated runtime and
prioritizes issue changes before ordinary or managed routines. Managed normal
has a conservative prequalified-plan seam and a joined, epoch-reserved exact
Cloudflare/deSEC commit adapter; checks complete current controls, snapshots,
managed comments and START state, preserves ordinary/protected/unknown values
and rejects arbitrary metadata mutation. Original routine_atomic planner and
emergency deSEC-only/metadata repair/state persistence are NOT ported into
this seam. A real eligible proposal adapter and full unchanged-cycle cost
qualification remain required; fixture candidates are not live eligibility.
Captured exact durable switch completion epoch, target digests, verified stages
and full issue vector before releasing runtime lock. Existing receipt format and
publication watcher reused: ordinary API-only, managed signed Hazel/Nick
foreground and NS1/NS2 background with separate elapsed reporting. Capturing
a work item is not a durable outbox or delivery; durable enqueue, event/current
target rechecks, retry/notification/monthly/heartbeat integration and actual
service timer remain unqualified. No production workflow, writer, issue,
DNS, provider credential, WWW VM or schedule changes. Do not merge PR #45 yet.

### 13 December 2026 — Real managed routine planning and durable receipt outbox

Draft warm_routine.ManagedPlanner runs the existing Bunny production-cycle
decision and the actual joined Cloudflare routine_atomic A/AAAA controllers
against isolated in-memory provider copies. No legacy controller has a live
mutation transport in this planner. The exact normalized proposal goes through
the existing fenced Reserved.managed_normal path. Existing Bunny add-before-
retire and real signed overlap guard retained; no fabricated authority evidence.
Healthy matched managed planner cycle requires zero deSEC reads (does not
measure entire ordinary + managed scheduler). Full immutable issue vector
captured and checked again; read-only source readiness is sampled and rechecked.
Unknown ownership, metadata repair and emergency deSEC-only paths are held.
Proposed next checkpoints are not production-verified by simulated writes;
persistent routine/no-change discovery checkpoints, pending alerts, budget
reservation across crashes and production service/timer remain open. Do not
run this planner on a recurring live schedule until these are qualified.

Candidate writer's SQLite transaction now atomically commits completion, replay
ledger and per-epoch switch report journal, distinct from mutable last operation.
Authenticated current owner only can page 16 pending epochs, read exact receipt,
claim and acknowledge an individual timestamped delivery. Stale success claims
are rejected by the coordinator and independently checked immediately before
transport. In-flight claims survive restart and prevent automatic re-send after
uncertain external acknowledgement. No report pruning or silently dropped
receipts; storage retention/uncertain-delivery settlement remain open. Ordinary
terminal API-only; managed publication driver reuses existing signed Hazel/Nick
foreground and deSEC NS1/NS2 background watcher, with exact durable API timing
and stage claims. Recovered receipts derive from original event and actual
coordinator completion timestamps, not restart time. Delivery driver tested
with synthetic notification and authority sinks. No live Google Chat delivery,
no public service, no new Globalping probes, no DNS, IAM, schedules, billing,
provider credentials, or WWW changes. PR #45 remains draft.

### 13 December 2026 — Durable managed checkpoints and shared probe pre-spend

Draft coordinator adds separate versioned managed checkpoint, Globalping
ledger and immutable changed-routine receipt storage. Only current signed
writer with exact settled issue vector/epoch may seed or save a no-change
checkpoint; exact generation CAS rejects stale proposals. Seed is explicit
and requires independently approved exclusive handoff, matching previously
verified A/AAAA provider state, Bunny owned tags and stable current snapshots.
No live artifact migration performed. Unknown incumbent spend is treated as
fully consumed at seed and expires only after the conservative 64-minute
bucket window (63 previous minute buckets plus current, dispatch grace).
This intentional fail-safe does NOT consume actual Globalping tests; must
plan qualification/cutover to account for initial cooldown. Both roles share
the ledger; restart or ownership transfer cannot restore capacity. No paid
credits or account/token changes. Existing unregistered 250-tests/hour ceiling
reconfirmed at https://globalping.io/credits, applied conservatively across
the warm controllers rather than independently per egress.

Warm Bunny START and normal routine use actual legacy regional DNS and
HTTP+HTTPS eligibility with reservation before measurement (1 per Manila
query, 4 per two-region/two-protocol health check; routine geographic query
counts each requested location). Debit commits with replay nonce before
any external call; denied, unconfirmed, duplicate or expired admission
cannot authorize a test; no refunds after timeout/crash. Coordinator wall
clock and conservative bucket window enforce allowance, fresh immutable
control and exclusive owner; pending STOP and stale vectors suppress new
reservations. Bunny START additionally needs recent exact-epoch pre-spend
admission before provider reserve, not a substitute for eligibility evidence.
Read-only child of prior production remains unchanged; warm mode performs
budgeted Bunny discovery in parent so signing key never enters child.
Direct external/manual consumption outside this coordinator and shared-IP
other users are not measured by this ledger; provider rate-limit remains
authoritative. ECS regional shadow is not yet on recurring budgeted path.

No-change planning persists validated discovery timestamps/checkpoints and
Bunny alerts only after exact epoch/generation/control/source recheck
(and deSEC snapshot recheck only if already read). Healthy managed
no-change planner still has zero deSEC reads. Changed checkpoint is part
of exact reserved routine journal and atomically advances only on verified
both-provider completion, alongside durable routine receipt and replay
ledger. Failed/ambiguous write or transaction rollback leaves prior
checkpoint. Old switch revisions invalidate cached source/publication
eligibility while preserving ownership history. Typed Bunny alerts append
without truncation; changed routine receipts remain queryable by epoch
even after last overwritten. Existing pending artifact alerts preserved.
Alert delivery/independent unknown-delivery settlement, retention and
backlog pressure remain pending: bounded 64 queued new alerts, 32 KiB
checkpoint and existing 48 KiB journal; oversized/incomplete intent holds,
never silently drops notification evidence or changes STOP ordering.
Emergency deSEC-only/metadata repair and whole-scheduler API/cost parity,
regional IPv6, actual runtime deployment and matched benchmarks remain.
No production DNS, schedule, billing, credentials, webhook, WWW, live
Google Chat or Globalping measurement changes.

## Durable notification, monthly and heartbeat candidate (2026-12-13)

The draft writer coordinator now stores a separate SQLite notification
outbox. New typed Bunny checkpoint events are atomically transferred out of
the checkpoint (generation CAS; no loss on rollback), and verified routine
managed address-membership deltas are enqueued in the completion transaction.
Ordinary normal changes remain Worker/Telegram-owned and are excluded from
managed reporting counts. Switch receipt evidence is unchanged. The reporting
adapter reconstructs a switch receipt, checks fresh issue vector and both
provider APIs, and uses the existing Hazel/Nick foreground and deSEC
background observer outside the DNS writer lock. Historical routine events
are explicitly marked as observations at the recorded time. A changed or
superseded switch target is not presented as a current success.

Google Chat uses the existing validated webhook shape but one POST, no
automatic retries, and a matching message-name acknowledgement. The
durable claim precedes the request; if transport/acknowledgement is uncertain,
the claim survives restart/owner change and is never blindly replayed.
New unclaimed items can resume. Legacy A and Bunny pending strings and
separate validated Chat artifact pending events can be imported as
held-legacy for independent review (no replay); actual import requires an
independently verified incumbent alert-sender fence. Held or uncertain
items remain inspectable, not silently discarded. Independent remote
message settlement/operator resolution and retention/backlog sizing remain
deployment gates; no real Chat messages sent.

Scheduled-only heartbeat adapter sends once after a fresh verified durable
managed checkpoint (not seed, not switch webhook, not busy/standby/held).
The owner/epoch/vector/checkpoint proof and timestamp are independently
admitted, deduplicated across restart and minute boundary, then current
issue/control is checked immediately before the scoped HetrixTools HTTPS GET.
No automatic retry of an uncertain heartbeat; each following verified
scheduled cycle can make its own claim. Daily telemetry aggregates recorded
scheduled samples only; warm managed membership changes counted per provider
from exact verified journals, excluding ordinary-only operations. Logged
sample success is not proof of full calendar uptime.

Previous-UTC-month report retains existing Google Chat monthly format,
combines pre-cutover GitHub daily apex rollups with post-cutover warm daily
rollups at an explicitly reconciled UTC day boundary, preserves independent
DNSSEC legacy daily rollups, explicitly labels missing coverage, and records
one immutable monthly outbox item. Preparation only on first UTC day and
only with independently verified exclusive monthly sender authority; existing
GitHub monthly receipt blocks preparation. This is a draft bridge, not live
ownership of monthly reporting. A split cutover day needs reconciliation;
actual legacy alert/monthly sender fencing, unattended warm service driver,
reporting executor/background isolation, external endpoint qualification,
operator resolution and cost/retention verification remain required.
No DNS, production workflows, secrets, live notifications, or billing changed.

## Candidate warm process driver (2026-12-13)

Implemented a long-running single control loop and independent heartbeat,
publication-observer and notification executors. A bounded HTTPS-proxy-facing
HTTP listener authenticates exact immutable repository/issue identities and
HMAC before admitting an ephemeral wake hint. Duplicate recent deliveries
coalesce; hints are not authoritative and cannot directly call a provider.
Start/restart runs a fresh issue-vector reconciliation; normal cadence 60s,
missed intervals skipped. Four concurrent ingress workers, finite bodies,
bounded recent-delivery memory and one latest pending heartbeat sample.
`/health` is process liveness only, not TLS/DNS/provider health. No endpoint
is exposed or configured in production by this branch.

The dedicated entry point builds the real scoped adapters, separate
sessions per executor, coordinator HMAC client, durable checkpoint/history
reader, budgeted Bunny START, existing A/AAAA planner, independent publication
observer, Google Chat one-shot sender and scheduled-only Hetrix heartbeat.
Cloudflare START reads validated warm checkpoints instead of stale incumbent
GitHub artifacts. Legacy Actions defaults remain unchanged. New signed
`report-observe` stores first exact stage/timing evidence; observer progresses
even if Chat API delivery is unacknowledged. Delivery is a separate executor,
uses only persisted evidence and rechecks current targets, never repeats
ambiguous claims. Hazel/Nick remain the managed foreground verification
gate; deSEC NS1/NS2 continue in background. New switch evidence interrupts
an older publication wait so current targets can be reconsidered promptly.

`Dockerfile.warm` is a candidate non-root image definition (build context
repository root), default command checks configuration only. Explicit
`--serve-enrolled` plus isolated configuration is required to run. Config
shape check is not enrollment or security proof. Coordinator's independent
owner/reservation rule remains authoritative. No automatic seed, owner
activation, credential provisioning, takeover, or uncertain write recovery.
Monthly sender remains explicitly disabled pending exclusive legacy sender
fence and UTC cutover reconciliation. Legacy pending artifacts are not
imported automatically.

Qualification fixtures use loopback HTTP only, mocked provider transports
and exact coordinator state-machine transitions. Verified repeated webhook
admission coalesces while control busy, reporting/heartbeat stalls do not
delay control, standby skips reporting claims, graceful shutdown interrupts
publication waits, completed STOP is not replayed after a new service
instance, an ambiguous provider effect remains held after restart, and
independent DNS observation evidence survives uncertain Chat delivery.
A restart is a new local runtime backed by the same independent test fixture;
SQLite reopen durability is covered separately by coordinator tests, not an
actual Northflank container restart. Docker/Podman unavailable locally, so
candidate image was not built. Actual Northflank launch, proxy ingress
limits, free-tier CPU/memory/API budgets, dedicated credential enrollment,
publisher-side fencing, independent ambiguous-alert settlement, monthly
migration and regional IPv6/ECS checks remain separately qualified gates.
No production DNS, issue toggles, alerts, monitor calls, schedules,
credentials, billing, or WWW changes.

## Prebuilt hot controller candidate (2026-12-13)

STOP is a record-group control, not a container shutdown. Keep the listening
process, one-minute reconciliation and independent observers alive at all
times; only the relevant stopped group's discovery/publication work pauses.
A non-owner stays online and observes but cannot reserve or mutate DNS.
SIGTERM is for actual platform shutdown/deployment, not an issue STOP.
A pending or uncertain external write must remain independently held, not be
killed/replayed merely because STOP was received.

The build context is now ops/apex-aaaa. The candidate uses a digest-pinned
official CPython 3.12.16 slim-trixie base and signed frozen Debian package
indices at 2026-12-12 UTC for curl/CA trust. A full 17-wheel SHA-256 lock
restricts installation to Linux x86_64-compatible wheels. Legacy Actions
requirements stay untouched. The explicit 37-module runtime closure excludes
qualification/provisioning tools, tests and credentials. Builds require
network only during image preparation; startup has no pip/source download.
Source/package inputs are reproducibly pinned, not a claim of byte-identical
image IDs. Review updated base, snapshot and wheel hashes for security updates.

PR-only hosted CI builds, never publishes or deploys. It verifies non-root
UID, curl, dependency consistency, fail-closed default, and actual compiled
image running the real service/runtime with loopback synthetic sinks under
0.1 vCPU/256 MB, read-only filesystem, no network and no credentials. The
qualification sends all three STOP commands, keeps the same process healthy
through a real 60-second idle interval, then starts all three groups and
tests non-owner no-write standby. No synthetic sink test establishes actual
regional eligibility, remote DO persistence, live provider latency or
exclusive fencing. Production launch explicitly requires enrolled configuration
and --serve-enrolled; no default auto-enrollment or production registry push.


## STOP-priority cancellable managed discovery (2026-12-13)

The warm parent remains listening and owns all mutations. The fixed trusted
read-only child tasks are Cloudflare/Bunny START, managed A/AAAA and Bunny
routine discovery, and Bunny overlap publication observation. A new admitted
webhook wakes checks of the complete authoritative issue vector; a five-second
fallback poll while probes are running covers a missed webhook. A fresh vector
is checked before launch and acceptance. Any changed vector discards the
result and terminates the child process group (including curl descendants).
The service requests prompt reconciliation again. A STOP neither terminates
the warm parent nor interrupts an active or uncertain reserved provider write.
Ordinary records do not run discovery. Legacy Actions paths remain unchanged.

The child receives no provider-write, GitHub, reporting, or coordinator
secrets in its explicit payload or environment. A scoped witness profile and
token-file path are retained only for START, and only fixed trusted code runs;
this is not an OS-level security sandbox for untrusted code. Globalping
reservations are mediated by the parent with the independent durable budget;
no refund for a cancelled or ambiguous measurement. Additional control reads
and synchronous bounded RPCs may affect latency/quota, which requires actual
Northflank qualification. The image closure adds warm_probe (38 modules).
The PR-only CI runs the synthetic process cancellation suite in the same
credential-free resource-limited image. No image publish or deployment.

### Regional qualification — fresh Philippine ECS and pinned ISP checks (2026-12-13)

Read-only disposable run on the existing Free Northflank shadow service
(0.1 vCPU/256 MB), same source modules and dependency dnspython 2.9.2,
installed in a temporary isolated target using the pinned wheel hash.
No provider, issue, webhook, coordinator, alert or registry credential
used. 54/54 authoritative ECS answers for the nine narrow hints; A 13 and
AAAA 12 unique candidates, all found in the two fresh official edge feeds
(603 A / 350 AAAA entries). Combined DNS/feed/probe-inventory and quota
wall 1.595 s. Six independent Manila Globalping DNS observations from
AS136907 all in the simultaneous ECS union (A 84.17.38.228 and
84.17.38.231; AAAA 2400:52e0:1500::1092:1 and
2400:52e0:1500::1095:1). This is overlap evidence, not global or Philippine
eligibility of the entire union.

13 available PH probes; PLDT AS9299 Taguig passed HTTP/HTTPS for two IPv4
and two IPv6 candidates; Globe AS4775 Cebu City and Converge AS17639
Quezon City passed both protocols for two IPv4 candidates each. No suitable
IPv6 probe (HTTP 422) for the four Globe/Converge IPv6 pairs; DITO AS139831
absent from inventory. Do not equate a missing probe with endpoint outage.
All successful checks included pinned address, allowed permanent HTTP
redirect, HTTPS exact 301 to WWW, authorized TLS, HSTS max-age >=31536000,
includeSubDomains and preload. The 30 attempted measurements consumed an
observed 22 from the IP free allowance (250 before, 228 after); eight
HTTP 422 responses not charged in that observation; account/shared-egress
usage not independently knowable. One-shot wall 11.424 s, not START/API
settlement timing. Temporary directory removed, shadow receiver health 204,
OOM counters zero; no service change.

The intentionally bounded diagnostic sampled at most two candidates per
ISP/family. It returned no complete shadow shortlist in either family:
A 5/9 hints covered, AAAA 2/9 covered. This is not proof that no possible
eligible pool exists. New pure `plan_measurements` builds a shadow test plan
from fresh validated ECS/feed/inventory and actual already verified
same-ASN evidence, selecting further pairs by marginal two-authority
coverage; no fixed per-ISP cap. The quota input must be a fresh
unauthenticated remaining test count, with explicit reserve; two
measurements per HTTP+HTTPS pair. Planned coverage is hypothetical,
never a publication proof; no automatic retry, no schedule, no new
external calls or production imports. A caller must share the budget
across both families and other observations and use the durable reservation
path for recurring tests. A missing ISP, exhausted probe budget or
incomplete actual evidence holds the proposed qualification. Keep
incumbent Globalping foreground and mandated broader regional checks
until equivalent foreground eligibility is independently proven. A
Cloud Run IPv6 witness outside the Philippines cannot prove actual
Philippine ISP reachability.

### Exclusive broker boundary — offline shadow qualification (2026-12-13)

Current main `4777d3fb0591de470d28fbe2f73b85d86f3c671f` still has
legacy issue/scheduled controller, switch and publication jobs in
`.github/workflows/apex-aaaa.yml`. Switch has per-job Contents write and
direct Cloudflare plus individual and bulk deSEC credential references.
The warm entrypoint likewise constructs direct provider clients. Admission
is therefore cooperative, not independent enforcement; never enable two
credentialed controllers simultaneously. DNSSEC monitor is a different
read-only watchdog and shares the Google Chat sender with the apex jobs.
Monthly reporting is a distinct workflow; do not disable the DNSSEC or WWW
controller or blindly rotate shared credentials.

Cloudflare's documented zone DNS Write scope is broader than individual
records; GitHub Contents write is repo permission rather than path-only;
deSEC supports explicit apex A/AAAA policies without token-management
permission. See links in the earlier operator gate section. Cloudflare
user API-token metadata listing returned 403 from the current connected
OAuth session; actual grant inventory not verified. No permission expansion
was attempted. No claim of positive production drain/terminal settlement.

Proposed private broker boundary: only broker custody of apex automation
write credentials; controllers hold distinct signed admission identities
and read-only access. The broker must independently validate the current
issue vector, source, plan ownership and managed eligibility, construct the
fixed provider request, and persist the in-flight stage in the same durable
transaction as the reservation BEFORE dispatch. No controller-reported
receipt, general HTTP proxy, reissuance on timeout, or automatic takeover.
Existing direct begin-stage/guard/receipt route MUST be disabled in this
mode, not left as a bypass. Keep the existing independent operator gate,
including all sinks' positive settlement and old-grant denial, for actual
handoff or uncertain recovery.

New unimported `broker_dispatch.mjs` and `broker_scope_shadow.py`:
- Candidate transaction functions claim each stage once for exact current
  owner/epoch/source and independently checked snapshot/target; maintain
  ordinary STOP save-first/START finalize-last dependencies; reject stale
  writer requests and replay across persisted-state restart. Private broker
  callback requires positive terminal committed/no-op AND exact matching
  readback; unknown/rejected/mismatch stays uncertain. A superseding control
  vector permits receipt of already accepted work but blocks next stages.
- Offline scope compiler derives Cloudflare batch from fresh normalized
  apex listing matching reserved source digest (never arbitrary client
  record IDs); protects permanent Netlify address/metadata and existing
  metadata; checks Free plan 200-change batch limit. deSEC fixed apex bulk
  endpoint/only A and AAAA, exact baseline, target normalization/TTL and
  protected A. GitHub fixed repository contents path and dedicated state
  branch, normalized ordinary inventory, prior digest, blob CAS and when
  known exact expected revision. No caller-specified URL, headers, token,
  branch or raw request body. No-op returns no request.
- Seven Python scope tests and eight JS dispatch test groups passed.
  Synthetic interleaving/restart tests are not real cross-provider fencing
  or production capacity/latency. No actual broker endpoint, runtime
  integration, separate signer, credential custody, provider terminal proof,
  real drain, or free-tier broker consumption measured. The compiler is
  scope enforcement, not independently qualified DNS-plan eligibility.
  The proposed boundary adds a common control-plane dependency; existing
  published DNS remains served if broker unavailable, but both writers must
  hold rather than bypass it. Evaluate availability and free-tier cost before
  any deployment. Integration needs real atomic persistence with authenticated
  writer/privileged broker identity and independent scope/plan verification;
  then isolated fake-sink tests including killed/delayed/ambiguous requests,
  manual DNS change races and dual writer competition. Inventory real grant
  metadata read-only with approved access; separately authorize actual
  legacy drain, exclusive credential migration and rollback. No production
  change, routes, alerts, issue toggles, provider secrets or billing changes.

### Integrated private-broker qualification (offline, 2026-12-13)

The shadow-only `broker_integration_shadow.py` now connects the existing
exact switch/ordinary-normal planner, independent fresh reads, scoped
request compiler and authenticated writer command to the atomic
`broker_sqlite_fixture.mjs` claim/receipt transaction. No public HTTP
listener, Worker deployment, production adapter, or provider credential
is involved. The candidate writer signature is bound to a distinct
broker-only path; the private transaction requires its own HMAC. All
fixture keys are generated locally; operator evidence is synthetic.

- Two durable SQLite databases model separate coordinator and provider
  state. Each transaction subprocess reopens persisted state, verifies
  the signature, rechecks the exact snapshot and stores the nonce/claim
  before releasing the private executor. No direct writer begin, guard,
  receipt, raw HTTP or private credential route is admitted.
- The private planner independently reconstructs writer proposals;
  pre-dispatch fresh source, issue revisions, deSEC revision and inventory
  CAS are checked, provider calls are compiled from approved targets,
  and the broker independently reads back before receipt and completion.
  Managed switches preserve Cloudflare-first/deSEC-second ordering;
  ordinary STOP saves inventory before DNS withdrawal, START restores
  DNS before inventory finalization, and ordinary normal independently
  mirrors and persists the exact Cloudflare snapshot in parallel. A
  delayed storage operation does not block the normal deSEC branch.
- Tests cover all six switches and restored A/AAAA/metadata, manual
  ordinary additions/reductions and no-op, forged target/receipt,
  distinct signed standby identity, competing duplicate claims, old
  route/private-key rejection, stale source/control, control superseded
  after claim, abrupt process exits before and after provider dispatch,
  matching GET after ambiguous submission, and delayed accepted work
  with two-step operator recovery/freeze then activation of standby.
  In-flight or uncertain work never replays; standby activation is
  refused before simulated terminal settlement. New owner completes a
  no-op operation; previous owner cannot reserve.
- Nine integration test cases run in the ordinary Python CI job with
  Node 24. Six synthetic switches took about 4–5 seconds **combined**
  locally, including fixture subprocesses. This is not a network,
  provider publication, warm Northflank or issue-to-completion benchmark.
- Scope limit: fixture uses synthetic TLS/discovery inputs and terminal
  settlement evidence; no production fencing, issuer, real drain, token
  migration or provider terminal proof is established. The local
  SQLite fixture is not the distributed Durable Object deployment.
  No claim that API readback alone resolves a late accepted request.
  A provider can still race an independent manual write after a fresh
  read; provider-specific conditional/settlement semantics and
  operational policy remain required. Managed routine scheduler,
  durable notifications/reporting and live witness/regional eligibility
  integration through this broker are pending; existing direct writer
  path is unchanged and must never coexist with broker production mode.
- Next: qualify the resident broker, coordinator and warm controller
  together over authenticated shadow transport with synthetic sinks and
  no real grants; measure actual service residency, free-tier budget,
  latency, recovery and scheduled/reporting paths. Separately approve any
  real credential transfer, old-path disablement, or live issue toggles.
  Do not merge PR #45 or change main before the agreed live comparison
  and acceptance gates.

### Actual Northflank-to-Durable Object broker qualification (2026-12-13)

Approved isolated network test only: exact draft parent bd774371d1298a238623c863d8c222753b7355c4, existing Free 0.1 vCPU/256 MB Northflank read-only shadow service and existing apex-only shadow Worker. The original Northflank server remained running; a separate Python 3.12.16 process used 33 hash-verified source/lock/harness files and pinned hash-verified dependencies in a disposable directory. The test uses an authenticated HTTPS path (distinct writer/operator/gateway/private-transaction keys, expiry and per-case request bounds), separate run/case Durable Objects, atomic coordinator SQLite transactions, and synthetic provider SQLite sinks. No real provider credentials, production DNS, GitHub issue toggles, production alerts, WWW or billing changes. No restart/reconfiguration of the Northflank service.

- Nine remote integration cases passed in 80.047 s, including a 60.18 s idle interval with the resident test process and no duplicate synthetic writes. All six switches restored the initial synthetic records. Combined six-switch wall time 5.972 s; individual captured times (seconds): ordinary START 1.1802, Cloudflare STOP 0.9111, START 0.8422, Bunny STOP 0.9216, START 0.8932. Ordinary STOP passed but its individual timing was not retained in the captured output; do not infer it from the aggregate. The six-switch case observed 109 authenticated calls, median 56.49 ms, p95 78.47 ms, max 287.78 ms.
- Independent parallel ordinary-normal fan-out; stale controls/source and duplicate/unauthorized requests rejected; process crashes before/after fake send; actual DO abort/restart with new instance and retained stage; simulated delayed settlement, ambiguous write and independent operator handoff. A fake terminal provider result is not actual provider settlement or credential fencing.
- Peak process RSS 67,124 KiB; sampled aggregate cgroup memory peak 158,400,512 bytes of 256,000,000 (61.9%); CPU usage delta 810,440 microseconds; no cgroup OOM or OOM kill. These measurements include the original receiver and test, not a production sustained workload or account-wide free-tier audit.
- Cloudflare workers.dev and preview routes disabled, baseline version 976e82b1-0e50-44a9-9acc-45947b8bdf20 restored 100%, original SHADOW_LOCK binding only, current secret list empty. Historical immutable version and isolated synthetic DO storage remain private; expiring keys were test-only and removed from the current secret list. Northflank disposable directory deletion verified twice and pre-existing receiver /health returned 204. No permanent configuration changes to the shadow service or active Worker. Local regression: 677 Python and 73 Node tests passed.
- This is actual remote transport/orchestration qualification, not a prebuilt full warm-service deployment, live DNS/HTTPS eligibility, real webhook-to-completion benchmark, or proof of production fencing. Next: qualify integrated broker-backed managed routine, durable reporting/notifications, webhook admission, live regional/witness eligibility, and resident prebuilt service with synthetic sinks and bounded free-tier budget; then separately authorize real provider settlement/credential custody and controlled production comparisons. Main still remains the writer; do not merge PR #45 or change production before the supervised acceptance gates.

### Broker-backed resident runtime, routine and outbox qualification (2026-12-13)

Exact preceding PR #45 head 7a2610c7acaab1929e09c670d27661bebb913b9f, tree f46fd22260bce5dbfed7da214edddc3babfd90ae. Hosted CI 49117957041 completed: all four applicable jobs succeeded, production credential job skipped. This stage is local isolated qualification, not a deployment, live DNS test, or production entrypoint replacement.

- Added test-only `BrokerReserved` and `ServiceBroker` adapters: reuse the exact warm-runtime planners, never invoke their direct provider mutation callbacks, authenticate the writer and independent private broker, independently reconstruct candidate routine/ordinary/switch proposals using trusted synthetic observations, claim before sending, verify readback before receipt, and atomically persist completion, managed checkpoint, routine/report evidence and outbox. Existing service case in the expiring shadow fixture is isolated by run/case; the local Node adapter uses real SQLite with the same network transaction core and persisted nonce ledger. No actual Worker route was enabled for this stage.
- Corrected a real Python/JS compatibility issue discovered by the cross-language test: the writer control vector serializes mode then revision, whereas JS normalizes revision then mode. Raw JSON.stringify equality falsely rejected valid checkpoint/heartbeat/notification commands. Routine and notification equality now recursively normalizes object keys while preserving exact values and array order. Added focused regression rejecting a genuinely changed mode. No DNS provider or ownership validation relaxed.
- Northflank is the synthetic owner; Actions remains standby. All six manual operations through the real Python Runtime restored the original synthetic record membership. Manual operations run sequentially with inventory recovery ordering; only ordinary normal operation uses parallel recovery/deSEC dispatch. A separate delayed-inventory test proved deSEC completed while storage was blocked (no dependency on inventory completion). Serialize private snapshot/claim and receipt transactions, not independent provider dispatch, to avoid stale compare-and-swap races. No automatic resubmit after uncertain outcomes.
- Exact managed routine planner + independent reconstruction: changed Cloudflare A proposal committed Cloudflare then deSEC, persisted routine journal and learned checkpoint; unchanged follow-up updated checkpoint without provider mutations. Fresh synthetic probe child processes use the actual Supervisor framed IPC and parent-only budget reservation; no provider credentials or external DNS/HTTPS/Globalping/witness calls. Initial seed conservatively denies spending, offline fixture advances virtual clock 65 minutes before next admitted probe. Independent reconstruction reuses trusted fixture inputs without spending twice. This is NOT actual regional or IPv6 eligibility proof. Real discovery evidence custody/validation remains a gate.
- Confirmed durable heartbeat and duplicate suppression, routine/Bunny notice collect/delivery, held uncertain notification across coordinator subprocess reopening, monthly queue remains fenced, standby denied checkpoint/notice/receipt, forged checkpoint save rejected. Actual loopback HTTP listener starts a scheduled normal cycle, emits synthetic heartbeat, accepts signed ordinary STOP/START and rejects bad HMAC, duplicate deliveries do not reapply, same resident service remains healthy and shuts down gracefully. Latest full local run recorded six synthetic runtime ticks (seconds) 1.486, 1.489, 1.281, 1.579, 1.290, 1.811 (32 STOP/START, 4 STOP/START, 25 STOP/START); loopback webhook-to-applied 2.252 and 3.770 seconds. These include local subprocess/SQLite and fixtures only, not GitHub delivery, Northflank network, actual provider or DNSSEC publication.
- No production DNS, provider secrets, Cloudflare route, WWW controller, schedule, alert, billing or PR merge changes. Test-only files excluded from the prebuilt production-candidate image; existing warm entrypoint still uses direct writer adapter, must never activate alongside broker mode. Next separately approved stage: remote integrated service on existing Free Northflank and shadow DO, use synthetic sinks/expiring test-only credentials, preserve real seed budget protection (virtual time only in offline fixture or isolated no-external-spend test ledger), verify cleanup, qualify prebuilt resident broker mode explicitly; actual independent discovery/witness proof, production token custody, positive drain and terminal settlement, live comparison and migration still outstanding.
- Local validation: full 680/680 Python regression (106.254 s), separately added delayed-storage fan-out test 1/1 (1.043 s), 681 distinct Python cases; 74/74 JavaScript tests. The new four local integration cases do not certify real provider or deployment performance.

### Ordinary manual fan-out clarification and remote service harness (2026-12-13)

Nathan clarified the previously conservative shadow adapter: normal operation
fans out directly from the Cloudflare snapshot to recovery storage and deSEC.
For ordinary STOP, durably preserve the exact paused inventory **before** the
Cloudflare and deSEC withdrawal stages fan out in parallel. For ordinary
START, read the preserved inventory once, restore both provider stages in
parallel, and finalize active storage after both API-confirmed receipts.
There is no discovery, eligibility, or authoritative-publication check for
ordinary addresses. Managed switch/routine ordering and checks remain unchanged.
Parallel does not mean atomically simultaneous across providers; an uncertain
or partial result retains the fenced reservation and preserved inventory.
A delayed Cloudflare synthetic stage confirms deSEC is not dependent on it in
either ordinary manual direction; storage ordering remains mandatory.

The remote integrated service harness uses fresh run/case-isolated shadow DO
objects and the real service/worker transaction. It first proves denial under
the conservative full initial probe budget, then a one-time private
fixture-known-zero-spend command initializes a known-zero synthetic ledger.
Only fresh service fixture cases support this; no production code, actual
external Globalping call, or provider grant is involved. Checkpoint/report/
outbox restart, all six switch scenarios, ordinary fan-outs and signed
loopback webhook admission are separately exercised. No production deployment
or comparison is authorized by these tests.

Remote setup requirement: install the locked dependencies into a disposable
virtual environment (or the prebuilt image's installed site-packages), and
launch the parent using that interpreter. Do not rely on a parent-only
PYTHONPATH: the probe supervisor intentionally strips it from its children.
The first remote run demonstrated this failure closed: both ordinary fan-out
scenarios passed, ordinary STOP/START and Cloudflare STOP were API-verified
against synthetic sinks, but managed START/routine/heartbeat held when the
child could not import dnspython. Do not relax the child environment allowlist.
The corrected setup verifies imports under env -i using the same interpreter
and hash-verified dependencies before opening the temporary test route.

Actual remote retry (existing Northflank Free pod, 0.1 vCPU / 256 MB;
exact draft fixture commit 56cce77bf1911127cb8dac1d849b994b81246f34):
all 5 integrated scenarios passed in 139.965 s. Six simulated operations
through the actual Runtime and remote Durable Object, with mock provider
sinks and mock discovery: ordinary STOP 2.255 s / START 2.129 s; CF STOP
1.588 s / START 4.457 s; Bunny STOP 1.555 s / START 4.737 s (16.721 s
combined). Signed **loopback** ordinary webhook STOP 2.045 s / START
3.133 s. Actual remote DO restart preserved checkpoint and outbox; 60.057 s
resident idle without duplicate writes; both ordinary fan-outs, reporting,
held uncertain delivery, standby denial, and budget admission passed.
714 authenticated transport calls across five distinct cases, max 299 in
one case, median range 53.37–70.30 ms and p95 102.07–148.43 ms. Sampled
total pod memory peak 203,780,096 bytes (79.6% of reported 256 MB), parent
RSS 75,988 KiB, CPU usage delta 5.290271 s, no OOM; CPU throttling
observed. This is a bounded diagnostic, not a sustained capacity proof.
No production provider APIs, actual Globalping measurements, live alerts,
or authoritative DNS publication tests were executed; real webhook delivery
and end-to-end live comparison are still gates.

The temporary files were removed (independent shell confirmed), original
receiver HTTP 204. Both trial runs restored worker version
976e82b1-0e50-44a9-9acc-45947b8bdf20 at 100%, workers.dev and previews
disabled, current secret list empty, no plan upgrade. Historical immutable
fixture versions and run-isolated synthetic DO records remain private; all
test credentials are removed from the active deployment and time-limited.
Production GitHub Actions remains sole writer; PR #45 remains draft.
A Linux procfs race in the test-only process-aliveness helper was corrected:
ESRCH (ProcessLookupError) during read means the child already exited,
equivalent to FileNotFoundError. Full rerun 682 apex Python, 21 DNSSEC
Python and 75 JS all passed. No production probe security filter changed.

### Prebuilt broker-only candidate (2026-12-13)

The image now includes the same BrokerReserved/Capture logic as the shadow
integration, not the old direct-writer entrypoint. The assembled runtime receives
only inventory readers, an authenticated broker RPC, controlled discovery,
and reporting interfaces; synthetic and future private broker transports
must independently authorize reserve/dispatch/complete. The old
`warm_entrypoint.py` stays in the repository for regression tests but is not
copied into this image. The image CLI deliberately exits 2 even if an old
enrollment flag is supplied. No production or Northflank enrollment, route,
credential, image publish, or writer ownership change is included here.

The local exact assembled runtime's five integration tests passed (40.244 s);
synthetic switch processing durations in STOP/START order: #32 1.824/1.607 s,
#4 1.504/1.819 s, #25 1.397/1.887 s. Signed loopback #32 2.364/3.803 s.
These are synthetic controller timings, not live GitHub-to-DNS timings.

The pull-request-only image job separately mounts only fixture files and a
bounded Unix socket to a synthetic SQLite transaction on the hosted runner;
the container has no external network, no provider keys and no Node/test
tools baked in. It tests packaged module provenance, all six commands,
parallel ordinary recovery boundaries, routine/outbox, signed webhook,
all-STOPPED resident health, and reconstruction against retained state.
Existing constrained 0.1 CPU/256 MB, read-only, nonroot and STOP-cancellation
checks remain. Hosted build and resource numbers must be verified before
claiming image qualification; Docker and Unix sockets are unavailable in
the local execution environment.

Hosted run 49126863801 built and verified the image (161,229,744 bytes).
Old fake-service constrained hot standby passed. Packaged broker transaction
tests 5/6 passed: #32 STOP/START 0.966/0.963 s, #4 0.881/7.296 s,
#25 0.854/7.453 s; actual resident 60 s and runtime reconstruction passed.
Managed routine/outbox and both delayed ordinary fan-out tests passed.
Initial signed-webhook test setup failed to observe its first synthetic
scheduled heartbeat within its 20 s deadline at 0.1 CPU, so that case and
subsequent STOP-cancellation check are not qualified on this run.
Total peak cgroup memory 127,418,368 bytes (~49.8% of 256 MB), RSS 75,280 KiB,
no OOM, CPU 8.570794 s and significant throttling (784 periods).
Adjust only the image harness initial heartbeat wait to 55 s (still within
a 60 s routine cadence) and report that elapsed time; do not relax the
controller, actual heartbeat policy, webhook/STOP deadlines, or validation.
Repeat hosted CI and assess the true startup cost; no production changes.
