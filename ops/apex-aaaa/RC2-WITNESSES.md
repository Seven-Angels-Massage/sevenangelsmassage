# SAM Apex Control Map v1.0 RC2

Simplified Review 01 · Approved design · 26 December 2026, Manila · Draft PR #45 · P6.1 NO-GO

## Current standard

GitHub Actions remains incumbent. Northflank is preferred subject to measured selection.
Each host needs a private release, native controls, credentials, scheduler and durable state.
The dashboard and direct controls address the selected host. The normal Apex Durable
Object serializes ownership, reservations and outcomes. PAUSED fences activity and
leaves records intact. Only a group STOP withdraws its owned records. One ACTIVE
host directly submits the paired requests after independent admission. No standby
polling of endpoints, implicit takeover, or automatic routing through the old broker.

The older broker, observer and Vault exercises below describe earlier qualification.
Keep their protections until equivalent controls are independently demonstrated.
An observer supplies evidence only. A normal outage alerts the operator. Only
Northflank may operate manually against deSEC with independently proven exclusion.

| Approved area | Isolated implementation | Still required before use |
| --- | --- | --- |
| Host independence | `rc2_storage.Local` validates signed host and revision specific intent, saves recovery and journals uncertainty. `rc2_direct.Normal` handles local commands and minute polls. | Independent installation and authenticated dashboard delivery, durable backup and restore, real restart without the peer |
| Normal ownership | Existing JS transitions and guarded direct provider adapters. Only admitted intents may reach the two API clients. Local and shared receipts are checked. | Trusted MTS transport, independent plan and publication verifiers, enforceable exclusion of every stale credential and in-flight request |
| Emergency | `rc2_emergency.dispatch` checks both normal revocations, the pinned recovery snapshot, dual authorization, independent controls, incident journal and durable ledger. Handback leaves the host fenced. | Independent credentials and managed sources, outage exercise with stale work, reconciliation and separately reviewed return |
| Evidence and WWW priority | `rc2_vm_slot.Slot` wraps one paired batch with a nonblocking process lock, headroom and shared quota. Signed publication is cached and checked against current IDs. Automatic addition and withdrawal use separate five-minute windows. | Real shared capacity, preemption and cost evidence, private signed routes including emergency, production PH and publication evidence |
| Release | `rc2_storage.release_check` compares six reviewed source references, the TTL floor and byte-identical canonical recovery. No normalization of protected bytes. | Authenticate source and artifact digests, reconcile actual references and resolve locked recovery through a separately approved transition |

Use `python -m unittest test_rc2_direct test_rc2_vm_slot` on Linux with Node.
The existing isolated PostgreSQL job exercises independent connections and competing
control requests. Provisioning and enrollment are outside these modules. No adapter
is trusted by default. A caller must independently verify the release before seeding
a baseline. A simulated authority or clock can only qualify the contract. The image
entrypoint stays disabled for real operation. No new trigger, credentials or DNS access.

## Witness assignments · 23 December 2026

This revision replaces RC1 witness placement and the earlier RC2 wording that deferred Cloud Run until a failure. It does not transfer authority, release the recovery lock, enable a writer or qualify a deployment.

| Managed endpoint check | Northflank ACTIVE | GitHub Actions ACTIVE |
| --- | --- | --- |
| Primary native IPv4 | Northflank | GitHub runner |
| Parallel hot-standby IPv4 | Google Cloud VM | Google Cloud VM |
| Primary native IPv6 | Google Cloud VM | Google Cloud VM |
| Parallel hot-standby IPv6 | Private Cloud Run | Private Cloud Run |

## Control and evidence

One controller owns checks and writes. Both can be started. STANDBY issues no checks or writes. PAUSED suspends both and retains the DNS inventory. The active controller honors each group's START/STOP. Its own state, local controls and recovery must remain usable without the other controller. The normal ownership switch is in the Cloudflare Durable Object. A monitor can alert on failure. It cannot transfer authority.

For #4 and #25, dispatch all four routes together on the same candidate sets. Compare both outcomes per IP. Never wait for a primary failure to launch a backup. Reject a mismatched owner, grant, epoch, group, revision, request, route, family or IP. Recheck control and freshness before reservation. A STOP, PAUSE or transfer invalidates earlier work.

Nathan approved the same rule for IPv4 and IPv6 on 23 December 2026. Two passes qualify. A single fresh pass requires positive evidence of no local route on the other path. Hold on missing receipts, timeout, conflict, failed endpoint validation or stale evidence. A VM outage can affect both families. Service silence proves nothing about routing.

## Manual switch contract and permutations

The same rule applies on either host. Capture one control revision and one independently checked target per provider. On manual START submit the equivalent of both dashboard Save actions in parallel. On manual STOP submit both Delete actions in parallel. No waiting for the other provider's write or readback. The managed discovery source determines eligibility only. Neither DNS API supplies the other provider's manual write.

| Group | START | STOP | While running |
| --- | --- | --- | --- |
| #4 Cloudflare | Qualify the managed set, then publish both | Withdraw its owned rows from both | Retain automatic managed policy |
| #25 Bunny | Qualify the ECS set, then publish both | Withdraw its owned rows from both | Retain automatic managed policy |
| #32 Ordinary | Restore verified storage to both, then mark active | Persist and verify the latest active snapshot before withdrawing from both | Cloudflare dashboard additions and deductions feed durable storage and deSEC independently in parallel |

Apply one Cloudflare batch and one deSEC apex bulk PATCH covering changed A and AAAA values per attempt. Skip unchanged operations. Preserve metadata, foreign records, managed ownership and both protected Netlify addresses. A provider-local transaction cannot guarantee simultaneous cross-provider commit or DNS visibility. Require both readbacks. Retain an unresolved reservation on an uncertain outcome. Never replay a completed leg blindly.

Positions may arrive in any order. Three single, six ordered pairs and six ordered triples give 15 orders. Across eight initial states and both modes at each position this yields 48 + 192 + 384 = 624 dispatcher cases per owner. A repeated command is legal. Honor the current revision, defer a START behind a pending STOP, then reconcile. Only one shared apex mutation plan can own the set at a time. Within each switch its two provider legs run together. Inventory order must never determine ownership. Match canonical addresses to verified record IDs. Test shuffled mixed-family records separately from command order.

The direct deSEC emergency exception is manual and Northflank-only. It requires verified independent exclusion, local recovery, an incident-specific one-use decision and fresh RC2 evidence on managed START. Handback requires reconciliation and revocation. The rehearsal has no live transport.

## Decisions preserved

* #4 uses the verified proxied cloudflare.sevenangelsmassage.com source at Hazel and Nick for A and AAAA. Keep authoritative agreement and all 13 checks, including direct reachability, apex Host and SNI, both exact 301 redirects, valid trusted TLS 1.2+ and the full HSTS policy.
* #25 uses sam-apex-redirect.b-cdn.net through Kiki and Coco with nine Philippine ECS hints. Use ns1.bunnydns.com only for one missing or unusable primary, never to override a negative answer. Deduplicate and apply the same checks plus official edge membership and independent Philippine eligibility. ECS hints alone cannot prove location.
* Managed manual START qualifies immediately without a stability timer. STOP cancels prior results, skips probes and withdraws only owned rows. Automatic managed changes need six consistent observations over at least 300 seconds and fresh qualification before promotion. Preserve overlap, quarantine, protected rows, both API readbacks and signed publication proof at Hazel and Nick.
* #32 uses ordinary apex dashboard inventory and verified recovery. Save before withdrawal. No managed probes. Preserve the consolidated family sets and other groups.
* deSEC NS1/NS2, recursive visibility, convergence, alerts and Globalping stay in the background. A Globalping outage or exhausted allowance cannot delay ECS. Only fresh unique additions can enter a separate #25 foreground pass with all 15 checks, stability and current authority. No direct write or pruning from background evidence.
* During a Cloudflare outage only independently authorized Northflank can use the manual direct-to-deSEC route for #4, #25 and #32. This requires independent exclusion of all normal writers, local control and recovery, and direct access to both Google witnesses without Cloudflare or GitHub. Hold unavailable sources. Reconcile and relinquish before restoring normal ownership. Earlier GitHub bypass exercises are historical.

## Earlier broker implementation and evidence

The shared warm runtime accepts a paired RC2 planner and witness capability. parallel_witness.py implements dispatch, local route and endpoint checks, evidence comparison and a host stability guard. Existing broker reservation and checkpoint checks stay in place. A single nonblocking Apex slot and a trusted headroom check protect WWW. Limit VM work to one IP at a time per family with both families running concurrently. Reserve shared free capacity for the whole batch before endpoint work. Unknown capacity, a busy VM or a denied reservation holds the change. Do not retry on a paid tier.

Only authenticated adapters can supply verified receipts. The local slot cannot enforce cross-host exclusion. The issuing authority must enforce exclusive ownership and the VM must enforce a shared limit with WWW. Run the VM checker isolated and unprivileged with no DNS write rights. Apply a bounded deadline to each transport and verify signed evidence before constructing a receipt. No bearer secrets, listener or default grant are included.

The existing legacy assembly remains isolated for earlier qualifications. It does not satisfy RC2. rc2_planner.py proposes additions from direct sources against the durable checkpoint and retains overlap. rc2_readers.py verifies role-pinned signed challenges for VM, Cloud Run and regional evidence. The offline tests use disposable identities. Before release, integrate and verify independent broker plan reconstruction, proof-backed retirement, separate Globalping additions, real PH measurements, service authentication, cross-host capacity admission, independent emergency exclusion and end-to-end readback. The prior Cloud Run contract alone cannot attest every new batch. Keep P6.1 on hold. Retain unknown key history and the prod-04 hold.

Run the isolated regression with `python -m unittest test_parallel_witness` from this directory. It uses simulated endpoints and authority changes. Existing hosted checks do not demonstrate native routing, shared capacity or live takeover.

## Independent broker rehearsal, 23 December 2026

The RC2 shadow profile checks a managed START twice against the same observations. The active controller starts all four native checks together. The isolated broker reconstructs the targets from its own inputs and verifies the VM, Private Cloud Run and applicable Philippine signatures against the expected grant, challenge, addresses and pinned deployments. Local IPv4 requires the authenticated active host. Each family needs a pass per address on both routes, with only the confirmed route-absence exception. A missing receipt, stale grant, mismatched inventory or changed target holds the operation. No second set of endpoint probes is required.

The earlier shadow coordinator required a Globalping reservation for Bunny START. The dedicated RC2 rehearsal requires the private broker's approval for the exact signed command and an existing checkpoint. It leaves the Globalping ledger untouched. The legacy path still requires its own authorization. The automatic additions test exercises six observations over 300 simulated seconds, independent re-planning and overlap. It does not prove live publication, automatic retirement or a production stability history.

Run `python -m unittest test_rc2_broker test_rc2_switch_pairs` from this directory for the new isolated tests. They cover both hosts, all six commands, a fully consumed synthetic Globalping allowance, and the 65 ordered subsets of two Ordinary A and two Ordinary AAAA rows on each host. The empty subset must stay empty on restoration. Check record IDs and metadata, preserve unrelated rows and issue no mutation on an unchanged tick.

The fixture supplies private source evidence, authenticated local results, a clock and one-use tickets. Actual service authentication, independent PH evidence, durable cross-process admission, the native broker and real provider settlement remain release gates. These fixtures grant no authority. Keep P6.1 on hold.

## DNS TTL

Effective 24 December 2026 for sevenangelsmassage.com. The incumbent change in #47 also applies to the GitHub and Northflank RC2 paths. All Cloudflare DNS-only apex A and AAAA and nonempty deSEC apex A and AAAA sets use **60 seconds**, including #4, #25, #32 and the protected Netlify pair. Proxied sources stay Auto. Leave apex NS, DNSSEC and WWW controls alone.

* START and STOP dispatch both provider operations in parallel. A withdrawal deletes selected rows, retains other groups at 60 and omits the TTL for an empty deSEC deletion. Verify both outcomes independently. A partial or uncertain result needs reconciliation.
* During normal #32 operation Cloudflare supplies both storage and deSEC. The incumbent migration handles only the exact approved pre-migration snapshot. The protected repository is separate. Hold enrollment until both raw inventories agree at 60 under the separately authorized recovery transition. Keep the original parent identity and all existing protections. Never relax admission or rewrite history to fix a mismatch.
* Check observed values honestly. Hold drift in broker inputs and reject direct authoritative apex address answers with an incorrect TTL or original signature TTL. Recursive cache lifetimes and proxied discovery answers do not set the publication TTL. Northflank emergency exercises enforce the same 60 seconds on deSEC.
* The five-minute managed stability rule, switch timing targets, grant expiry, independent witness and release gates remain separate. Historical 900-second observations document earlier runs only. No deployment or production authority follows from the TTL change.

## 25 December 2026 · isolated lifecycle qualification

Run `python -m unittest test_rc2_lifecycle test_apex_publication` from this directory. These checks use local providers and temporary identities. There is no new listener, runtime credential, scheduler or deployment.

* DirectPlanner defaults to retaining overlap. A trusted overlap reader can authorize a later retirement by exact record ID, current grant, full published pair, 60-second TTL, desired sources and a short local deadline. The reader must verify signed publication independently and bind IDs to direct origin history. Retain supplements and rows of unknown origin. An addition and a retirement use separate stability windows. The broker reconstructs the proposal from its own evidence.
* FollowupPlanner is a separate opt-in Bunny pass. Run it only after normal ECS publication. Its private reader must verify the published ECS pair, fresh supplementary observations and the shared free reservation. It never schedules a measurement. Only new addresses enter the additional pass. Require stable intent, a fresh ECS match, official membership, both parallel routes per family and independent Philippine evidence. A failed supplementary pass cannot prune addresses or cancel normal ECS work.
* The emergency test uses in-memory deSEC and signed remote responses for the six Northflank commands. It verifies exclusion during probes, restoration and revocation before reviewed handback. Handback grants no authority.
* Before production, bind both private readers and durable provenance to real evidence, enforce shared admission and WWW priority across processes, verify live transport, and test independent Northflank recovery and exclusion under supervision. The Python TTL test covers signed A and AAAA answers. The separate packaged witness and its checksum remain unchanged.

## VM witness qualification · 25 December 2026

The optional VM-side candidate in `vm_batch.py` prepares one TLS trust context without idle traffic. An isolated non-root process accepts one pair of authenticated VM challenges and then retires. The pair shares one local deadline, one shared reservation and one address in flight per family. Both families run concurrently. Each address gets fresh pinned HTTP and HTTPS requests. The checker returns two RC2 signatures together or raises a hold. Route absence still requires positive kernel evidence. A timeout cannot authorize a single-witness pass.

Before real use, the host must supply a private transport, a role-specific signer, trusted local authorization of the exact addresses, and atomic cross-process claims against the existing shared budget. The local WWW readiness signal must fail closed on stale or missing telemetry, busy failover or insufficient resources. Check it during outstanding reads. No new WWW polling, DNS permissions, public listener, production binding or automatic retry is included. The VM module stays outside the controller image.

Run `python -m unittest test_vm_batch test_parallel_witness test_rc2_readers` from this directory. These tests use local fixtures and disposable keys. Keep the live gate open until the actual outbound paths are covered at zero incremental cost and one bounded pair has signed evidence alongside healthy WWW timing, heartbeat and watchdog observations before, during and after the batch. Prior WWW qualifications stand.

## Authenticated paired exchange · 25 December 2026

The existing e2-micro passed one bounded four-address Cloudflare diagnostic. Nathan permits up to US$1 per month in total for now, with a later review toward zero. This supersedes the zero-incremental-cost condition above for this work. Continue to require explicit shared capacity, current billing evidence and WWW priority. A single sample does not establish a sustainable frequency.

Create a new `rc2_exchange.PairedVM` per challenge. Its two reader calls rendezvous and make one authenticated exchange. Verify both results before releasing either. On the host, `accept_vm` checks the pinned caller against independently constructed batches and delegates to the single-use prepared checker. Both legs must use the same active grant, request and deployment. Supply a durable shared reservation and local WWW readiness signal. The isolated process lock cannot enforce cross-host admission.

The opt-in private IPv6 adapter uses `private_run` and `run_wire`. The IAM token audience stays at the service URL. The HTTP client pins a separate test tag, rejects redirects and accepts no legacy fallback. The Node adapter in `cloud-run-witness/rc2.cjs` accepts a signed challenge only with independent authorization of the precise addresses and a durable claim. Recheck authorization after probing. Verify signatures using preconfigured distinct role pins. Keep private keys on their respective hosts. No listener, deployed tag, IAM grant, controller credential or production enrollment is installed by these modules.

Run `python -m unittest test_rc2_exchange test_vm_batch test_rc2_readers test_rc2_broker` with Node available. The controller and broker verify the same signed responses. Disposable test identities, an IAM health response and legacy GET diagnostics cannot authorize a DNS operation. Preserve the hold on prod-04, key history, the emergency path and the protected recovery transition.

## Controller integration and replacement replay checks • 25 December 2026

The opt-in warm_broker_entrypoint.assemble_rc2 path constructs rc2_host.Host for the authenticated Actions or Northflank actor. Keep current ownership, revocation, capacity, private VM transport, regional reader, signing keys, pinned Cloud Run client and broker submission in the trusted assembly. A resident allocates a new paired VM exchange each round. Local IPv4 runs on the calling host. Only verified receipts reach the submission callback, which must authenticate the actor and independently verify and consume the reserved ticket within the deadline. Never reuse a ticket across rounds. The disabled default entrypoint remains unchanged.

The diagnostic token helper accepts the existing restricted GitHub diagnostic workflow or the Northflank shadow profile for a separate private test service. It refuses the main workflow and original service audience. It grants no new privileges. Do not use diagnostic identities or ephemeral public keys for production admission.

The private service can inject cloud-run-witness/replay.cjs as the RC2 consume callback. Provision one dedicated private bucket and one stable namespace across instances and revisions. Bind only create permission to the runtime and require a trusted token provider. Before probes the adapter conditionally creates two markers for the unique reservation ID and request nonce. Either collision, timeout or uncertain result holds the round. Never retry or refund partial claims. Retain markers beyond the entire challenge lifetime, clock uncertainty and the reservation validity period. A missing bucket or unavailable storage must stop execution. Never replace a bucket while old challenges can be accepted. Use a distinct one-use reservation ID for each check and have the independent authority validate it against the exact job. A process-local file cannot fulfill this contract. No bucket creation, listener, automatic cleanup, deployment or DNS writer is enabled by this draft.

Run python -m unittest test_rc2_exchange test_northflank_witness and node --test cloud-run-witness/probe.test.cjs. A simulated shared store proves the request contract only. Separate live checks must establish controller identity, real VM transport, distinct Cloud Run instances, grant loss, WWW priority and independent broker verification.

## 26 December 2026 • Isolated qualification only

For #4, supply PreparedVM with cloudflare_endpoints bound to a fresh, locally
trusted Hazel/Nick discovery snapshot. Never accept an endpoint from a caller.
The optional vm_discovery reader compares both families and zone SOA in each
of four rounds before allowing the paired checks. Signature metadata alone
does not validate a DNSSEC chain. Keep the existing discovery and control checks.
Poll Headroom(priority_clear, local_pressure) before accepting a reservation,
then pass that same instance as www_ready. Bind priority_clear to fresh,
local, independently verified WWW health and ownership. A quiet interval does
not guarantee continued availability. Do not schedule on the shared VM yet.

BrokerTickets is a single-host SQLite adapter for PrivateRound.consume.
Provision the schema once in a protected, persistent database. Issue the nonce
only under the independently authenticated grant before dispatch. Revoke
pending tickets on cancellation and recheck live authority through settlement.
Never use independent databases across broker replicas. Require an atomic
shared authority before production. No database, grants or signing keys are
provisioned by this draft.

Run WithdrawalPlanner only on a separate background pass. Both planners need
independently authenticated evidence tying IDs to supplemental history, fresh
failed health checks, a complete signed overlap and a valid reservation.
Missing observations never delete records. Never schedule this instead of
the ECS path. Each automatic change still needs six matching observations
across at least 300 seconds and a fresh final witness check. No live provider
integration, activation, production enrollment or recovery transition here.

BrokerTickets requires both a globally unique reservation (grant_id) and a
unique request nonce. Reusing either must fail, including after revocation.
Supplemental withdrawal requires two consecutive failures by record ID,
a fresh complete survey of all surviving same-family peers, and the
independently verified overlap. The two survey observations must be distinct.

qualify_ph_networks.py runs independently of the composite comparison.
It checks the current feed-backed ECS pool in the Philippines and targets a
representative of each family across available Philippine networks. Never
merge different time windows or treat diagnostic coverage as permission.
The one-off test is capped at 88 attempts after 130 reserved in run 252,
leaving the 32-measurement reserve under the 250 ceiling.

The existing maintenance_review standalone package pin covers the historical
probe launcher only. The separate RC2 application and conditional replay
modules require their own integrity review. Their hashes alone do not prove
that an installed service uses those modules or has the correct role bindings.

### December 26 • Isolated release checks

Both controller and broker can independently verify signed publisher snapshots with
`rc2_history.Published`. Inject a trusted latest-only reader and pinned verification
key. Check both provider sets, TTL 60, exact record IDs, grant, origin and validity.
Use the normal planner for direct overlap and a separate routine-only pass for
supplemental removal. The latter requires two consecutive complete, separately
budgeted surveys and the existing five-minute stability and witness checks.
No idle provider or Globalping requests are made by the reader. Missing history
cannot remove records. A test signature never supplies production authority.

The Northflank emergency ledger adapter uses a separately supplied private
PostgreSQL connection. The rehearsal uses a disposable runner-local Unix socket,
mock DNS and temporary signatures. Never initialize a missing live database or
retry an unresolved claim. A remote persistence, writer exclusion and restore
test is still required before enrollment. The ledger stores decision metadata
only. Independent recovery inventories and controls must also survive restarts.

A delayed VM worker abandons an admitted observation after a sampling gap over
2.5 seconds. Keep the existing pressure limits, four-second quiet interval and
separate WWW priority signal. Probe coverage preflight is comparison-only.
Its reservations count against the same 250 ceiling and 32 protected probes.

### Hot standby and maintenance evidence

Both controllers must already be running with their own current controls and
recovery. Only the selected owner performs managed discovery and normal writes.
A scheduled job, an image tag, an idle platform or a prior start test alone
cannot demonstrate immediate takeover.

The isolated review in rc2_storage.review_standby takes two signed observation
sets around an operator request. Require six distinct pinned observers, the
same process and ready-since time across the request, matching release and
epoch, sufficient capacity, no pending work, WWW clearance on the VM and
matching controls and TTL 60 inventory on both hosts. This draft uses a
15-second evidence window on each side of the request. A missing observer or
failed verification must hold. This read-only check does not grant authority.
Trusted deployed collectors and real provider-side fencing remain necessary.

Use Headroom.standby only with passive local pressure and WWW signals. Supply
a single sampler per gate. Parked readiness spends no probe or reservation.
Dispatch rechecks four quiet seconds before admission. Abandon a cancelled
gate and never retry its operation. Emergency dispatch rechecks exclusion
after witness callbacks and accounts for time spent collecting audit evidence.
Handback stays fenced until a separate approved transfer.
