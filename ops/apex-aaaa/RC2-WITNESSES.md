# SAM Apex Control Map v1.0 RC2

23 December 2026, Manila · Part 11 · Draft PR #45 · Design baseline only

This revision replaces RC1 witness placement and the earlier RC2 wording that deferred Cloud Run until a failure. It does not transfer authority, release the recovery lock, enable a writer or qualify a deployment.

| Managed endpoint check | Northflank ACTIVE | GitHub Actions ACTIVE |
| --- | --- | --- |
| Primary native IPv4 | Northflank | GitHub runner |
| Parallel hot-standby IPv4 | Google Cloud VM | Google Cloud VM |
| Primary native IPv6 | Google Cloud VM | Google Cloud VM |
| Parallel hot-standby IPv6 | Private Cloud Run | Private Cloud Run |

## Control and evidence

One controller owns checks and writes. Both can be started. STANDBY issues no checks or writes. PAUSED stops both. The active controller honors each group's START/STOP. Its own state, local controls and recovery must remain usable without the other controller. The normal ownership switch is in the Cloudflare Durable Object. A monitor can alert on failure. It cannot transfer authority.

For #4 and #25, dispatch all four routes together on the same candidate sets. Compare both outcomes per IP. Never wait for a primary failure to launch a backup. Reject a mismatched owner, grant, epoch, group, revision, request, route, family or IP. Recheck control and freshness before reservation. A STOP, PAUSE or transfer invalidates earlier work.

The draft extends RC2's IPv4 rule to IPv6. Two passes qualify. A single fresh pass requires positive evidence of no local route on the other path. Hold on missing receipts, timeout, conflict, failed endpoint validation or stale evidence. A VM outage can affect both families. Service silence proves nothing about routing. Confirm this degraded-mode rule before release.

## Decisions preserved

* #4 uses the verified proxied cloudflare.sevenangelsmassage.com source at Hazel and Nick for A and AAAA. Keep authoritative agreement and all 13 checks, including direct reachability, apex Host and SNI, both exact 301 redirects, valid trusted TLS 1.2+ and the full HSTS policy.
* #25 uses sam-apex-redirect.b-cdn.net through Kiki and Coco with nine Philippine ECS hints. Use ns1.bunnydns.com only for one missing or unusable primary, never to override a negative answer. Deduplicate and apply the same checks plus official edge membership and independent Philippine eligibility. ECS hints alone cannot prove location.
* Managed manual START qualifies immediately without a stability timer. STOP cancels prior results, skips probes and withdraws only owned rows. Automatic managed changes need six consistent observations over at least 300 seconds and fresh qualification before promotion. Preserve overlap, quarantine, protected rows, both API readbacks and signed publication proof at Hazel and Nick.
* #32 uses ordinary apex dashboard inventory and verified recovery. Save before withdrawal. No managed probes. Preserve the consolidated family sets and other groups.
* deSEC NS1/NS2, recursive visibility, convergence, alerts and Globalping stay in the background. A Globalping outage or exhausted allowance cannot delay ECS. Only fresh unique additions can enter a separate #25 foreground pass with all 15 checks, stability and current authority. No direct write or pruning from background evidence.
* During a Cloudflare outage only independently authorized Northflank can use the manual direct-to-deSEC route for #4, #25 and #32. This requires independent exclusion of all normal writers, local control and recovery, and direct access to both Google witnesses without Cloudflare or GitHub. Hold unavailable sources. Reconcile and relinquish before restoring normal ownership. Earlier GitHub bypass exercises are historical.

## What is implemented in this draft

The shared warm runtime accepts a paired RC2 planner and witness capability. parallel_witness.py implements dispatch, local route and endpoint checks, evidence comparison and a host stability guard. Existing broker reservation and checkpoint checks stay in place. A single nonblocking Apex slot and a trusted headroom check protect WWW. Limit VM work to one IP at a time per family with both families running concurrently. Reserve shared free capacity for the whole batch before endpoint work. Unknown capacity, a busy VM or a denied reservation holds the change. Do not retry on a paid tier.

Only authenticated adapters can supply verified receipts. The local slot cannot enforce cross-host exclusion. The issuing authority must enforce exclusive ownership and the VM must enforce a shared limit with WWW. Run the VM checker isolated and unprivileged with no DNS write rights. Apply a bounded deadline to each transport and verify signed evidence before constructing a receipt. No bearer secrets, listener or default grant are included.

The existing legacy assembly remains isolated for earlier qualifications. It does not satisfy RC2. Before release, bind and test a direct-source durable planner, separate Globalping additions, independent PH proof, authenticated VM and private Cloud Run readers for both managed groups, shared Free Tier limits, independent emergency fencing and end-to-end readback. The prior Cloud Run contract alone cannot attest every new batch. Keep P6.1 on hold. Retain unknown key history and the prod-04 hold.

Run the isolated regression with `python -m unittest test_parallel_witness` from this directory. It uses simulated endpoints and authority changes. Existing hosted checks do not demonstrate native routing, shared capacity or live takeover.
