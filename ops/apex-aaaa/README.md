# Apex DNS controller operations

> [SAM Apex Control Map v1.0 RC2](RC2-WITNESSES.md) governs new development. Only the active controller starts checks. The VM backs up native IPv4 and supplies primary IPv6. Private Cloud Run checks IPv6 in parallel. All six manual switches send one Cloudflare batch and one deSEC bulk change concurrently. During ordinary normal sync, Cloudflare feeds storage and deSEC in parallel. Earlier ordering, witness and bypass descriptions below are historical. Release remains on hold.

> As of 24 December 2026 the target for #4, #25 and #32 is 60 seconds on both providers, including retained DNS-only apex rows. Proxied records stay on Auto. See [RC2 DNS TTL](RC2-WITNESSES.md#dns-ttl).

## Cloudflare discovery in draft PR #45

Both managed families query `cloudflare.sevenangelsmassage.com` at Hazel and Nick.
The Cloudflare configuration check requires a proxied CNAME to `public.r2.dev`.
Never use the target’s DNS answers or fall back to `www` during Netlify failover.
Keep the apex HTTP and HTTPS probes, TLS, HSTS and final redirect to
`https://www.sevenangelsmassage.com/`. The WWW controller remains independent.

At release, stage the provider readers, observer and Cloud Run witness from the same
revision before allowing writes. Check the signed source and START results for
the exact discovery hostname. Older unlabelled authoritative results must hold.
Reconfirm saved `www` sources in both families while preserving destination history.

## Current production setup

Python reconciles the complete deSEC apex A and AAAA sets from Cloudflare ordinary records and both managed groups. The `cf-to-desec-sync` Worker checks ordinary apex changes against deSEC and reports them through Telegram. Managed changes go to Google Chat.

| Record group | Cloudflare apex record comments | Control |
| --- | --- | --- |
| Ordinary A and AAAA | Blank or custom, outside the reserved comments below | Edit the Cloudflare apex rows directly. Use DNS-only and TTL 60. |
| Cloudflare-managed A and AAAA | `SAM managed apex IPv4 backup` and `SAM managed apex IPv6 backup` | [Issue #4](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/4) |
| Bunny-managed A and AAAA | `IPv4 apex redirect via Bunny` and `IPv6 apex redirect via Bunny` | [Issue #25](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/25) |

See [IPv4 reconciliation](IPV4-BACKUP.md) and the [dual-provider IPv6 runbook](DUAL-CUTOVER.md) for the Cloudflare-managed policy and Netlify maintenance.

## Bunny managed apex A and AAAA

1. Open or reopen [Issue #25](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/25) to request START. Python queries Bunny's authorities for `sam-apex-redirect.b-cdn.net` from Manila in parallel. START requires at least two usable authoritative replies per family. If the answers do not share an exact address, START selects one address only after endpoints from two distinct authorities pass fresh pinned HTTPS checks. A missing family or a contradictory empty authoritative reply holds the request. Before publication, candidates must pass TLS and the apex HTTPS 301 redirect to `www.sevenangelsmassage.com` with HSTS. The periodic watcher still requires four matching observations five seconds apart for source changes.
2. Python publishes new Bunny addresses in Cloudflare with the reserved comments, DNS-only and TTL 60. The apex controllers reconcile the full record sets to deSEC. For a replacement, old addresses stay published until both Cloudflare and both deSEC authoritative nameservers serve the full set with both old and new addresses.
3. Close Issue #25 to request STOP. The Bunny job removes only rows bearing the Bunny comments and pauses Bunny source discovery. The same issue-triggered run carries the change to deSEC through the existing apex controllers, then verifies signed publication. If maintenance also requires withdrawing the Cloudflare backups, use Issue #4 separately.
4. In [GitHub Actions](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/workflows/apex-aaaa.yml), check **Apply apex switch and verify both APIs** for an issue event or **Reconcile Bunny on the external scheduler tick** for a scheduled run. The scheduled step can report a failure while the overall workflow still succeeds. Query A and AAAA on Hazel, Nick, `ns1.desec.io`, and `ns2.desec.org` to verify publication. Allow the prior cache lifetime for cached answers where applicable.
5. Python stores the confirmed source, published inventory, last reported publication and pending alerts in `bunny-apex-watch-state-v1`. Verified additions and removals are sent to Google Chat after authoritative publication checks. The Worker's ordinary A and AAAA notification checkpoints use version 2 and exclude both managed groups.


### Bunny Google Chat alerts

Bunny uses the Cloudflare-managed alert format with Manila time, the Bunny source, the apex record type, verification evidence, and a workflow link. Verified publication changes also list addresses added and removed. Each message covers one address family.

| Alert | When it is sent |
| --- | --- |
| ✅ DNS sync completed. | Cloudflare and deSEC serve a changed Bunny A or AAAA set. |
| ✅ DNS sync recovered. | An empty Bunny A or AAAA set is published again, including after START. |
| ⏹️ DNS sync STOP confirmed. | Cloudflare and deSEC both confirm removal of the Bunny address family after STOP. |
| ⚠️ DNS sync automatic withdrawal. | The final Bunny record in a family is withdrawn while Issue #25 is open, and both providers confirm the withdrawal. |
| ⚠️ DNS sync on hold. | A published Bunny endpoint fails two consecutive scheduled HTTPS redirect surveys. |
| ✅ DNS sync recovered. | An affected Bunny endpoint passes its pinned HTTPS redirect checks again. |

A DNS publication alert waits for authoritative confirmation on both providers. HTTPS alerts describe endpoint health. Repeated observations of the same state do not send another alert. The workflow summary records source confirmation holds and API failures.

<details>
<summary>Legacy deSEC-only AAAA controller reference</summary>

The historical instructions below describe the deSEC-only `controller.py` mode. Use the current production runbooks above for live operations.

This controller manages exactly one DNS resource record set:

```text
Provider: deSEC
Domain:   sevenangelsmassage.com
Subname:  empty string (the zone apex)
Type:     AAAA
```

Cloudflare, `www`, IPv4 A records, HTTPS records, DNSKEYs, DS records, and the
existing Google Cloud VM are outside its write scope. It does not call the
Cloudflare API and needs no Cloudflare token. It runs on GitHub's standard
`ubuntu-24.04` hosted runner in this public repository.

## Where this runs

The DNS controller runs only in GitHub Actions. Scheduled checks and the issue
control do not push Git commits, deploy to Netlify, or request the Netlify website.
Netlify publishes `public/` and packages its existing `netlify/functions/`;
the controller directory and its GitHub workflows are outside both locations.

Netlify's `build.ignore` command skips Git-triggered builds when the complete
change since its cached build is confined to `ops/apex-aaaa/` and the two
`apex-aaaa.yml` / `apex-aaaa-checks.yml` workflows. Website, function, and Netlify
configuration changes still build normally, including changes combined with
controller edits. Missing comparison history and explicit cache-cleared rebuilds
also continue normally.

A skipped event may still appear in Netlify's deploy list after initial Git
processing. This is not a controller execution or a new website deployment.
Netlify build hooks bypass its ignore command.

## Legacy deSEC-only decision policy

This implements Nathan's DNS-based policy. Cloudflare Pages is deliberately not
a condition for the apex AAAA: the apex currently uses a proxied Netlify origin,
and `www` delivery is managed separately.

The [manual control issue](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/4)
overrides automatic DNS health decisions. A closed issue requests certificate
maintenance and prevents automatic restoration; an open issue permits automatic
control. If the controller cannot verify the issue's current state, it holds the
record instead of guessing.

| Observations | Action |
| --- | --- |
| Manual control issue is closed | Withdraw deSEC apex AAAA and keep it absent, even while Cloudflare DNS is healthy. |
| Both assigned Cloudflare nameservers consistently return the same valid public AAAA set | Synchronize that complete set to deSEC. |
| Both Cloudflare nameservers consistently return authoritative NOERROR/NODATA for apex AAAA with the zone SOA in all four rounds, while independent deSEC SOA controls work | Withdraw deSEC's entire apex AAAA RRset and report automatic withdrawal to Google Chat after API verification. |
| All tested Cloudflare authoritative endpoints are consistently unreachable, while independent deSEC DNS controls work | Withdraw deSEC's apex AAAA. |
| Partial outage, inconsistent answers, an unavailable probe network, or other ambiguous evidence | Hold the existing record and report the uncertainty. |
| Recovery consistently confirmed | Restore freshly retrieved addresses. |

An empty or malformed answer without an authoritative zone SOA is not sufficient\nto delete anything. Mixed NODATA, valid AAAA, timeout, and unexpected responses\nremain an inconclusive hold. A confirmed NODATA withdrawal differs from an\nauthoritative DNS outage; the existing notifier reports verified automatic\nwithdrawal only after the deSEC API confirms the absent RRset. Identical\nsubsequent checks do not send duplicate Google Chat messages.\n\nOne invocation takes an initial observation and three retries, with five-second
pauses between observations. Four matching observations are required for a
change. Network timeouts add to the fifteen seconds spent waiting. These checks
come from one GitHub runner, not four independent geographic locations.

The workflow requests a run at minutes 2, 7, 12, ... 57 of each hour. GitHub's
native minimum is five minutes, and scheduled jobs may start late or be dropped.
This is best-effort automation, not a one-minute monitoring service or a
guaranteed five-minute recovery system.

## Netlify certificate maintenance

Each issue is an independent request. Close it for STOP and reopen it for START.

| Control | STOP withdraws | START publishes |
| --- | --- | --- |
| [#4 Cloudflare-managed](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/4) | Only Cloudflare-managed apex A and AAAA | Freshly confirmed Cloudflare source addresses |
| [#25 Bunny-managed](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/25) | Only Bunny-managed apex A and AAAA | Freshly confirmed Bunny source addresses |
| [#32 Ordinary](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/32) | Only ordinary, DNS-only apex A and AAAA except the protected Netlify pair `75.2.60.5` and `99.83.231.61` | The ordinary records saved by STOP, including their TTLs, comments and tags |

Both Netlify addresses must remain present during START and STOP. They are excluded from ordinary state and recovery. If either is missing, hold the switch and investigate before retrying.

An issue change starts an event-driven write job. The periodic controllers share the write queue. Automatic ticks keep at most one pending run. The controller defers the ordinary publication audit and the scheduled Bunny survey if an explicit switch is pending or incomplete when either would start. After validating both families, the job sends one Cloudflare batch and then sends the two scoped deSEC RRset requests in parallel. Managed START still requires validated source addresses for both families. The run summary records time to runner configuration, controller setup, switch apply, and total time to the API outcome. The separate authoritative check records the observed addresses and verification result for each nameserver endpoint, and when the check completed.

If the switch reports an incomplete API result, inspect the per-provider status in that run. Scheduled apex writes pause while the latest request for any switch is incomplete. An operator can rerun the failed job after resolving a transient error. If the workflow code has changed, submit a new switch request to run the new revision. Verification of an earlier, ambiguous API response uses readback and sends no automatic duplicate write.

The isolated atomic-write candidate is configured by `DESEC_APEX_ATOMIC_ENABLED` and `DESEC_APEX_BULK_TOKEN`. It requires a dedicated credential authorized for only the apex A and AAAA RRsets. With atomic mode enabled, the switch rechecks the issue, Cloudflare target and deSEC revisions before one bulk PATCH of the changed families. Both deSEC families must match on readback. A missing credential blocks the apply step, and a rejected or ambiguous bulk write never falls back to split writes. The existing two scoped credentials remain responsible for reads and for the default split-write path.

Verify the bulk credential's actual scope and test provider behavior before enabling atomic mode in production. To roll back after an approved rollout, disable `DESEC_APEX_ATOMIC_ENABLED` for subsequent switches. If an operation was incomplete, read back Cloudflare and deSEC first and reconcile against the current issue state under the shared writer lock. Reverting the code or disabling the mode does not undo previous DNS writes.

The isolated STOP-priority candidate uses `APEX_DISTRIBUTED_STOP_PRIORITY`. START and routine work yield at the provider write boundary while any current issue closure lacks a successful writer receipt. A STOP verifies its own closure and passes the gate even when another STOP is pending. START verifies its issue revision against the original reopen event. A later issue edit can hold that START. The same writer lock covers issue switches and routine writes. Publication observers use a separate read-only job. The workflow can still wait for GitHub runner admission and a provider call already in flight. A deferred or incomplete START needs a current explicit retry after STOP settles. Before rollout, check whether any existing closed issues would lack a receipt from the new workflow. Confirm those withdrawals through the approved operational procedure before enabling the priority guard.

Phase 1D.9 completion policy: ordinary issue #32 is manually trusted and completes on both API readbacks and required durable inventory persistence. No per-switch DNS discovery, curl, DNSSEC publication, recursive queries or NS1/NS2 waiting; independent DNSKEY/DS monitoring stays active. Managed issues #4/#25 report both-API readback, then foreground Cloudflare DNSSEC verification of exact expected A/AAAA at Hazel and Nick. Foreground nameserver discovery excludes both deSEC authorities. The read-only observer (outside the shared mutation lock) subsequently samples all four authorities and logs the previous three-authority metric (Hazel, Nick, NS1) from the same background sample for historical comparison. That sample may finish after NS2's query, so is an observation time rather than the earliest possible NS1 convergence. The 10-second foreground target now means event-to-Cloudflare DNSSEC (managed) or event-to-both-API readback (ordinary); do not equate either with all-four convergence or retrospective attainment of the original metric. The verifier authenticates the parent DS view with at least two independent TLS-verified DoH resolvers, validates DNSKEY and exact signed A/AAAA or exact-apex NSEC/NSEC3 absence. Managed background polling warns at 60 seconds and escalates at 300 seconds if the full target remains pending, observes recursive visibility separately and stops on superseded issue. No repeated DNS writes solely because propagation is pending.

To enable Google Chat after rollout approval, set `APEX_PUBLICATION_CHAT_ENABLED=true`. The first workflow attempt uses the existing apex webhook. Retried workflow attempts still collect evidence and avoid repeat Chat sends. A timed-out webhook acknowledgment can still result in duplicate delivery through the shared retry helper. Check the Actions summary for evidence if Chat delivery is unconfirmed. Verify the timing on a separately approved real switch.

On an ambiguous explicit switch API response, make at most three readback attempts with one- and two-second gaps. A matching exact target confirms the provider state. If the target remains unverified, report the provider's settlement as unknown. There is no automatic replay or split-write fallback for an ambiguous atomic request. Confirm settlement independently before issuing a potentially conflicting switch.

For the bulk credential review, use authorized admin-side GET records for the exact token ID and its RRset policies. Validate a redacted JSON envelope with `expected_id`, `metadata`, and `policies` via `python ops/apex-aaaa/bulk_scope_audit.py` on stdin. The checker requires disabled management, domain creation, domain deletion and automatic policy permissions, plus one default denial and distinct exact apex A and AAAA grants. Separately confirm the reported token ID belongs to the saved write credential. This offline check does not authenticate to deSEC or prove a live bulk write succeeded.

Issue #32 reads the current ordinary inventory whenever STOP runs. Future DNS-only IPv4 and IPv6 additions with TTL 60 are included automatically. If an ordinary address is added while STOP is active, the next scheduled run adds it to the encrypted recovery artifact before withdrawing it. The artifact is retained for 90 days and uses the existing Cloudflare apex API token for encryption. Complete or manually recover an active STOP before rotating that token or deleting its recovery artifact. If an address was reassigned to a different group during maintenance, inspect the ownership conflict before restoring it.

Use all applicable STOP controls for a Netlify-only window. Switch `www` to Netlify separately, verify the signed A and AAAA answers on all four authoritative nameservers, and wait for the previous TTL to expire. Renew the certificate in Netlify and verify HTTPS on both hostnames. Restore the prior `www` route and reopen just the issues that were open before maintenance. Cloudflare-managed START checks the dedicated discovery record independently of the current `www` route.

## Legacy deSEC-only renewal control

Bookmark [IPv6 control, issue #4](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/4).
While signed in to GitHub and viewing that page:

| One action | Requested behavior |
| --- | --- |
| Tap **Close issue** | Remove only deSEC's apex AAAA and keep automatic restoration paused. |
| Tap **Reopen issue** after renewal | Allow automatic control again; restore current AAAA only after the Cloudflare DNS checks pass and live mode is enabled. |

Closing starts a deletion-only workflow without waiting for the next scheduled
run. It requires the restricted token and ownership guard, but it can remove the
record even when automatic mode is set to `observe`. A late close event cannot
restore AAAA if the issue has already reopened. Reopening respects the global
`APEX_AAAA_MODE` and `APEX_AAAA_PAUSED` settings.

The job may queue, so the issue state records your requested mode, not proof of
completed deletion. Check the latest
[controller run](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/workflows/apex-aaaa.yml)
for the verified deSEC API result. Wait out the prior AAAA TTL before expecting
cached IPv6 answers to disappear. Cloudflare's generated AAAA and proxy settings
remain separate; deleting deSEC's AAAA alone does not guarantee certificate renewal.

All controller jobs share one queue that preserves pending requests (up to
GitHub's 100-job limit), so a scheduled observation cannot replace a queued
manual deletion. Jobs read current issue state, including
immediately before a write. Unrelated issue events do not enter that queue.
Issue title, body, comments, and labels are not executed or interpreted as commands.
Keep this issue in this repository and avoid automatic PR-closing references to it.

## Observation mode

The default is observation only. No token is needed to observe authoritative DNS:

```bash
python -m pip install -r ops/apex-aaaa/requirements.txt
python ops/apex-aaaa/controller.py
```

The checks job runs unit tests and a public DNS observation without receiving
any deSEC secret. Pull requests run only that job. On `main`, a separate
credential job also checks the saved secret using read-only deSEC requests.
Preparing a token requires an explicit manual workflow selection and its exact
token ID. Neither credential mode writes DNS records or enables the controller.
Logs and job summaries do not include secret values or the account's token list.

Nameserver addresses are independently resolved through Google, Quad9 and Cisco
OpenDNS (https://dns.opendns.com/dns-query), using DNS over HTTPS with HTTP/2
support. Two of three must agree on the complete normalized address set for
each nameserver. A single resolver failure does not block a matching quorum.
If a third valid Cloudflare answer differs, query the union of the validated
endpoints (bounded to 12 per nameserver); no quorum or an oversized union holds.
deSEC control probes use only the majority endpoint set. All direct authoritative
confirmation rounds, maintenance checks, and write safeguards remain unchanged.
The report distinguishes failed lookup, resolver quorum and authoritative DNS.

## Before enabling writes

### 1. Give this controller exclusive ownership of apex AAAA

The `cf-to-desec-sync` Worker originally included AAAA in its managed types and
deleted records that were absent from Cloudflare's DNS
management API. Cloudflare's automatically generated proxy AAAA answers are not
ordinary API records. Without an exclusion, the Worker would delete the record
that this controller creates.

The exclusion in `worker-apex-aaaa-exclusion.patch` was deployed and verified on
November 29, 2026 (Philippine time), together with this plain-text binding:

```text
PAUSE_APEX_AAAA_SYNC=true
```

This removes only apex AAAA from the Worker's comparison and write plans. It does
not alter `PAUSE_WWW_SYNC` or any other record's ownership. Review the current
Worker source before reapplying the patch after a future Worker replacement.
The deployed source, existing bindings, and other settings were verified.

Worker version: `84c0ad80-b3a4-4ba5-b972-e0e5ff0ebf9e`.
Previous version for rollback: `cabc84fb-4f73-4ede-b682-d41ec3687d40`.
The exclusion is a prerequisite; its deployment alone does not enable GitHub
writes or create a deSEC AAAA record.

Only after the exclusion is deployed and verified, set this GitHub repository
variable under Settings > Secrets and variables > Actions > Variables:

```text
EXCLUSIVE_APEX_AAAA_OWNER=true
```

The controller refuses live writes without that assertion. It does not itself
deploy or configure the Worker.

### 2. Create a restricted deSEC token

Use a new token named `SAM apex AAAA controller`. Do not give it permission to
create domains, delete domains, or manage tokens. Create it with
`auto_policy: true`, which makes deSEC create a restrictive default policy as part
of token creation. Then add only the specific apex-AAAA allowance. Its final
write policies must be:

```json
[
  {"domain": null, "subname": null, "type": null, "perm_write": false},
  {"domain": "sevenangelsmassage.com", "subname": "", "type": "AAAA", "perm_write": true}
]
```

Verify the automatic deny-by-default policy before adding the specific allow
policy. A token without restrictive policies may be broader than intended. deSEC allows token
holders to read DNS record data even when write permissions are restricted.

Store the token's secret value in this repository's Actions secret:

```text
DESEC_APEX_AAAA_TOKEN
```

Never put the secret in a committed file, issue, pull request, or workflow log.

#### Browser setup when a temporary token is already saved in GitHub

Use this route if you have already pasted your temporary setup token
into the GitHub secret. It restricts that same token in place, so the saved
secret value does not need to be copied again. No PowerShell download is needed.

Keep these three different values separate:

| Value | Where it belongs |
| --- | --- |
| `DESEC_APEX_AAAA_TOKEN` | The **Name** of the GitHub repository Actions secret. |
| The long secret value shown by deSEC when the token was created | The **Secret** field in GitHub; never paste it into a workflow input, issue, or chat. |
| That same token's ID, formatted as a UUID | The workflow's **deSEC token ID** input. This ID is not the secret. |

1. In [deSEC's token dashboard](https://desec.io/tokens), find the exact temporary
   token whose secret you saved in GitHub. Its name must be
   `SAM AAAA temporary setup`. If needed, rename that same token; do not choose a
   different token by name alone. It must still be valid, with **Can manage
   tokens** enabled and domain creation/deletion disabled. An existing valid
   token may have no expiration or a positive maximum age; exactly one hour is
   not required. Its current lifetime remains unchanged until the final
   permission update.
2. Copy that token's **ID** (UUID). The current deSEC token table does not have
   an ID column: its trash icon opens a confirmation dialog displaying the
   token's name and ID. Open that dialog for this exact token, copy only the ID,
   and choose **Cancel**. **Do not press Delete or press Enter in that dialog.**
   Confirm this is the token
   whose secret is saved as `DESEC_APEX_AAAA_TOKEN`. The helper never guesses a
   token from its name, creation time, or last-used time.
3. Open [Check apex AAAA controller](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/workflows/apex-aaaa-checks.yml),
   choose **Run workflow**, and keep the branch on **main**. Leaving the checkbox
   off performs only a credential audit: whether the expected secret is present,
   whether deSEC accepts it for this domain, and whether it can manage tokens.
   Audit success alone does not certify the exact write scope or expiry.
4. To prepare the saved token, check **Restrict saved temporary token**, paste
   the UUID into **deSEC token ID**, then select **Run workflow**. The checkbox
   confirms that this UUID belongs to the temporary token saved as the GitHub
   secret. The current ID is prefilled from Nathan's confirmed preparation run.
   If you replace the GitHub secret with another token, replace this ID with
   that new token's UUID as well. Do not enter the secret value in that field.
5. Open the run and read **Verify or prepare saved deSEC token**. Preparation
   first creates and verifies the deny-by-default policy and the single apex
   AAAA allowance shown above. Its final update removes token-management and
   domain-management permissions, clears any maximum-age and unused-time expiry,
   and renames the token to `SAM apex AAAA controller`. The same secret remains
   saved in GitHub. Keep this prepared token; it is now the controller credential.

Preparation is serialized with controller runs. It does not update GitHub
variables, create or delete DNS records, or change the START/STOP issue.
Complete the observation and activation steps below separately.

If a token with an expiration has already expired, it cannot prepare itself.
Create a fresh temporary token with the settings above, update the existing GitHub
secret's **value**, and use the new token's UUID. If a run reports an interrupted
or unverified final update, inspect that exact token in deSEC before trying
again; a green read-only audit cannot prove that the expiry was removed.

#### Alternative: one-time credential setup from Windows 11

[Set-DeSECSecret.ps1](./Set-DeSECSecret.ps1) automates this token creation and stores the secret directly
in GitHub using the official GitHub CLI. It does not write DNS records. It leaves
the controller in observation mode for the final authenticated check.

1. Install GitHub CLI if needed (`winget install --id GitHub.cli --exact`), then
   open a fresh PowerShell terminal and run
   `gh auth login --hostname github.com --web --git-protocol https`.
2. In [deSEC's token dashboard](https://desec.io/tokens), create a temporary setup
   token named `SAM AAAA temporary setup` with **Can manage tokens** enabled.
   Leave domain creation and deletion
   off. A maximum age of one hour is sufficient for setup. This temporary token
   stays on your PC and is not sent to GitHub.
3. Review `Set-DeSECSecret.ps1`, then run it in PowerShell. Paste the temporary
   token only into its masked prompt. The helper refuses to overwrite an existing
   `DESEC_APEX_AAAA_TOKEN` secret and verifies the new token's policy before saving.
4. After success, delete the temporary setup token in deSEC. Keep the newly
   created production token; GitHub needs it for the controller.

The helper checks GitHub access before creating credentials, sends the production
secret through standard input rather than command-line arguments, and never
prints either token. If setup fails, its message distinguishes revoked tokens
from credentials that were already saved and need attention. It also sets
`EXCLUSIVE_APEX_AAAA_OWNER=true` for the Worker exemption verified above and
`APEX_AAAA_MODE=observe`; it does not enable live DNS writes.

The ordinary deSEC token checkboxes do not provide the exact RRset restriction.
The helper configures that restriction through the documented policy API.

### 3. Verify an observation on GitHub

After the workflow is on the default branch, open Actions > deSEC apex AAAA
controller > Run workflow. Leave `apply` unchecked. Confirm that the report sees
the expected authorities and addresses. If the runner cannot reach authoritative
DNS, fix that observation problem before enabling writes; do not reinterpret it
as a Cloudflare outage.

### 4. Enable the controller

For one live reconciliation, select `apply` in Run workflow on `main`.
For scheduled live reconciliations, set this repository variable:

```text
APEX_AAAA_MODE=apply
```

With this variable absent or set to `observe`, scheduled runs cannot change DNS.
The controller checks the current record immediately before a write, sends only
the exact apex AAAA change, and verifies the API's resulting record state.
API verification is not a claim that every authoritative node or resolver has
already received the change.

Apex DNS-only A and AAAA use 60 seconds at Cloudflare and deSEC.
A deSEC minimum above 60 blocks publication. A prior positive answer can
remain cached for its original TTL. Negative caching can also delay restored
IPv6 answers.

## Google Chat notifications on status changes

The existing GitHub controller can post directly to one Google Chat space. It
reports its actual observed result after a run, using the same clean text
layout as the `cf-to-desec-sync` Worker's notifications. It does not send a
healthy message on every five-minute check or a daily report. Telegram, the VM,
Netlify, and ChatGPT scheduled tasks are not used for this delivery.

The first enabled run sends a clearly identified baseline. Later messages cover:

| Actual result | Notification |
| --- | --- |
| Live, API-verified synchronization | Active baseline, changed IPv6 set/TTL, or a verified repair. |
| Closed control issue and API-verified withdrawal | STOP completed. |
| Open control issue and API-verified automatic withdrawal | Automatic DNS withdrawal active. |
| Verified synchronization after STOP, withdrawal, hold, or error | Resumed/restored or recovered, with the current full address set. |
| Held, observation-only, failed, or possibly committed but unverified | Explicit uncertainty; never a false success or deletion confirmation. |
| Same state and same addresses/TTL | No new message. |

Counts use the Worker's RRset convention: this controller can create/update or
delete **one RRset** in an operation. An RRset can contain two, three, or more
IPv6 addresses; the message lists the complete verified set separately.
Timing fields and the difference between `changed` and `already matches` do not
cause repetitive status-change messages.

Example layout (illustrative values, not a delivered notification):

```text
✅ DNS sync completed.
Time: 2026-11-29 06:00:00 PHT
Zone: sevenangelsmassage.com
Changes: 1
Created/updated: 1
Deleted: 0
Dry-run: false
Duration: 18350 ms
Record: @ AAAA
Status: ACTIVE
Verification: deSEC API confirmed
IPv6 records: 2
2606:4700:3034::6815:4157
2606:4700:3035::ac43:bdb3
TTL: 60 seconds
Run: https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/...
```

### 1. Create the Google Chat destination on your Windows PC

Google's straightforward incoming-webhook method requires an eligible
**Business or Enterprise Google Workspace account**, with incoming webhooks
allowed by the administrator. Personal/free Google Chat accounts cannot create
these webhooks. An existing eligible Workspace account needs no new hosting
service for this integration. Do not purchase an upgrade just to follow these
steps; if the account is personal, a different authentication method needs to
be assessed first.

1. Open [Google Chat](https://chat.google.com/) in your desktop browser using the
   account where you want the notifications.
2. Open or create a private space named **SAM — AAAA DNS Status**. Keep its
   membership limited to the people intended to receive these operational updates.
3. Open the menu beside the space title, then **Apps & integrations → Add webhooks**.
4. Name the webhook **SAM AAAA Controller** and save it.
5. Open the webhook's **More** menu and choose **Copy link**.

Webhook configuration is a browser task, not a Google Chat mobile-app setting.
If **Add webhooks** is absent or disabled, check the account eligibility and
Workspace administrator setting before continuing.

### 2. Save the complete webhook URL as a GitHub secret

Open this exact form, which is a **repository secret form**, not a file editor:

[Add the Google Chat repository secret](https://github.com/Seven-Angels-Massage/sevenangelsmassage/settings/secrets/actions/new)

Use:

```text
Name: GOOGLE_CHAT_APEX_AAAA_WEBHOOK
Secret: the entire URL copied from Google Chat
```

Click **Add secret**. The URL contains a private token. Keep it out of issues,
repository files, screenshots, and chat messages. This is a separate secret
from `DESEC_APEX_AAAA_TOKEN`; it does not replace or alter the deSEC credential.
The webhook secret is available only to the notification step on `main`.

### 3. Verify the first delivery

The next controller execution with the saved secret sends its baseline result.
To run now, open
[deSEC apex AAAA controller](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/workflows/apex-aaaa.yml),
select **Run workflow**, choose `main`, and select `apply` only for the normal
authorized live reconciliation. Leaving `apply` unchecked produces an honest
observation-only baseline; it is not proof of a live DNS update.

Check **Notify Google Chat when actual status changes** in that run and verify
that the corresponding message arrived in the intended space. A baseline from
a manual run does not establish that scheduled GitHub runs are working.

For phone/desktop alerts, open the Chat space's **Notifications** menu and choose
**All**, then save. Allow Google Chat notifications on the desired device.
Do Not Disturb and device/browser permissions still apply.

### Delivery and stored state

The notifier reads the controller's atomic JSON result and never invokes DNS
changes itself. A Google Chat or state-storage failure is recorded separately
and cannot undo a completed deSEC operation. Missing webhook configuration
cleanly skips notifications.

Publishing a change to the notifier or its workflow on `main` also retries
already queued messages. This delivery-only run skips the DNS controller and its
dependencies, does not read a new DNS result, and cannot create a baseline. It
preserves each queued event's original timestamp, message, and internal event ID.
It can deliver pending messages while the ordinary DNS controller is paused.
If Google rejects a request, the summary shows only recognized error codes and
fixed diagnostic labels; the webhook URL, credentials, and raw response are
never logged.

GitHub retains a tiny, sanitized `apex-aaaa-chat-state-v1` artifact with the last
observed/delivered state and pending notifications. Successful uploads are
followed by cleanup that keeps the newest two trusted checkpoints; quiet state
is refreshed weekly. Retention is 90 days. No webhook or deSEC secret is stored
in artifacts. The job's `actions: write` permission is used for this checkpoint
cleanup, not repository edits or workflow dispatch.

Delivery uses the incoming webhook's documented `key`/`token` URL and bounded
retries. Google rejected the extra `requestId` parameter for incoming webhooks
during live verification, so it is not sent. Stable internal event IDs prevent
the same event from being queued repeatedly, and acknowledged messages are
removed from the saved queue. If Google accepts a message but its response or
the subsequent checkpoint upload is lost, a retry can produce a duplicate;
incoming webhook delivery is not guaranteed to be exactly once. Pending
observed changes can be retried on later runs, up to 16 queued events with four
attempted per run. If a prolonged delivery problem fills that queue, an explicit
notice identifies discarded older events. This is best-effort delivery,
not a guarantee that every transient state or infrastructure outage is observed.
The in-workflow notifier cannot send a message if GitHub never starts a run,
the runner is lost, or the workflow is disabled. Pausing the DNS controller
prevents new observations, but a delivery-only retry can send an older queued
message. Normal five-minute
sampling and GitHub scheduling delays also apply. The issue's STOP/START
events still request runs immediately, subject to GitHub's queue.

## Pause and rollback

Set `APEX_AAAA_PAUSED=true` to skip automatic and ordinary manual controller jobs.
An explicit **Close issue** maintenance request can still remove AAAA. Disable
the workflow if all controller execution must stop.
An already running job can finish: cancel it explicitly if necessary. Pausing
does not remove an existing AAAA record. To return to the original no-AAAA state,
pause the controller, remove only the apex AAAA at deSEC, and verify the answer.
Keep the Worker exclusion enabled until record ownership is deliberately handed
back. Never re-enable two writers for the same RRset.

## Operational limits

- A DNS-only health policy does not detect every Cloudflare proxy, TLS, HTTP, or
  IPv6 routing outage. Healthy authoritative DNS can coexist with a failed web
  service. This controller must not be described as an end-to-end IPv6 monitor.
- AAAA records can be queried over IPv4. A GitHub runner's inability to open IPv6
  connections does not establish that Cloudflare's IPv6 service has failed.
- Withdrawing at deSEC cannot erase Cloudflare's own generated AAAA answers,
  cached answers, or addresses in a DNS HTTPS record's `ipv6hint` parameter.
  HTTPS records are intentionally outside this controller's write scope.
- During a withdrawal, DNSViz may again show AAAA at Cloudflare and signed
  NODATA at deSEC. This is an expected consequence of the chosen policy.
- Adding AAAA does not fix the separate CDS and NSEC3PARAM notices observed in
  the earlier DNSViz report.
- GitHub may disable scheduled workflows in public repositories after 60 days
  without repository activity. Check that the schedule remains active.
- This workflow uses standard public-repository runners, no larger runner and
  no VM. Optional Google Chat notifications store only small, sanitized state
  artifacts, retaining the newest two checkpoints. It checks out only the
  controller path and reads DNS/API responses, not website assets. GitHub's
  public runner compute policy is free; artifact storage and general service
  limits still apply. Google Chat webhook eligibility is separate from GitHub.

## Verification

```bash
python -m unittest discover -s ops/apex-aaaa -p 'test_*.py' -v
```

Tests cover the decision states and the boundary that restricts every write to
the single permitted RRset. Outage tests use simulated responses; production
records should not be deleted merely to test the code.

The initial [GitHub-hosted DNS validation run](https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/46175166756)
passed 42 tests and completed a usable public DNS observation: both independent
resolvers agreed on nameserver addresses, both Cloudflare authorities returned
the same IPv6 set in all four rounds, and the deSEC DNS controls succeeded.
The current suite additionally covers the manual maintenance switch and the
Windows credential helper's success and partial-failure paths without real
credentials or DNS writes.

## References

- [GitHub scheduled workflow limits](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
- [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
- [Google Chat incoming webhooks and eligibility](https://developers.google.com/workspace/chat/quickstart/webhooks)
- [Google Chat account feature differences](https://support.google.com/chat/answer/9291345)
- [Google Chat notification settings](https://support.google.com/chat/answer/7655718)
- [Google Chat message creation](https://developers.google.com/workspace/chat/api/reference/rest/v1/spaces.messages/create)
- [GitHub artifact API](https://docs.github.com/en/rest/actions/artifacts)
- [deSEC RRset API](https://desec.readthedocs.io/en/latest/dns/rrsets.html)
- [deSEC token policies](https://desec.readthedocs.io/en/latest/auth/tokens.html#token-scoping-policies)
- [deSEC domain minimum TTL](https://desec.readthedocs.io/en/latest/dns/domains.html)
- [Cloudflare proxy behavior](https://developers.cloudflare.com/dns/proxy-status/)
- [DNS negative caching](https://www.rfc-editor.org/rfc/rfc2308.html)

</details>

### Phase 1D.9 warm-host shadow qualification (not a writer)

Northflank Free is an IPv4-only diagnostic host. A separate, read-only
public HTTPS shadow receiver has been qualified using two signed GitHub
ping deliveries; the temporary Issues-only webhook was then disabled.
The receiver has no DNS or GitHub write credentials.
`warm_shadow.py` is an isolated standard-library HTTP receiver for measuring
signed GitHub issue delivery to a warm process. It binds loopback by default,
limits body size and request timeout, requires a dedicated random secret,
checks HMAC-SHA256 before parsing, accepts only the immutable repository and
three issue IDs for close/reopen, and records timing once per recent delivery
in bounded volatile memory. It never imports the mutation controller, calls
an external API, or logs payloads or secrets. Local loopback tests are not
Northflank ingress or real GitHub delivery measurements. Do not deploy or
publish a public endpoint before separately authorized ingress/security
qualification; the simple diagnostic HTTP server is not production hardened.

Production warm execution must retain exclusive cross-runtime writer
ownership, fresh current-issue revision checks, durable inventory and
settlement/receipt safety, and verified managed IPv6 eligibility. Existing
Cloud Run witness authentication is specifically bound to the current GitHub
main workflow, not to Northflank. A platform-neutral secure service identity
would need separate qualification, not a copy of the GitHub token or expanded
anonymous access. Keep working GitHub Actions as production writer until
a supervised cutover; the shadow receiver neither replaces Actions nor
changes DNS. No paid resources or existing WWW VM changes are required for
the local diagnostic.

### Warm admission and planner parity — offline candidate

`warm_preflight.py` is a local qualification adapter, not an HTTP handler,
service deployment or write authorization. It reuses the signed event
validation, current issue revision and pending STOP priority gate, and the
same `apex_switch.plan_switch` used by Actions. It calculates plans from
supplied snapshots and rechecks priority after planning. Unknown/stale
inputs, pending STOPs, authentication failures and missing ordinary recovery
inventory cannot return an admitted preview. The synthetic tests compare
all six STOP/START plans against the existing planner without provider writes.

Before integration, benchmark the combined #44/#43 Actions build using a
separately approved sequential STOP/START rehearsal for #32, #4 and #25,
restoring each group before proceeding. Use event-to-admission,
event-to-both-API receipt, ordinary inventory persistence, managed signed
Hazel/Nick completion, and separately observed deSEC NS1/NS2 convergence.
The new operational gate is not equivalent to the older NS1 foreground
gate; retain common metrics. Ping RTT is not switch time.

A preview is never durable deduplication, exclusive ownership, a provider
receipt, or proof that a mutation is safe. Before a warm writer can be
considered, qualify authenticated event delivery and restart recovery,
cross-runtime fencing that cannot hand off an uncertain in-flight write,
durable inventory/receipts and reconciliation, restricted credentials,
and managed IPv6 witness authorization. The ordinary receiver stays
disconnected from the planner and the disabled hook stays disabled.
