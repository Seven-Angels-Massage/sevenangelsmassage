# SAM DNSSEC Key Monitor (read-only)

Approved baseline: exact public DNSKEY, CDS, CDNSKEY and parent DS values from the 3 December 2026 authoritative audit. See baseline.json and the linked run. DNSKEY signer and SOA/A signer expectations distinguish the current CF KSK/ZSK and deSEC CSK (two flags on identical deSEC public material). The optional CDS SHA-384 difference is part of the observed baseline, not treated as a fault.

## Operation

Five-minute native GitHub Actions schedule (UTC minute 3, 8, ... 58), manual dispatch, and scoped main pushes. No GAS dependency, DNS management API calls, DNS writes, DNS credentials, Netlify Function requests, or scheduled Netlify activity. GitHub schedules are best-effort, not a hard five-minute SLA. Separate workflow and concurrency group. Pause with Actions variable DNSSEC_MONITOR_PAUSED=true; unset or false to resume. Existing apex AAAA control and separate failover remain untouched.

1. Discover IPv4 authoritative endpoints using two-of-three public recursive address agreement.
2. Query two .com authorities for DS; require agreement and at least two validating recursors' AD-authenticated DS and apex A matching the DS view.
3. Query one reachable endpoint per four authoritative nameservers; validate DNSKEY signatures using the parent DS and authenticate SOA/A/CDS/CDNSKEY with exact public keys. Identify validated signer identities by verifying each RRSIG with the matching individual DNSKEY. Compare full records, not key tags alone. At least one valid signature per RRset is required; redundant invalid signatures are not separately reported. Not an exhaustive IPv6 or all-anycast-endpoint audit.
4. Healthy baseline: one observation, no alert after first activation. Differences/errors: second full observation after five seconds. Equal results are confirmed; conflicting rounds are UNSTABLE, not an accepted rollover.
5. Google Chat uses existing apex AAAA webhook with distinct SAM DNSSEC Monitor heading. Alerts on transitions, including recovery; durable separately named trusted checkpoints; retry pending messages, max two per run; max eight queued (coalesce backlog); retain two checkpoints; daily quiet refresh. Notification acknowledgement can be ambiguous, so duplicate messages are possible on lost acknowledgement or checkpoint failure. Initial activation alerts once.
6. Review exact public records in JSON run logs. HEALTHY means matching approved baseline and tested validation; CHANGE_DETECTED means verified publication changed, not automatically a fault; DEGRADED/UNSTABLE means trust or observation is incomplete. The last three states intentionally mark the run failed for visibility.

## Independent watchdog

HetrixTools expects the DNSSEC monitor heartbeat within 15 minutes. A scheduled or dispatched run reports completion after the read-only evaluation and required checkpoint upload. A completed check can report a DNSSEC change or degraded validation to Google Chat and still send the heartbeat. If the job never completes or stops reaching HetrixTools, HetrixTools alerts the existing Telegram contact list. The heartbeat uses a repository secret and does not affect DNS or key rollover.

## Rollovers

No automatic acceptance or DNS changes. Key changes, parent DS changes, external imports and retirement require manual coordination. Confirm new key ownership and provider advance publication; publish additions first, honor TTL and rollover timing, confirm signatures and parent chain of trust before retiring old keys. Update baseline.json via reviewed commit only when the new state is approved. Do not change DS or DNSKEY solely to silence this monitor. Approval is separate from the notification checkpoint.

## Validation

python -m pip install 'dnspython[dnssec]==2.9.2'
python -m unittest discover -s ops/dnssec-monitor -p 'test_*.py' -v
python ops/dnssec-monitor/monitor.py --preview

Preview has no GitHub state writes, notifications or credentials. Monitor job only sends Google Chat and writes its own checkpoint artifact; no Cloudflare/deSEC/Dynadot management token supplied. Keep new infrastructure commits prefixed [skip netlify], on dns/* branch; website content is unchanged.

## Monthly Google Chat summary

The [DNS monthly workflow](../../.github/workflows/dns-monthly.yml) combines the two Python workflows in a single Google Chat report. Each day after 00:12 UTC, it stores the previous day's completed Actions run statistics, verified managed apex provider changes, and DNSSEC incident observations. The normal DNSSEC dispatch starts reporting in a separate job. A daily native cron also requests the report workflow.

On day 1 UTC the workflow posts the preceding calendar month. An Actions artifact retains each daily rollup and the Google Chat delivery receipt. Coverage shows how many days were recorded, including during the rollout month. Routine minute checks do not create event artifacts. DNSSEC remains read-only. Run durations refer to GitHub Actions workflow execution. Use the manual **preview** mode to see the report in Actions without sending a Chat message.

For a live Google Chat demonstration, run **month_to_date_test** manually on main. It uses recorded daily rollups for earlier dates and collects the current UTC day's runs live. The labeled test leaves the regular monthly delivery and its receipt independent.
