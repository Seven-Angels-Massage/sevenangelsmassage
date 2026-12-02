# Dual-provider apex AAAA controller

Optional IPv4 backup extension: see [IPV4-BACKUP.md](IPV4-BACKUP.md). The existing AAAA-only policy below remains valid; the separately gated IPv4 step may manage tagged Cloudflare A additions while always retaining Netlify's fixed A. It uses the same workflow and issue #4. Do not enable it until its independent A-specific deSEC credential and exclusive ownership gates are satisfied.

The existing GitHub workflow and GAS dispatch remain unchanged unless repository variable
`APEX_AAAA_DUAL_MODE=enabled` is explicitly set. A separate `dual_preview` workflow input
is read-only and does not send Chat messages. Never enable live dual mode before verifying the cutover.

## Required cutover gates

- Install repository secret `CLOUDFLARE_APEX_AAAA_TOKEN` (DNS Edit, restricted to sevenangelsmassage.com zone).
  Cloudflare's DNS Edit scope is zone-wide; the Python controller enforces its narrower exact apex AAAA scope.
- Preserve `DESEC_APEX_AAAA_TOKEN` and its record-level write restriction.
- Keep `PAUSE_APEX_AAAA_SYNC=true` in the Cloudflare Worker; no other writer may manage either apex AAAA.
- Verify Cloudflare authoritative DNS-only apex A `75.2.60.5`, TTL 900, and the dedicated
  `cloudflare.sevenangelsmassage.com` proxied CNAME to `public.r2.dev`. The controller never
  edits apex A, www, or the dedicated source. The separate opt-in IPv4 step may manage only approved CF A additions; the AAAA config guard accepts only explicitly tagged CF backup A records. The public www proxy is a separate website-routing decision.
- Coordinate cutover while automatic writes are paused. Confirm both providers' authoritative apex A
  and AAAA values/TTL, direct HTTPS redirect and HSTS, and DNSSEC validation.
- Only after acceptance checks set `APEX_AAAA_DUAL_MODE=enabled`, resume apply, and observe first live run.

## Decision policy

- `cloudflare.sevenangelsmassage.com` is the sole IPv6 source. Google, Quad9 and OpenDNS discover only
  Cloudflare's nameserver IPv4 addresses; actual dedicated-source AAAA and zone SOA are direct
  nonrecursive authoritative queries. No deSEC nameserver lookup, SOA, or apex
  query is used by the dual controller. Neither destination determines source.
- Normal unchanged source: one observation, compare with the saved confirmed
  source and last independently API-verified destination RRsets (TTL 900).
  No destination DNS probes, no management API calls, no mandatory sleep.
  If a destination is unknown or out of date, reconcile just that destination.
- New or absent source: initial observation plus three confirmations at five
  seconds. Both authorities must agree; require valid zone SOA, validate new
  IPv6 prefixes. NODATA with valid zone SOA withdraws both destinations.
- Resolver discovery retries up to three times. If quorum is unavailable, use
  saved, previously directly verified CF nameserver endpoints (maximum 15
  minutes old) plus any newly reported valid endpoints. Four matching rounds of
  transport failure from the complete stable endpoint set, both dedicated-source AAAA and
  CF SOA, plus at least one successful independent authoritative root SOA per
  round, authorize a Cloudflare outage withdrawal even without current quorum.
  Never authorize sync or NODATA withdrawal from fallback-only observation.
  Missing/stale endpoints, incomplete replies, conflicting data, root failures
  or a changing endpoint set hold. Pinned addresses are observation-only.
- Neutral roots A (198.41.0.4) and C (192.33.4.12) are queried only on suspected
  outage; later confirmation rounds probe the roots in parallel with CF.
  Confirmed CF outage retains CF's configuration and withdraws deSEC AAAA.
  This is operational evidence from one runner, not proof of global outage.
- The two management APIs execute independently in parallel after a confirmed
  decision. CF and dS only touch managed apex AAAA; never edit apex A, www or
  DNSSEC records. API read errors have bounded retry budgets. Ambiguous writes
  are reread first; if already committed, do not repeat; if unchanged baseline,
  retry up to three times; if unknown or concurrent change, hold for a later run.
  Authentication errors and rate limits are not blindly retried.
- The state artifact apex-aaaa-reconcile-state-v1 stores public DNS data only:
  last confirmed source, separate last successful API-verified provider RRsets,
  verified Cloudflare endpoints/time, and manual control. Unknown/pending
  provider state is null, an empty list means verified withdrawal. Save only
  state changes or five-minute endpoint refresh. Invalidate all trusted prior
  state artifacts before a needed management reconciliation, so a failed upload
  or interrupted write cannot leave an old checkpoint falsely marking success.
  An existing legacy www-source checkpoint keeps verified destinations but requires four fresh observations of the dedicated source before trusting it. Missing checkpoint bootstraps against live API state after confirming source;
  unreadable checkpoint holds. Retain at most two trusted checkpoint artifacts.
  Serialized main-only workflow and exclusive ownership are required.
- API verification is intentionally distinct from authoritative DNS publication.
  No routine drift check: a manual destination edit may remain undetected until
  later reconciliation. Use explicit STOP/START or a coordinated manual audit.
  Before enabling, verify both authorities' actual TTL/RRSIG, HTTPS/HSTS and
  DNSSEC; independent API writes can temporarily produce differing RRsets.
- STOP: first explicit issue close commands both withdrawals independently;
  repeated closed runs retain verified empty destinations, retry pending
  ones, and never restore until issue #4 reopens.
- Read-only preview checks both credentials and config after observing the dedicated source.
  It does not write DNS or persistent state, nor send Chat messages.
- Chat reports the source, per-provider outcomes and resolver quorum transitions.
  Checkpoint evidence is labeled as prior verified API state, not a current API
  call. Upload failure is reported separately. Pending Chat messages are
  retained using the existing distinct notification checkpoint.

## Rollback

Pause automatic application first; disable dual mode and restore the previously verified proxied apex A
configuration and remove explicit Cloudflare apex AAAA if returning to legacy mode. Restore legacy apply
only after confirming DNSSEC, authoritative DNS and HTTPS. Do not allow legacy or Worker writes during cutover.
