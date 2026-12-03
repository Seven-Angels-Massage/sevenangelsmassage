# Dual-provider apex AAAA controller

The one-minute Python workflow owns the complete deSEC apex AAAA RRset.
Cloudflare is the source for ordinary apex AAAA. Add an ordinary public IPv6
address at the apex as DNS-only with TTL 900 and a blank or custom comment.
The exact comment `SAM managed apex IPv6 backup` identifies controller-managed
rows. Existing managed rows must receive that comment before cutover, with the
address, TTL and proxy mode preserved.

The Cloudflare Worker stays paused for apex AAAA writes. On its own minute cron,
it uses the existing Cloudflare zone read and a deSEC GET on a changed ordinary
list. It saves its notification state under
`checkpoint:ordinary-apex-aaaa:v1:sevenangelsmassage.com.` and sends ordinary changes
to Telegram. Managed status and changes continue to use Google Chat.
The independent apex A path is described in [IPV4-BACKUP.md](IPV4-BACKUP.md).

The existing GitHub workflow and GAS dispatch remain unchanged unless repository variable
`APEX_AAAA_DUAL_MODE=enabled` is explicitly set. A separate `dual_preview` workflow input
is read-only and does not send Chat messages. Never enable live dual mode before verifying the cutover.

## Required cutover gates

- Install repository secret `CLOUDFLARE_APEX_AAAA_TOKEN` (DNS Edit, restricted to sevenangelsmassage.com zone).
  Cloudflare's DNS Edit scope is zone-wide; the Python controller enforces its narrower exact apex AAAA scope.
- Preserve `DESEC_APEX_AAAA_TOKEN` and its record-level write restriction.
- Keep `PAUSE_APEX_AAAA_SYNC=true` in the Cloudflare Worker; no other writer may manage either apex AAAA.
- Verify the dedicated `cloudflare.sevenangelsmassage.com` proxied CNAME to
  `public.r2.dev`, and mark the existing managed apex AAAA rows before allowing
  ordinary AAAA. The controller edits only tagged apex AAAA rows at Cloudflare.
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
  One Cloudflare apex API read observes ordinary AAAA. The healthy unchanged path
  skips deSEC management calls and DNS writes. Reconcile unknown or outdated destinations.
- New or absent source: initial observation plus three confirmations at five
  seconds. Both authorities must agree; require valid zone SOA, validate new
  IPv6 prefixes. NODATA with valid zone SOA withdraws managed rows at both destinations.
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
  Confirmed CF outage retains CF's configuration and withdraws managed deSEC AAAA.
  The deSEC set keeps ordinary values. During a qualifying Cloudflare API outage,
  a saved ordinary list can be used to preserve them.
  This is operational evidence from one runner, not proof of global outage.
- The two management APIs execute independently in parallel after a confirmed
  decision. Cloudflare writes are scoped to the tagged rows. deSEC receives the
  union of ordinary AAAA and allowed managed AAAA. Unknown existing deSEC values
  hold reconciliation, and a changed ordinary source holds the deSEC write.
  This controller has no write path for apex A, www or DNSSEC records. API read errors have bounded retry budgets. Ambiguous writes
  are reread first; if already committed, do not repeat; if unchanged baseline,
  retry up to three times; if unknown or concurrent change, hold for a later run.
  Authentication errors and rate limits are not blindly retried.
- The state artifact apex-aaaa-reconcile-state-v1 stores public DNS data only:
  last confirmed source, separate last successful API-verified provider RRsets,
  verified Cloudflare endpoints/time, manual control, the ordinary Cloudflare list,
  and the managed subset last verified at deSEC. Unknown/pending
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
- STOP: the first explicit issue close withdraws managed AAAA at both providers.
  Ordinary AAAA continues to mirror on later closed runs. Python deletes the
  deSEC AAAA RRset only when the combined list is empty.
- During a managed HOLD, ordinary AAAA can still sync when the last managed
  deSEC placement was verified.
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
