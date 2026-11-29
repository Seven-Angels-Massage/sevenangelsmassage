# Opt-in dual-provider apex AAAA controller (staging)

The existing GitHub workflow and GAS dispatch remain unchanged unless repository variable
`APEX_AAAA_DUAL_MODE=enabled` is explicitly set. A separate `dual_preview` workflow input
is read-only and does not send Chat messages. Never enable live dual mode before verifying the cutover.

## Required cutover gates

- Install repository secret `CLOUDFLARE_APEX_AAAA_TOKEN` (DNS Edit, restricted to sevenangelsmassage.com zone).
  Cloudflare's DNS Edit scope is zone-wide; the Python controller enforces its narrower exact apex AAAA scope.
- Preserve `DESEC_APEX_AAAA_TOKEN` and its record-level write restriction.
- Keep `PAUSE_APEX_AAAA_SYNC=true` in the Cloudflare Worker; no other writer may manage either apex AAAA.
- Verify Cloudflare authoritative DNS-only apex A `75.2.60.5`, TTL 900, and www remains the proxied
  `sevenangelsmassage.pages.dev` CNAME. The controller never edits the apex A or www.
- Coordinate cutover while automatic writes are paused. Confirm both providers' authoritative apex A
  and AAAA values/TTL, direct HTTPS redirect and HSTS, and DNSSEC validation.
- Only after acceptance checks set `APEX_AAAA_DUAL_MODE=enabled`, resume apply, and observe first live run.

## Decision policy

- Unchanged healthy source, Cloudflare apex publication and both API states match: a single read-only
  observation (no 15-second sleep, no writes). Every candidate write/withdrawal needs four observations
  spaced five seconds apart, except explicit STOP which needs verified issue state.
- Both Cloudflare nameservers must agree on the exact www AAAA RRset; validate Cloudflare IPv6 prefixes.
  Both providers publish apex AAAA TTL 900. Verify Cloudflare API and authoritative apex/RRSIG original TTL
  before a new deSEC publication. A pending change is retried on a later run.
- Cloudflare API failure alone is not an authoritative outage. Retain existing deSEC unless independent
  DNS observations establish confirmed absence/outage. API reads retry transport/selected 5xx errors
  three times; do not immediately retry authentication failures, rate limits or ambiguous writes.
- Confirmed Cloudflare zone outage: both www and apex transport unavailable and Cloudflare SOA not observed,
  while independent deSEC SOA succeeds in all four rounds. Withdraw deSEC AAAA; retain CF configuration.
- Confirmed www NODATA: withdraw managed apex AAAA at both providers when reachable. If www is healthy but
  CF apex is repeatedly absent and the CF API cannot restore it, independently recheck absence and withdraw
  deSEC. If a CF write might have committed, hold and reread instead of using a stale observation.
- STOP: request withdrawal at both providers; each API result is separately reported. No restoration
  until issue #4 is reopened. Invalid/unknown issue state holds.
- One serialized workflow executes both operations; separate APIs cannot commit atomically. Report partial
  success and converge in subsequent runs. Recursive TTL remains 900 seconds. A single runner is not proof
  of a global DNS outage. Never interpret API errors as website failures.
- Chat messages distinguish CF API, deSEC API, authoritative DNS decisions and confirmed provider changes.

## Rollback

Pause automatic application first; disable dual mode and restore the previously verified proxied apex A
configuration and remove explicit Cloudflare apex AAAA if returning to legacy mode. Restore legacy apply
only after confirming DNSSEC, authoritative DNS and HTTPS. Do not allow legacy or Worker writes during cutover.
