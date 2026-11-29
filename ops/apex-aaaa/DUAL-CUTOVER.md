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

- DNS first: discover and query the authoritative www AAAA source and both apex destinations directly.
  Unchanged healthy source and both signed apex RRsets/TTL 900 match: one observation, zero management API calls,
  no 15-second sleep, no writes. Each destination is compared independently against the same source RRset.
  Every candidate write/withdrawal needs four observations spaced five seconds apart, except explicit STOP.
  Resolver agreement is retried up to three times at five-second intervals. Stop retries as soon as quorum passes.
  Exhausted discovery retries always hold (0/3 or 1/3); even pinned fallback NODATA cannot authorize a write.
  Inconclusive source results authorize no management calls.
  Explicit read-only preview intentionally checks API credentials/configuration after DNS observations.
- Both Cloudflare nameservers must agree on the exact www AAAA RRset; validate Cloudflare IPv6 prefixes.
  Both providers publish apex AAAA TTL 900. A correct directly observed destination needs no API call.
  When Cloudflare needs repair, verify its API and authoritative apex/RRSIG original TTL before a new deSEC
  publication; deSEC also receives an authoritative publication check after its repair. API-confirmed but
  pending DNS publication is reported separately. Unknown positive destination observations hold instead of
  forcing writes. A pending change is retried on a later run.
- Cloudflare API failure alone is not an authoritative outage. Retain existing deSEC unless independent
  DNS observations establish confirmed absence/outage. API reads retry transport/selected 5xx errors
  three times; do not immediately retry authentication failures, rate limits or ambiguous writes.
- Confirmed Cloudflare zone outage: both www and apex transport unavailable and Cloudflare SOA not observed,
  while independent deSEC SOA succeeds in all four rounds. Withdraw deSEC AAAA; retain CF configuration.
- Confirmed www NODATA: withdraw managed apex AAAA at both providers when reachable. When www is healthy,
  missing Cloudflare apex or a failed API does not authorize deSEC withdrawal. Retain existing records and
  retry reconciliation using fresh source observations in later runs. Preserve the positive publication
  route safety gate. If a write might have committed, reread instead of blindly repeating it.
- STOP: request withdrawal at both providers; each API result is separately reported. No restoration
  until issue #4 is reopened. Invalid/unknown issue state holds.
- One serialized workflow executes both operations; separate APIs cannot commit atomically. Report partial
  success and converge in subsequent runs. Recursive TTL remains 900 seconds. A single runner is not proof
  of a global DNS outage. Never interpret API errors as website failures.
- Chat messages distinguish CF API, deSEC API, direct DNS-only verification, pending publication and confirmed
  provider changes. The no-change fast path never falsely claims API verification.

## Rollback

Pause automatic application first; disable dual mode and restore the previously verified proxied apex A
configuration and remove explicit Cloudflare apex AAAA if returning to legacy mode. Restore legacy apply
only after confirming DNSSEC, authoritative DNS and HTTPS. Do not allow legacy or Worker writes during cutover.
