# Apex IPv4 reconciliation

Issue #4 controls the Cloudflare-managed apex A and AAAA addresses in both Cloudflare and deSEC. [Issue #25](https://github.com/Seven-Angels-Massage/sevenangelsmassage/issues/25) controls the [Bunny-managed group](README.md#bunny-managed-apex-a-and-aaaa) independently. The serialized GitHub Actions workflow uses the existing one-minute Google Apps Script dispatch. IPv4 apply requires `APEX_A_BACKUP_MODE=enabled` and `EXCLUSIVE_APEX_A_OWNER=true`, plus the existing dual-provider AAAA ownership settings.

STOP can withdraw tagged managed apex records while www is DNS-only and points to Netlify for renewal. Restore the normal proxied Pages target before START.

## Ordinary apex A

- Cloudflare is the source of truth. Add ordinary apex A records in Cloudflare as DNS-only with TTL 900. An empty comment or a personal description is fine. Reserve `SAM managed apex IPv4 backup` for Cloudflare-managed rows and `IPv4 apex redirect via Bunny` for Bunny-managed rows.
- Ordinary A includes manually managed routes such as Netlify's `75.2.60.5` while configured. A Cloudflare addition, replacement or removal is mirrored to deSEC on the next eligible reconciliation. Removing the last ordinary A is valid. If there are also no managed addresses, the apex A RRset is absent.
- The IPv4 step reads Cloudflare's apex records once on each healthy, unchanged run and does no deSEC management I/O when the saved destination matches. A new target or pending reconciliation triggers fresh reads before a deSEC write. The sole Python writer submits the complete desired apex A RRset using the dedicated `DESEC_APEX_A_TOKEN`. An unrecognized deSEC-only address holds that write for inspection.
- A normal ordinary-only update does not trigger a managed IPv4 Google Chat notification. When managed DNS is inconclusive, the ordinary mirror can update deSEC while preserving its last verified managed addresses. If the last placement is unknown, a fresh verified managed decision is needed before writing the combined RRset.
- Keep `PAUSE_APEX_A_SYNC=true` and `PAUSE_APEX_AAAA_SYNC=true` on `cf-to-desec-sync`. The Worker mirrors ordinary records at other hostnames. The Python IPv4 step mirrors the apex A set because deSEC stores all apex A values as one RRset.

## Ordinary apex AAAA

Use a DNS-only apex AAAA record with TTL 900. Reserve `SAM managed apex IPv6 backup` for Cloudflare-managed rows and `IPv6 apex redirect via Bunny` for Bunny-managed rows. Python mirrors ordinary AAAA to deSEC while START or STOP is active. The Worker confirms ordinary changes through deSEC and reports them through its usual Telegram notifications and monthly summary.

## Cloudflare-managed A and AAAA

1. Both families query `www.sevenangelsmassage.com` directly on Cloudflare's Hazel and Nick authorities and check the zone SOA. In Cloudflare, keep www as a proxied CNAME to `sevenangelsmassage.pages.dev`. A deSEC-side www failover does not supply managed addresses. An unchanged known source uses one observation. New, absent or uncertain data uses four rounds five seconds apart, with the same quorum, fallback and confirmed-outage logic. New IPv4 addresses also pass direct apex HTTPS and HSTS checks. AAAA verifies Cloudflare IPv6 ranges.
2. Both use saved destination state and scoped API clients. A and AAAA skip management writes when the destinations match. The A step reuses the one Cloudflare API read used for the ordinary mirror. Each family reads the Cloudflare apex through the management API to see the ordinary records. On an unchanged run, each reuses its verified checkpoint and skips the deSEC management API and DNS writes.
3. Issue #4 START restores verified Cloudflare-managed A and AAAA addresses on both providers. STOP withdraws that group. Ordinary and Bunny-managed apex A continue to reconcile from Cloudflare to deSEC in either state. If a Cloudflare-managed source address already belongs to another group, the existing Cloudflare entry takes precedence.
4. A confirmed Cloudflare authoritative outage retains Cloudflare's configuration while removing managed addresses from deSEC. Confirmed source NODATA removes the managed addresses from both providers. Inconclusive evidence holds the managed addresses.
5. Each family keeps a separate checkpoint. When a provider needs work, the controller rechecks the current START/STOP state. An ambiguous deSEC write is checked against the API before any retry. A Rate Limit response ends writes to that provider for the current run.
6. When publication needs verification, the IPv4 step checks the signed apex A response at all four authoritative nameservers. An empty apex A set is verified with a signed denial of existence for the A type.

## Netlify certificate maintenance

While using Netlify for apex HTTPS, verify its currently required DNS configuration before renewal. Additional ordinary A entries follow the Cloudflare source of truth, so remove any that need to be absent for renewal directly in Cloudflare and verify deSEC publication. Issue #4 STOP removes only Cloudflare-managed addresses. If renewal requires Bunny addresses to be absent, close Issue #25 separately. Verify publication on all four authoritative nameservers and allow the previous TTL to expire.

## Credential setup on Windows

Use the separately named `Set-DeSECApexASecret.ps1` (based on the existing AAAA helper). It requires GitHub CLI authenticated as repository administrator and a temporary deSEC management token. The helper reads the token at a masked prompt, creates a new default-deny token with only exact apex A write permission, verifies that scope, and sends the restricted secret to GitHub CLI stdin. It refuses to replace an existing secret. Delete only the temporary setup token afterward. Existing AAAA credentials and apply settings are preserved. Do not enable A backup mode until all rollout gates are verified. To disable the extension after activation, first use issue #4 STOP and verify removal of all CF extras and AAAA; do not simply turn off A backup mode while additions remain published.
