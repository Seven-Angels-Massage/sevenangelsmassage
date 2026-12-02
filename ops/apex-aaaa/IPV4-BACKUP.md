# Optional apex IPv4 backups — activation gates

This extension reuses the existing one-minute GAS dispatch, GitHub workflow and issue #4 START/STOP. No new scheduler. It is disabled until APEX_A_BACKUP_MODE=enabled. Keep the existing AAAA controller, DNSSEC, www and VM failover unchanged.

## Initial route audit

The 3 December 2026 authoritative DNS and TLS/HTTP audit returned Cloudflare A addresses 104.21.65.87 and 172.67.189.179. Both return 301 to canonical HTTPS www with valid TLS and preload HSTS. The fixed Netlify A (75.2.60.5) also passed. See https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/46980336690/job/143819332271.

## Activation prerequisites — all required

1. Keep issue #4 open. Verify tests and preview first.
2. Create a distinct deSEC token with default-deny RRset policies, only sevenangelsmassage.com, subname empty, type A, perm_write true; no domain creation/deletion or token management. Store as GitHub Actions secret DESEC_APEX_A_TOKEN. Existing DESEC_APEX_AAAA_TOKEN remains restricted to AAAA. Never share token values. Cloudflare's existing zone DNS edit token covers A and AAAA; local code restricts writes.
3. The `cf-to-desec-sync` Worker guard `PAUSE_APEX_A_SYNC=true` was verified at 100% of traffic on December 3, 2026 PHT in version 57 (`e580f44a-ea5e-4826-b837-7a1778b05bef`). It excludes the entire apex A RRset from desired/current maps, fingerprints the new ownership policy and guards deletion/upsert. Worker guard tests passed, including checks for normal subdomain A synchronization and guard enforcement in the final write payload. Production cron logs confirmed a successful baseline check with zero changes after the rename. Check it remains enabled before activation. Netlify's fixed A stays in both providers; Python will protect it as an invariant. deSEC cannot independently assign separate A values within one RRset to separate writers.
4. Verify both apex A RRsets contain only the fixed Netlify A with TTL 900. The controller tags its Cloudflare additions `SAM managed apex IPv4 backup`. Add future ordinary apex A records as DNS-only, with TTL 900, in Cloudflare and leave that tag absent. The controller mirrors those addresses to deSEC. Keep the Python controller as the sole writer for the deSEC apex A RRset. It holds deSEC updates when it finds an address it cannot attribute to Cloudflare or a prior reconciliation.
5. Set EXCLUSIVE_APEX_A_OWNER=true and APEX_A_BACKUP_MODE=enabled only after all gates. The optional Set-DeSECApexASecret.ps1 helper creates and verifies the restricted secret, sets only the new A-specific variables (mode disabled, owner true) and does not touch existing AAAA variables or trigger DNS changes. Keep AAAA dual ownership and apply settings. Inspect the first run's separate IPv4 result, then verify all four signed authoritative A replies, TLS, HSTS, DNSSEC and paths. No Netlify production deployment required.

## Operation

- START: retain Netlify and the ordinary apex A records from Cloudflare, then add the current verified Cloudflare source A addresses DNS-only at TTL 900 on both providers. New or changed source requires four direct rounds, five seconds apart, approved Cloudflare prefixes and pinned HTTPS/HSTS. An unchanged run reads the Cloudflare apex once to discover future ordinary A changes and skips deSEC management requests when the destination checkpoint matches.
- STOP: remove managed Cloudflare A additions and managed AAAA. Preserve Netlify and the ordinary apex A records. The IPv4 step logs authoritative A and signature checks for all four nameservers on START and STOP. Before a Netlify certificate renewal, separately take any additional ordinary apex A out of Cloudflare's baseline, verify Netlify is the only published apex A and that managed AAAA records are absent, and allow the previous TTL to expire.
- Confirmed CF DNS outage: retain CF configuration, remove extras from dS. Confirmed source NODATA: remove extras from both. Inconclusive DNS or failed HTTPS check: hold, do not publish from ambiguous evidence. Not global HTTP failover.
- Separate checkpoint and deduplicated Chat transitions. Invalidate prior state before writes. deSEC updates always include the fixed A, even on STOP. Independent provider errors remain pending. No blind 429 or ambiguous deSEC write retries.
- The published A addresses are active peers. Netlify warns that additional apex A records can cause certificate renewal failures. DNS caches and client address selection can delay fallback.

The AAAA guard requires valid DNS-only apex A records and protects the fixed Netlify A. The one-minute cadence is the scheduling target. Live A operations require the dedicated credential and exclusive ownership gates.

## Credential setup on Windows

Use the separately named `Set-DeSECApexASecret.ps1` (based on the existing AAAA helper). It requires GitHub CLI authenticated as repository administrator and a temporary deSEC management token. The helper reads the token at a masked prompt, creates a new default-deny token with only exact apex A write permission, verifies that scope, and sends the restricted secret to GitHub CLI stdin. It refuses to replace an existing secret. Delete only the temporary setup token afterward. Existing AAAA credentials and apply settings are preserved. Do not enable A backup mode until all rollout gates are verified. To disable the extension after activation, first use issue #4 STOP and verify removal of all CF extras and AAAA; do not simply turn off A backup mode while additions remain published.
