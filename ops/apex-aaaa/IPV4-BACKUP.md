# Optional apex IPv4 backups — activation gates

This extension reuses the existing one-minute GAS dispatch, GitHub workflow and issue #4 START/STOP. No new scheduler. It is disabled until APEX_A_BACKUP_MODE=enabled. Keep the existing AAAA controller, DNSSEC, www and VM failover unchanged.

## Initial route audit

The 3 December 2026 authoritative DNS and TLS/HTTP audit returned Cloudflare A addresses 104.21.65.87 and 172.67.189.179. Both return 301 to canonical HTTPS www with valid TLS and preload HSTS. The fixed Netlify A (75.2.60.5) also passed. See https://github.com/Seven-Angels-Massage/sevenangelsmassage/actions/runs/46980336690/job/143819332271.

## Activation prerequisites — all required

1. Keep issue #4 open. Verify tests and preview first.
2. Create a distinct deSEC token with default-deny RRset policies, only sevenangelsmassage.com, subname empty, type A, perm_write true; no domain creation/deletion or token management. Store as GitHub Actions secret DESEC_APEX_A_TOKEN. Existing DESEC_APEX_AAAA_TOKEN remains restricted to AAAA. Never share token values. Cloudflare's existing zone DNS edit token covers A and AAAA; local code restricts writes.
3. The `cf-to-desec-sync` Worker guard `PAUSE_APEX_A_SYNC=true` was verified at 100% of traffic on December 3, 2026 PHT in version 57 (`e580f44a-ea5e-4826-b837-7a1778b05bef`). It excludes the entire apex A RRset from desired/current maps, fingerprints the new ownership policy and guards deletion/upsert. Worker guard tests passed, including checks for normal subdomain A synchronization and guard enforcement in the final write payload. Production cron logs confirmed a successful baseline check with zero changes after the rename. Check it remains enabled before activation. Netlify's fixed A stays in both providers; Python will protect it as an invariant. deSEC cannot independently assign separate A values within one RRset to separate writers.
4. Verify both apex A RRsets contain only the fixed Netlify A with TTL 900. CF extras must have comment "SAM managed apex IPv4 backup". Unknown/manual CF records cause hold. The dS apex A RRset must be exclusively owned by this controller.
5. Set EXCLUSIVE_APEX_A_OWNER=true and APEX_A_BACKUP_MODE=enabled only after all gates. The optional Set-DeSECApexASecret.ps1 helper creates and verifies the restricted secret, sets only the new A-specific variables (mode disabled, owner true) and does not touch existing AAAA variables or trigger DNS changes. Keep AAAA dual ownership and apply settings. Inspect the first run's separate IPv4 result, then verify all four signed authoritative A replies, TLS, HSTS, DNSSEC and paths. No Netlify production deployment required.

## Operation

- START: retain 75.2.60.5 and publish the current verified CF source A addresses DNS-only at TTL 900 on both providers. New/changed source requires four direct rounds, five seconds apart, approved CF public IPv4 ranges and pinned HTTPS/HSTS on each candidate. Unchanged source: one observation plus bounded TLS/redirect checks, no management API calls if checkpoints match.
- STOP: remove only managed CF additions and existing managed AAAA; retain Netlify A. Verify both provider outcomes and authoritative answers; allow cached 900-second TTLs to expire before certificate renewal. The IPv4 step is serialized after the existing AAAA work; inspect both independently.
- Confirmed CF DNS outage: retain CF configuration, remove extras from dS. Confirmed source NODATA: remove extras from both. Inconclusive DNS or failed HTTPS check: hold, do not publish from ambiguous evidence. Not global HTTP failover.
- Separate checkpoint and deduplicated Chat transitions. Invalidate prior state before writes. deSEC updates always include the fixed A, even on STOP. Independent provider errors remain pending. No blind 429 or ambiguous deSEC write retries.
- Multiple A records are active peers, not priority failover. Netlify warns that extra A records may cause SSL renewal failures. Existing manual STOP/START maintenance must remove both CF A extras and AAAA before renewal. DNS caches and client address selection can delay fallback.

The existing AAAA guard accepts only tagged CF A extras. Default production behavior is unchanged. No live A operations until the credential and exclusive ownership gates are satisfied. One-minute cadence is a target, not an SLA. No new DNS management API calls on verified unchanged A fast path.

## Credential setup on Windows

Use the separately named `Set-DeSECApexASecret.ps1` (based on the existing AAAA helper). It requires GitHub CLI authenticated as repository administrator and a temporary deSEC management token. The helper reads the token at a masked prompt, creates a new default-deny token with only exact apex A write permission, verifies that scope, and sends the restricted secret to GitHub CLI stdin. It refuses to replace an existing secret. Delete only the temporary setup token afterward. Existing AAAA credentials and apply settings are preserved. Do not enable A backup mode until all rollout gates are verified. To disable the extension after activation, first use issue #4 STOP and verify removal of all CF extras and AAAA; do not simply turn off A backup mode while additions remain published.
