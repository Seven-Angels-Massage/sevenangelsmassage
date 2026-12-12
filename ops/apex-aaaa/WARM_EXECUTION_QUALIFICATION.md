# Warm execution qualification (draft, not deployed)

Production main and scheduled reconciliation remain unchanged. The existing
warm receiver accepts authenticated events but cannot write DNS or issue
state. Synthetic admission and planning previews are not production timing,
and the current ephemeral receiver has no durable writer fencing.

## Ordinary records: source and independent sinks

For a verified active (#32 START) interval, a complete Cloudflare DNS
inventory is the ordinary source of truth. Copy the same exact ordinary
A/AAAA set, including writable metadata for recovery, independently to:

- ordinary recovery inventory (exact replacement, not append);
- the deSEC ordinary portion of the combined apex RRsets.

The deSEC calculation should not use the recovery storage as the source of
live ordinary values. The current scheduled routine captures Cloudflare and
storage in parallel, but awaits durable ordinary preparation before starting
the atomic routine. The offline `ordinary_fanout_preview.py` demonstrates
independent target planning. It is deliberately NOT wired to that routine,
has no API transport, and cannot write either target.

The durable release still needs an independently verified ordinary ownership
checkpoint so a deleted Cloudflare record can be subtracted without removing
unrelated deSEC-only, managed, or protected records. Preserve old ownership
until deSEC readback proves absence; do not discard the evidence when the
recovery sink succeeds first. Recheck the current control revision and
Cloudflare listing at the real mutation boundary. Both sink acknowledgments
must be recorded independently. A failed sink must not cause a stale
inventory to be accepted as live input. Keep both family updates under the
existing atomic apex writer and do not schedule a competing per-family or
ordinary-only overwrite. Test manual changes, partial outcomes, old ownership,
restart recovery, reassignment and an intervening STOP before activation.

For STOP, save a durable recoverable snapshot and paused fence before
withdrawing both providers. For START, use that saved snapshot to restore
both providers, confirm API results and only then mark the recovery state
active. Do not run managed discovery or DNSSEC publication checks for
ordinary switching. The independent DNSSEC monitor remains unchanged.

## Warm writer qualification gates

1. Authenticated and bounded event admission; reject tampering, stale
   issue revisions and duplicate semantic operations across restarts.
2. A single durable, apex-only ownership coordinator used by BOTH Actions
   and Northflank: monotonic operation identity, STOP priority, exclusive
   mutation admission, and persisted exact intent/receipt. A process-local
   lock, ephemeral filesystem or expiring lease alone is insufficient.
3. When a writer crashes or a provider response is uncertain, keep the
   ownership fence closed to other writers until independently verified
   provider state and the exact current control revision allow recovery.
   Never retry an unresolved write blindly. Recheck authorization at
   each actual provider request boundary.
4. Keep the existing ordinary journal and reconciliation/checkpoint
   semantics, alerts, heartbeat and both-family atomicity. Qualify them
   against mocked interrupted operations before introducing credentials.
5. Managed START requires the same two-region eligibility and trustworthy
   IPv6 verification. Existing GitHub-bound witness authorization cannot
   simply be reused by Northflank. Qualify a separate narrowly scoped
   identity before allowing it to request witness verification.
6. Compare a pinned warm candidate against the exact #43/#44 Actions
   baseline using matched event-to-API and inventory/foreground metrics.
   No real DNS writes, webhook activation, new privileges, service
   migration or main merge without separately approved cutover.

The independent WWW failover VM/coordinator is out of scope. No changes
to its credentials, endpoints, policies or resources are required.
