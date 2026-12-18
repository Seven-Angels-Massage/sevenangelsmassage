# Private Actions credential review

Run this on a trusted review host before considering a maintenance window.
Use only filtered metadata. Keep evidence off the public repository, Actions,
issue tracker and chat. Never supply a token value, a private key, a wrapping
secret or a complete token creation response. The executable reads one JSON
object on standard input. It has no API client operations or deployment path.

    python ops/apex-aaaa/rollback_preflight.py < private-redacted-evidence.json

Use test_rollback_preflight.py for a synthetic input example. Supply the
following three fields. Timestamps use UTC with a trailing Z. The host
supplies current time. Recollect the evidence if configuration changes.

- through is the end of the planned rollback window, including time to
  verify that the restored controller can resume safely.
- inventory comes from the independent reviewer. Include Cloudflare token
  IDs for the incumbent and observer, deSEC UUIDs for both legacy families,
  bulk and observer, retired Vault SPKI SHA-256 pins, prior grant digests and
  both pinned operator public keys. Include all retired credentials. For
  the first migration there can be no retired Vault keys. The expected
  mapping separately binds enrollment and rollback to their provider IDs
  and private installer grant digests. Never derive this trusted input by
  copying the evidence under review.
- bundles has enrollment and rollback entries. Each contains cloudflare,
  desec, recovery_pin and grants. Collect these independently of inventory.
  Keep the rollback credentials isolated from the enrollment runtime.

For Cloudflare, retain the exact status, token ID, start and expiry bounds
and all policy effects, resources and permission group IDs. Map absent
optional bounds to null only after checking the complete GET response.
Reject any additional privileges. Zone DNS Write covers the zone. The
private broker still has to enforce the apex, record types and protected
targets. For deSEC retain token metadata as listed in desec() and every
RRset policy, preserving null and empty strings exactly. Reject unknown
privileges, incomplete lists, duplicate fields or ambiguous dashboard
labels before normalizing. Compare the exact UUID recorded at issuance.

Grant IDs are the private installer's SHA-256 digests for the DNS tokens and
the recovery_binding.mjs digest of the application, repository, target and
public pin. Obtain the latter from the protected recovery service. Verify
Vault selection and protected inventory separately with recovery_preflight.py.
Never treat a newly minted installation token under the same key as an
independent recovery grant.

A pass proves consistency of submitted metadata only. It cannot authenticate
the collector, detect an omitted identity, prove a grant is usable or vouch
for its custody. Separately verify holder access, effective permissions,
expiry and revocation, broker admission and operator deployment rights.
Run audit_writer_paths.py against both exact commits. Resolve each flagged
job and drain queued runs before withdrawing access. Keep GitHub Actions
as controller, keep the broker closed during turnover and follow the signed
Actions maintenance procedure in apex-coordinator/BROKER_RECOVERY.md.
On uncertainty hold with admissions closed. Never revive retired tokens.

## Standby proposal

See the [standby Vault design](STANDBY_VAULT_DESIGN.md) for a separate-app
proposal and synthetic lock transitions. This preflight still pins the original
app and installation for both bundles. Do not pass a standby fingerprint as
a second key of the primary app. A separate reviewed implementation would
need distinct app and installation pins and a verified closed lock between
the two roles.
