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
  mapping independently binds each role to its provider IDs, installer
  grant digests and custody anchors. Never derive this trusted input by
  copying the evidence under review.
- bundles has enrollment and rollback entries. Each contains cloudflare,
  desec, recovery_pin, grants, vault and custody. Collect these independently of inventory.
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

## Two separately reviewed Vault identities

Use the role names exactly. Each grant covers the app, installation,
owner, repository, main branch, inventory path and public SPKI SHA-256 pin.
Both reviewers share fixed test vectors. Changing a key, app or installation
requires independent review and updating both implementations.

| Role | Private app | App ID | Installation |
| --- | --- | --- | --- |
| enrollment | SAM Apex Recovery Vault | 6264634 | 194116681 |
| rollback | SAM Apex Standby Vault | 6278197 | 194448156 |

For each role, supply the following redacted metadata.

- The bundle's `vault` object contains integer `app`, `installation`,
  `owner` and `repository`, boolean `private` and `suspended`, and
  `selection` equal to `selected`. Independently capture the complete
  administrator selection and the effective token selection. Use arrays
  `selected` and `effective`, each containing only repository 1499844047.
  Reject pagination gaps before constructing these arrays.
- `installation_permissions` must be Contents write and Metadata read.
  `permissions` must be Contents read and Metadata read. The HTTP results
  `token_status`, `revoke_status` and `denial_status` must be 201, 204
  and 401 respectively. Use an installation-only endpoint for denial.
  Independently verify the read receipt and exact inventory bytes.
- `custody` contains the SHA-256 identifiers of the isolated `runtime`,
  storage namespace (`store`) and wrapping key (`wrapper`), plus
  `disabled` set to true. Pin those same three identifiers independently
  in `inventory.expected[role].custody`. Never hash human-readable role
  labels as a substitute for observed identities. A shared administrator
  still has control over both stores. Verify deployment rights separately.
- Both DNS credentials must have a finite lifetime beyond the window.
  Require exactly one Cloudflare zone DNS Write grant and exactly default
  deny plus A and AAAA at the empty deSEC subname. Check policy IDs for
  reuse across both roles. Keep observer and incumbent credentials separate.

Only a private installer may supply `APEX_RECOVERY_ROLE` to the disabled
custody review. Each host has one recovery binding. The unlabelled primary
path refuses the standby pin. There is no new live issuer or change to
production admission. Use `review_no_write_transfer` on independent,
ordered captures with direction `to-standby` or `to-primary` and the
pre-window commit. Start locked, allow only the outgoing app, close fully,
allow only the incoming app, then verify the closed lock again. Each
capture needs a drained queue, closed admission, disabled issuers, retired
leases and settled writes. Never perform these changes during preflight.

The verifier only checks evidence. It cannot prove that a collector is
honest or that no changes occurred between captures. See
[standby custody and rollback](STANDBY_VAULT_DESIGN.md).
