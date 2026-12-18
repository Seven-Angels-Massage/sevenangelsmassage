# Standby Vault for ordinary apex recovery

**Draft decision for PR #45, December 18, 2026 (Manila)**

The owner approved design work only. No standby app, installation, key,
permission, exception or deployment is created by this change. GitHub Actions
stays in control. Keep the recovery update lock empty and broker admission
closed. The current runtime continues to accept the original Vault only.

## Why a separate GitHub App

A second key on the existing app has the same ruleset identity as the first.
GitHub's usual key-generation flow also downloads a PEM file. The owner
requires keys to stay off personal computers. A separate browser retained
a read-only copy of the harmless download used to test cleanup. Exclude
both download routes. A private standby app would give the lock a different
actor and allow the initial registration response to go to a protected
backend.

A second app adds another credential and another application to administer.
It cannot recover from loss of the GitHub organization, failure of GitHub,
or compromise of a shared administrator. Both Cloudflare Super Administrator
accounts belong to the owner. Separate stores do not establish independent
administration. Document shared access and verify control over deployments
and wrapping keys before relying on either issuer.

## Proposed trust boundary

| Property | Required value |
| --- | --- |
| Organization | Seven-Angels-Massage, numeric owner 235253333 |
| Only selected repository for each installation | Seven-Angels-Massage/sam-apex-recovery, ID 1499844047 |
| Target | refs/heads/main, ordinary-apex-state.json only |
| Primary | SAM Apex Recovery Vault, app 6264634, installation 194116681 |
| Standby | Proposed private org app. No assigned ID, key or installation. Disabled by default. |
| Excluded | Legacy Writer, users, teams, admin roles, deploy keys and any other app |
| Installation scope | Contents read/write and Metadata read only. No administration, workflows or webhooks. |
| Qualification token | Selected repository only, Contents and Metadata read only |
| Update lock | Repository rule 29743826, active on the exact main ref, only the update restriction |
| Other rules | History 29742927 and tag 29742970 remain active, unchanged, with empty bypass lists |

GitHub permissions apply at repository level. Enforce the file path, branch,
canonical inventory, previous blob and expected tip in the private issuer.
Never expose a general GitHub proxy, token, arbitrary signing operation or
controller-selected app ID. The recovery repository is public. No secret or
private evidence belongs there. Actions on that repository stay disabled.

### Future provisioning, separately authorized

1. Use a separate owner-only registration endpoint protected by Access and
   MFA, with its own exact origin, audience, short deadline, single-use
   session and state. Disable caching and request-body, callback-query and
   response logging. Exchange the code once on the protected backend.
   Never retry an uncertain conversion. Inspect the org and store first.
2. Accept only the intended private app and owner. Seal the private key in
   a fresh, create-once store with its own wrapping key and authenticated
   context binding the role, app, owner, origin and public fingerprint.
   Never reuse the primary store, wrapper, service principal or setup route.
   Keep generated client and webhook secrets out of service bindings and
   logs. Inventory and retire unused credentials under separate approval.
   Reopen on a fresh host and verify a local challenge against the public
   fingerprint independently obtained from GitHub. Disable intake afterward.
3. Registration alone grants no repository access. Separately approve the
   single-repository installation. Compare the complete admin selection
   and the token's effective repository and permission lists independently.
   Reject partial pages, suspended installations, extra capabilities and
   cross-role IDs. A narrowly scoped token cannot prove installation scope.
4. Pin the reviewed app ID, installation ID, repository, owner, SPKI SHA-256
   fingerprint, isolated deployment and storage identities in a future
   reviewed release. The grant digest must include the correct app and
   installation, repository, owner, name, path, branch and pin. Pin each
   role independently. Never change the existing grant by substituting
   only the key pin. The fictional IDs in the tests are never candidates.
5. For an authorized read check, verify the exact blob, revoke the token and
   confirm subsequent denial at an installation-only endpoint. Public file
   reads cannot establish revocation. Keep the standby issuer unable to
   mint tokens while idle. A standby app with the right permissions can
   still target other operations outside a branch rule, so isolation matters.

## Handoff with a mandatory locked interval

No automatic fallback on timeout or failed writes. During an approved
maintenance window, a separate owner-controlled administrator manages the
rules. Neither app, broker nor controller gets ruleset administration.
Serialize operations with a single maintenance owner. Stop on concurrent
edits. Never add the successor alongside its predecessor.

| Ordered no-write example | Complete permitted bypass list for the update lock |
| --- | --- |
| 1. Confirm initial and recovery copies agree | Empty |
| 2. Model the primary-only window | Primary app only |
| 3. Remove the primary and verify the closed lock | Empty |
| 4. Model the standby-only window | Standby app only |
| 5. Restore the closed lock and verify the original tip | Empty |

For the reverse direction, exchange the two roles and keep every empty
interval. This table describes test evidence, not a request to open either
window. In real recovery start by closing admissions, draining all queued
and running requests and freezing the ledger. Disable outgoing issuance.
Remove the old exception before allowing any successor. Resolve in-flight
writes, retire outstanding tokens and verify denial. Treat an unknown token,
unsettled write or unverified rule response as a hold. Keep the lock empty
whenever it is safe to close it. Report any unconfirmed lock immediately.

Require a fresh independent full read after every change. Check the exact
repository, rule IDs, active enforcement, targets, inclusions, exclusions,
rule types and every bypass actor. A single allowed entry uses Integration,
the pinned **app ID**, and mode always. Reject installation IDs, roles,
duplicate actors and changed protections. Compare the branch tip, tree,
blob and canonical inventory with the signed baseline at each step.
A series of snapshots cannot prove there was no intervening edit. Require
a serialized change record and reconcile every operation before proceeding.

No-write rollback must preserve the exact tip and bytes. If a write may
have happened, stop and reconcile the actual commit and receipts first.
Never force-push, blindly restore stale bytes or reuse retired credentials.
Real activation still requires separate approval, fresh DNS grants, verified
rollback, authenticated broker access, signed IPv6 evidence, current budget
history and independent approval and verification. Keep live DNS toggles off.

## What the draft demonstrates

Run from the repository root with the controller test dependencies installed.

    python -m unittest discover -s ops/apex-aaaa -p 'test_standby_vault_design.py' -v

The isolated examples use fictional standby identities and synthetic
snapshots. They check ordering, access scope, distinct identities, grant
binding, inventory continuity and refusal by the existing primary-only
reviewer. They cannot authenticate a collector or prove IAM, token denial,
continuous exclusion, key custody or live rollback. No production module
imports this model. Keep the current reviewer, binding, issuer and admission
policy unchanged until a separate implementation is approved.

## GitHub references

- [Existing app key generation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps)
- [New app manifest registration](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)
- [Installation token scope](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
- [Repository ruleset actor types and bypass modes](https://docs.github.com/en/rest/repos/rules)
