# Apex controller pre-cutover checkpoint (13 December 2026 PHT)

This is a staged procedure, not a deployment. Preserve the separate WWW
failover controller and incumbent DNS configuration. No new runtime gate for
STOP or ordinary START; these checks concern the one-time controlled cutover.
Production WIF preparation is approved but not executed: console reported HTTP
403 and local gcloud is absent. Revalidate current resources before running
these commands on a trusted authenticated GCP admin terminal. No service
account key, project-level role, public invoker, keep-warm instance or billing
upgrade. Do not use the existing diagnostic pool or identity for main.

## Exact narrow production federation

Read-only prerequisite: confirm project ID/number below and existing service,
current invoker policy, old diagnostic provider condition and absence of the
proposed new pool/provider/account. If anything exists unexpectedly, inspect
rather than overwrite. Verify exact main protected revision and that new
witness flag is not active. Provision only in the approved GCP account.

```sh
PROJECT=backup-proxy-483015
NUMBER=796339105798
POOL=sam-apex-witness-main
PROVIDER=github-apex-main
ACCOUNT=sam-apex-main-witness-invoker
SA="$ACCOUNT@$PROJECT.iam.gserviceaccount.com"
REGION=us-central1
SERVICE=sam-apex-ipv6-witness
MEMBER="principalSet://iam.googleapis.com/projects/$NUMBER/locations/global/workloadIdentityPools/$POOL/attribute.repository_id/1123555108"
CONDITION="assertion.repository_id == '1123555108' && assertion.repository_owner_id == '235253333' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == 'Seven-Angels-Massage/sevenangelsmassage/.github/workflows/apex-aaaa.yml@refs/heads/main' && assertion.event_name in ['issues','schedule','workflow_dispatch'] && assertion.runner_environment == 'github-hosted'"
MAPPING='google.subject=assertion.sub,attribute.repository_id=assertion.repository_id,attribute.repository_owner_id=assertion.repository_owner_id,attribute.ref=assertion.ref,attribute.workflow_ref=assertion.workflow_ref,attribute.event_name=assertion.event_name,attribute.runner_environment=assertion.runner_environment'

gcloud projects describe "$PROJECT" --format='value(projectNumber)'
gcloud run services describe "$SERVICE" --project="$PROJECT" --region="$REGION" --format='value(status.url)'
gcloud run services get-iam-policy "$SERVICE" --project="$PROJECT" --region="$REGION"
gcloud iam workload-identity-pools providers describe github-witness --workload-identity-pool=sam-apex-witness --location=global --project="$PROJECT" --format='yaml(state,attributeCondition)'
# Assert that the exact new names are absent; inspect any existing objects rather than replace.
gcloud iam workload-identity-pools list --location=global --project="$PROJECT"
gcloud iam service-accounts list --project="$PROJECT" --filter="email=$SA" --format='value(email)'
```

After the prerequisite results are verified, the approved distinct identities
can be provisioned. Run one command at a time; stop on an unexpected result.
Do not modify the existing diagnostic resources or broaden any trust.

```sh
gcloud iam service-accounts create "$ACCOUNT" --project="$PROJECT" --display-name='SAM apex main witness invoker'
gcloud iam workload-identity-pools create "$POOL" --project="$PROJECT" --location=global --display-name='SAM apex main witness'
gcloud iam workload-identity-pools providers create-oidc "$PROVIDER" --project="$PROJECT" --location=global --workload-identity-pool="$POOL" --display-name='SAM exact apex main workflow' --issuer-uri='https://token.actions.githubusercontent.com' --attribute-mapping="$MAPPING" --attribute-condition="$CONDITION"
gcloud iam service-accounts add-iam-policy-binding "$SA" --project="$PROJECT" --role=roles/iam.workloadIdentityUser --member="$MEMBER"
gcloud run services add-iam-policy-binding "$SERVICE" --project="$PROJECT" --region="$REGION" --role=roles/run.invoker --member="serviceAccount:$SA"
```

Read back provider ACTIVE, exact CEL condition and issuer, only intended
principal on the new account, no direct project role, no user-managed keys,
only service-level invoker, no allUsers/allAuthenticatedUsers, unchanged
original diagnostic provider, service revision and scaling. Do not set the
production opt-in or mint a production token from a diagnostic branch. The
existing diagnostic live pass proves only diagnostic trust and transport;
actual main trust is not qualified until separately authorized cutover.

```sh
gcloud iam workload-identity-pools providers describe "$PROVIDER" --project="$PROJECT" --location=global --workload-identity-pool="$POOL" --format='yaml(state,disabled,oidc.issuerUri,attributeMapping,attributeCondition)'
gcloud iam service-accounts get-iam-policy "$SA" --project="$PROJECT"
gcloud iam service-accounts keys list --iam-account="$SA" --project="$PROJECT" --managed-by=user
gcloud projects get-iam-policy "$PROJECT" --flatten='bindings[].members' --filter="bindings.members:serviceAccount:$SA" --format='table(bindings.role,bindings.members)'
gcloud run services get-iam-policy "$SERVICE" --project="$PROJECT" --region="$REGION"
gcloud iam workload-identity-pools providers describe github-witness --project="$PROJECT" --location=global --workload-identity-pool=sam-apex-witness --format='yaml(state,attributeCondition)'
```

## Exclusive writer handoff and ordinary durable state

- Fresh pre-cutover observations: main PR #41, ruleset 29334046 active with
  admin-only bypass, #4/#25/#32 START, existing apex state branch absent,
  all new feature flags absent, incumbent live writer active. Existing
  Worker apex exclusion means no need to change the WWW/non-apex Worker.
- In a separately approved exclusive cutover window, coordinate with the
  owner to freeze issue toggles and manual apex changes; stop **only** apex
  scheduler dispatches and admission, verify no queued/in-progress apex
  writer jobs and no unresolved provider writes. `APEX_AAAA_PAUSED=true`
  alone does not exclude STOP. Leave independent monitors and WWW live.
  If writer drain/settlement is uncertain, do not initialize or activate.
- Use trusted admin execution environment with narrowly scoped existing
  GitHub admin credential and provider credentials, never logged and never
  copied from Actions into public logs. Run `ordinary_bootstrap.py` in
  read-only mode; verify source match, current controls, protected Netlify,
  exact API inventory/TTL, signed publication. The 03:39 PHT read-only live
  snapshot preview was 6 ordinary A + 5 ordinary AAAA in canonical v3;
  recompute it, do not publish stale preflight bytes. Check branch absence,
  rule bypass and permissions again, then only during verified exclusivity
  run `ordinary_bootstrap.py --publish --confirm-serialized-cutover`.
  This creates a root commit with only the canonical v3 JSON and reads
  it back, never overwrites, no encryption key and no DNS writes. If
  response ambiguous, inspect branch before any retry.
- Only with separate activation approval, merge exact reviewed candidate,
  enable its coordinated atomic/manual/routine, distributed priority, durable
  inventory and publication flags after prerequisites verified; witness
  flag only after production GCP policy verified, no permanent credentials.
  Resume apex-only scheduler/controller once exclusive ownership confirmed.
- Supervised #4/#25/#32 STOP then START individually, verify exact both API
  inventories, valid signed operational authorities, NS2/recursive follow-up,
  protected Netlify, normal notifications and read-only unchanged routine;
  use actual issue-event timestamps, not static probe times. Report failure
  or pending rather than falsely declare completion. Recheck provider
  settlement before conflicting writes. Retain incumbent rollback source,
  journals and legacy credentials until acceptance. No WWW changes.
