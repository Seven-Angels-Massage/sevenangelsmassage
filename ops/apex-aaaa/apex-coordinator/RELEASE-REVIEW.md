# Private review before maintenance

These draft modules have no deployment step. Leave production with GitHub Actions. The public recovery repository contains the ordinary inventory. Keep credentials and private receipts outside both repositories.

## P4.8

The enrollment and rollback provider and Vault adapters each export one private service and preserve its Durable Object class. Bundle the four files matching `{enrollment,rollback}_{provider,vault}_adapter.mjs` separately with Node compatibility. Keep routes, previews and schedules off. Use the existing namespaces and object IDs. Never bind a controller directly to a store.

The installer pins LANE, ID, ADMISSION set to disabled, and START and END as epoch milliseconds at most five minutes apart. Omit MANAGED_PERMIT. Provider stores also require the matching ROLE, NS, approved credential and policy identifiers, and existing wrapped inputs. Vaults require REVIEW_BLOB from a fresh comparison of both raw files plus the original sealed storage and wrapping context. A read uses one restricted lease. Only an acknowledged close permits a later, separate window. Investigate an unresolved marker before proceeding. Never clear it to retry.

The private interface is identify, read, terminal and either dispatch or replaceClaim. The claim methods validate requests and deny submission. No settings switch converts this review build into a writer. An approved authority transition requires a separately reviewed issuer and permit path.

## P5

Freeze the exact draft commit after base reconciliation. Check its hosted results and free allowances. Pin the same discovery source in the reader, observer and witness. Require a live host-bound witness result before activation. Keep the existing route until approved. Confirm fresh grant expiry and renewal coverage before scheduling maintenance.

1. Collect both raw UTF-8 files, complete provider inventories including deSEC change times, issue revisions, pending events and all checkpoint artifacts. Resolve uncertainty in any producer or report queue. Pass a copy through warm_checkpoint.validated and baseline_preflight.prepare. Reconfirm discovery after migrating legacy source ownership.
2. Run reviewSnapshot from release_review.mjs on the validated input and exact ordinaryFile and recoveryFile strings. Check the result against both Git blob IDs. This checks consistency only. It cannot prove external queues are empty or providers stayed idle.
3. Use reservationFloor on overlapping Bunny samples for planning. An observed floor above 250 rules out that window. A smaller floor does not prove available capacity. Never issue probes to complete a ledger or fill missing entries with zero.
4. Only during separately approved P6.1 maintenance, drain all producers and obtain independent reservation evidence for all 64 minutes including verified zeroes. If prior evidence is incomplete, a continuously verified quiet interval covering all 64 buckets can supply fresh evidence. Never treat elapsed time alone as proof.
5. Refresh the snapshot. Use enrollmentReview and the existing two-role envelope. Check reviewSignedSnapshot with the same manifest, raw files and current input inside the drain freshness and minute limits. This report has no authority. The one-shot installer must independently revalidate custody, settlement, regional evidence, time and replay state.

Keep the recovery lock closed until separate P4.9 approval. Stop on drift, missing evidence, unexpected access, unresolved cleanup, an exhausted allowance or an expired window. No automatic activation or changes to live DNS.
