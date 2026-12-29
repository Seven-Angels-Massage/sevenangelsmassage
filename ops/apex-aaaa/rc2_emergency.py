"""Offline Northflank dispatch. No normal controller, MTS or GitHub client.

Use separately authenticated emergency controls, managed inventory and audit.
The audit must pin the last reconciled local recovery and the normal intent.
The ledger and host journal both have to commit. Any uncertain boundary holds.
"""
from copy import deepcopy

from emergency_desec import execute, digest, require, KINDS
from rc2_storage import states


def dispatch(local, ticket, signatures, *, managed, audit, controls, ledger, **adapters):
    require(local.actor == "northflank")
    ticket = deepcopy(ticket)
    initial = local.snapshot()
    recovery = initial["recovery"]
    require(initial["pending"] is None and not recovery["retired"])
    incident = initial["incident"]
    if incident is None:
        require(ticket["phase"] == "switch")
    else:
        require(incident["id"] == ticket["incident"] and
                incident["result"] == "desec-only-verified")

    def inventory():
        groups = deepcopy(managed())
        require(set(groups) == {"4", "25"})
        groups["32"] = {k:sorted(r["content"] for r in recovery["records"]
                                 if r["type"] == k) for k in KINDS}
        return groups

    def vector():
        value = deepcopy(controls())
        states(value)
        return value

    claim_id = digest(ticket)
    def valid(row):
        require(row["pending"] is None and row["controls"] == initial["controls"]
                and row["recovery_generation"] == initial["recovery_generation"]
                and row["recovery"] == recovery)

    def exclusion():
        row = local.snapshot()
        valid(row)
        require(row["incident"] == incident or row["incident"] == claimed)
        evidence = deepcopy(audit())
        require(evidence["excluded_normal"] == {"actions": "revoked", "northflank": "revoked"}
                and evidence["release"] == local.release
                and evidence["normal_vector"] == digest(initial["controls"])
                and evidence["recovery"] == digest(recovery))
        return evidence

    claimed = dict(id=ticket["incident"], claim=claim_id, result=None,
                   revision=local.release, control=ticket["control"], target=ticket["target"])

    class Journal:
        def claim(self, key, serial, run, phase, claim):
            require(claim_id == claim)
            with local.transaction() as row:
                valid(row)
                require(row["incident"] == incident)
                row["incident"] = claimed
            return ledger.claim(key, serial, run, phase, claim)

        def finish(self, claim, result):
            require(claim_id == claim and ledger.finish(claim, result) is True)
            with local.transaction() as row:
                valid(row)
                require(row["incident"] == claimed)
                # Even a verified handback stays fenced until separately enrolled.
                row["incident"]["result"] = result
            return True

    return execute(ticket, signatures, revision=local.release, inventory=inventory,
                   audit=exclusion, controls=vector, ledger=Journal(), **adapters)
