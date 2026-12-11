"""Apply an explicit apex issue switch before checking DNS publication."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
from time import monotonic

import apex_ipv4 as ipv4
import bunny_cloudflare
import bunny_watch
import chat_notify as chat
import controller as dns
import dual_controller as cloudflare
import ordinary_apex as ordinary
import reconcile_state as ipv6


ISSUES = {4: dns.MAINTENANCE_ISSUE_ID, 25: bunny_cloudflare.ISSUE_ID, 32: ordinary.ISSUE_ID}
MANAGED = {
    4: {"A": cloudflare.MANAGED_A_COMMENT, "AAAA": cloudflare.MANAGED_AAAA_COMMENT},
    25: bunny_cloudflare.COMMENTS,
}
VALIDATE = {"A": cloudflare.apex_ipv4_records, "AAAA": dns.ipv6_records}
TTL = cloudflare.TTL


@dataclass(frozen=True)
class Plan:
    cloudflare_batch: dict
    cloudflare_target: dict
    desec_targets: dict


def managed_rows(number, addresses):
    if not all(addresses.get(kind) for kind in VALIDATE):
        raise dns.ControllerError("Both managed address families need current source confirmation")
    return {ip: {"name": dns.DOMAIN, "type": kind, "content": ip, "ttl": TTL,
                 "proxied": False, "comment": MANAGED[number][kind]}
            for kind, values in addresses.items() for ip in VALIDATE[kind](values)}


def plan_switch(number, state, rows, snapshots, *, journal=None, desired=None, history=()):
    if state.state not in ("open", "closed"):
        raise dns.ControllerError("Switch state is unknown")
    live = {ip: row for ip, (_, row) in rows.items()}
    known_ordinary = {}
    if number == ordinary.ISSUE_NUMBER:
        if journal is None:
            raise dns.ControllerError("Ordinary recovery journal is unavailable")
        known_ordinary = {row["content"]: row for row in journal["records"]}
        selected = set(known_ordinary)
        batch, target = ordinary.planned_changes(rows, journal, state)
    else:
        selected = {ip for ip, row in live.items() if row.get("comment") == MANAGED[number][row["type"]]}
        target = live.copy()
        if state.state == "closed":
            for ip in selected:
                del target[ip]
            batch = {"deletes": [{"id": rows[ip][0]} for ip in sorted(selected)]}
        else:
            wanted = managed_rows(number, desired or {})
            if any(ip in live and ip not in selected for ip in wanted):
                raise dns.ControllerError("A managed address is already owned by another apex group")
            # The periodic managed reconciler can retire overlap after authoritative checks.
            target.update(wanted)
            batch = {"posts": [wanted[ip] for ip in sorted(wanted.keys() - selected)]}
            selected |= wanted.keys()
    # A different group's current Cloudflare metadata takes precedence over
    # historical attribution. Never delete Netlify or a deSEC-only unknown IP.
    owned = (set(selected) | set(history) | known_ordinary.keys()) - {ordinary.NETLIFY_ADDRESS}
    if state.state == "closed":
        owned -= target.keys()
    targets = {}
    for kind, snapshot in snapshots.items():
        current = set(snapshot.records if snapshot else ())
        if kind == "A" and ordinary.NETLIFY_ADDRESS not in current:
            raise dns.ControllerError("The protected Netlify record is missing from deSEC")
        changes = {ip for ip in selected if ip in target and target[ip]["type"] == kind}
        values = current - owned if state.state == "closed" else current | changes
        targets[kind] = VALIDATE[kind](sorted(values))
        # Keep unrelated Cloudflare records and respect the signed apex set limits.
        VALIDATE[kind](sorted(ip for ip, row in target.items() if row["type"] == kind))
    return Plan(batch, target, targets)


def apply_once(cf, clients, before, snapshots, plan, read_control, expected):
    """Recheck all preconditions, then submit each destination once."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        revisions = {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
        cf_revision = pool.submit(ordinary.inventory, cf)
        control = pool.submit(read_control)
        if (control.result() != expected or cf_revision.result() != before
                or any(job.result() != snapshots[kind] for kind, job in revisions.items())):
            raise dns.ControllerError("Apex records or the issue changed before the switch write")

        def apply_cloudflare():
            if any(plan.cloudflare_batch.values()):
                try:
                    cf.request("POST", payload=plan.cloudflare_batch)
                except cloudflare.CFError as exc:
                    if not exc.uncertain:
                        raise
            after = {ip: row for ip, (_, row) in ordinary.inventory(cf).items()}
            if after != plan.cloudflare_target:
                raise dns.ControllerError("Cloudflare API state differs from the switch target")

        def apply_desec(kind, api):
            target = plan.desec_targets[kind]
            current = snapshots[kind]
            if dns.matches(current, target, TTL):
                return
            # The existing credentials are scoped to A and AAAA independently.
            item = {"subname": "", "type": kind, "records": list(target)}
            if target:
                item["ttl"] = TTL
            try:
                api.request("PATCH", dns.API_BULK, [item])
            except dns.ApiError as exc:
                if not exc.uncertain:
                    raise
            if not dns.matches(api.snapshot(), target, TTL):
                raise dns.ControllerError("deSEC API state differs from the switch target")

        # Do not publish to deSEC if Cloudflare rejected the batch. Only
        # mirror the selected change after confirming the source API accepted it.
        try:
            apply_cloudflare()
        except dns.ControllerError as exc:
            return {"Cloudflare": f"Unconfirmed ({exc})",
                    "deSEC A": "Not attempted", "deSEC AAAA": "Not attempted"}
        outcomes = {"Cloudflare": "API verified"}
        writes = {f"deSEC {kind}": pool.submit(apply_desec, kind, api)
                  for kind, api in clients.items()}
        for provider, job in writes.items():
            try:
                job.result()
                outcomes[provider] = "API verified"
            except dns.ControllerError as exc:
                outcomes[provider] = f"Unconfirmed ({exc})"
        return outcomes


def gh_credentials():
    return os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"]


def read_issue(number):
    return dns.read_maintenance_state(os.environ["GITHUB_TOKEN"],
                                      issue_number=number, issue_id=ISSUES[number])


def bunny_state():
    store = chat.GitHub(*gh_credentials(), artifact_name=bunny_watch.ARTIFACT,
                        validator=bunny_watch.validate)
    return store.restore()[0] or bunny_watch.empty()


def candidates(number, read_state):
    if number == 25:
        return bunny_watch.start_candidates(bunny_state(), chat.utcnow())
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = {kind: pool.submit(read_state, kind) for kind in VALIDATE}
        answers = {}
        for kind, job in results.items():
            action, values, reason = job.result()
            if action == "sync":
                answers[kind] = values
            else:
                print(f"Cloudflare {kind} source held · {reason}", flush=True)
        return answers


def cloudflare_source(kind, ready):
    if not ready:
        return "hold", (), "Cloudflare www source configuration is unavailable"
    if kind == "A":
        state, _ = ipv4.Store(*gh_credentials()).restore()
        return ipv4.observe(state or ipv4.empty(), chat.utcnow())[:3]
    state, _ = ipv6.Store(*gh_credentials()).restore()
    return cloudflare.observe_managed_source(state or ipv6.empty(), chat.utcnow(), {})


def historical_addresses(number):
    if number == 25:
        state = bunny_state()
        return {*state["published"], *(ip for group in state["reported_publication"].values() for ip in group)}
    if number == 4:
        history = set()
        with ThreadPoolExecutor(max_workers=2) as pool:
            reads = [pool.submit(store.restore) for store in
                     (ipv4.OwnershipStore(*gh_credentials()), ipv6.OwnershipStore(*gh_credentials()))]
            for job in reads:
                saved, _ = job.result()
                if saved:
                    history.update(saved["desec_managed"] or ())
        return history
    return set()


def read_event():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    issue = event["issue"]
    number = issue["number"]
    action = event["action"]
    if (action not in ("closed", "reopened") or ISSUES.get(number) != issue["id"]
            or "pull_request" in issue):
        raise dns.ControllerError("Unexpected apex switch event")
    expected = "closed" if action == "closed" else "open"
    event_time = chat.parsed_time(issue["closed_at"] if action == "closed" else issue["updated_at"])
    return number, expected, issue["closed_at"], event_time


def ordinary_journal(number, token, state, close_time, api, *, prepare):
    if number != ordinary.ISSUE_NUMBER:
        return None
    vault = ordinary.cipher(token)
    if not prepare and state.state == "closed":
        # The workflow uploads a new journal before running apply. Keep the
        # sealed local copy so the write does not wait for artifact listing.
        path = Path(os.environ["ORDINARY_STATE_PATH"])
        prepared = ordinary.unseal(json.loads(path.read_text(encoding="utf-8")), vault)
        if prepared["phase"] != "paused" or prepared["closed_at"] != state.closed_at:
            raise dns.ControllerError("Ordinary recovery journal does not match this STOP")
        return prepared
    store = chat.GitHub(*gh_credentials(), artifact_name=ordinary.ARTIFACT,
                        validator=lambda envelope: ordinary.unseal(envelope, vault))
    saved, _ = store.restore()
    if prepare:
        prepared, save_needed = ordinary.prepare(saved, state, api, close_time)
        ordinary.save(prepared, vault)
        if save_needed:
            ordinary.output("upload", "true")
        return prepared
    if saved is None:
        raise dns.ControllerError("Ordinary recovery journal is unavailable")
    return saved


def authoritative(targets, *, report=False):
    names = (*dns.CF_NS, *dns.DESEC_NS)
    endpoints, trusted = dns.discover()
    if not trusted or any(not endpoints.get(name) for name in names):
        return None

    def probe(item):
        kind, name, ip = item
        expected = targets["cloudflare" if name in dns.CF_NS else "desec"][kind]
        answer, signed = cloudflare.probe(ip, dns.OWNER, rrtype=kind)
        state = "healthy" if expected else "nodata"
        return {"type": kind, "nameserver": name, "endpoint": ip, "records": answer.records,
                "signed": signed, "verified": signed and answer.state == state and answer.records == expected}

    jobs = [(kind, name, ip) for kind in VALIDATE for name in names for ip in endpoints[name]]
    with ThreadPoolExecutor(max_workers=min(24, len(jobs))) as pool:
        results = list(pool.map(probe, jobs))
    if report:
        print(json.dumps({"authoritative_results": results}, sort_keys=True), flush=True)
    return all(row["verified"] for row in results)


def guard_workflow():
    if (os.getenv("GITHUB_REPOSITORY") != chat.REPOSITORY or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_WORKFLOW_REF") != f"{chat.REPOSITORY}/{chat.WORKFLOW_PATH}@refs/heads/main"):
        raise dns.ControllerError("Apex switches require the existing main workflow")


def switch(step):
    guard_workflow()
    number, expected, close_time, event_time = read_event()
    state = read_issue(number)
    if state.state == "unknown":
        raise dns.ControllerError("GitHub did not verify the issue state")
    if state.state != expected or (expected == "closed" and state.closed_at != close_time):
        print("A newer issue state superseded this request.", flush=True)
        ordinary.output("superseded", "true")
        return
    token = os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"]
    cf = cloudflare.Cloudflare(token, read_attempts=1)
    if step == "prepare":
        ordinary_journal(number, token, state, close_time, cf, prepare=True)
        return

    started = monotonic()
    apply_started_at = chat.utcnow()
    runner_ready_at = os.environ.get("APEX_SWITCH_RUNNER_READY_AT")
    a = ipv4.DeSECA(os.environ["DESEC_APEX_A_TOKEN"], read_attempts=1)
    aaaa = dns.DeSEC(os.environ["DESEC_APEX_AAAA_TOKEN"], read_attempts=1)
    clients = {"A": a, "AAAA": aaaa}

    def source(kind):
        api = cloudflare.Cloudflare(token, read_attempts=1) if kind == "AAAA" else ipv4.CloudflareA(token, read_attempts=1)
        return cloudflare_source(kind, api.snapshot().ready)

    with ThreadPoolExecutor(max_workers=4) as pool:
        cf_read = pool.submit(ordinary.inventory, cf)
        reads = {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
        evidence = (pool.submit(ordinary_journal, number, token, state, close_time, cf, prepare=False)
                    if number == ordinary.ISSUE_NUMBER else None)
        managed = (pool.submit(candidates, number, source)
                   if expected == "open" and number in MANAGED else None)
        before = cf_read.result()
        snapshots = {kind: job.result() for kind, job in reads.items()}
    journal = evidence.result() if evidence else None
    desired = managed.result() if managed else None
    history = ()
    # Live Cloudflare ownership identifies every record in the normal case.
    # Historical evidence is necessary only for deSEC-only records on STOP.
    desec_only = {ip for snapshot in snapshots.values() if snapshot for ip in snapshot.records} - before.keys()
    if expected == "closed" and number in MANAGED and desec_only:
        history = historical_addresses(number)
    plan = plan_switch(number, state, before, snapshots, journal=journal, desired=desired, history=history)
    outcomes = apply_once(cf, clients, before, snapshots, plan, lambda: read_issue(number), state)
    report = {
        "issue": number, "request": "START" if expected == "open" else "STOP",
        "apply_elapsed_seconds": round(monotonic() - started, 3),
        "seconds_from_issue_event": round((chat.utcnow() - event_time).total_seconds(), 3),
        "providers": outcomes,
    }
    if runner_ready_at:
        ready = chat.parsed_time(runner_ready_at)
        report["seconds_until_runner_configuration"] = round((ready - event_time).total_seconds(), 3)
        report["runner_setup_seconds"] = round((apply_started_at - ready).total_seconds(), 3)
    print(json.dumps(report, sort_keys=True), flush=True)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f'### Apex #{number} {report["request"]}\n\n')
        summary.write(f'API result in {report["seconds_from_issue_event"]} seconds from the issue event.\n\n')
        if runner_ready_at:
            summary.write(f'- Time to runner configuration: {report["seconds_until_runner_configuration"]} seconds\n')
            summary.write(f'- Runner setup: {report["runner_setup_seconds"]} seconds\n')
            summary.write(f'- Switch apply: {report["apply_elapsed_seconds"]} seconds\n\n')
        for provider, status in outcomes.items():
            summary.write(f"- {provider} · {status}\n")
    if any(status != "API verified" for status in outcomes.values()):
        raise dns.ControllerError("Switch incomplete. Live API results above show what was verified.")
    targets = {
        "cloudflare": {kind: sorted(ip for ip, row in plan.cloudflare_target.items()
                                    if row["type"] == kind) for kind in VALIDATE},
        "desec": plan.desec_targets,
    }
    Path(os.environ["APEX_SWITCH_TARGET_PATH"]).write_text(json.dumps(targets), encoding="utf-8")
    ordinary.output("applied", "true")


def audit():
    targets = json.loads(Path(os.environ["APEX_SWITCH_TARGET_PATH"]).read_text(encoding="utf-8"))
    result = authoritative({provider: {kind: VALIDATE[kind](records) for kind, records in groups.items()}
                            for provider, groups in targets.items()}, report=True)
    _, _, _, event_time = read_event()
    elapsed = round((chat.utcnow() - event_time).total_seconds(), 3)
    message = ("A and AAAA verified on all four authoritative nameservers." if result else
               "API changes verified. Authoritative publication is pending or could not be verified.")
    message += f" First authoritative check: {elapsed} seconds from the issue event."
    print(message, flush=True)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"\n{message}\n")


HISTORY_SCAN_LIMIT = 1000
HISTORY_PAGE_SIZES = (20, 10, 5, 1)


def check_scheduled_history(store, page_size):
    unseen = {f"Apex switch #{number}" for number in ISSUES}
    expected_total = None
    for page in range(1, HISTORY_SCAN_LIMIT // page_size + 1):
        result = store.get(
            f"/actions/workflows/{chat.WORKFLOW_ID}/runs"
            f"?event=issues&branch=main&per_page={page_size}&page={page}"
        )
        runs, total = result["workflow_runs"], result["total_count"]
        offset = (page - 1) * page_size
        if (type(total) is not int or total < offset
                or (expected_total is not None and total != expected_total)
                or not isinstance(runs, list) or len(runs) != min(page_size, total - offset)):
            raise dns.ControllerError("Could not verify recent apex switch runs")
        expected_total = total
        for run in runs:
            if not isinstance(run, dict) or not isinstance(run.get("display_title"), str):
                raise dns.ControllerError("Could not verify recent apex switch runs")
            name = run["display_title"]
            if name in unseen:
                if run.get("conclusion") != "success":
                    print(f"::warning::{name} is pending or incomplete. Scheduled DNS writes are paused.")
                    return False
                unseen.remove(name)
        if not unseen or offset + len(runs) >= total:
            return True
    raise dns.ControllerError("Could not verify recent apex switch runs")


def scheduled_gate():
    """Do not turn a failed explicit request into a scheduled write retry."""
    guard_workflow()
    store = chat.GitHub(*gh_credentials())
    for page_size in HISTORY_PAGE_SIZES:
        try:
            allowed = check_scheduled_history(store, page_size)
        except chat.ResponseTooLarge:
            # A page number is relative to its page size. Restart to avoid skipping runs.
            if page_size == 1:
                raise
            continue
        if allowed:
            ordinary.output("allowed", "true")
        return


if __name__ == "__main__":
    import sys

    try:
        command = sys.argv[1]
        if command == "gate":
            scheduled_gate()
        elif command == "audit":
            audit()
        elif command in {"prepare", "apply"}:
            switch(command)
        else:
            raise dns.ControllerError("Unknown apex switch command")
    except (dns.ControllerError, chat.NotificationError, OSError, ValueError, KeyError, IndexError) as exc:
        raise SystemExit(f"Apex switch held · {exc}") from None
