"""Apply an explicit apex issue switch before checking DNS publication."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import dataclass
import json
import os
from pathlib import Path
from time import monotonic, sleep

import requests

import apex_ipv4 as ipv4
from apex_priority import ISSUES, guard_mutation, issue_runs, read_event, run_issue, writer_settled
import apex_publication as publication
import bunny_cloudflare
import bunny_watch
import chat_notify as chat
import controller as dns
import dual_controller as cloudflare
import ordinary_apex as ordinary
import ordinary_state
import managed_discovery
import ipv6_witness
from desec_atomic import prepare_atomic, BULK_URL
from desec_bulk_transport import BulkTransport, BulkAPIError
from publication_watch import BackgroundSample, watch
from publication_handoff import Handoff
import reconcile_state as ipv6
from provider_settlement import readback_matches
from switch_atomic_adapter import AtomicUpdateError, apply_verified_switch
from switch_receipt import make_receipt, validate_receipt, render_publication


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
    owned = (set(selected) | set(history) | known_ordinary.keys()) - ordinary.PROTECTED_ADDRESSES
    if state.state == "closed":
        owned -= target.keys()
    targets = {}
    for kind, snapshot in snapshots.items():
        current = set(snapshot.records if snapshot else ())
        if kind == "A" and not ordinary.PROTECTED_ADDRESSES.issubset(current):
            raise dns.ControllerError("The protected Netlify record is missing from deSEC")
        changes = {ip for ip in selected if ip in target and target[ip]["type"] == kind}
        if state.state == "closed":
            values = current - owned
        elif number == ordinary.ISSUE_NUMBER:
            # Retired ordinary addresses are verified prior ownership; never
            # remove a currently live address belonging to another group.
            retired = set(history) - target.keys() - ordinary.PROTECTED_ADDRESSES
            values = (current - retired) | changes
        else:
            values = current | changes
        targets[kind] = VALIDATE[kind](sorted(values))
        # Keep unrelated Cloudflare records and respect the signed apex set limits.
        VALIDATE[kind](sorted(ip for ip, row in target.items() if row["type"] == kind))
    if any(ip not in live or target.get(ip) != live[ip] for ip in ordinary.PROTECTED_ADDRESSES):
        raise dns.ControllerError("Protected Netlify pair changed")
    return Plan(batch, target, targets)


def apply_once(cf, clients, before, snapshots, plan, read_control, expected, *, bulk_token=None,
               wait=sleep, parallel_ordinary=False, bulk_transport=None):
    """Recheck all preconditions, then submit each destination once."""
    def check_pending_intent():
        # Exceptional uncertainty only; no additional healthy-path API calls.
        current = read_control()
        if not dns.same_issue_revision(current, expected):
            raise dns.ControllerError("Switch superseded; abandon obsolete settlement retry")
        guard_mutation()

    with ThreadPoolExecutor(max_workers=4) as pool:
        # The combined ordinary path below already re-reads deSEC in
        # prepare_atomic and Cloudflare/control immediately before dispatch.
        # Do not repeat that same preflight round. Keep legacy/managed paths
        # unchanged, and retain both last pre-write checks and API readback.
        if not (parallel_ordinary and bulk_transport is not None):
            combined = pool.submit(bulk_transport.snapshot_pair) if bulk_transport else None
            revisions = {} if combined else {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
            cf_revision = pool.submit(ordinary.inventory, cf)
            control = pool.submit(read_control)
            if (not dns.same_issue_revision(control.result(), expected) or cf_revision.result() != before
                    or (combined is not None and combined.result() != snapshots)
                    or any(job.result() != snapshots[kind] for kind, job in revisions.items())):
                raise dns.ControllerError("Apex records or the issue changed before the switch write")

        def apply_cloudflare():
            uncertain = False
            if any(plan.cloudflare_batch.values()):
                try:
                    cf.request("POST", payload=plan.cloudflare_batch)
                except cloudflare.CFError as exc:
                    if not exc.uncertain:
                        raise
                    uncertain = True
            def read_cloudflare():
                return {ip: row for ip, (_, row) in ordinary.inventory(cf).items()}

            if not readback_matches(read_cloudflare, lambda rows: rows == plan.cloudflare_target,
                                    uncertain=uncertain, read_error=dns.ControllerError, wait=wait,
                                    before_retry=check_pending_intent):
                detail = ("Cloudflare write settlement remains unknown" if uncertain else
                          "Cloudflare API state differs from the switch target")
                raise dns.ControllerError(detail)

        def apply_desec(kind, api):
            target = plan.desec_targets[kind]
            current = snapshots[kind]
            if dns.matches(current, target, TTL):
                return
            # The existing credentials are scoped to A and AAAA independently.
            item = {"subname": "", "type": kind, "records": list(target)}
            if target:
                item["ttl"] = TTL
            uncertain = False
            try:
                api.request("PATCH", dns.API_BULK, [item])
            except dns.ApiError as exc:
                if not exc.uncertain:
                    raise
                uncertain = True
            if not readback_matches(api.snapshot, lambda current: dns.matches(current, target, TTL),
                                    uncertain=uncertain, read_error=dns.ControllerError, wait=wait,
                                    before_retry=check_pending_intent):
                detail = ("deSEC write settlement remains unknown" if uncertain else
                          "deSEC API state differs from the switch target")
                raise dns.ControllerError(detail)

        if parallel_ordinary:
            if bulk_token is None:
                raise dns.ControllerError("Parallel ordinary switching requires atomic bulk credentials")
            with (nullcontext(None) if bulk_transport else requests.Session()) as session:
                transport = bulk_transport or BulkTransport(bulk_token, session, requests.RequestException)
                # Prepare both family payloads and validate all snapshots before
                # dispatching either independent provider transaction.
                commit = prepare_atomic(
                    request=transport.request, bulk_url=BULK_URL,
                    readers={kind: client.snapshot for kind, client in clients.items()},
                    read_pair=transport.snapshot_pair if bulk_transport else None,
                    initial=snapshots, targets=plan.desec_targets, ttl=TTL,
                    api_error=BulkAPIError, guard=lambda: dns.same_issue_revision(read_control(), expected),
                    read_error=dns.ControllerError, wait=wait, settlement_guard=check_pending_intent)
                final_cf = pool.submit(ordinary.inventory, cf)
                final_control = pool.submit(read_control)
                if not dns.same_issue_revision(final_control.result(), expected) or final_cf.result() != before:
                    raise dns.ControllerError("Ordinary source or control changed before parallel writes")
                writes = {"Cloudflare": pool.submit(apply_cloudflare),
                          "deSEC": pool.submit(commit)}
                outcomes = {}
                for provider, job in writes.items():
                    try:
                        job.result()
                        status = "API verified"
                    except (AtomicUpdateError, dns.ControllerError) as exc:
                        status = f"Unconfirmed ({exc})"
                    if provider == "Cloudflare":
                        outcomes[provider] = status
                    else:
                        outcomes.update({"deSEC A": status, "deSEC AAAA": status})
                return outcomes

        # Do not publish to deSEC if Cloudflare rejected the batch. Only
        # mirror the selected change after confirming the source API accepted it.
        try:
            apply_cloudflare()
        except dns.ControllerError as exc:
            return {"Cloudflare": f"Unconfirmed ({exc})",
                    "deSEC A": "Not attempted", "deSEC AAAA": "Not attempted"}
        outcomes = {"Cloudflare": "API verified"}
        if bulk_token is not None:
            try:
                # Reuse the combined connection throughout the atomic switch.
                with (nullcontext(None) if bulk_transport else requests.Session()) as session:
                    apply_verified_switch(clients=clients, snapshots=snapshots, plan=plan,
                                          inventory=lambda: ordinary.inventory(cf),
                                          read_control=read_control, expected=expected,
                                          token=bulk_token, session=session,
                                          transport_error=requests.RequestException, ttl=TTL, wait=wait,
                                          transport=bulk_transport)
            except (AtomicUpdateError, dns.ControllerError) as exc:
                outcomes.update({"deSEC A": f"Unconfirmed ({exc})",
                                 "deSEC AAAA": f"Unconfirmed ({exc})"})
            else:
                outcomes.update({"deSEC A": "API verified", "deSEC AAAA": "API verified"})
            return outcomes
        writes = {f"deSEC {kind}": pool.submit(apply_desec, kind, api)
                  for kind, api in clients.items()}
        for provider, job in writes.items():
            try:
                job.result()
                outcomes[provider] = "API verified"
            except dns.ControllerError as exc:
                outcomes[provider] = f"Unconfirmed ({exc})"
        return outcomes


def retry_switch(cf, clients, before, snapshots, plan, read_control, expected, *,
                 replan, bulk_token, parallel_ordinary=False, attempts=3, wait=sleep,
                 bulk_transport=None):
    """Bounded retries of current intent, never replay a stale Cloudflare batch.

    The workflow holds the shared writer lock until each actual request
    returns or times out. A lost response is not proof of server cancellation.
    Re-read both APIs and rebuild the plan; if already applied, no new write.
    """
    for attempt in range(attempts):
        current = read_control()
        if not dns.same_issue_revision(current, expected):
            raise dns.ControllerError("Switch superseded; no further mutation")
        try:
            results = apply_once(cf, clients, before, snapshots, plan, read_control, expected,
                                 bulk_token=bulk_token, parallel_ordinary=parallel_ordinary, wait=wait,
                                 bulk_transport=bulk_transport)
        except (dns.ControllerError, AtomicUpdateError) as exc:
            if attempt == attempts - 1:
                raise
            results = {"APIs": f"Unconfirmed ({exc})"}
        if all(status == "API verified" for status in results.values()):
            return results, plan
        # Don't hammer permanent authentication failures or rate limits.
        if attempt == attempts - 1 or any(
                any(code in status for code in ("HTTP 401", "HTTP 403", "HTTP 429", "HTTP_401", "HTTP_403", "HTTP_429"))
                for status in results.values()):
            return results, plan
        print(f"API operation unconfirmed; re-read and reconcile (attempt {attempt + 2}/{attempts}).", flush=True)
        current = read_control()
        if not dns.same_issue_revision(current, expected):
            raise dns.ControllerError("Switch superseded; no retry")
        guard_mutation()
        with ThreadPoolExecutor(max_workers=3) as pool:
            cf_read = pool.submit(ordinary.inventory, cf)
            combined = pool.submit(bulk_transport.snapshot_pair) if bulk_transport else None
            reads = {} if combined else {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
            before = cf_read.result()
            snapshots = combined.result() if combined else {kind: job.result() for kind, job in reads.items()}
        plan = replan(before, snapshots)
    raise AssertionError("unreachable")


def gh_credentials():
    return os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"]


def read_issue(number):
    return dns.read_maintenance_state(os.environ["GITHUB_TOKEN"],
                                      issue_number=number, issue_id=ISSUES[number])


def bunny_state():
    store = chat.GitHub(*gh_credentials(), artifact_name=bunny_watch.ARTIFACT,
                        validator=bunny_watch.validate)
    return store.restore()[0] or bunny_watch.empty()


def candidates(number, *, token):
    if number not in MANAGED:
        raise dns.ControllerError("Unexpected managed START group")
    witness = ipv6_witness.start_if_enabled()
    if number == 25:
        answers = bunny_watch.start_candidates(bunny_state(), chat.utcnow())
        # A US witness cannot replace Bunny's location-sensitive Manila
        # authoritative evidence or the established multi-region checks.
        if witness and answers.get("AAAA") and witness.matches("bunny", answers["AAAA"]):
            print("Bunny AAAA START: independent exact-set native curl corroborated", flush=True)
        return answers
    # Both family validators consume one complete live apex listing, and
    # both have the identical www CNAME eligibility requirement. The two
    # independent GETs overlap, using separate HTTP sessions.
    with requests.Session() as apex_session, requests.Session() as source_session, ThreadPoolExecutor(max_workers=2) as pool:
        api = cloudflare.Cloudflare(token, session=apex_session, read_attempts=1)
        source_api = cloudflare.Cloudflare(token, session=source_session, read_attempts=1)
        a_api = ipv4.CloudflareA(token, session=apex_session, read_attempts=1)
        apex = pool.submit(api.list_name, dns.DOMAIN)
        source = pool.submit(source_api.source_ready)
        rows = apex.result()
        v4 = a_api.apex_snapshot(rows=rows)
        v6 = api.apex_snapshot(rows=rows)
        if not (source.result() and v4.ready and v6.ready):
            raise cloudflare.CFError("CF_CONFIG_GUARD")
    # Share only this START's first nameserver discovery, not source answers
    # or HTTPS results. Subsequent discovery retries and family observations
    # stay independent. Do not cache discovery across events.
    def discover_first():
        diagnostics = {}
        endpoints, trusted = dns.discover(diagnostics, include_desec=False)
        return endpoints, trusted, diagnostics

    with ThreadPoolExecutor(max_workers=3) as pool:
        bootstrap = pool.submit(discover_first)

        def shared_discovery(diagnostics):
            endpoints, trusted, observed = bootstrap.result()
            diagnostics.update(deepcopy(observed))
            return endpoints.copy(), trusted

        results = {kind: pool.submit(cloudflare_source, kind, True,
                                     initial_discovery=shared_discovery,
                                     **({"witness": witness} if kind == "AAAA" and witness else {}))
                   for kind in VALIDATE}
        answers = {}
        for kind, job in results.items():
            action, values, reason = job.result()
            if action == "sync":
                answers[kind] = values
            else:
                print(f"Cloudflare {kind} source held · {reason}", flush=True)
        return answers


def cloudflare_source(kind, ready, *, initial_discovery=None, witness=None):
    if not ready:
        return "hold", (), "Cloudflare www source configuration is unavailable"
    if kind == "A":
        state, _ = ipv4.Store(*gh_credentials()).restore()
        action, addresses, reason, rounds = ipv4.observe(
            state or ipv4.empty(), chat.utcnow(), allow_closed_history=True, explicit_start=True,
            initial_discovery=initial_discovery)
        validation = ipv4.validate_ipv4_candidate if rounds == 1 else None
    else:
        state, _ = ipv6.Store(*gh_credentials()).restore()
        diagnostics = {}
        def validate(values):
            return witness.validate_cloudflare(values, cloudflare.https_ok)
        action, addresses, reason = cloudflare.observe_managed_source(
            state or ipv6.empty(), chat.utcnow(), diagnostics, allow_closed_history=True, explicit_start=True,
            initial_discovery=initial_discovery,
            **({"validate_candidate": validate} if witness else {}))
        validation = (validate if witness else cloudflare.validate_aaaa_candidate) if diagnostics.get("fast_path") else None
    # An explicit START may restore previously known IPs that have since
    # changed HTTPS behavior. The routine unchanged fast path is unaffected.
    if action == "sync" and validation is not None:
        error = validation(addresses)
        if error:
            return "hold", (), error
    return action, addresses, reason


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


def authoritative(targets, *, report=False, full=True, cloudflare_only=False, background_sample=False):
    # Foreground discovery must not wait on either deSEC nameserver.
    names = dns.CF_NS if cloudflare_only else (*dns.CF_NS, *(dns.DESEC_NS if full else dns.DESEC_NS[:1]))
    with ThreadPoolExecutor(max_workers=1) as anchor_pool:
        parent = anchor_pool.submit(publication.trusted_ds)
        endpoints, trusted = dns.discover(include_desec=False) if cloudflare_only else dns.discover(include_deferred=full)
        if not trusted or any(not endpoints.get(name) for name in names if name in dns.CF_NS):
            print("Required Cloudflare nameserver discovery was inconclusive.", flush=True)
            return BackgroundSample(False, False) if background_sample else False
        if not background_sample and any(not endpoints.get(name) for name in names):
            print("Required authoritative nameserver discovery was inconclusive.", flush=True)
            return False

        def probe(item):
            name, ip = item
            expected = targets["cloudflare" if name in dns.CF_NS else "desec"]
            return [{"nameserver": name, "endpoint": ip, **row}
                    for row in publication.at_endpoint(ip, parent.result, expected, VALIDATE, TTL)]

        # The discovered endpoint reads do not need to wait for the DS
        # quorum transport. Only their cryptographic verification does.
        jobs = [(name, ip) for name in names for ip in endpoints.get(name, ())]
        with ThreadPoolExecutor(max_workers=min(12, len(jobs))) as pool:
            results = [row for endpoint in pool.map(probe, jobs) for row in endpoint]
    if report:
        print(json.dumps({"authoritative_results": results}, sort_keys=True), flush=True)
    def verified(required):
        for name in required:
            rows = [row for row in results if row["nameserver"] == name]
            if (not endpoints.get(name) or len(rows) != len(endpoints[name]) * len(VALIDATE)
                    or not all(row["verified"] for row in rows)):
                return False
        return True

    if background_sample:
        return BackgroundSample(verified(names), verified((*dns.CF_NS, dns.DESEC_NS[0])))
    return verified(names)


def guard_workflow():
    if (os.getenv("GITHUB_REPOSITORY") != chat.REPOSITORY or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_WORKFLOW_REF") != f"{chat.REPOSITORY}/{chat.WORKFLOW_PATH}@refs/heads/main"):
        raise dns.ControllerError("Apex switches require the existing main workflow")


def durable_prerequisites(bulk_token):
    if (not bulk_token or os.getenv("APEX_DISTRIBUTED_STOP_PRIORITY") != "true"
            or os.getenv("DESEC_APEX_ATOMIC_ENABLED") != "true"):
        raise dns.ControllerError("Durable ordinary switching requires distributed priority and atomic mode")


def normalize_apex_ttl(cf, rows, store, saved, state, read_control, token):
    """Within the routine writer lock, migrate live addresses without resubmitting them."""
    payload, revision = saved
    legacy = revision == "77d4dc80e6a329c554249e1855e3530ba6fcd7bc"
    def inspect(raw):
        selected = [r for r in raw if r.get("type") in VALIDATE]
        if any(type(r.get("ttl")) is not int or r["ttl"] not in (900, TTL)
               or r.get("proxied") is not False for r in selected):
            raise dns.ControllerError("Unsupported apex TTL source")
        inventory = ordinary.inventory_rows([dict(r, ttl=TTL) for r in selected])
        return inventory, {r["id"]:r["ttl"] for r in selected}
    if not legacy and not any(r.get("type") in VALIDATE and r.get("ttl") == 900 for r in rows):
        return rows, saved
    inventory, ttls = inspect(rows)
    if (state.state != "open" or payload["phase"] != "active" or payload["retired"]
            or ordinary_state.learn([], inventory, exact=True) != payload["records"]):
        raise dns.ControllerError("Apex TTL change requires verified active inventory")
    def guard():
        guard_mutation()
        ordinary_state.check_control(state, read_control)
        if store.read() != saved:
            raise dns.ControllerError("Inventory revision changed")
    with requests.Session() as dedicated:
        ds = BulkTransport(token, dedicated, requests.RequestException)
        pair = ds.snapshot_pair()
        for k in VALIDATE:
            live = {ip for ip, (_, r) in inventory.items() if r["type"] == k}
            if not live or not pair[k] or set(pair[k].records) != live or pair[k].ttl not in (900, TTL):
                raise dns.ControllerError("Apex TTL provider inventories differ")
        guard()
        if inspect(cf.list_name(dns.DOMAIN)) != (inventory, ttls):
            raise dns.ControllerError("Cloudflare changed before TTL migration")
        patches = [{"id":id_, "ttl":TTL} for id_, value in ttls.items() if value != TTL]
        if patches:
            cf.request("POST", payload={"patches":patches})
        def verified_rows():
            latest = cf.list_name(dns.DOMAIN)
            if inspect(latest) != (inventory, dict.fromkeys(ttls, TTL)):
                raise dns.ControllerError("Cloudflare TTL readback unconfirmed")
            return latest
        guard()
        verified_rows()
        try:
            ds.reconcile_ttl(pair)
        except AtomicUpdateError as exc:
            raise dns.ControllerError("deSEC apex TTL migration unconfirmed") from exc
        guard()
        rows = verified_rows()
        if legacy:
            # CAS only in the existing active state branch. No recovery repository access.
            revision = store.save(payload, revision)
        print("Verified DNS-only apex TTL at both providers:", TTL, "addresses:", len(ttls))
        return rows, (payload, revision)


def ordinary_tick(*, emit_output=True):
    """Learn manual values and return the initial rows only if CF was not mutated."""
    guard_workflow()
    if (not ordinary_state.enabled() or os.getenv("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}
            or os.getenv("DESEC_APEX_ATOMIC_ROUTINE_ENABLED") != "true"):
        raise dns.ControllerError("Durable ordinary routine is not enabled")
    guard_mutation()
    token = os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"]
    bulk_token = os.getenv("DESEC_APEX_BULK_TOKEN")
    durable_prerequisites(bulk_token)
    cf = cloudflare.Cloudflare(token, read_attempts=1)
    state = read_issue(ordinary.ISSUE_NUMBER)
    read_control = lambda: read_issue(ordinary.ISSUE_NUMBER)
    with requests.Session() as session, ThreadPoolExecutor(max_workers=2) as pool:
        store = ordinary_state.store(session)
        reading = pool.submit(store.read)
        rows = cf.list_name(dns.DOMAIN)
        rows, saved = normalize_apex_ttl(cf, rows, store, reading.result(), state, read_control, bulk_token)
        before = ordinary.inventory_rows(rows)
        prepared = ordinary_state.prepare(store, saved, before, state, read_control)
        withdraw = state.state == "closed" and bool(ordinary.ordinary(before))
        if withdraw or prepared.retired:
            # Use one dedicated deSEC session for every read and write of
            # both families. Keep the GitHub storage connection independent.
            with requests.Session() as bulk_session:
                transport = BulkTransport(bulk_token, bulk_session, requests.RequestException)
                snapshots = transport.snapshot_pair()
                if withdraw:
                    # Learn manually re-added records before withdrawing them atomically.
                    plan = plan_switch(ordinary.ISSUE_NUMBER, state, before, snapshots,
                                       journal=prepared.journal(state), history=prepared.retired)
                    outcomes = apply_once(cf, {}, before, snapshots, plan, read_control, state,
                                          bulk_token=bulk_token, parallel_ordinary=True,
                                          bulk_transport=transport)
                    if any(status != "API verified" for status in outcomes.values()):
                        raise dns.ControllerError("Routine ordinary withdrawal unconfirmed; no further routine writes")
                    desec_addresses = {ip for values in plan.desec_targets.values() for ip in values}
                else:
                    # Existing routine controller mirrors the current live baseline.
                    # Keep removal ownership until an actual deSEC read proves it gone.
                    desec_addresses = {ip for snap in snapshots.values() if snap for ip in snap.records}
            ordinary_state.prune_retired(store, prepared, desec_addresses, state, read_control)
    if emit_output:
        ordinary.output("safe", "true")
    # Never reuse a pre-withdrawal snapshot for managed reconciliation.
    return None if withdraw else rows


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
    if step == "apply" and expected == "open":
        guard_mutation()
    bulk_token = None
    if step == "apply" and os.getenv("DESEC_APEX_ATOMIC_ENABLED") == "true":
        bulk_token = os.getenv("DESEC_APEX_BULK_TOKEN", "")
        if not bulk_token or any(character.isspace() for character in bulk_token):
            raise dns.ControllerError("Atomic mode requires dedicated bulk credentials")
    durable = number == ordinary.ISSUE_NUMBER and ordinary_state.enabled()
    if step == "apply" and ordinary_state.enabled():
        durable_prerequisites(bulk_token)
    token = os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"]
    cf = cloudflare.Cloudflare(token, read_attempts=1)
    if step == "prepare":
        ordinary_journal(number, token, state, close_time, cf, prepare=True)
        return

    # Keep the GitHub inventory and deSEC connections separate, reusing each
    # throughout the switch. No eligibility tests are added.
    with (requests.Session() if durable else nullcontext()) as state_session, (
            requests.Session() if bulk_token else nullcontext()) as bulk_session:
        transport = (BulkTransport(bulk_token, bulk_session, requests.RequestException)
                     if bulk_token else None)
        return apply_switch(number, expected, close_time, event_time, state, cf, token,
                            bulk_token, durable, state_session, bulk_transport=transport)


def apply_switch(number, expected, close_time, event_time, state, cf, token,
                 bulk_token, durable, state_session, *, bulk_transport=None):
    started = monotonic()
    apply_started_at = chat.utcnow()
    runner_ready_at = os.environ.get("APEX_SWITCH_RUNNER_READY_AT")
    # The dedicated bulk credential is sufficient for atomic switches;
    # initialize legacy per-family clients only in non-atomic mode.
    clients = {} if bulk_transport else {
        "A": ipv4.DeSECA(os.environ["DESEC_APEX_A_TOKEN"], read_attempts=1),
        "AAAA": dns.DeSEC(os.environ["DESEC_APEX_AAAA_TOKEN"], read_attempts=1)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        durable_store = ordinary_state.store(state_session) if durable else None
        cf_read = pool.submit(ordinary.inventory, cf)
        combined = pool.submit(bulk_transport.snapshot_pair) if bulk_transport else None
        reads = {} if combined else {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
        evidence = (pool.submit(durable_store.read) if durable else
                    pool.submit(ordinary_journal, number, token, state, close_time, cf, prepare=False)
                    if number == ordinary.ISSUE_NUMBER else None)
        managed = (pool.submit(managed_discovery.run, "switch", {"number": number})
                   if expected == "open" and number in MANAGED and managed_discovery.enabled()
                   else pool.submit(candidates, number, token=token)
                   if expected == "open" and number in MANAGED else None)
        before = cf_read.result()
        snapshots = combined.result() if combined else {kind: job.result() for kind, job in reads.items()}
        journal = evidence.result() if evidence else None
        if durable:
            prepared = ordinary_state.prepare(durable_store, journal, before, state,
                                               lambda: read_issue(number), explicit=True)
            journal = prepared.journal(state)
    desired = managed.result() if managed else None
    history = prepared.retired if durable else ()
    # Live Cloudflare ownership identifies every record in the normal case.
    # Historical evidence is necessary only for deSEC-only records on STOP.
    desec_only = {ip for snapshot in snapshots.values() if snapshot for ip in snapshot.records} - before.keys()
    if expected == "closed" and number in MANAGED and desec_only:
        history = historical_addresses(number)
    plan = plan_switch(number, state, before, snapshots, journal=journal, desired=desired, history=history)
    try:
        if bulk_token:
            # Capture ownership before a partial Cloudflare removal so retry
            # can remove a deSEC-only remainder without deleting strangers.
            retry_history = set(history)
            if expected == "closed" and number in MANAGED:
                retry_history.update(ip for ip, (_, row) in before.items()
                                     if row.get("comment") == MANAGED[number][row["type"]])
            outcomes, plan = retry_switch(
                cf, clients, before, snapshots, plan, lambda: read_issue(number), state,
                replan=lambda rows, current: plan_switch(number, state, rows, current,
                            journal=journal, desired=desired, history=retry_history),
                bulk_token=bulk_token, parallel_ordinary=durable, bulk_transport=bulk_transport)
        else:
            outcomes = apply_once(cf, clients, before, snapshots, plan, lambda: read_issue(number), state,
                                  bulk_token=bulk_token, parallel_ordinary=durable)
    except AtomicUpdateError as exc:
        raise dns.ControllerError(str(exc)) from None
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
    if durable and expected == "open":
        # Never admit exact subtraction while a START is incomplete. Mark
        # active only after both provider readbacks and a new issue check.
        ordinary_state.finish_start(durable_store, prepared, state, lambda: read_issue(number))
    if durable:
        timings = getattr(durable_store, "timings_ms", [])
        if timings:
            # Storage timings are diagnostic, never an eligibility check.
            metrics = {"ordinary_storage_http_ms": timings,
                       "seconds_from_issue_event_after_storage": round((chat.utcnow() - event_time).total_seconds(), 3)}
            print(json.dumps(metrics, sort_keys=True), flush=True)
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
                summary.write("\nOrdinary storage timings: " + json.dumps(metrics, sort_keys=True) + "\n")
    targets = {
        "cloudflare": {kind: sorted(ip for ip, row in plan.cloudflare_target.items()
                                    if row["type"] == kind) for kind in VALIDATE},
        "desec": plan.desec_targets,
    }
    previous = {
        "cloudflare": {kind: sorted(ip for ip, (_, row) in before.items()
                                    if row["type"] == kind) for kind in VALIDATE},
        "desec": {kind: list(snapshot.records) if snapshot else []
                  for kind, snapshot in snapshots.items()},
    }
    receipt = make_receipt(targets, previous, number, expected, event_time,
                           report["seconds_from_issue_event"])
    Path(os.environ["APEX_SWITCH_TARGET_PATH"]).write_text(json.dumps(receipt), encoding="utf-8")
    ordinary.output("applied", "true")


def publication_targets():
    receipt = json.loads(Path(os.environ["APEX_SWITCH_TARGET_PATH"]).read_text(encoding="utf-8"))
    return validate_receipt(receipt, read_event(), VALIDATE)


def audit(*, full=False):
    targets = publication_targets()
    result = authoritative(targets, report=True, full=full)
    _, _, _, event_time = read_event()
    elapsed = round((chat.utcnow() - event_time).total_seconds(), 3)
    scope = "Full authoritative convergence" if full else "Operational authoritative publication"
    status = "cryptographically verified" if result else "pending or unverified"
    message = f"{scope} {status}. Check completed {elapsed} seconds from the issue event."
    print(message, flush=True)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"\n{message}\n")
    if full:
        publication.report_recursive(targets, VALIDATE)


def publication_api_target_status(targets, cf, clients):
    """Read-only comparison of the historical receipt with the current APIs."""
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            cf_read = pool.submit(ordinary.inventory, cf)
            ds_reads = {kind: pool.submit(api.snapshot) for kind, api in clients.items()}
            rows = cf_read.result()
            states = {kind: job.result() for kind, job in ds_reads.items()}
        current_cf = {kind: VALIDATE[kind]([ip for ip, (_, row) in rows.items()
                                             if row["type"] == kind]) for kind in VALIDATE}
        same = (current_cf == targets["cloudflare"] and all(
            dns.matches(states[kind], targets["desec"][kind], TTL) for kind in VALIDATE))
        return "current" if same else "changed"
    except (dns.ControllerError, OSError, ValueError, KeyError, TypeError):
        return "unknown"


def desec_publication_timing(api, observed_at):
    """Domain timestamps are diagnostic only, not proof of apex settlement."""
    try:
        domain = api.request("GET", dns.API_DOMAIN)
        if not isinstance(domain, dict) or domain.get("name") != dns.DOMAIN:
            raise dns.ControllerError("Unexpected domain timing response")
        times = {k: chat.parsed_time(domain[k]) for k in ("published", "touched")}
        if times["published"] > times["touched"]:
            raise dns.ControllerError("Invalid deSEC domain timestamps")
        return {"status": "observed", "published": times["published"].isoformat(),
                "touched": times["touched"].isoformat(), "observed_at": observed_at().isoformat(),
                "scope": "whole-zone diagnostic; not proof of apex publication or settlement"}
    except (dns.ControllerError, chat.NotificationError, KeyError, ValueError, TypeError, OSError):
        return {"status": "unavailable", "scope": "whole-zone diagnostic"}


def publication_event_current(event):
    number, expected, close_time, event_time = event
    state = read_issue(number)
    if state.state == "unknown":
        raise dns.ControllerError("Current publication issue state is unavailable")
    if expected == "closed":
        return state.state == expected and state.closed_at == close_time
    return state.state == expected and chat.parsed_time(state.updated_at) == event_time


def wait_publication_receipt():
    """Start a read-only observer independently; fall back to the dependent job."""
    guard_workflow()
    event = read_event()
    try:
        store = chat.GitHub(*gh_credentials(), http=chat.Http(timeout=3))
        handoff = Handoff(store, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"],
                          os.environ["GITHUB_SHA"])
        receipt = handoff.wait(lambda: publication_event_current(event))
        if receipt is None:
            print("Early publication handoff not available; use dependent observer.")
            return
        validate_receipt(receipt, event, VALIDATE)
    except (chat.NotificationError, dns.ControllerError, TypeError, KeyError, ValueError):
        print("::warning::Early publication handoff unverified; use dependent observer.")
        return
    target = Path(os.environ["APEX_SWITCH_TARGET_PATH"])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(receipt), encoding="utf-8")
    ordinary.output("receipt_ready", "true")


def monitor_publication():
    guard_workflow()
    number, expected, close_time, event_time = read_event()
    receipt = json.loads(Path(os.environ["APEX_SWITCH_TARGET_PATH"]).read_text(encoding="utf-8"))
    targets = validate_receipt(receipt, (number, expected, close_time, event_time), VALIDATE)
    run_id = os.environ["GITHUB_RUN_ID"]
    if not run_id.isdecimal():
        raise dns.ControllerError("Unexpected publication workflow run identifier")
    run_url = f"https://github.com/{chat.REPOSITORY}/actions/runs/{run_id}"
    webhook = os.getenv("GOOGLE_CHAT_WEBHOOK_URL")
    chat_enabled = (os.getenv("APEX_PUBLICATION_CHAT_ENABLED") == "true"
                    and os.getenv("GITHUB_RUN_ATTEMPT") == "1")
    http = chat.Http()

    def still_current():
        return publication_event_current((number, expected, close_time, event_time))

    def target_status():
        # Existing scoped credentials; this observer invokes only API reads.
        # No API queries are added to the successful DNSSEC fast path.
        try:
            cf = cloudflare.Cloudflare(os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"], read_attempts=1)
            clients = {"A": ipv4.DeSECA(os.environ["DESEC_APEX_A_TOKEN"], read_attempts=1),
                       "AAAA": dns.DeSEC(os.environ["DESEC_APEX_AAAA_TOKEN"], read_attempts=1)}
            return publication_api_target_status(targets, cf, clients)
        except (dns.ControllerError, KeyError):
            return "unknown"

    # Neither Chat transport nor recursive visibility may hold the DNSSEC probe loop.
    def deliver(message):
        if not webhook:
            print("::warning::Publication Google Chat webhook is missing.", flush=True)
            return
        try:
            # The sender runs asynchronously; an intervening STOP can supersede
            # an earlier queued START message before the webhook request.
            if chat.deliver({"message": message}, webhook, http, authorized=still_current) is False:
                print("Publication notification skipped: event superseded.", flush=True)
                return
            print("Publication Google Chat delivery acknowledged.", flush=True)
        except (chat.NotificationError, dns.ControllerError):
            print("::warning::Publication Google Chat delivery could not be confirmed.", flush=True)

    def timing():
        try:
            return desec_publication_timing(
                ipv4.DeSECA(os.environ["DESEC_APEX_A_TOKEN"], read_attempts=1), chat.utcnow)
        except (dns.ControllerError, KeyError):
            return {"status": "unavailable", "scope": "whole-zone diagnostic"}

    with ThreadPoolExecutor(max_workers=1) as notices, ThreadPoolExecutor(max_workers=2) as background:
        recursive = None
        legacy_observed = False

        def report(stage, seconds, operational):
            nonlocal recursive, legacy_observed
            legacy_observed = legacy_observed or stage in {"operational", "full"}
            message = render_publication(receipt, stage, seconds, operational, run_url, chat.utcnow(),
                                         cloudflare_gate=True)
            print(json.dumps({"publication_stage": stage, "seconds_from_issue_event": round(seconds, 3),
                              "cloudflare_observed": operational,
                              "operational_observed": legacy_observed}), flush=True)
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
                summary.write("\n" + message + "\n")
            if chat_enabled and stage not in {"superseded", "operational"}:
                notices.submit(deliver, message)
            if stage == "cloudflare":
                recursive = background.submit(publication.report_recursive, targets, VALIDATE)

        # The receipt is proof of API readback, not authoritative propagation.
        # Announce that independently, even when an authority is very slow.
        # Do not notify for a superseded control.
        if not still_current():
            report("superseded", (chat.utcnow() - event_time).total_seconds(), False)
            return
        report("api", receipt["operation"]["api_verified_seconds"], False)
        # Ordinary values are manually trusted. The independent DNSSEC
        # watchdog remains unchanged, but #32 needs no per-switch publication
        # or recursive probes, delay rechecks, or domain timing API request.
        if number == ordinary.ISSUE_NUMBER:
            return

        domain_timing = background.submit(timing)
        result = watch(lambda *, full: authoritative(targets, report=True, full=full,
                                                       cloudflare_only=not full, background_sample=full),
                       still_current, report, elapsed=(chat.utcnow() - event_time).total_seconds(),
                       target_status=target_status, fast_until=30, foreground_stage="cloudflare")
        if result not in {"superseded", "target_changed"}:
            # Refresh recursive visibility at the final observation, even if the
            # early background sample preceded full authoritative convergence.
            if recursive is not None:
                recursive.result()
            publication.report_recursive(targets, VALIDATE)
        metric = domain_timing.result()
        print(json.dumps({"desec_domain_timing": metric}, sort_keys=True), flush=True)
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
            summary.write("\n deSEC whole-zone timing (not proof of apex settlement): "
                          + json.dumps(metric, sort_keys=True) + "\n")


def scheduled_gate():
    """Do not turn a failed explicit request into a scheduled write retry."""
    guard_workflow()
    guard_mutation()
    store = chat.GitHub(*gh_credentials())
    unseen = set(ISSUES)
    for run in issue_runs(store.get):
        number = run_issue(run.get("display_title"))
        if number in unseen:
            if run.get("conclusion") != "success" and not writer_settled(run, store.get):
                print(f"::warning::Apex switch #{number} is pending or incomplete. Scheduled DNS writes are paused.")
                return
            unseen.remove(number)
        if not unseen:
            break
    ordinary.output("allowed", "true")


if __name__ == "__main__":
    import sys

    try:
        command = sys.argv[1]
        if command == "gate":
            scheduled_gate()
        elif command == "ordinary-tick":
            ordinary_tick()
        elif command == "wait-publication-receipt":
            wait_publication_receipt()
        elif command == "monitor":
            monitor_publication()
        elif command in {"audit", "audit-full"}:
            audit(full=command == "audit-full")
        elif command == "apply":
            switch(command)
        elif command == "prepare":
            switch(command)
        else:
            raise dns.ControllerError("Unknown apex switch command")
    except (dns.ControllerError, AtomicUpdateError, chat.NotificationError, OSError, ValueError, KeyError, IndexError) as exc:
        raise SystemExit(f"Apex switch held · {exc}") from None
