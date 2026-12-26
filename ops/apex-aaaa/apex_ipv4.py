#!/usr/bin/env python3
"""Opt-in IPv4 backups in the existing serialized apex workflow.
Mirror ordinary Cloudflare apex A values alongside managed IPv4 backups.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time

import controller as c
import dual_controller as d
import chat_notify as n
from monthly_event import record_delta
import reconcile_state as m
from candidate_https import https_ok

ARTIFACT = "apex-ipv4-backup-state-v1"
OWNERSHIP_ARTIFACT = "apex-ipv4-backup-ownership-v1"
A_URL = c.API_DOMAIN + "rrsets/@/A/"
TTL = d.TTL
COMMENT = d.MANAGED_A_COMMENT

def empty():
    return {"version":1,"source_owner":d.SOURCE,"source":None,"providers":{"cloudflare":None,"desec":None},
            "control":"unknown","endpoints":None,"endpoints_verified_at":None,
            "alert":None,"pending":[],"saved_at":None,
            "baseline":None,"known_desec":[],"publication_verified":False,
            "desec_managed":None}

def validate(v):
    if isinstance(v, dict) and "source_owner" not in v:
        v = {**v, "source_owner": n.LEGACY_MANAGED_SOURCE}
    legacy_fields = {"baseline", "known_desec", "publication_verified", "desec_managed"}
    if isinstance(v, dict) and set(v) == set(empty()) - legacy_fields:
        # The first controller stored only the managed addresses for deSEC.
        providers = v.get("providers")
        if isinstance(providers, dict) and isinstance(providers.get("desec"), list):
            # This older format implicitly included the former Netlify A.
            # Import it as previously mirrored history for safe cleanup.
            managed = list(d.cf_ipv4_records(providers["desec"]))
            values = sorted(["75.2.60.5", *managed])
            v = {**v, "providers": {**providers, "desec": values},
                 "baseline": None, "known_desec": values, "publication_verified": False,
                 "desec_managed": managed}
        else:
            v = {**v, "baseline": None, "known_desec": [], "publication_verified": False,
                 "desec_managed": None}
    elif isinstance(v, dict) and set(v) == set(empty()) - {"desec_managed"}:
        v = {**v, "desec_managed": None}
    if (not isinstance(v,dict) or set(v)!=set(empty()) or type(v["version"]) is not int or v["version"]!=1
            or v["source_owner"] not in (d.SOURCE, n.LEGACY_MANAGED_SOURCE)):
        raise n.NotificationError("Invalid IPv4 checkpoint")
    if v["control"] not in ("open","closed","unknown") or not isinstance(v["providers"],dict) or set(v["providers"])!={"cloudflare","desec"}:
        raise n.NotificationError("Invalid IPv4 checkpoint")
    for values in (v["source"], v["providers"]["cloudflare"], v["desec_managed"]):
        if values is not None and (not isinstance(values, list) or list(d.cf_ipv4_records(values)) != values):
            raise n.NotificationError("Invalid managed IPv4 checkpoint addresses")
    for values in (v["baseline"], v["providers"]["desec"]):
        if values is not None and (not isinstance(values, list)
                                  or list(d.apex_ipv4_records(values)) != values):
            raise n.NotificationError("Invalid apex IPv4 checkpoint addresses")
    if (not isinstance(v["known_desec"], list)
            or list(d.apex_ipv4_records(v["known_desec"])) != v["known_desec"]
            or type(v["publication_verified"]) is not bool):
        raise n.NotificationError("Invalid IPv4 reconciliation checkpoint")
    if v["endpoints"] is None:
        if v["endpoints_verified_at"] is not None:raise n.NotificationError("Invalid IPv4 endpoints")
    else:
        if m.normalize_endpoints(v["endpoints"])!=v["endpoints"]:raise n.NotificationError("Invalid IPv4 endpoints")
        n.parsed_time(v["endpoints_verified_at"])
    if v["saved_at"] is not None:n.parsed_time(v["saved_at"])
    if v["alert"] is not None and (not isinstance(v["alert"],str) or not re.fullmatch(r"[a-f0-9]{64}",v["alert"])):
        raise n.NotificationError("Invalid IPv4 alert checkpoint")
    if not isinstance(v["pending"],list) or len(v["pending"])>8 or any(not isinstance(x,str) or not 1<=len(x)<=8000 for x in v["pending"]):
        raise n.NotificationError("Invalid IPv4 notification queue")
    if v["source_owner"] != d.SOURCE:
        v = {**v, "source_owner": d.SOURCE, "source": None}
    return v

class Store(m.Store):
    def __init__(self,token,repository_id,http=None):
        n.GitHub.__init__(self,token,repository_id,http,artifact_name=ARTIFACT,validator=validate)


class OwnershipStore(m.OwnershipStore):
    def __init__(self, token, repository_id, http=None):
        super().__init__(token, repository_id, http, artifact_name=OWNERSHIP_ARTIFACT, validator=validate)


@dataclass(frozen=True)
class CFIPv4State:
    records: tuple[d.CFRecord, ...]
    ready: bool
    baseline: tuple[str, ...]

    def matches(self,desired):
        return self.ready and tuple(sorted(r.address for r in self.records))==desired

class CloudflareA(d.Cloudflare):
    def apex_snapshot(self, *, rows=None):
        apex = [r for r in (self.list_name(c.DOMAIN) if rows is None else rows)
                if r.get("type") == "A"]
        if not d.apex_a_ready(apex):
            raise d.CFError("CF_CONFIG_GUARD")
        if (any(not isinstance(r.get("id"), str) or not re.fullmatch(r"[0-9a-f]{32}", r["id"]) for r in apex)
                or len({r["id"] for r in apex}) != len(apex)):
            raise d.CFError("CF_API_RESPONSE")
        baseline = tuple(sorted(r["content"] for r in apex if r.get("comment") != COMMENT))
        backups = tuple(sorted((d.CFRecord(r["id"], r["content"], TTL, False)
                                for r in apex if r.get("comment") == COMMENT), key=lambda r: r.id))
        return CFIPv4State(backups, True, baseline)

    def snapshot(self):
        if not self.source_ready():
            raise d.CFError("CF_CONFIG_GUARD")
        return self.apex_snapshot()
    def replace(self,initial,desired,*,guard=None,stop=False):
        desired=d.cf_ipv4_records(desired)
        if stop and (desired or guard is None):
            raise d.CFError("CF_SCOPE_GUARD")
        snapshot = self.apex_snapshot if stop else self.snapshot
        current=snapshot()
        if current!=initial:raise d.CFError("CF_CONCURRENT_CHANGE")
        if set(desired) & set(current.baseline):raise d.CFError("CF_SCOPE_GUARD")
        if current.matches(desired):return False
        existing={r.address:r for r in current.records}
        deletes=[{"id":r.id} for ip,r in existing.items() if ip not in desired]
        posts=[{"type":"A","name":c.DOMAIN,"content":ip,"ttl":TTL,"proxied":False,"comment":COMMENT}
               for ip in desired if ip not in existing]
        if guard is None or not guard():raise d.CFError("CF_CONCURRENT_CHANGE")
        self.request("POST",payload={"deletes":deletes,"patches":[],"posts":posts})
        try:after=snapshot()
        except c.ControllerError as exc:raise d.CFError("CF_API_WRITE_VERIFY",uncertain=True) from exc
        if after.baseline != current.baseline or not after.matches(desired):
            raise d.CFError("CF_API_WRITE_VERIFY", uncertain=True)
        return True

class DeSECA(c.DeSEC):
    """Use the shared deSEC API client, scoped to the apex A RRset."""

    rrset_url = A_URL
    credential_name = "DESEC_APEX_A_TOKEN"

    def __init__(self, token, session=None, sleep=None, *, read_attempts=4):
        super().__init__(token, session, sleep=sleep or time.sleep, read_attempts=read_attempts)

    @staticmethod
    def assert_payload(payload):
        if not isinstance(payload, list) or len(payload) != 1 or not isinstance(payload[0], dict):
            raise c.ControllerError("DESEC_A_SCOPE_GUARD")
        item = payload[0]
        if (set(item) - {"subname", "type", "ttl", "records"} or item.get("subname") != ""
                or item.get("type") != "A" or item.get("ttl", TTL) != TTL):
            raise c.ControllerError("DESEC_A_SCOPE_GUARD")
        records = d.apex_ipv4_records(item.get("records"))
        if records and (type(item.get("ttl")) is not int or item["ttl"] != TTL):
            raise c.ControllerError("DESEC_A_SCOPE_GUARD")

    def snapshot(self):
        rrset = self.request("GET", self.rrset_url)
        if rrset is None:
            return None
        if (not isinstance(rrset, dict) or rrset.get("domain", c.DOMAIN) != c.DOMAIN
                or rrset.get("subname") != "" or rrset.get("type") != "A"):
            raise c.ControllerError("DESEC_A_CONFIG_GUARD")
        try:
            records = d.apex_ipv4_records(rrset.get("records"))
        except c.ControllerError as exc:
            raise c.ControllerError("DESEC_A_CONFIG_GUARD") from exc
        ttl, touched = rrset.get("ttl"), rrset.get("touched")
        if type(ttl) is not int or not 1 <= ttl <= 86400 or (
                touched is not None and not isinstance(touched, str)):
            raise c.ControllerError("DESEC_A_RESPONSE")
        return c.Snapshot(records, ttl, touched)

    def replace(self, initial, desired, guard):
        desired = d.apex_ipv4_records(desired)
        current = self.snapshot()
        if current != initial:
            raise c.ControllerError("DESEC_A_CONCURRENT_CHANGE")
        if c.matches(current, desired, TTL):
            return False
        if not guard():
            raise c.ControllerError("DESEC_A_CONTROL_HOLD")
        item = {"subname": "", "type": "A", "records": list(desired)}
        if desired:
            item["ttl"] = TTL
        self.request("PATCH", c.API_BULK, [item])
        try:
            after = self.snapshot()
        except c.ControllerError as exc:
            raise c.ApiError("DESEC_A_WRITE_VERIFY", uncertain=True) from exc
        if not c.matches(after, desired, TTL):
            raise c.ApiError("DESEC_A_WRITE_VERIFY", uncertain=True)
        return True


def validate_ipv4_candidate(addresses):
    try:
        addresses = d.cf_ipv4_records(addresses)
    except c.ControllerError:
        return "A_HTTPS_HOLD"
    if not addresses:
        return "A_HTTPS_HOLD"
    with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
        if not all(pool.map(https_ok, addresses)):
            return "A_HTTPS_HOLD"
    return None


def observe(state, now, sleep=None, diagnostics=None, *, allow_closed_history=False, explicit_start=False,
            initial_discovery=None):
    details = {} if diagnostics is None else diagnostics
    action, desired, reason = d.observe_managed_source(
        state, now, details, rrtype="A", validate_candidate=validate_ipv4_candidate, sleep=sleep,
        allow_closed_history=allow_closed_history, explicit_start=explicit_start,
        initial_discovery=initial_discovery)
    return action, desired, reason, len(details["rounds"])


def run(state,apply=False,*,environ=None,reader=None,cf_api=None,ds_api=None,invalidate=None,now=None,observer=observe,
        restore_ownership=None,mirror_only=False,bulk=None,probe_runner=None):
    env=os.environ if environ is None else environ
    now=now or datetime.now(timezone.utc);state=deepcopy(validate(state))
    reader=reader or (lambda:c.read_maintenance_state(env.get("GITHUB_TOKEN","")))
    maintenance=c.checked_maintenance(reader)
    result={"rrtype":"A","source_query":d.SOURCE,"ttl":TTL,"mode":"apply" if apply else "observe",
            "control":maintenance.state,"status":"HOLD","action":"hold","reason":"A_CONTROL_HOLD","rounds":0,
            "backup_addresses":[],"providers":{"cloudflare":"RETAINED","desec":"RETAINED"}}
    if maintenance.state not in ("open","closed"):return result,state
    if env.get("MAINTENANCE_REQUEST") == "true" and maintenance.state != "closed":
        return result,state
    if apply and (env.get("APEX_A_BACKUP_MODE")!="enabled" or env.get("EXCLUSIVE_APEX_A_OWNER")!="true" or env.get("APEX_AAAA_DUAL_MODE")!="enabled" or env.get("EXCLUSIVE_APEX_AAAA_OWNER")!="true"):
        return result,state
    if mirror_only:
        action, desired, reason, rounds = "hold", (), "DUAL_BASELINE_MIRROR", 0
    elif maintenance.state == "closed":
        action, desired, reason, rounds = "withdraw", (), "DUAL_STOP", 0
        if bulk is None:
            state["source"] = None
    elif observer is observe:
        details = {}
        import managed_discovery
        if probe_runner is not None or (apply and managed_discovery.enabled()):
            probe = probe_runner or managed_discovery.run
            proof = probe("A", {"state": state, "now": n.stamp(now)})
            state.update(proof["state"])
            details = proof["diagnostics"]
            action, desired, reason, rounds = proof["answer"]
        else:
            action, desired, reason, rounds = observe(state, now, diagnostics=details)
        result["bootstrap_diagnostics"] = details["bootstrap_diagnostics"]
    else:
        action, desired, reason, rounds = observer(state, now)
    desired=d.cf_ipv4_records(desired)
    result.update(action=action,reason=reason,rounds=rounds,backup_addresses=list(desired))
    if not apply:
        if action != "hold":
            result["status"] = "OBSERVE"
        return result, state
    if (cf_api is None and not env.get("CLOUDFLARE_APEX_AAAA_TOKEN")) or (ds_api is None and not env.get("DESEC_APEX_A_TOKEN")):
        result.update(status="HOLD",reason="A_CREDENTIALS_MISSING");return result,state
    cf_api=cf_api or CloudflareA(env["CLOUDFLARE_APEX_AAAA_TOKEN"])
    ds_api=ds_api or DeSECA(env["DESEC_APEX_A_TOKEN"])
    force_stop = not mirror_only and maintenance.state == "closed" and (
        state["control"] != "closed" or env.get("MAINTENANCE_REQUEST") == "true")
    cf_down = action == "withdraw" and reason == "DUAL_DNS_DOWN"
    prior_verified_desec = state["providers"]["desec"]
    try:
        cf_initial = (bulk.initial_cf_snapshot(cf_api) if bulk is not None else cf_api.apex_snapshot())
        baseline = cf_initial.baseline
    except d.CFError as exc:
        unavailable = exc.code in {"CF_API_TRANSPORT", "CF_API_HTTP_500", "CF_API_HTTP_502",
                                   "CF_API_HTTP_503", "CF_API_HTTP_504"}
        if not (cf_down and unavailable and state["baseline"] is not None):
            result["providers"]["cloudflare"] = exc.code
            return result, state
        cf_initial = None
        baseline = tuple(state["baseline"])

    previous_baseline = state["baseline"] or []
    result["ordinary_addresses"] = list(baseline)
    state["baseline"] = list(baseline)
    if action == "hold":
        # Leave the managed addresses in place while ordinary reconciliation
        # uses the fresh baseline. Wait if their last placement is unverified.
        if state["desec_managed"] is None or state["providers"]["desec"] is None:
            return result, state
        desired = tuple(state["desec_managed"])
    # An ordinary address takes precedence over the discovered source.
    desired = tuple(address for address in desired if address not in baseline)
    desec_target = d.apex_ipv4_records(sorted({*baseline, *desired}))
    managed_cf = {r.address for r in cf_initial.records} if cf_initial else set()
    known_managed = {*managed_cf, *(state["desec_managed"] or ())}
    managed_changes = {}
    record_changes = {}
    known_desec = {*baseline, *previous_baseline, *managed_cf, *desired, *state["known_desec"],
                   *(state["providers"]["desec"] or ())}
    if action != "hold":
        result["backup_addresses"] = list(desired)
    if not mirror_only:
        state["control"] = maintenance.state
    need_cf = action != "hold" and not cf_down and not cf_initial.matches(desired)
    need_ds = force_stop or state["providers"]["desec"] != list(desec_target)
    guard = lambda: c.checked_maintenance(reader).state == maintenance.state
    if need_cf or need_ds:
        if invalidate is None or not guard():
            result.update(reason="A_STATE_OR_CONTROL_HOLD")
            return result, state
        managed_change = action != "hold" and (
            need_cf or state["desec_managed"] != list(desired))
        if cf_initial is not None and managed_change:
            try:
                current_cf = cf_api.apex_snapshot() if maintenance.state == "closed" else cf_api.snapshot()
                if current_cf != cf_initial:
                    raise d.CFError("CF_CONCURRENT_CHANGE")
            except d.CFError as exc:
                result["providers"]["cloudflare"] = exc.code
                return result, state
        try:
            invalidate()
        except (n.NotificationError, OSError):
            result.update(reason="A_STATE_INVALIDATION_FAILED")
            return result, state
        state["publication_verified"] = False
        if need_cf:
            state["providers"]["cloudflare"] = None
        if need_ds:
            state["providers"]["desec"] = None

    def error_code(exc):
        code = str(exc)
        if re.fullmatch(r"(?:CF|DESEC_A)_[A-Z0-9_]{1,80}", code):
            return code
        if isinstance(exc, c.ApiError):
            return d.ds_error(exc)["code"]
        return "API_UNCONFIRMED"

    def bulk_guard():
        if not guard():
            return False
        if cf_down:
            from routine_atomic import emergency_guard
            return emergency_guard(cf_api.apex_snapshot, baseline, cached=cf_initial is None, error=d.CFError)
        latest = cf_api.apex_snapshot()
        return latest.ready and latest.baseline == baseline and latest.matches(desired)

    def removal_guard(initial):
        from routine_atomic import emergency_removal
        return emergency_removal(initial, desec_target, known_managed,
                                 prior_verified_desec, cached=cf_initial is None)

    def invalidate_drift():
        if invalidate is None:
            raise c.ControllerError("Missing state invalidation")
        state["providers"]["desec"] = None
        state["publication_verified"] = False
        invalidate()

    def reconcile_desec():
        joined_initial = None
        if bulk is not None:
            try:
                joined_initial = bulk.initial_snapshot("A", needs_read=need_ds, reader=ds_api.snapshot)
            except c.ControllerError as exc:
                return error_code(exc)
        if not need_ds:
            if bulk is None:
                return "CHECKPOINT_VERIFIED"
            try:
                outcome = bulk.join("A", target=desec_target, initial=joined_initial, needs_read=False,
                                    reader=ds_api.snapshot, guard=bulk_guard, invalidate=invalidate_drift,
                                    removal_guard=removal_guard if cf_down else None)
                return "API_VERIFIED" if outcome["api_verified"] else "CHECKPOINT_VERIFIED"
            except c.ControllerError as exc:
                return error_code(exc)
        try:
            initial = joined_initial if bulk is not None else ds_api.snapshot()
            current = initial.records if initial else ()
            unknown = set(current) - known_desec
            unresolved = m.unrecognized(unknown, restore_ownership)
            if unresolved:
                result["unrecognized_desec_addresses"] = sorted(unresolved)
                return "DESEC_A_UNMANAGED_ADDRESSES"
            if unknown:
                result["recovered_desec_ownership"] = sorted(unknown)
            # Keep previous and proposed values recognizable after a retry.
            state["known_desec"] = sorted({*current, *desec_target})

            def desec_guard():
                return guard() and (cf_initial is None or cf_api.apex_snapshot().baseline == baseline)

            if bulk is not None:
                outcome = bulk.join("A", target=desec_target, initial=initial, needs_read=True,
                                    reader=ds_api.snapshot, guard=bulk_guard, invalidate=invalidate_drift,
                                    removal_guard=removal_guard if cf_down else None)
            else:
                outcome = d.retry_desec_change(
                    lambda: {"api_verified": True, "changed": ds_api.replace(initial, desec_target, desec_guard)},
                    ds_api, initial, desec_target, desec_guard)
            state["known_desec"] = list(desec_target)
            managed_added = set(desired) - set(current)
            managed_removed = set(current) & (known_managed - set(desired) - set(baseline))
            if action != "hold" and outcome["changed"]:
                if managed_added or managed_removed:
                    record_changes["deSEC"] = (len(managed_added), len(managed_removed))
                    managed_changes["desec"] = action
                elif desired and initial is not None and initial.ttl != TTL:
                    record_changes["deSEC"] = (1, 0)
            return "API_CHANGED_VERIFIED" if outcome["changed"] else "API_VERIFIED"
        except c.ControllerError as exc:
            return error_code(exc)

    def reconcile_cloudflare():
        if bulk is not None:
            try:
                changed = bulk.join_cloudflare(
                    "A", initial=cf_initial, target=desired, change=need_cf,
                    reader=cf_api.snapshot if need_cf and maintenance.state != "closed" else cf_api.apex_snapshot,
                    request=cf_api.request, guard=guard, comment=COMMENT)
                if changed:
                    record_changes["Cloudflare"] = record_delta(managed_cf, desired, changed)
                    return "API_CHANGED_VERIFIED"
            except c.ControllerError as exc:
                return error_code(exc)
        if cf_down:
            return "RETAINED_DNS_DOWN"
        if action == "hold":
            return "RETAINED"
        if not need_cf or bulk is not None:
            return "API_VERIFIED"
        try:
            changed = d.safe_cf_replace(cf_api, cf_initial, desired, guard, stop=maintenance.state == "closed")
            record_changes["Cloudflare"] = record_delta(managed_cf, desired, changed)
            return "API_CHANGED_VERIFIED" if changed else "API_VERIFIED"
        except c.ControllerError as exc:
            return error_code(exc)

    # Classify deSEC values before removing Cloudflare's ownership metadata.
    # The writes may still finish independently when a provider is unavailable.
    if bulk is not None:
        cf_result = reconcile_cloudflare()
        ds_result = (reconcile_desec() if cf_result in
                     {"API_VERIFIED", "API_CHANGED_VERIFIED", "RETAINED", "RETAINED_DNS_DOWN"} else "RETAINED")
    else:
        ds_result = reconcile_desec()
        cf_result = reconcile_cloudflare()
    result["providers"] = {"cloudflare": cf_result, "desec": ds_result}
    if cf_result == "API_CHANGED_VERIFIED":
        managed_changes["cloudflare"] = action
    result["managed_changes"] = managed_changes
    result["monthly_record_changes"] = record_changes
    valid = {"API_CHANGED_VERIFIED", "API_VERIFIED", "CHECKPOINT_VERIFIED"}
    if cf_result in valid:
        state["providers"]["cloudflare"] = list(desired)
    if ds_result in valid:
        state["providers"]["desec"] = list(desec_target)
        state["desec_managed"] = list(desired)
    complete = ds_result in valid and (cf_result in valid or cf_down)
    if action == "hold":
        result["status"] = "HOLD"
    else:
        result["status"] = ("STOPPED" if maintenance.state == "closed" else
                            "ACTIVE" if action == "sync" else "AUTO_WITHDRAWN") if complete else "PARTIAL"
    return result,state

def verify_publication(expected, sleep=time.sleep, *, rrtype="A"):
    """Read the signed apex RRset directly from every published nameserver."""
    names = (*c.CF_NS, *c.DESEC_NS)
    endpoints, trusted = c.discover()
    if not trusted or any(not endpoints.get(name) for name in names):
        print(f"Apex {rrtype} publication audit: authoritative nameserver discovery uncertain", flush=True)
        return False
    targets = [(name, ip) for name in names for ip in endpoints[name]]

    def probe(target):
        name, ip = target
        answer, signed = d.probe(ip, c.OWNER, rrtype=rrtype)
        expected_state = "healthy" if expected else "nodata"
        return {"nameserver": name, "endpoint": ip, "addresses": list(answer.records),
                "answer_state": answer.state, "signed": signed,
                "verified": signed and answer.state == expected_state and answer.records == expected}

    for attempt in range(3):
        if attempt:
            sleep(5)
        with ThreadPoolExecutor(max_workers=min(12, len(targets))) as pool:
            rows = list(pool.map(probe, targets))
        audit_key = "ipv4_authoritative_audit" if rrtype == "A" else "ipv6_authoritative_audit"
        print(json.dumps({audit_key: rows}, sort_keys=True), flush=True)
        if all(row["verified"] for row in rows):
            return True
    return False


def notification_result(result):
    """Translate managed A state to the same notification contract as AAAA."""
    providers = {}
    changes = result.get("managed_changes", {})
    for name, tag in (("cloudflare", "CF"), ("desec", "DESEC")):
        code = result["providers"][name]
        if code in ("API_VERIFIED", "API_CHANGED_VERIFIED", "CHECKPOINT_VERIFIED"):
            providers[name] = d.status(tag + "_VERIFIED", verified=True, changed=name in changes,
                action=changes.get(name), verification="CHECKPOINT" if code == "CHECKPOINT_VERIFIED" else "API")
        elif code == "RETAINED":
            providers[name] = d.status(tag + "_RETAINED")
        elif code == "RETAINED_DNS_DOWN":
            providers[name] = d.status("CF_RETAINED_DNS_DOWN")
        else:
            providers[name] = d.status(code if code in n.PROVIDER_REASONS else tag + "_UNCONFIRMED")
    if result["reason"] == "A_CREDENTIALS_MISSING":
        providers = {name: d.status(tag + "_API_MISSING") for name, tag in (
            ("cloudflare", "CF"), ("desec", "DESEC"))}
    reason = {"A_CONTROL_HOLD": "DUAL_CONTROL_HOLD", "A_STATE_OR_CONTROL_HOLD": "DUAL_STATE_HOLD",
              "A_STATE_INVALIDATION_FAILED": "DUAL_STATE_HOLD"}.get(result["reason"], result["reason"])
    verified = result["status"] in {"ACTIVE", "STOPPED", "AUTO_WITHDRAWN"}
    return {"domain": c.DOMAIN, "rrtype": "A", "subname": "", "dual_provider": True,
            "mode": result["mode"], "source_query": result["source_query"], "maintenance": {"state": result["control"]},
            "target_ttl": TTL, "destinations_verified": verified, "providers": providers,
            "notification_reason": reason, "bootstrap_diagnostics": result.get("bootstrap_diagnostics", {}),
            "decision": {"action": result["action"], "reason": reason, "records": result["backup_addresses"]}}



def main(argv=None, *, bulk=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--apply",action="store_true");p.add_argument("--prune",action="store_true")
    p.add_argument("--result-file")
    p.add_argument("--mirror-only", action="store_true")
    args=p.parse_args(argv)
    started = time.monotonic()
    trusted=os.getenv("GITHUB_REPOSITORY")==n.REPOSITORY and os.getenv("GITHUB_REF")=="refs/heads/main" and os.getenv("GITHUB_WORKFLOW_REF")==n.REPOSITORY+"/"+n.WORKFLOW_PATH+"@refs/heads/main"
    if (args.apply or args.prune) and not trusted:raise SystemExit("IPv4 writes restricted to the existing main workflow")
    if args.prune:
        credentials = (os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"])
        Store(*credentials).prune()
        OwnershipStore(*credentials).prune()
        return 0
    store = owner_store = None
    if args.apply:
        try:
            credentials = (os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"])
            store = Store(*credentials)
            owner_store = OwnershipStore(*credentials)
            saved,_=store.restore()
        except (n.NotificationError,c.ControllerError,ValueError,OSError):
            print("IPv4 checkpoint unavailable; no DNS writes authorized");return 1
    else:saved=None
    before=deepcopy(saved if saved is not None else empty())
    invalidated=False
    def invalidate():
        nonlocal invalidated
        store.invalidate();invalidated=True
    result,state=run(before,args.apply,invalidate=invalidate if store else None,
                     restore_ownership=owner_store.restore_records if owner_store else None,
                     mirror_only=args.mirror_only, bulk=bulk)
    print(json.dumps(result,sort_keys=True),flush=True)
    if not args.apply:
        return 0 if result["status"] == "OBSERVE" else 1
    publication_required = result["status"] in ("ACTIVE", "STOPPED")
    if publication_required and not state["publication_verified"]:
        state["publication_verified"] = verify_publication(tuple(state["providers"]["desec"]))
    if args.result_file:
        report = notification_result(result)
        report["monthly_record_changes"] = result.get("monthly_record_changes", {})
        report["duration_ms"] = round((time.monotonic() - started) * 1000)
        report["observed_at"] = n.stamp(datetime.now(timezone.utc))
        path = Path(args.result_file)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf8")
        temporary.replace(path)
    # Drain any legacy notifications already queued before the shared rollout.
    sent=0
    for message in state["pending"][:2]:
        try:n.deliver({"message":message},os.getenv("GOOGLE_CHAT_WEBHOOK_URL",""),store.http)
        except n.NotificationError:break
        state["pending"].pop(0);sent+=1
    if invalidated or before!=state or state["saved_at"] is None or (datetime.now(timezone.utc)-n.parsed_time(state["saved_at"])).total_seconds()>=86400:
        state["saved_at"]=n.stamp(datetime.now(timezone.utc))
        path=Path(os.environ["IPV4_STATE_PATH"])
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(validate(state),sort_keys=True)+"\n",encoding="utf8")
        with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as f:
            f.write("persist_ipv4=true\n")
            if result["providers"]["desec"] in {"API_VERIFIED", "API_CHANGED_VERIFIED", "CHECKPOINT_VERIFIED"}:
                f.write("persist_ipv4_ownership=true\n")
    print(json.dumps({"ipv4_authoritative_verified": state["publication_verified"],
                      "legacy_chat_delivered": sent, "legacy_chat_pending": len(state["pending"])}))
    # As in the AAAA step, the shared notifier classifies reported HOLD and
    # provider errors. A process error still produces a failed step outcome.
    return 0

if __name__=="__main__":sys.exit(main())
