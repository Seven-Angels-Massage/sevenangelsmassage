#!/usr/bin/env python3
"""Gated dual-provider apex AAAA reconciliation. Never writes apex A, www or the source hostname."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import sys
import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import requests

import controller as c
import chat_notify as n
from monthly_event import record_delta
import reconcile_state as memory
from candidate_https import https_ok
import ipv6_witness

TTL = 900
# Run 47932522886 verified these four ordinary apex records at deSEC before
# Bunny rotated them out. Recover this specific lost checkpoint during rollout.
RETIRED_BUNNY_AAAA_RECOVERY = frozenset({
    "2400:52e0:1500::1093:1", "2400:52e0:1500::1095:1",
    "2400:52e0:1500::1096:1", "2400:52e0:1500::715:1",
})
RECOVERY_START = datetime(2026, 12, 7, 22, 18, tzinfo=timezone.utc)
RECOVERY_END = datetime(2026, 12, 9, tzinfo=timezone.utc)
SOURCE = memory.SOURCE_NAME
SOURCE_OWNER = dns.name.from_text(SOURCE)
ZONE_ID = "71c82fe983658e4aea213fc38acfe425"
CF_URL = f"https://api.cloudflare.com/client/v4/zones/{ZONE_ID}/dns_records"
MANAGED_A_COMMENT = "SAM managed apex IPv4 backup"
MANAGED_AAAA_COMMENT = "SAM managed apex IPv6 backup"
SOURCE_CNAME = n.MANAGED_SOURCE_TARGET
CF_ATTEMPTS = 4
HEALTHY_START_INTERVAL = 0.7  # Explicit START only; routine/outage cadence stays at five seconds.
ROOTS = ("198.41.0.4", "192.33.4.12")


def cf_ipv4_records(values):
    if not isinstance(values, (list, tuple)):
        raise c.ControllerError("Invalid Cloudflare IPv4 set")
    result = []
    for value in values:
        try:
            ip = c.ipaddress.IPv4Address(value)
        except (ValueError, TypeError) as exc:
            raise c.ControllerError("Invalid Cloudflare IPv4 address") from exc
        if not isinstance(value, str) or not ip.is_global or ip.is_multicast:
            raise c.ControllerError("Invalid public IPv4 source address")
        result.append(str(ip))
    return tuple(sorted(set(result)))


def apex_ipv4_records(values):
    """Normalize public IPv4 addresses without assuming their hosting provider."""
    if not isinstance(values, (list, tuple)):
        raise c.ControllerError("Invalid apex IPv4 set")
    addresses = []
    for value in values:
        try:
            address = c.ipaddress.IPv4Address(value)
        except (ValueError, TypeError) as exc:
            raise c.ControllerError("Invalid apex IPv4 address") from exc
        if not isinstance(value, str) or not address.is_global or address.is_multicast:
            raise c.ControllerError("Invalid public apex IPv4 address")
        addresses.append(str(address))
    if len(set(addresses)) != len(addresses):
        raise c.ControllerError("Duplicate apex IPv4 address")
    return tuple(sorted(addresses))


def apex_a_ready(rows):
    """Allow an empty apex or DNS-only A records, with managed addresses tagged."""
    if any(r.get("proxied") is not False or r.get("ttl") != TTL for r in rows):
        return False
    managed = [r.get("content") for r in rows if r.get("comment") == MANAGED_A_COMMENT]
    try:
        apex_ipv4_records([r.get("content") for r in rows])
        return len(cf_ipv4_records(managed)) == len(managed)
    except c.ControllerError:
        return False


class CFError(c.ControllerError):
    def __init__(self, code, uncertain=False):
        super().__init__(code)
        self.code = code
        self.uncertain = uncertain


@dataclass(frozen=True)
class CFRecord:
    id: str
    address: str
    ttl: int
    proxied: bool


@dataclass(frozen=True)
class CFState:
    records: tuple[CFRecord, ...]
    ready: bool
    baseline: tuple[str, ...] = ()

    def matches(self, desired):
        return (self.ready and tuple(sorted(r.address for r in self.records)) == desired
                and all(r.ttl == TTL and not r.proxied for r in self.records))


class Cloudflare:
    """Scope every request to one fixed zone, and every write to exact apex AAAA."""
    def __init__(self, token, session=None, sleep=time.sleep, *, read_attempts=CF_ATTEMPTS):
        if not token or "\r" in token or "\n" in token:
            raise CFError("CF_API_MISSING")
        self.token = token
        self.session = session or requests.Session()
        self.sleep = sleep
        self.read_attempts = read_attempts

    def request(self, method, *, name=None, payload=None, page=1):
        if (method == "GET" and name in (c.DOMAIN, SOURCE) and payload is None
                and type(page) is int and page >= 1):
            url = CF_URL
            params = {"name": name, "per_page": 100, "page": page}
        elif method == "POST" and name is None and isinstance(payload, dict) and page == 1:
            url, params = CF_URL + "/batch", None
            from apex_priority import guard_mutation
            guard_mutation()
        else:
            raise CFError("CF_SCOPE_GUARD")
        attempts = self.read_attempts if method == "GET" else 1
        for i in range(attempts):
            try:
                response = self.session.request(method, url, params=params, json=payload,
                    headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"},
                    timeout=(3, 5), allow_redirects=False, verify=True)
            except requests.RequestException as exc:
                if i + 1 < attempts:
                    self.sleep(1)
                    continue
                raise CFError("CF_API_TRANSPORT", uncertain=method == "POST") from exc
            status = response.status_code
            if status in (500, 502, 503, 504) and i + 1 < attempts:
                self.sleep(1)
                continue
            # Do not retry rate limits, authentication failures, or ambiguous writes.
            if status not in (200, 201):
                raise CFError(f"CF_API_HTTP_{status}" if 100 <= status <= 599 else "CF_API_RESPONSE",
                              uncertain=method == "POST" and status >= 500)
            try:
                data = response.json()
            except ValueError as exc:
                raise CFError("CF_API_RESPONSE", uncertain=method == "POST") from exc
            if not isinstance(data, dict) or data.get("success") is not True:
                raise CFError("CF_API_RESPONSE", uncertain=method == "POST")
            return data
        raise CFError("CF_API_TRANSPORT")

    def list_name(self, name):
        rows, ids = [], set()
        page, expected = 1, None
        while True:
            data = self.request("GET", name=name, page=page)
            part, info = data.get("result"), data.get("result_info")
            if (not isinstance(part, list) or not isinstance(info, dict)
                    or type(info.get("total_pages")) is not int or type(info.get("total_count")) is not int
                    or info["total_pages"] < 0 or info["total_count"] < 0
                    or info.get("page", page) != page or info.get("count", len(part)) != len(part)
                    or any(not isinstance(row, dict) or row.get("name") != name for row in part)):
                raise CFError("CF_API_RESPONSE")
            revision = info["total_pages"], info["total_count"]
            if expected is not None and revision != expected:
                raise CFError("CF_CONCURRENT_CHANGE")
            expected = revision
            for row in part:
                record_id = row.get("id")
                if not isinstance(record_id, str) or record_id in ids:
                    raise CFError("CF_API_RESPONSE")
                ids.add(record_id)
            rows.extend(part)
            if page >= expected[0]:
                if len(rows) != expected[1]:
                    raise CFError("CF_API_RESPONSE")
                return rows
            if not part or len(rows) >= expected[1]:
                raise CFError("CF_API_RESPONSE")
            page += 1

    def apex_snapshot(self, *, rows=None):
        apex = [row for row in (self.list_name(c.DOMAIN) if rows is None else rows)
                if row.get("type") == "AAAA"]
        records = []
        baseline = []
        ids = set()
        for row in apex:
            identifier, ttl, proxied = row.get("id"), row.get("ttl"), row.get("proxied")
            if (not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier)
                    or type(ttl) is not int or not 1 <= ttl <= 86400 or type(proxied) is not bool):
                raise CFError("CF_API_RESPONSE")
            try:
                address = c.ipv6_records([row.get("content")])[0]
            except (c.ControllerError, IndexError) as exc:
                raise CFError("CF_API_RESPONSE") from exc
            ids.add(identifier)
            if row.get("comment") == MANAGED_AAAA_COMMENT:
                records.append(CFRecord(identifier, address, ttl, proxied))
            else:
                if ttl != TTL or proxied:
                    raise CFError("CF_CONFIG_GUARD")
                baseline.append(address)
        values = [r.address for r in records] + baseline
        if len(ids) != len(apex) or len(set(values)) != len(values):
            raise CFError("CF_API_RESPONSE")
        return CFState(tuple(sorted(records, key=lambda r: r.id)), True, tuple(sorted(baseline)))

    def source_ready(self):
        cn = [r for r in self.list_name(SOURCE) if r.get("type") in {"A", "AAAA", "CNAME"}]
        return (len(cn) == 1 and cn[0].get("name") == SOURCE and cn[0].get("type") == "CNAME"
                and cn[0].get("content") == SOURCE_CNAME and cn[0].get("proxied") is True)

    def snapshot(self):
        apex = self.apex_snapshot()
        return CFState(apex.records, self.source_ready(), apex.baseline)

    def replace(self, initial, desired, *, guard=None, stop=False):
        """Read again before the batch; never use arbitrary IDs or modify A/www/source."""
        desired = c.ipv6_records(desired)
        if stop and (desired or guard is None):
            raise CFError("CF_SCOPE_GUARD")
        snapshot = self.apex_snapshot if stop else self.snapshot
        current = snapshot()
        if current != initial:
            raise CFError("CF_CONCURRENT_CHANGE")
        if not current.ready:
            raise CFError("CF_CONFIG_GUARD")
        if set(desired) & set(current.baseline):
            raise CFError("CF_SCOPE_GUARD")
        if current.matches(desired):
            return False
        remaining = set(desired)
        deletes, patches, posts = [], [], []
        for row in current.records:
            if row.address not in remaining:
                deletes.append({"id": row.id})
            else:
                remaining.remove(row.address)
                if row.ttl != TTL or row.proxied:
                    patches.append({"id": row.id, "type": "AAAA", "name": c.DOMAIN,
                                    "content": row.address, "ttl": TTL, "proxied": False})
        for address in sorted(remaining):
            posts.append({"type": "AAAA", "name": c.DOMAIN, "content": address,
                          "ttl": TTL, "proxied": False, "comment": MANAGED_AAAA_COMMENT})
        # The batch is constructed solely from the fresh validated apex AAAA read.
        if guard is not None and not guard():
            raise CFError("CF_CONCURRENT_CHANGE")
        self.request("POST", payload={"deletes": deletes, "patches": patches, "posts": posts})
        try:
            after = snapshot()
        except c.ControllerError as exc:
            raise CFError("CF_API_WRITE_VERIFY", uncertain=True) from exc
        if after.baseline != current.baseline or not after.matches(desired):
            raise CFError("CF_API_WRITE_VERIFY", uncertain=True)
        return True


def probe(address, owner, rrtype="AAAA"):
    """Direct authoritative lookup, not a cached recursive answer."""
    query = dns.message.make_query(owner, rrtype, want_dnssec=True)
    kind = dns.rdatatype.from_text(rrtype)
    query.flags &= ~dns.flags.RD
    try:
        try:
            response = dns.query.udp(query, address, timeout=c.DNS_TIMEOUT)
            if response.flags & dns.flags.TC:
                response = dns.query.tcp(query, address, timeout=c.DNS_TIMEOUT)
        except (dns.exception.Timeout, OSError):
            response = dns.query.tcp(query, address, timeout=c.DNS_TIMEOUT)
        c.checked_response(query, response)
        if any(rr.rdtype == dns.rdatatype.CNAME for rr in response.answer):
            return c.Probe("unknown", detail="Unexpected CNAME"), False
        rrsets = [rr for rr in response.answer if rr.name == owner and rr.rdtype == kind]
        if len(rrsets) == 1:
            rrset = rrsets[0]
            normalize = c.ipv6_records if rrtype == "AAAA" else (
                apex_ipv4_records if owner == c.OWNER else cf_ipv4_records)
            records = normalize([r.address for r in rrset])
            if not records:
                return c.Probe("unknown"), False
            sigs = [r for rr in response.answer if rr.name == owner and rr.rdtype == dns.rdatatype.RRSIG
                    for r in rr if r.type_covered == kind]
            if rrtype == "A" and not sigs:
                return c.Probe("unknown", detail="Unsigned A answer"), False
            ttl_ok = rrset.ttl == TTL and bool(sigs) and all(r.original_ttl == TTL for r in sigs)
            return c.Probe("healthy", records), ttl_ok
        soa = [rr for rr in response.authority if rr.name == c.OWNER and rr.rdtype == dns.rdatatype.SOA]
        if not rrsets and not response.answer and len(soa) == 1 and len(soa[0]) == 1:
            signed_denial = False
            if owner == c.OWNER:
                proofs = {(rr.name, rr.rdtype) for rr in response.authority
                          if rr.rdtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)}
                signed_denial = any(
                    (rr.name, sig.type_covered) in proofs
                    for rr in response.authority if rr.rdtype == dns.rdatatype.RRSIG for sig in rr)
            return c.Probe("nodata", detail="Authoritative NOERROR/NODATA with zone SOA"), signed_denial
        return c.Probe("unknown", detail="Incomplete or unexpected answer"), False
    except (dns.exception.Timeout, OSError):
        return c.Probe("down", detail="No authoritative reply over UDP or TCP"), False
    except (c.ControllerError, dns.exception.DNSException, ValueError, AttributeError):
        return c.Probe("unknown", detail="Invalid or unexpected authoritative reply"), False


def soa_probe(address, owner):
    """Direct SOA; distinguish no transport response from other DNS errors."""
    query = dns.message.make_query(owner, "SOA", want_dnssec=True)
    query.flags &= ~dns.flags.RD
    try:
        try:
            answer = dns.query.udp(query, address, timeout=c.DNS_TIMEOUT)
            if answer.flags & dns.flags.TC:
                answer = dns.query.tcp(query, address, timeout=c.DNS_TIMEOUT)
        except (dns.exception.Timeout, OSError):
            answer = dns.query.tcp(query, address, timeout=c.DNS_TIMEOUT)
        c.checked_response(query, answer)
        sets = [rr for rr in answer.answer if rr.name == owner and rr.rdtype == dns.rdatatype.SOA]
        return "healthy" if len(sets) == 1 and len(sets[0]) == 1 else "unknown"
    except (dns.exception.Timeout, OSError):
        return "down"
    except (c.ControllerError, dns.exception.DNSException, ValueError, AttributeError):
        return "unknown"


@dataclass(frozen=True)
class Sample:
    source: tuple[c.Probe, c.Probe]
    cf_soa: tuple[str, str]
    root_soa: tuple[str, ...] = ()

    @property
    def cf_soa_ok(self):
        return all(value == "healthy" for value in self.cf_soa)

    @property
    def all_cf_down(self):
        return all(p.state == "down" for p in self.source) and all(v == "down" for v in self.cf_soa)

    @property
    def control_ok(self):
        return "healthy" in self.root_soa


def sample(endpoints, suspected=False, rrtype="AAAA"):
    # No deSEC discovery, SOA, or apex queries in this controller.
    jobs = [(h, a) for h in c.CF_NS for a in endpoints.get(h, ())]
    with ThreadPoolExecutor(max_workers=50) as pool:
        root_jobs = [pool.submit(soa_probe, ip, dns.name.root) for ip in ROOTS] if suspected else []
        sources = [(h, pool.submit(probe, a, SOURCE_OWNER) if rrtype == "AAAA"
                    else pool.submit(probe, a, SOURCE_OWNER, rrtype)) for h, a in jobs]
        soa = [(h, pool.submit(soa_probe, a, c.OWNER)) for h, a in jobs]
        values = [(h, f.result()[0]) for h, f in sources]
        health = [(h, f.result()) for h, f in soa]
        src = tuple(c.combine_probes([p for host, p in values if host == h]) for h in c.CF_NS)
        def group(h):
            replies = [v for host, v in health if host == h]
            if replies and all(v == "down" for v in replies):
                return "down"
            if replies and all(v == "healthy" for v in replies):
                return "healthy"
            return "unknown"
        sample_result = Sample(src, tuple(group(h) for h in c.CF_NS))
        if sample_result.all_cf_down:
            if not root_jobs:
                root_jobs = [pool.submit(soa_probe, ip, dns.name.root) for ip in ROOTS]
            roots = tuple(f.result() for f in root_jobs)
            return Sample(src, sample_result.cf_soa, roots)
        return sample_result


def consistent(samples, field, state):
    probes = [p for s in samples for p in getattr(s, field)]
    return bool(probes) and all(p.state == state for p in probes)


def common_records(samples, field="source"):
    probes = [p for s in samples for p in getattr(s, field)]
    if probes and all(p.state == "healthy" and p.records for p in probes) and len({p.records for p in probes}) == 1:
        return probes[0].records
    return ()


def decide(samples, trusted, fallback_trusted=False):
    if len(samples) != c.ROUNDS:
        return "hold", (), "DUAL_DISCOVERY_HOLD" if not trusted else "DUAL_DNS_INCONCLUSIVE"
    if (trusted or fallback_trusted) and all(s.all_cf_down and s.control_ok for s in samples):
        return "withdraw", (), "DUAL_DNS_DOWN"
    if not trusted:
        return "hold", (), "DUAL_DISCOVERY_HOLD"
    source = common_records(samples)
    if source and all(s.cf_soa_ok for s in samples):
        return "sync", source, "DUAL_SYNC"
    if consistent(samples, "source", "nodata") and all(s.cf_soa_ok for s in samples):
        return "withdraw", (), "DUAL_SOURCE_NODATA"
    return "hold", (), "DUAL_DNS_INCONCLUSIVE"


def fallback_candidates(previous, diagnostics):
    """Probe all saved plus newly reported valid CF endpoints; never truncate."""
    candidate = {h: set(previous[h]) for h in c.CF_NS}
    for h in c.CF_NS:
        for item in diagnostics.get(h, {}).get("resolvers", []):
            if item.get("detail") == "ok":
                candidate[h].update(item.get("addresses", []))
    try:
        checked = memory.normalize_endpoints({h: sorted(v) for h, v in candidate.items()})
    except n.NotificationError:
        return None
    return {h: tuple(v) for h, v in checked.items()}


def status(code, *, verified=False, changed=False, action=None, verification="NONE"):
    return {"code": code, "verified": verified, "changed": changed, "action": action, "verification": verification}


def ds_error(exc):
    code = n.desec_failure_reason({"write_may_have_occurred": isinstance(exc, c.ApiError) and exc.uncertain},
                                  {"reason": str(exc)})
    return status(code or "DESEC_API_RESPONSE")


def cf_error(exc):
    if isinstance(exc, CFError):
        return status("CF_API_WRITE_UNCERTAIN" if exc.uncertain and exc.code != "CF_API_WRITE_VERIFY" else exc.code)
    return status("CF_API_RESPONSE")


def read_cf(api, *, stop=False):
    if api is None:
        return None, status("CF_API_MISSING")
    try:
        state = api.apex_snapshot() if stop else api.snapshot()
        return state, status("CF_READY" if state.ready else "CF_CONFIG_GUARD")
    except c.ControllerError as exc:
        return None, cf_error(exc)


def read_ds(api):
    if api is None:
        return None, status("DESEC_API_MISSING")
    try:
        minimum = api.minimum_ttl()
        initial = api.snapshot()
        return initial, status("DESEC_TTL_BLOCKED" if minimum > TTL else "DESEC_READY")
    except c.ControllerError as exc:
        return None, ds_error(exc)


def validate_aaaa_candidate(addresses):
    try:
        addresses = c.ipv6_records(addresses)
    except c.ControllerError:
        return "AAAA_HTTPS_HOLD"
    if not addresses:
        return "AAAA_HTTPS_HOLD"
    # This validator runs on a changed/confirmed source, not the unchanged
    # routine fast path or STOP. Only pay for the witness if local routing
    # is positively unavailable; no auth or network call on healthy direct
    # curl paths. Explicit START uses its already-prefetched witness instead.
    if ipv6_witness.enabled():
        routes = {ip: ipv6_witness.no_local_ipv6_route(ip) for ip in addresses}
        if any(routes.values()):
            witness = ipv6_witness.start_if_enabled()
            if witness:
                return witness.validate_cloudflare(addresses, https_ok, no_route=routes.__getitem__)
    with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
        if not all(pool.map(https_ok, addresses)):
            return "AAAA_HTTPS_HOLD"
    return None


def confirmation_rounds(first, observe_next, sleep=None, *, interval_for=None):
    """Sample a changed source with the common managed DNS confirmation cadence."""
    sleep = sleep or time.sleep
    samples = [first]
    for _ in range(c.ROUNDS - 1):
        sleep(c.ROUND_INTERVAL if interval_for is None else interval_for(samples))
        samples.append(observe_next(samples[-1]))
    return samples


def healthy_start_interval(samples):
    """Short cadence only while every observation agrees and both SOAs are healthy."""
    if common_records(samples) and all(s.cf_soa_ok for s in samples):
        return HEALTHY_START_INTERVAL
    # The whole accumulated series must agree. Once unhealthy or changed,
    # no subsequent observation in this series can re-enable the short gap.
    return c.ROUND_INTERVAL


def observe_managed_source(state, now, result, *, rrtype="AAAA",
                           validate_candidate=validate_aaaa_candidate, sleep=None,
                           allow_closed_history=False, explicit_start=False, initial_discovery=None):
    """Use the same quorum, fast path and outage evidence for both families."""
    sleep = sleep or time.sleep
    diag = result.setdefault("bootstrap_diagnostics", {})
    previous = memory.recent_endpoints(state, now)
    fallback_samples, fallback_endpoints = [], None
    for attempt in range(c.ROUNDS):
        if attempt:
            sleep(c.ROUND_INTERVAL)
        if attempt == 0 and initial_discovery is not None:
            endpoints, trusted = initial_discovery(diag)
        else:
            endpoints, trusted = c.discover(diag, include_desec=False)
        if trusted:
            break
        if previous is not None:
            candidate = fallback_candidates(previous, diag)
            if candidate is None:
                fallback_samples, fallback_endpoints = [], None
            else:
                if candidate != fallback_endpoints:
                    fallback_samples = []
                    fallback_endpoints = candidate
                fallback_samples.append(sample(candidate, rrtype=rrtype,
                    suspected=bool(fallback_samples and fallback_samples[-1].all_cf_down)))
                previous = candidate
    result.update(discovery_attempts=attempt + 1, trusted_bootstrap=trusted, fast_path=False)
    if not trusted:
        samples = fallback_samples or [sample(endpoints, rrtype=rrtype)]
        result["recent_fallback_used"] = len(fallback_samples) == c.ROUNDS
        action, desired, reason = decide(samples, False, result["recent_fallback_used"])
    else:
        samples = [sample(endpoints, rrtype=rrtype)]
        source = common_records(samples)
        fast = (bool(source) and samples[0].cf_soa_ok and state["source"] == list(source)
                and (state["control"] != "closed" or allow_closed_history))
        result["fast_path"] = fast
        if fast:
            action, desired, reason = "sync", source, "DUAL_SYNC"
        else:
            samples = confirmation_rounds(samples[0], lambda last: sample(
                endpoints, rrtype=rrtype, suspected=last.all_cf_down), sleep=sleep,
                interval_for=healthy_start_interval if explicit_start else None)
            action, desired, reason = decide(samples, True)
            if action == "sync":
                validation_error = validate_candidate(desired)
                if validation_error:
                    action, desired, reason = "hold", (), validation_error
        if action == "sync" or reason == "DUAL_SOURCE_NODATA":
            memory.remember_endpoints(state, endpoints, now)
            state["source"] = list(desired)
    result["rounds"] = [asdict(observation) for observation in samples]
    return action, desired, reason


def run(apply=False, environ=None, *, maintenance_only=False, mirror_only=False, maintenance_reader=None,
        cf_api=None, ds_api=None, saved=None, invalidate=None, now=None, state_error=False,
        restore_ownership=None, bulk=None, probe_runner=None):
    env = os.environ if environ is None else environ
    now = now or datetime.now(timezone.utc)
    state = deepcopy(memory.validate(saved)) if saved is not None else memory.empty()
    original = deepcopy(state)
    reader = maintenance_reader or (lambda: c.read_maintenance_state(env.get("GITHUB_TOKEN", "")))
    maintenance = c.checked_maintenance(reader)
    result = {"domain": c.DOMAIN, "rrtype": "AAAA", "subname": "", "mode": "apply" if apply else "observe",
        "dual_provider": True, "source_query": SOURCE, "target_ttl": TTL,
        "maintenance": {**asdict(maintenance), "issue_url": c.MAINTENANCE_ISSUE_URL},
        "api_verified": False, "changed": False, "rounds": [], "bootstrap_diagnostics": {},
        "providers": {"cloudflare": status("CF_RETAINED"), "desec": status("DESEC_RETAINED")}}
    invalidated = False
    record_changes = {}

    def finish(action, desired, reason, cf, ds, *, save_state=True):
        confirmed = (ds["code"] == "DESEC_VERIFIED" and ds["verified"] and
                     (cf["code"] == "CF_VERIFIED" and cf["verified"] or cf["code"] == "CF_RETAINED_DNS_DOWN"))
        api_verified = (confirmed and ds["verification"] == "API" and
                        (cf["verification"] == "API" or cf["code"] == "CF_RETAINED_DNS_DOWN"))
        result.update(decision={"action": action, "records": list(desired), "reason": reason},
                      notification_reason=reason, providers={"cloudflare": cf, "desec": ds},
                      changed=cf["changed"] or ds["changed"], api_verified=bool(api_verified),
                      destinations_verified=bool(confirmed))
        result["result"] = ("changed; provider state verified" if result["changed"] and confirmed else
            "already matches" if confirmed else "held or partial; inspect provider states")
        if record_changes:
            result["monthly_record_changes"] = record_changes
        if apply and save_state and not state_error and (invalidated or original != state):
            result["checkpoint"] = memory.validate(state)
        return result

    retained = (status("CF_RETAINED"), status("DESEC_RETAINED"))
    if (maintenance.state == "unknown" or (maintenance_only and maintenance.state != "closed")
            or (apply and (env.get("EXCLUSIVE_APEX_AAAA_OWNER") != "true" or env.get("APEX_AAAA_DUAL_MODE") != "enabled"))):
        return finish("hold", (), "DUAL_CONTROL_HOLD", *retained, save_state=False)
    cf_token, ds_token = env.get("CLOUDFLARE_APEX_AAAA_TOKEN", ""), env.get("DESEC_APEX_AAAA_TOKEN", "")
    cf_api = cf_api or (Cloudflare(cf_token) if cf_token else None)
    ds_api = ds_api or (c.DeSEC(ds_token, read_attempts=4) if ds_token else None)
    closed = maintenance.state == "closed"
    if mirror_only:
        action, desired, reason = "hold", (), "DUAL_BASELINE_MIRROR"
    elif closed:
        action, desired, reason = "withdraw", (), "DUAL_STOP"
        result["fast_path"] = False
        # The atomic candidate retains only historical source evidence. A
        # closed group never discovers or publishes from that history; an
        # explicit future START must match fresh DNS and recheck HTTPS.
        if bulk is None:
            state["source"] = None
    else:
        import managed_discovery
        if probe_runner is not None or (apply and managed_discovery.enabled()):
            probe = probe_runner or managed_discovery.run
            proof = probe("AAAA", {"state": state, "now": now.isoformat()})
            state.update(proof["state"])
            result.update(proof["diagnostics"])
            action, desired, reason = proof["answer"]
        else:
            action, desired, reason = observe_managed_source(state, now, result)
    if not apply:
        # Explicit read-only preview validates both credentials/configurations.
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_cf, f_ds = pool.submit(read_cf, cf_api), pool.submit(read_ds, ds_api)
            _, cf = f_cf.result()
            _, ds = f_ds.result()
        return finish(action, desired, reason, cf, ds, save_state=False)
    if state_error:
        return finish("hold", (), "DUAL_STATE_HOLD", *retained, save_state=False)
    cf_down = action == "withdraw" and reason == "DUAL_DNS_DOWN"
    prior_verified_desec = state["providers"]["desec"]
    if cf_api is None:
        return finish(action, desired, reason, status("CF_API_MISSING"), retained[1])
    try:
        apex = (bulk.initial_cf_snapshot(cf_api) if bulk is not None else cf_api.apex_snapshot())
        baseline = apex.baseline
    except CFError as exc:
        unavailable = exc.code in {"CF_API_TRANSPORT", "CF_API_HTTP_500", "CF_API_HTTP_502",
                                   "CF_API_HTTP_503", "CF_API_HTTP_504"}
        if not (cf_down and unavailable and state["baseline"] is not None):
            return finish(action, desired, reason, cf_error(exc), retained[1])
        apex = None
        baseline = tuple(state["baseline"])

    previous_baseline = state["baseline"]
    previous_managed = state["desec_managed"]
    # Before the first composition, confirm that legacy managed rows were marked.
    if previous_baseline is None and set(baseline) & set(state["providers"]["cloudflare"] or ()):
        return finish("hold", (), "DUAL_AAAA_OWNERSHIP_HOLD", *retained, save_state=False)
    state["baseline"] = list(baseline)
    result["ordinary_addresses"] = list(baseline)
    if action == "hold":
        if previous_managed is None or state["providers"]["desec"] is None:
            return finish(action, desired, reason, *retained)
        managed = tuple(previous_managed)
    else:
        managed = desired
    managed = tuple(address for address in managed if address not in baseline)
    if action == "sync":
        result["ordinary_covers_managed_source"] = bool(desired) and not managed
    target = c.ipv6_records(sorted({*baseline, *managed}))
    result["desec_target"] = list(target)
    tagged = {row.address for row in apex.records} if apex is not None else set()
    known_managed = tagged | set(previous_managed or ())
    known_desec = {*known_managed, *baseline, *(previous_baseline or ()), *managed,
                   *state["known_desec"], *(state["providers"]["desec"] or ())}
    force_stop = not mirror_only and closed and (maintenance_only or state["control"] != "closed")
    if not mirror_only:
        state["control"] = maintenance.state
    managed_list = list(managed)
    need_cf = action != "hold" and not cf_down and (
        force_stop or state["providers"]["cloudflare"] != managed_list or not apex.matches(managed))
    need_ds = force_stop or state["providers"]["desec"] != list(target)
    if need_cf or need_ds:
        if invalidate is None:
            return finish("hold", (), "DUAL_STATE_HOLD", *retained, save_state=False)
        if c.checked_maintenance(reader).state != maintenance.state:
            return finish("hold", (), "DUAL_CONTROL_HOLD", *retained, save_state=False)
        try:
            invalidate()
        except (n.NotificationError, OSError):
            return finish("hold", (), "DUAL_STATE_HOLD", *retained, save_state=False)
        invalidated = True
        # Mark each attempted destination unknown until independently verified.
        if need_cf:
            state["providers"]["cloudflare"] = None
        if need_ds:
            state["providers"]["desec"] = None

    def guard():
        return c.checked_maintenance(reader).state == maintenance.state

    def reconcile_cf():
        if bulk is not None:
            try:
                reader_cf = cf_api.apex_snapshot if closed or not need_cf else cf_api.snapshot
                initial = apex
                if need_cf:
                    initial, provider = read_cf(cf_api, stop=closed)
                    if provider["code"] != "CF_READY":
                        return provider
                    if initial != apex:
                        raise CFError("CF_CONCURRENT_CHANGE")
                changed = bulk.join_cloudflare(
                    "AAAA", initial=initial, target=managed, change=need_cf,
                    reader=reader_cf, request=cf_api.request, guard=guard, comment=MANAGED_AAAA_COMMENT)
                if changed:
                    record_changes["Cloudflare"] = record_delta(
                        (row.address for row in initial.records), managed, changed)
                    return status("CF_VERIFIED", verified=True, changed=True, action=action, verification="API")
            except c.ControllerError as exc:
                return cf_error(exc)
        if cf_down:
            return status("CF_RETAINED_DNS_DOWN")
        if action == "hold":
            return retained[0]
        if not need_cf:
            return status("CF_VERIFIED", verified=True, verification="CHECKPOINT")
        if bulk is not None:
            return status("CF_VERIFIED", verified=True, verification="API")
        initial, provider = read_cf(cf_api, stop=closed)
        if provider["code"] != "CF_READY":
            return provider
        try:
            changed = safe_cf_replace(cf_api, initial, managed, guard, stop=closed)
            record_changes["Cloudflare"] = record_delta(
                (row.address for row in initial.records), managed, changed)
            return status("CF_VERIFIED", verified=True, changed=changed, action=action, verification="API")
        except c.ControllerError as exc:
            return cf_error(exc)

    def bulk_guard():
        if not guard():
            return False
        if cf_down:
            from routine_atomic import emergency_guard
            return emergency_guard(cf_api.apex_snapshot, baseline, cached=apex is None, error=CFError)
        latest = cf_api.apex_snapshot()
        return latest.ready and latest.baseline == baseline and latest.matches(managed)

    def removal_guard(initial):
        from routine_atomic import emergency_removal
        return emergency_removal(initial, target, known_managed,
                                 prior_verified_desec, cached=apex is None)

    def invalidate_drift():
        if invalidate is None:
            raise c.ControllerError("Missing state invalidation")
        state["providers"]["desec"] = None
        invalidate()

    def reconcile_ds():
        joined_initial = None
        if bulk is not None:
            try:
                if ds_api is None:
                    raise c.ControllerError("Missing deSEC reader")
                if need_ds:
                    minimum = ds_api.minimum_ttl()
                    if minimum > TTL and target:
                        return status("DESEC_TTL_BLOCKED")
                joined_initial = bulk.initial_snapshot("AAAA", needs_read=need_ds, reader=ds_api.snapshot)
            except c.ControllerError as exc:
                return ds_error(exc)
        if not need_ds:
            if bulk is None:
                return status("DESEC_VERIFIED", verified=True, verification="CHECKPOINT")
            try:
                if ds_api is None:
                    raise c.ControllerError("Missing deSEC reader")
                outcome = bulk.join("AAAA", target=target, initial=joined_initial, needs_read=False,
                                    reader=ds_api.snapshot, guard=bulk_guard, invalidate=invalidate_drift,
                                    removal_guard=removal_guard if cf_down else None)
                return status("DESEC_VERIFIED", verified=True,
                              verification="API" if outcome["api_verified"] else "CHECKPOINT")
            except c.ControllerError as exc:
                return ds_error(exc)
        initial, provider = ((joined_initial, status("DESEC_READY")) if bulk is not None else read_ds(ds_api))
        if provider["code"] != "DESEC_READY" and not (not target and provider["code"] == "DESEC_TTL_BLOCKED"):
            return provider
        try:
            current = set(initial.records) if initial else set()
            unknown = current - known_desec
            if unknown:
                trusted = set(RETIRED_BUNNY_AAAA_RECOVERY) if RECOVERY_START <= now < RECOVERY_END else set()
                unresolved = memory.unrecognized(unknown - trusted, restore_ownership)
                if unresolved:
                    result["unrecognized_desec_addresses"] = sorted(unresolved)
                    return status("DESEC_AAAA_UNMANAGED_ADDRESSES")
                result["recovered_desec_ownership"] = sorted(unknown)
            state["known_desec"] = sorted(current | set(target))
            def checked_write_control():
                latest = c.checked_maintenance(reader)
                if latest.state == maintenance.state and apex is not None and cf_api.apex_snapshot().baseline != baseline:
                    return c.MaintenanceState("unknown", "Ordinary Cloudflare apex AAAA changed")
                return latest

            # The managed action can HOLD or withdraw while ordinary addresses are reconciled.
            write_action = "withdraw" if closed or not target else "sync"
            if bulk is not None:
                outcome = bulk.join("AAAA", target=target, initial=initial, needs_read=True,
                                    reader=ds_api.snapshot, guard=bulk_guard, invalidate=invalidate_drift,
                                    removal_guard=removal_guard if cf_down else None)
            else:
                outcome = safe_ds_reconcile(ds_api, initial, c.Decision(write_action, target, reason),
                                            maintenance, checked_write_control, target_records=target)
            if not outcome.get("api_verified"):
                return status("DESEC_RETAINED")
            added = set(managed) - current
            removed = current & (known_managed - set(managed) - set(baseline))
            ttl_repaired = bool(managed and initial is not None and initial.ttl != TTL)
            managed_changed = bool(added or removed or ttl_repaired)
            if action != "hold" and outcome["changed"] and managed_changed:
                record_changes["deSEC"] = (len(added) if added or removed else 1, len(removed))
            return status("DESEC_VERIFIED", verified=True,
                          changed=bool(outcome["changed"] and managed_changed and action != "hold"),
                          action=action if action != "hold" else None, verification="API")
        except c.ControllerError as exc:
            return ds_error(exc)

    if bulk is not None:
        # Cloudflare is the source of truth. An unconfirmed family prevents the
        # joined deSEC write; preserve the captured ownership metadata above.
        cf = reconcile_cf()
        ds = reconcile_ds() if cf["verified"] or cf["code"] in {"CF_RETAINED", "CF_RETAINED_DNS_DOWN"} else status("DESEC_RETAINED")
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            cf_job = pool.submit(reconcile_cf)
            ds_job = pool.submit(reconcile_ds)
            cf, ds = cf_job.result(), ds_job.result()
    if cf["verified"]:
        state["providers"]["cloudflare"] = managed_list
    if ds["verified"]:
        state["providers"]["desec"] = list(target)
        state["desec_managed"] = managed_list
        state["known_desec"] = list(target)
    return finish(action, managed if action == "sync" else desired, reason, cf, ds)


def safe_cf_replace(api, initial, desired, guard, sleep=time.sleep, *, stop=False):
    write_options = {"guard": guard, "stop": True} if stop else {"guard": guard}
    snapshot = api.apex_snapshot if stop else api.snapshot
    for attempt in range(CF_ATTEMPTS):
        if not guard():
            raise CFError("CF_CONCURRENT_CHANGE")
        try:
            return api.replace(initial, desired, **write_options)
        except CFError as exc:
            if not exc.uncertain:
                raise
            # An ambiguous write can be retried only after a fresh API read.
            # A successful matching read proves completion; a changed baseline
            # is not safe to overwrite automatically.
            try:
                current = snapshot()
            except c.ControllerError:
                raise exc
            if current.matches(desired):
                return True
            if current != initial or attempt + 1 == CF_ATTEMPTS:
                raise exc
            sleep(1)
    raise CFError("CF_API_WRITE_UNCERTAIN", uncertain=True)


def retry_desec_change(operation, api, initial, records, guard, sleep=time.sleep):
    """On an ambiguous result, verify first and retry only a still-current write."""
    for attempt in range(CF_ATTEMPTS):
        try:
            return operation()
        except c.ApiError as exc:
            if not exc.uncertain:
                raise
            try:
                current = api.snapshot()
            except c.ControllerError:
                raise exc
            if c.matches(current, records, TTL):
                return {"api_verified": True, "changed": True}
            if current != initial or attempt + 1 == CF_ATTEMPTS or not guard():
                raise exc
            sleep(1)
    raise c.ApiError("deSEC API retry budget exhausted", uncertain=True)


def safe_ds_reconcile(api, initial, decision, maintenance, reader, sleep=time.sleep, *, target_records=None):
    return retry_desec_change(
        lambda: c.reconcile(api, initial, decision, TTL, True,
                            maintenance=maintenance, maintenance_reader=reader, target_records=target_records),
        api, initial, decision.records if target_records is None else target_records,
        lambda: c.checked_maintenance(reader).state == maintenance.state, sleep)


def main(argv=None, *, bulk=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--maintenance-only", action="store_true")
    parser.add_argument("--mirror-only", action="store_true")
    parser.add_argument("--result-file")
    parser.add_argument("--prune-state", action="store_true")
    args = parser.parse_args(argv)
    started = time.monotonic()
    try:
        if args.prune_state:
            if (os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_REPOSITORY") != n.REPOSITORY):
                return 1
            credentials = (os.environ.get("GITHUB_TOKEN", ""), os.environ.get("GITHUB_REPOSITORY_ID", ""))
            memory.Store(*credentials).prune()
            memory.OwnershipStore(*credentials).prune()
            return 0
        saved, store, ownership_store, state_error = None, None, None, False
        if args.apply:
            if (os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_REPOSITORY") != n.REPOSITORY
                    or not os.environ.get("DNS_STATE_PATH")):
                raise c.ControllerError("Live reconciliation checkpoint configuration unavailable")
            try:
                credentials = (os.environ.get("GITHUB_TOKEN", ""), os.environ.get("GITHUB_REPOSITORY_ID", ""))
                store = memory.Store(*credentials)
                ownership_store = memory.OwnershipStore(*credentials)
                saved, _ = store.restore()
            except n.NotificationError:
                state_error = True
        result = run(args.apply, maintenance_only=args.maintenance_only, mirror_only=args.mirror_only, saved=saved,
                     invalidate=store.invalidate if store else None, state_error=state_error,
                     restore_ownership=ownership_store.restore_records if ownership_store else None, bulk=bulk)
        checkpoint = result.pop("checkpoint", None)
        if checkpoint is not None:
            memory.save(checkpoint, os.environ["DNS_STATE_PATH"])
            if os.environ.get("GITHUB_OUTPUT"):
                with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
                    stream.write("persist_dns_state=true\n")
                    if result["providers"]["desec"]["verified"]:
                        stream.write("persist_dns_ownership=true\n")
    except (c.ControllerError, n.NotificationError, requests.RequestException, OSError, ValueError):
        result = {"domain": c.DOMAIN, "rrtype": "AAAA", "subname": "", "dual_provider": True,
                  "mode": "apply" if args.apply else "observe", "decision": {"action": "hold", "reason": "DUAL_INTERNAL_ERROR"},
                  "notification_reason": "DUAL_INTERNAL_ERROR", "result": "controller failure",
                  "providers": {"cloudflare": status("CF_UNCONFIRMED"), "desec": status("DESEC_UNCONFIRMED")}}
    result["duration_ms"] = round((time.monotonic() - started) * 1000)
    result["observed_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if args.result_file:
        path = Path(args.result_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + ".tmp")
        temp.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
        temp.replace(path)
    print(json.dumps(result, indent=2))
    return 1 if result.get("notification_reason") == "DUAL_INTERNAL_ERROR" else 0


if __name__ == "__main__":
    sys.exit(main())
