#!/usr/bin/env python3
"""Observe Bunny DNS, verify HTTPS, and update Bunny's Cloudflare apex records."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
from functools import cache
import ipaddress
from itertools import cycle
import json
import os
from pathlib import Path
import re
from threading import Lock
import time
from urllib.parse import urlencode

import chat_notify as chat
from candidate_https import hsts_ok, HTTPS_APEX
from bunny_tls import certificate_ok
from dual_controller import TTL, confirmation_rounds


SOURCE = "sam-apex-redirect.b-cdn.net"
SOURCE_ZONE = "b-cdn.net."
APEX = chat.DOMAIN
DESTINATION = "https://www." + APEX + "/"
PUBLISHED_SEED = {"169.150.207.217", "2400:52e0:1500::1094:1"}
REGIONS = ("Manila", "Singapore", "Europe", "North America")
# Kiki and Coco, queried using the delegated b-cdn.net names.
BUNNY_BACKUP = "ns1.bunnydns.com"
BUNNY_AUTHORITIES = ("ns3.bunnydns.com", "ns2.bunnydns.com")
GLOBALPING = "https://api.globalping.io/v1/measurements"
ARTIFACT = "bunny-apex-watch-state-v1"
MAX_CANDIDATES = 256
PROBES_PER_RUN = 8
PROBE_STATUSES = {"pass", "fail", "unknown"}
FAMILIES = {"A": 4, "AAAA": 6}
SURVEY_INTERVAL = timedelta(minutes=10)
VERIFICATION_MAX_AGE = timedelta(minutes=5)
PROBE_HOURLY_LIMIT = 250
ROUTINE_LIMIT = PROBE_HOURLY_LIMIT - 30
ROUTINE_POLL_SECONDS = 2.0
START_POLL_SECONDS = 0.7  # Above the provider’s documented 500 ms minimum.


@dataclass(frozen=True)
class Alert:
    rrtype: str
    kind: str
    records: tuple[str, ...]
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()


def render_alert(alert, now, duration_ms, run_id):
    status, kind, message = {
        "published": ("ACTIVE", "transition", "Bunny-managed record changes are visible on both authoritative DNS providers."),
        "restored": ("ACTIVE", "recovery", "Bunny-managed records are now published on both authoritative DNS providers."),
        "stop": ("STOPPED", "transition", "STOP requested. Both authoritative DNS providers confirm the Bunny withdrawal."),
        "withdraw": ("AUTO_WITHDRAWN", "transition", "Both authoritative DNS providers confirm automatic withdrawal of the Bunny records."),
        "https_failure": ("HOLD", "transition", "The listed Bunny addresses failed two consecutive pinned HTTPS redirect surveys. Individual quarantine requires a healthy same-family peer and verified overlap. This alert does not confirm removal."),
        "https_recovery": ("ACTIVE", "recovery", "The listed Bunny addresses passed the pinned HTTPS redirect checks again."),
    }[alert.kind]
    redirect = alert.kind in {"https_failure", "https_recovery"}
    state = {"rrtype": alert.rrtype, "status": status, "verified": not redirect,
             "records": alert.records, "ttl": TTL if alert.records and not redirect else None, "reason": alert.kind}
    display = {"duration_ms": duration_ms, "dry_run": False, "changed": False}
    if not redirect:
        state["providers"] = {"cloudflare": "CF_VERIFIED", "desec": "DESEC_VERIFIED"}
        display["provider_changes"] = {}
    event = {"state": state, "display": display, "kind": kind, "observed_at": chat.stamp(now), "run_id": run_id}
    return chat.render_message(event, observation=chat.ManagedObservation(
        source=f"Bunny ({SOURCE})", message=message, added=alert.added, removed=alert.removed, redirect=redirect))


def read_json(http, url, payload=None, headers=None):
    method = "GET" if payload is None else "POST"
    body = None if payload is None else json.dumps(payload).encode()
    headers = headers if payload is None else {"Content-Type": "application/json"}
    try:
        status, _, response = http.request(method, url, headers, body)
        if 200 <= status < 300:
            return chat.decode_json(response)
    except chat.NotificationError:
        pass
    return None


def measure(http, kind, target, options, regions, *, poll_interval=ROUTINE_POLL_SECONDS):
    payload = {
        "type": kind, "target": target, "limit": len(regions),
        "locations": [{"magic": region} for region in regions],
        "measurementOptions": options,
    }
    created = read_json(http, GLOBALPING, payload)
    ident = created.get("id") if isinstance(created, dict) else None
    if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9]{1,64}", ident):
        return []
    deadline = time.monotonic() + 28
    etag = None
    while time.monotonic() < deadline:
        try:
            headers = {"If-None-Match": etag} if etag else None
            status, response_headers, body = http.request("GET", GLOBALPING + "/" + ident, headers)
            # An exhausted allowance is not a reason to poll more aggressively.
            if status == 429:
                return []
            if 200 <= status < 300:
                result = chat.decode_json(body)
                if isinstance(result, dict) and result.get("status") == "finished":
                    if kind == "dns" and regions == ("Manila",):
                        rows = result.get("results")
                        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
                            return []
                        probe = rows[0].get("probe")
                        if not isinstance(probe, dict) or probe.get("country") != "PH" or probe.get("city") != "Manila":
                            return []
                    return [row["result"] for row in result.get("results", [])
                            if isinstance(row, dict) and isinstance(row.get("result"), dict)]
                if isinstance(result, dict) and result.get("status") == "in-progress":
                    etag = next((value for key, value in response_headers.items()
                                 if key.lower() == "etag"), None)
                else:
                    etag = None
            elif status != 304:
                etag = None
        except chat.NotificationError:
            pass
        # Wait after the response, not on a fixed request schedule.
        time.sleep(max(0.5, poll_interval))
    return []


def public_ip(value, version=None):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (ip.is_global and not ip.is_multicast and getattr(ip, "ipv4_mapped", None) is None
            and getattr(ip, "scope_id", None) is None and (version is None or ip.version == version)):
        return str(ip)
    return None


def discover(http, rrtype, regions=REGIONS, resolver=BUNNY_AUTHORITIES[0], *, evidence=False,
             poll_interval=ROUTINE_POLL_SECONDS):
    results = measure(http, "dns", SOURCE, {"query": {"type": rrtype}, "resolver": resolver}, regions,
                      poll_interval=poll_interval)
    observations = [source_answer(result, rrtype) for result in results]
    if evidence:
        return observations[0] if len(observations) == 1 else None
    return {ip for records in observations if records for ip in records}


def authoritative_reply(result):
    raw = result.get("rawOutput")
    flags = re.search(r"(?m)^;; flags: ([^;\r\n]+);", raw) if isinstance(raw, str) else None
    return flags is not None and "aa" in flags[1].split() and "tc" not in flags[1].split()


def source_answer(result, rrtype):
    if result.get("status") == "finished" and result.get("statusCode") == 3 and authoritative_reply(result):
        return set()  # An authoritative NXDOMAIN never invites a replacement.
    if result.get("status") != "finished" or result.get("statusCode") != 0 or not authoritative_reply(result):
        return None
    rows = result.get("answers")
    if not isinstance(rows, list):
        return None
    if not rows:
        soa = rf"(?m)^{re.escape(SOURCE_ZONE)}\s+\d+\s+IN\s+SOA\s+"
        return set() if re.search(soa, result["rawOutput"]) else None
    if any(not isinstance(row, dict) or row.get("name") != SOURCE + "." or row.get("type") != rrtype for row in rows):
        return None
    records = {public_ip(row.get("value"), FAMILIES[rrtype]) for row in rows}
    return records if None not in records else None


def apex_records(http, rrtype):
    version, rtype = (4, 1) if rrtype == "A" else (6, 28)
    query = urlencode({"name": APEX, "type": rtype})
    for resolver in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        response = read_json(http, resolver + "?" + query, headers={"Accept": "application/dns-json"})
        if not isinstance(response, dict) or response.get("Status") != 0 or response.get("TC"):
            continue
        return {ip for row in response.get("Answer", []) if isinstance(row, dict)
                and row.get("name", "").rstrip(".").lower() == APEX and row.get("type") == rtype
                and (ip := public_ip(row.get("data"), version))}
    return None


def redirect_result(result, ip):
    if result.get("status") == "failed":
        error = result.get("rawOutput", "")
        if public_ip(result.get("resolvedAddress")) == ip or re.search(
                r"\b(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|CERT_HAS_EXPIRED|ERR_TLS_CERT_ALTNAME_INVALID)\b", error):
            return "fail"
        return "unknown"
    if result.get("status") != "finished" or public_ip(result.get("resolvedAddress")) != ip:
        return "unknown"
    tls = result.get("tls") or {}
    raw = result.get("headers")
    if not isinstance(raw, dict) or not isinstance(tls, dict):
        return "fail"
    headers = {key.lower(): value for key, value in raw.items()}
    if len(headers) != len(raw):
        return "fail"
    sts = headers.get("strict-transport-security", "")
    if not isinstance(sts, str):
        return "fail"
    good_hsts = hsts_ok(sts)
    if (certificate_ok(tls, APEX)
            and result.get("statusCode") == 301 and headers.get("location") == DESTINATION and good_hsts):
        return "pass"
    return "fail"


def forced_http_result(result, ip):
    if result.get("status") != "finished" or public_ip(result.get("resolvedAddress")) != ip:
        return "unknown"
    raw = result.get("headers")
    if not isinstance(raw, dict):
        return "fail"
    headers = {key.lower(): value for key, value in raw.items()}
    return ("pass" if len(headers) == len(raw) and result.get("statusCode") == 301
            and headers.get("location") == HTTPS_APEX else "fail")


def probe(http, ip, *, poll_interval=ROUTINE_POLL_SECONDS):
    # Same existing Asia/Europe eligibility, now explicitly checking forced
    # SSL as well. Both calls use the same fixed apex SNI/Host; no redirects.
    # Caller reserves four tests (2 regions x 2 protocols) before invoking.
    def query(protocol):
        return measure(http, "http", ip, {"protocol": protocol, "request": {
            "host": APEX, "method": "HEAD", "path": "/",
        }}, ("Asia", "Europe"), poll_interval=poll_interval)
    with ThreadPoolExecutor(max_workers=2) as pool:
        secure, clear = pool.map(query, ("HTTPS", "HTTP"))
    checks = [redirect_result(row, ip) for row in secure] + [forced_http_result(row, ip) for row in clear]
    if "fail" in checks:
        return "fail"
    if len(secure) != 2 or len(clear) != 2 or "unknown" in checks:
        return "unknown"
    return "pass"


def empty():
    return {"candidates": {}, "published": {}, "pending": [], "manila": {},
            "checked_at": None, "surveyed_at": None, "confirmed": {}, "probe_minutes": {},
            "reported_publication": {}, "eligibility_version": 3}


def validate(state):
    if isinstance(state, dict):
        defaults = {"surveyed_at": None, "confirmed": {}, "probe_minutes": {}, "reported_publication": {}, "eligibility_version": 1}
        missing = set(empty()) - set(state)
        if missing <= defaults.keys():
            state = {**state, **{key: defaults[key] for key in missing}}
    if not isinstance(state, dict) or set(state) != set(empty()):
        raise chat.NotificationError("Invalid Bunny checkpoint")
    if type(state["eligibility_version"]) is not int or state["eligibility_version"] not in (1, 2, 3):
        raise chat.NotificationError("Unknown Bunny eligibility version")
    candidates, published, pending = (state[k] for k in ("candidates", "published", "pending"))
    if (not isinstance(candidates, dict)
            or not isinstance(published, dict)
            or not isinstance(pending, list) or len(pending) > 8
            or any(not isinstance(item, str) or not 0 < len(item) <= 6000 for item in pending)):
        raise chat.NotificationError("Invalid Bunny checkpoint")
    for field in ("manila", "confirmed", "reported_publication"):
        samples = state[field]
        if not isinstance(samples, dict) or set(samples) - set(FAMILIES):
            raise chat.NotificationError("Invalid Bunny DNS checkpoint")
        for rrtype, addresses in samples.items():
            if (not isinstance(addresses, list)
                    or any(public_ip(ip, FAMILIES[rrtype]) != ip for ip in addresses)
                    or addresses != sorted(set(addresses))):
                raise chat.NotificationError("Invalid Bunny DNS checkpoint")
    minutes = state["probe_minutes"]
    if (not isinstance(minutes, dict) or len(minutes) > 61 or
            any(not isinstance(key, str) or not re.fullmatch(r"[0-9]{1,10}", key) or
                type(count) is not int or not 1 <= count <= PROBE_HOURLY_LIMIT for key, count in minutes.items()) or
            sum(minutes.values()) > PROBE_HOURLY_LIMIT):
        raise chat.NotificationError("Invalid Bunny probe budget checkpoint")
    for field in ("checked_at", "surveyed_at"):
        if state[field] is not None:
            chat.parsed_time(state[field])
    for ip, record in candidates.items():
        if (public_ip(ip) != ip or not isinstance(record, dict)
                or set(record) != {"first_seen", "last_seen", "checked_at", "https"}
                or not isinstance(record["https"], str) or record["https"] not in PROBE_STATUSES):
            raise chat.NotificationError("Invalid Bunny candidate state")
        chat.parsed_time(record["first_seen"])
        chat.parsed_time(record["last_seen"])
        if record["checked_at"] is not None:
            chat.parsed_time(record["checked_at"])
    for ip, record in published.items():
        if (public_ip(ip) != ip or not isinstance(record, dict) or set(record) != {"failures", "incident"}
                or type(record["failures"]) is not int or not 0 <= record["failures"] <= 2
                or type(record["incident"]) is not bool):
            raise chat.NotificationError("Invalid Bunny health state")
    if state["eligibility_version"] in (1, 2):
        # Do not authorize an addition from legacy cache without exact certificate identity evidence. Retain
        # existing published records and ownership; fresh eligibility needed.
        state = {**state, "eligibility_version": 3, "candidates": {
            ip: {**record, "checked_at": None, "https": "unknown"}
            for ip, record in candidates.items()}}
    return state


class ProbeBudget:
    def __init__(self, minutes, now, *, reserve_probe=None, switching=False):
        self.limit = PROBE_HOURLY_LIMIT if switching else ROUTINE_LIMIT
        minute = int(now.timestamp() // 60)
        self.minute = str(minute)
        self.minutes = {key: count for key, count in minutes.items() if minute - 60 <= int(key) <= minute}
        self.used = sum(self.minutes.values())
        self.lock = Lock()
        self.reserve_probe = reserve_probe

    def reserve(self, count):
        with self.lock:
            if type(count) is not int or count < 1 or self.used + count > self.limit:
                return False
            self.used += count
            self.minutes[self.minute] = self.minutes.get(self.minute, 0) + count
        # Charge durably before any external test. Uncertain or declined
        # reservation is never refunded/replayed, even by another process.
        return self.reserve_probe is None or self.reserve_probe(count) is True



def start_dns_candidates(replies):
    """Select current source addresses from independent Bunny nameservers."""
    answers = [reply for reply in replies if reply is not None]
    if len(answers) < 2:
        return (), False, "fewer than two usable authoritative replies"
    if any(not reply for reply in answers):
        return (), False, "an authoritative reply contained no addresses"

    votes = Counter(ip for reply in answers for ip in reply)
    common = tuple(sorted(ip for ip, count in votes.items() if count >= 2))
    if common:
        return common, False, ""

    # No shared candidate. The usable sets are disjoint, so validate
    # every address and require evidence from two distinct source replies.
    return tuple(sorted(votes)), True, ""


def start_candidates(state, now, *, reserve_probe=None):
    """Check explicit START in parallel, without running the periodic survey."""
    budget = ProbeBudget(state["probe_minutes"], now, reserve_probe=reserve_probe, switching=True)

    started = time.monotonic()

    def query(rrtype, resolver):
        if budget.reserve(1):
            return discover(chat.Http(timeout=16), rrtype, ("Manila",), resolver, evidence=True,
                            poll_interval=START_POLL_SECONDS)
        return None

    def check(ip):
        return probe(chat.Http(timeout=16), ip, poll_interval=START_POLL_SECONDS) if budget.reserve(4) else "unknown"

    with ThreadPoolExecutor(max_workers=PROBES_PER_RUN) as pool:
        requests = {rrtype: [pool.submit(query, rrtype, resolver) for resolver in BUNNY_AUTHORITIES]
                    for rrtype in FAMILIES}
        # Only an absent reply beside a positive reply can use NS1.
        # Never replace a negative, a disagreement or an endpoint failure.
        for rrtype, queries in requests.items():
            primary = [job.result() for job in queries]
            if primary.count(None) == 1 and any(primary):
                queries.append(pool.submit(query, rrtype, BUNNY_BACKUP))
        candidates = {}
        for rrtype, queries in requests.items():
            replies = [job.result() for job in queries]
            values, rotating, reason = start_dns_candidates(replies)
            report = {source: sorted(reply) if reply is not None else None
                      for source, reply in zip((*BUNNY_AUTHORITIES, BUNNY_BACKUP), replies)}
            print(f"Bunny {rrtype} Manila DNS · {json.dumps(report, sort_keys=True)}", flush=True)
            if reason:
                print(f"Bunny {rrtype} START held · {reason}", flush=True)
            candidates[rrtype] = values, rotating
        dns_finished = time.monotonic()
        print(f"Bunny START DNS discovery elapsed · {dns_finished - started:.3f}s", flush=True)
        if not all(values for values, _ in candidates.values()):
            return {}

        health = {ip: pool.submit(check, ip) for values, _ in candidates.values() for ip in values}
        verified = {}
        for rrtype, (addresses, rotating) in candidates.items():
            checks = {ip: health[ip].result() for ip in addresses}
            if rotating:
                passed = [ip for ip in addresses if checks[ip] == "pass"]
                # Two addresses from one authority alone are not independent.
                replies = [job.result() for job in requests[rrtype]]
                if sum(bool(set(passed) & reply) for reply in replies if reply) >= 2:
                    verified[rrtype] = passed
                    print(f"Bunny {rrtype} START verified · {', '.join(passed)} from independently verified Manila answers",
                          flush=True)
                    continue
            elif all(status == "pass" for status in checks.values()):
                verified[rrtype] = list(addresses)
                print(f"Bunny {rrtype} START verified · {', '.join(addresses)}", flush=True)
                continue
            print(f"Bunny {rrtype} START held · HTTPS results {json.dumps(checks, sort_keys=True)}", flush=True)
    print(f"Bunny START HTTPS verification elapsed · {time.monotonic() - dns_finished:.3f}s", flush=True)
    return verified


def confirm_manila(first, previous, observe_again, sleep=None):
    if first is None:
        return None
    if first and first == previous:
        return first
    if all(sample == first for sample in confirmation_rounds(first, observe_again, sleep)):
        return first
    return None


def observe(state, now, *, published=None, sleep=None, reserve_probe=None):
    surveyed = state["surveyed_at"]
    survey_due = surveyed is None or now - chat.parsed_time(surveyed) >= SURVEY_INTERVAL
    budget = ProbeBudget(state["probe_minutes"], now, reserve_probe=reserve_probe)
    def lookup(rrtype, regions, resolver=BUNNY_AUTHORITIES[0], *, evidence=False):
        if not budget.reserve(len(regions)):
            return None if evidence else set()
        return discover(chat.Http(timeout=16), rrtype, regions, resolver, evidence=evidence)

    def sample(rrtype):
        pair = list(BUNNY_AUTHORITIES)
        slots = cycle((0, 1))
        def read(_):
            slot = next(slots)
            records = lookup(rrtype, ("Manila",), pair[slot], evidence=True)
            if records is None and BUNNY_BACKUP not in pair:
                # Keep the alternate in the failed slot for this round only.
                # Never allow the same authority to fill both slots.
                pair[slot] = BUNNY_BACKUP
                records = lookup(rrtype, ("Manila",), BUNNY_BACKUP, evidence=True)
            return sorted(records) if records is not None else None
        first = read(None)
        return first, confirm_manila(first, state["confirmed"].get(rrtype), read, sleep)

    def check(ip):
        return probe(chat.Http(timeout=16), ip) if budget.reserve(4) else "unknown"

    with ThreadPoolExecutor(max_workers=PROBES_PER_RUN) as pool:
        queries = {rrtype: pool.submit(sample, rrtype) for rrtype in FAMILIES}
        preview = published is None
        apex_queries = {rrtype: pool.submit(apex_records, chat.Http(), rrtype) for rrtype in FAMILIES} if preview else {}
        candidates = state["candidates"]
        timestamp = chat.stamp(now)
        existing = state["published"]
        published = set(published or ())
        observed = set()
        manila = {}
        stable = {}
        for rrtype, query in queries.items():
            first, confirmed = query.result()
            manila[rrtype] = first or []
            observed.update(manila[rrtype])
            if confirmed is not None:
                stable[rrtype] = confirmed
        if survey_due:
            surveys = [pool.submit(lookup, rrtype, REGIONS) for rrtype in FAMILIES]
            for survey in surveys:
                observed.update(survey.result() or ())
        for rrtype, apex_query in apex_queries.items():
            apex = apex_query.result()
            if apex is not None:
                published.update(apex & (PUBLISHED_SEED | set(candidates) | observed))
            else:
                version = FAMILIES[rrtype]
                published.update(ip for ip in set(existing) | PUBLISHED_SEED
                                 if ipaddress.ip_address(ip).version == version)
        state.update(manila=manila, checked_at=timestamp)
        if survey_due:
            state["surveyed_at"] = timestamp
        for ip in observed:
            record = candidates.setdefault(ip, {"first_seen": timestamp, "checked_at": None, "https": "unknown"})
            record["last_seen"] = timestamp
        # Retain currently published observations and the newest regional answers.
        newest = sorted(candidates, key=lambda ip: (candidates[ip]["last_seen"], ip), reverse=True)
        keep = set(newest[:MAX_CANDIDATES]) | published | observed
        state["candidates"] = {ip: candidates[ip] for ip in newest if ip in keep}
        candidates = state["candidates"]
        ready = sorted((ip for ip, record in candidates.items() if ip not in published
                        and (record["checked_at"] is None
                             or now - chat.parsed_time(record["checked_at"]) >=
                             (timedelta(minutes=10) if record["https"] == "unknown" else timedelta(hours=6)))),
                       key=lambda ip: (candidates[ip]["checked_at"] or "", ip))
        current = {rrtype: {ip for ip in published if ipaddress.ip_address(ip).version == version}
                   for rrtype, version in FAMILIES.items()}
        changes = {rrtype: addresses for rrtype, addresses in stable.items() if set(addresses) != current[rrtype]}
        changing_ips = {ip for rrtype, addresses in stable.items()
                        if rrtype in changes or addresses != state["confirmed"].get(rrtype)
                        for ip in addresses}
        # A v3 cached pass may predate the strict two-hop rule. Require
        # fresh results on a change even when the prior sample is recent.
        priority = changing_ips & candidates.keys()
        targets = sorted(priority)
        if survey_due:
            targets += sorted(published - priority)
            targets += [ip for ip in ready if ip not in priority][:2]
        probes = {ip: pool.submit(check, ip) for ip in targets}
        checks = {ip: future.result() for ip, future in probes.items()}
    state["probe_minutes"] = budget.minutes
    for ip, status in checks.items():
        if ip in candidates:
            candidates[ip].update(checked_at=timestamp, https=status)
    state["published"] = {}
    health_alerts = {}
    for ip in sorted(published):
        record = existing.get(ip, {"failures": 0, "incident": False})
        if not survey_due:
            state["published"][ip] = record
            continue
        status = checks[ip]
        failures = min(2, record["failures"] + 1) if status == "fail" else 0
        incident = failures == 2 or (record["incident"] and status != "pass")
        if incident != record["incident"]:
            rrtype = "AAAA" if ":" in ip else "A"
            kind = "https_failure" if incident else "https_recovery"
            health_alerts.setdefault((rrtype, kind), []).append(ip)
        state["published"][ip] = {"failures": failures, "incident": incident}
    verified = {ip for ip, record in candidates.items() if record["https"] == "pass"
                and record["checked_at"] is not None
                and now - chat.parsed_time(record["checked_at"]) <= VERIFICATION_MAX_AGE}
    for rrtype, addresses in stable.items():
        if set(addresses) <= verified:
            state["confirmed"][rrtype] = addresses
    desired = {rrtype: addresses for rrtype, addresses in changes.items() if set(addresses) <= verified}
    # Health-only retirement: no expansion, no empty family, no inference
    # from missing probes. Normal regional changes keep their existing gates.
    # reconcile() still requires signed overlap and a fresh control check.
    if survey_due and not preview:
        for rrtype, addresses in stable.items():
            owned = current[rrtype]
            if not owned or set(addresses) != owned:
                continue
            failed = {ip for ip in owned if state["published"][ip]["incident"]
                      and state["published"][ip]["failures"] == 2 and checks.get(ip) == "fail"}
            peers = owned - failed
            if failed and peers and all(checks.get(ip) == "pass" for ip in peers):
                desired[rrtype] = sorted(peers)
                # Require full regional confirmation again before re-entry.
                state["confirmed"].pop(rrtype, None)
    transitions = [Alert(rrtype, kind, tuple(records)) for (rrtype, kind), records in health_alerts.items()]
    return checks, transitions, desired


def summary(state, checks):
    lines = ["## Bunny apex watcher", "", f"DNS source `{SOURCE}`", ""]
    for rrtype in FAMILIES:
        confirmed = state["confirmed"].get(rrtype, [])
        lines.append(f"- {rrtype} confirmed source · " + (", ".join(confirmed) or "none yet"))
    lines.extend(f"- Published `{ip}` · {checks.get(ip, 'next health survey pending')}" for ip in sorted(state["published"]))
    lines.extend(["", "| Observed address | Last seen (UTC) | HTTPS |", "| --- | --- | --- |"])
    lines.extend(f"| `{ip}` | {record['last_seen']} | {record['https']} |"
                 for ip, record in state["candidates"].items())
    return "\n".join(lines) + "\n"


def publication_transitions(state, snapshot, verify, *, control):
    """Report managed changes only after both providers publish the full apex set."""
    transitions = []
    reported = state["reported_publication"]
    for rrtype in FAMILIES:
        full = {ip for ip, (kind, _, _) in snapshot.rows.items() if kind == rrtype}
        owned = full & snapshot.owned
        if rrtype not in reported:
            # Bootstrap from the provider's tags so rollout does not replay old changes.
            reported[rrtype] = sorted(owned)
            continue
        previous = set(reported[rrtype])
        if previous == owned or not verify(tuple(sorted(full)), rrtype=rrtype):
            continue
        if not owned:
            kind = "stop" if control == "closed" else "withdraw"
        else:
            kind = "published" if previous else "restored"
        transitions.append(Alert(rrtype, kind, tuple(sorted(owned)),
                                 tuple(sorted(owned - previous)), tuple(sorted(previous - owned))))
        reported[rrtype] = sorted(owned)
    return transitions


def production_cycle(state, now, api, read_state, *, verify=None, stop_only=False, reserve_probe=None, probe_runner=None):
    from bunny_cloudflare import BunnyCloudflare, reconcile, verify_publication
    from dual_controller import CFError

    control = read_state()
    if control not in {"open", "closed"} or (stop_only and control != "closed"):
        raise CFError("BUNNY_CONTROL_UNCONFIRMED")
    provider = BunnyCloudflare(api)
    initial = provider.snapshot()
    audit = cache(verify if verify is not None else verify_publication)
    if control == "open":
        import managed_discovery
        if probe_runner is not None or (reserve_probe is None and managed_discovery.enabled()):
            probe = (lambda task, payload: probe_runner(task, payload, reserve_probe=reserve_probe)
                     ) if probe_runner is not None else managed_discovery.run
            proof = probe("bunny", {"state": state, "now": chat.stamp(now),
                                     "published": sorted(initial.owned)})
            state.update(proof["state"])
            checks = proof["checks"]
            transitions = [Alert(**{**row, **{k: tuple(row[k]) for k in ("records", "added", "removed")}})
                           for row in proof["alerts"]]
            desired = {k: tuple(v) for k, v in proof["desired"].items()}
        else:
            # The qualified warm path keeps the signing capability in the
            # parent, never in a discovery subprocess. Old Actions unchanged.
            options = {} if reserve_probe is None else {"reserve_probe":reserve_probe}
            checks, transitions, desired = observe(state, now, published=initial.owned, **options)
        transitions = publication_transitions(state, initial, audit, control=control) + transitions
    else:
        # As for managed Cloudflare records, STOP does not require source DNS.
        checks, transitions, desired = {}, [], {}
        state.update(manila={}, confirmed={}, checked_at=None)
        if initial.owned:
            for rrtype in FAMILIES:
                owned = [ip for ip in initial.owned if initial.rows[ip][0] == rrtype]
                state["reported_publication"].setdefault(rrtype, sorted(owned))
        else:
            transitions = publication_transitions(state, initial, audit, control=control)
    try:
        changes = reconcile(api, desired, control, read_state, initial=initial, verify_mirror=audit)
        live = provider.snapshot() if changes else initial
        state["published"] = {ip: state["published"].get(ip, {"failures": 0, "incident": False})
                              for ip in sorted(live.owned)}
    except CFError as exc:
        return checks, transitions, [], control, exc.code
    return checks, transitions, changes, control, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--preview", action="store_true")
    modes.add_argument("--prune", action="store_true")
    args = parser.parse_args()
    started = time.monotonic()
    state = empty()
    saved_at = None
    if not args.preview:
        github = chat.GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"],
                            artifact_name=ARTIFACT, validator=validate)
        if args.prune:
            github.prune()
            return
        restored, saved_at = github.restore()
        state = restored if restored is not None else state
    prior = deepcopy(state)
    checks, transitions = {}, []
    changes, control = [], None
    apply_error = None
    if args.preview:
        checks, transitions, _ = observe(state, chat.utcnow())
    else:
        from bunny_cloudflare import read_control
        from dual_controller import CFError, Cloudflare

        def read_state():
            return read_control(os.environ["GITHUB_TOKEN"])

        try:
            api = Cloudflare(os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"])
            checks, transitions, changes, control, apply_error = production_cycle(
                state, chat.utcnow(), api, read_state, stop_only=os.getenv("BUNNY_STOP_ONLY") == "true")
        except CFError as exc:
            apply_error = exc.code
    report = summary(state, checks)
    if control is not None:
        report += "\nBunny control · " + ("START" if control == "open" else "STOP") + "\n"
    if not args.preview:
        report += "\nCloudflare publication · " + (apply_error or ", ".join(changes) or "consistent or awaiting verification") + "\n"
    if output := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(output).open("a", encoding="utf-8") as stream:
            stream.write(report)
    else:
        print(report)
    if args.preview:
        return
    if transitions:
        now = chat.utcnow()
        duration_ms = round((time.monotonic() - started) * 1000)
        run_id = os.environ["GITHUB_RUN_ID"]
        messages = [render_alert(alert, now, duration_ms, run_id) for alert in transitions]
        state["pending"] = (state["pending"] + messages)[-8:]
    delivery_failed = False
    while state["pending"]:
        try:
            chat.deliver({"message": state["pending"][0]}, os.environ["GOOGLE_CHAT_WEBHOOK_URL"], chat.Http())
        except chat.NotificationError:
            delivery_failed = True
            break
        state["pending"].pop(0)
    # Preserve discovery timestamps, probe budget and pending notifications
    # when they really change. Avoid a redundant artifact upload on an
    # identical tick, but refresh daily so prolonged STOP cannot expire it.
    validated = validate(state)
    persist = (validated != prior or saved_at is None
               or not timedelta(0) <= chat.utcnow() - saved_at < timedelta(days=1))
    if persist:
        checkpoint = Path(os.environ["STATE_PATH"])
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        checkpoint.write_text(json.dumps(validated, indent=2) + "\n", encoding="utf-8")
    chat.output(persist, os.environ)
    if delivery_failed:
        raise SystemExit("Google Chat alert delivery failed; pending alert saved for retry")
    if apply_error:
        raise SystemExit("Bunny Cloudflare publication held or unconfirmed: " + apply_error)


if __name__ == "__main__":
    main()
