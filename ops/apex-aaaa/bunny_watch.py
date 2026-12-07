#!/usr/bin/env python3
"""Observe Bunny DNS, verify HTTPS, and update Bunny's Cloudflare apex records."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlencode

import chat_notify as chat


SOURCE = "sam-apex-redirect.b-cdn.net"
APEX = chat.DOMAIN
DESTINATION = "https://www." + APEX + "/"
PUBLISHED_SEED = {"169.150.207.217", "2400:52e0:1500::1094:1"}
REGIONS = ("Manila", "Singapore", "Europe", "North America")
GLOBALPING = "https://api.globalping.io/v1/measurements"
ARTIFACT = "bunny-apex-watch-state-v1"
MAX_CANDIDATES = 256
PROBES_PER_RUN = 8
PROBE_STATUSES = {"pass", "fail", "unknown"}
FAMILIES = {"A": 4, "AAAA": 6}
SURVEY_INTERVAL = timedelta(minutes=10)
VERIFICATION_MAX_AGE = timedelta(minutes=5)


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


def measure(http, kind, target, options, regions):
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
    while time.monotonic() < deadline:
        result = read_json(http, GLOBALPING + "/" + ident)
        if isinstance(result, dict) and result.get("status") == "finished":
            return [row["result"] for row in result.get("results", [])
                    if isinstance(row, dict) and isinstance(row.get("result"), dict)]
        time.sleep(2)
    return []


def public_ip(value, version=None):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_global and not ip.is_multicast and (version is None or ip.version == version):
        return str(ip)
    return None


def discover(http, rrtype, regions=REGIONS):
    results = measure(http, "dns", SOURCE, {"query": {"type": rrtype}}, regions)
    records = [row for result in results if result.get("status") == "finished"
               for row in result.get("answers", [])
               if isinstance(row, dict) and row.get("name") == SOURCE + "." and row.get("type") == rrtype]
    version = 4 if rrtype == "A" else 6
    return {ip for row in records if (ip := public_ip(row.get("value"), version))}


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
    headers = {key.lower(): value for key, value in (result.get("headers") or {}).items()}
    sts = headers.get("strict-transport-security", "")
    if not isinstance(sts, str):
        return "fail"
    directives = {item.strip().lower() for item in sts.split(";")}
    ages = [m[1] for item in directives if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", item))]
    good_hsts = len(ages) == 1 and int(ages[0]) >= 31536000 and {"includesubdomains", "preload"} <= directives
    if (tls.get("authorized") is True and tls.get("protocol") in {"TLSv1.2", "TLSv1.3"}
            and result.get("statusCode") == 301 and headers.get("location") == DESTINATION and good_hsts):
        return "pass"
    return "fail"


def probe(http, ip):
    rows = measure(http, "http", ip, {"protocol": "HTTPS", "request": {
        "host": APEX, "method": "HEAD", "path": "/",
    }}, ("Asia", "Europe"))
    results = [redirect_result(row, ip) for row in rows]
    if len(results) < 2 or "unknown" in results:
        return "unknown"
    return "fail" if "fail" in results else "pass"


def empty():
    return {"candidates": {}, "published": {}, "pending": [], "manila": {},
            "checked_at": None, "surveyed_at": None}


def validate(state):
    if isinstance(state, dict) and set(state) == set(empty()) - {"surveyed_at"}:
        state = {**state, "surveyed_at": None}
    if not isinstance(state, dict) or set(state) != set(empty()):
        raise chat.NotificationError("Invalid Bunny checkpoint")
    candidates, published, pending = (state[k] for k in ("candidates", "published", "pending"))
    if (not isinstance(candidates, dict) or len(candidates) > MAX_CANDIDATES + 65
            or not isinstance(published, dict) or len(published) > 65
            or not isinstance(pending, list) or len(pending) > 8
            or any(not isinstance(item, str) or not 0 < len(item) <= 3000 for item in pending)):
        raise chat.NotificationError("Invalid Bunny checkpoint")
    manila = state["manila"]
    if not isinstance(manila, dict) or set(manila) - set(FAMILIES):
        raise chat.NotificationError("Invalid Bunny DNS checkpoint")
    for rrtype, addresses in manila.items():
        if (not isinstance(addresses, list) or len(addresses) > 32
                or any(public_ip(ip, FAMILIES[rrtype]) != ip for ip in addresses)):
            raise chat.NotificationError("Invalid Bunny DNS checkpoint")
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
    return state


def observe(state, now):
    surveyed = state["surveyed_at"]
    survey_due = surveyed is None or now - chat.parsed_time(surveyed) >= SURVEY_INTERVAL
    with ThreadPoolExecutor(max_workers=PROBES_PER_RUN) as pool:
        surveys = {rrtype: pool.submit(discover, chat.Http(timeout=16), rrtype) for rrtype in FAMILIES} if survey_due else {}
        queries = {rrtype: (pool.submit(discover, chat.Http(timeout=16), rrtype, ("Manila",)),
                            pool.submit(apex_records, chat.Http(), rrtype)) for rrtype in FAMILIES}
        candidates = state["candidates"]
        timestamp = chat.stamp(now)
        prior_time = state["checked_at"]
        timely = (prior_time is not None and timedelta(seconds=45) <=
                  now - chat.parsed_time(prior_time) <= timedelta(minutes=20))
        existing = state["published"]
        published = set()
        observed = set()
        manila = {}
        stable = {}
        for rrtype, (manila_query, apex_query) in queries.items():
            manila[rrtype] = sorted(manila_query.result())
            observed.update(manila[rrtype])
            if rrtype in surveys:
                observed.update(surveys[rrtype].result())
            if timely and manila[rrtype] and manila[rrtype] == state["manila"].get(rrtype):
                stable[rrtype] = manila[rrtype]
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
        keep = set(newest[:MAX_CANDIDATES]) | published
        state["candidates"] = {ip: candidates[ip] for ip in newest if ip in keep}
        candidates = state["candidates"]
        ready = sorted((ip for ip, record in candidates.items() if ip not in published
                        and (record["checked_at"] is None
                             or now - chat.parsed_time(record["checked_at"]) >=
                             (timedelta(minutes=10) if record["https"] == "unknown" else timedelta(hours=6)))),
                       key=lambda ip: (candidates[ip]["checked_at"] or "", ip))
        changes = {rrtype: addresses for rrtype, addresses in stable.items()
                   if set(addresses) != {ip for ip in published if ipaddress.ip_address(ip).version == FAMILIES[rrtype]}}
        changing_ips = {ip for addresses in changes.values() for ip in addresses}
        priority = {ip for ip in changing_ips if ip in candidates and
                    (candidates[ip]["checked_at"] is None or
                     now - chat.parsed_time(candidates[ip]["checked_at"]) >= VERIFICATION_MAX_AGE)}
        targets = sorted(priority)
        if survey_due:
            targets += sorted(published - priority)
            targets += [ip for ip in ready if ip not in priority][:2]
        probes = {ip: pool.submit(probe, chat.Http(timeout=16), ip) for ip in targets}
        checks = {ip: future.result() for ip, future in probes.items()}
    for ip, status in checks.items():
        if ip in candidates:
            candidates[ip].update(checked_at=timestamp, https=status)
    state["published"] = {}
    transitions = []
    for ip in sorted(published):
        record = existing.get(ip, {"failures": 0, "incident": False})
        if not survey_due:
            state["published"][ip] = record
            continue
        status = checks[ip]
        failures = min(2, record["failures"] + 1) if status == "fail" else 0
        incident = failures == 2 or (record["incident"] and status != "pass")
        if incident != record["incident"]:
            label = "failing HTTPS redirect checks" if incident else "HTTPS redirect recovered"
            transitions.append(f"{ip} · {label}")
        state["published"][ip] = {"failures": failures, "incident": incident}
    verified = {ip for ip, record in candidates.items() if record["https"] == "pass"
                and record["checked_at"] is not None
                and now - chat.parsed_time(record["checked_at"]) <= VERIFICATION_MAX_AGE}
    desired = {rrtype: addresses for rrtype, addresses in changes.items() if set(addresses) <= verified}
    return checks, transitions, desired


def summary(state, checks):
    lines = ["## Bunny apex watcher", "", f"DNS source `{SOURCE}`", ""]
    lines.extend(f"- Published `{ip}` · {checks.get(ip, 'next health survey pending')}" for ip in sorted(state["published"]))
    lines.extend(["", "| Observed address | Last seen (UTC) | HTTPS |", "| --- | --- | --- |"])
    lines.extend(f"| `{ip}` | {record['last_seen']} | {record['https']} |"
                 for ip, record in state["candidates"].items())
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--preview", action="store_true")
    modes.add_argument("--prune", action="store_true")
    args = parser.parse_args()
    state = empty()
    if not args.preview:
        github = chat.GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"],
                            artifact_name=ARTIFACT, validator=validate)
        if args.prune:
            github.prune()
            return
        state = github.restore()[0] or state
    checks, transitions, desired = observe(state, chat.utcnow())
    report = summary(state, checks)
    apply_error = None
    if not args.preview:
        from bunny_cloudflare import update
        from dual_controller import CFError
        try:
            changes, control = update(desired, os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"], os.environ["GITHUB_TOKEN"])
            if control == "closed":
                state.update(manila={}, checked_at=None)
            report += "\nBunny control · " + ("START" if control == "open" else "STOP") + "\n"
            report += "\nCloudflare publication · " + (", ".join(changes) or "consistent or awaiting verification") + "\n"
        except CFError as exc:
            apply_error = exc.code
            report += "\nCloudflare publication · " + apply_error + "\n"
    if output := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(output).open("a", encoding="utf-8") as stream:
            stream.write(report)
    else:
        print(report)
    if args.preview:
        return
    if transitions:
        state["pending"] = (state["pending"] + [
            "Bunny apex watcher\n" + "\n".join(transitions)
            + f"\nhttps://github.com/{chat.REPOSITORY}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        ])[-8:]
    delivery_failed = False
    while state["pending"]:
        try:
            chat.deliver({"message": state["pending"][0]}, os.environ["GOOGLE_CHAT_WEBHOOK_URL"], chat.Http())
        except chat.NotificationError:
            delivery_failed = True
            break
        state["pending"].pop(0)
    checkpoint = Path(os.environ["STATE_PATH"])
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    checkpoint.write_text(json.dumps(validate(state), indent=2) + "\n", encoding="utf-8")
    chat.output(True, os.environ)
    if delivery_failed:
        raise SystemExit("Google Chat alert delivery failed; pending alert saved for retry")
    if apply_error:
        raise SystemExit("Bunny Cloudflare publication held or unconfirmed: " + apply_error)


if __name__ == "__main__":
    main()
