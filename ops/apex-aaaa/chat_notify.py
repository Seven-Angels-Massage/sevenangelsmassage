#!/usr/bin/env python3
"""Send sanitized apex A or AAAA status changes to Google Chat."""
from __future__ import annotations

import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zoneinfo import ZoneInfo

REPOSITORY = "Seven-Angels-Massage/sevenangelsmassage"
DOMAIN = "sevenangelsmassage.com"
MANAGED_SOURCE = "cloudflare." + DOMAIN
LEGACY_MANAGED_SOURCE = "www." + DOMAIN
MANAGED_SOURCE_TARGET = "public.r2.dev"
WORKFLOW_ID = 433965164
WORKFLOW_PATH = ".github/workflows/apex-aaaa.yml"
ARTIFACT_NAME = "apex-aaaa-chat-state-v1"
A_ARTIFACT_NAME = "apex-a-chat-state-v1"
API = "https://api.github.com/repos/" + REPOSITORY
MAX_BYTES = 262144
MAX_PENDING = 16
CONTROLLER_EVENTS = {"schedule", "issues", "workflow_dispatch"}
EVENTS = CONTROLLER_EVENTS | {"push"}
STATUSES = {"ACTIVE", "STOPPED", "AUTO_WITHDRAWN", "HOLD", "ERROR", "OBSERVE", "UNKNOWN"}
REASONS = {
    "VERIFIED": "deSEC API state confirmed",
    "STOPPED": "STOP requested; deSEC API confirms AAAA withdrawal",
    "AUTO_WITHDRAWN": "Automatic withdrawal confirmed through the deSEC API",
    "OBSERVE": "Observation mode; live operation is unconfirmed",
    "WRITE_UNCERTAIN": "A DNS write may have committed; current state is unconfirmed",
    "CONTROLLER_FAILED": "Controller execution failed; inspect the linked run",
    "CONTROLLER_CANCELLED": "Controller execution was cancelled",
    "RESULT_UNAVAILABLE": "Controller result unavailable; DNS state is unconfirmed",
    "MAINTENANCE_UNKNOWN": "START/STOP control could not be verified",
    "CONCURRENT_CHANGE": "Another change was detected; reconciliation held",
    "CHECKS_INCONCLUSIVE": "DNS checks were inconclusive; reconciliation held",
    "DNS_DISCOVERY_QUAD9_CONNECT": "DNS discovery: Quad9 DoH connection error; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_OPENDNS_CONNECT": "DNS discovery: OpenDNS DoH connection error; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_OPENDNS": "DNS discovery: OpenDNS DoH lookup failed; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_QUORUM_FAILED": "DNS discovery: two-of-three resolver agreement unavailable; inspect resolver diagnostics; reconciliation held",
    "DNS_DISCOVERY_GOOGLE_CONNECT": "DNS discovery: Google DoH connection error; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_QUAD9": "DNS discovery: Quad9 DoH lookup failed; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_GOOGLE": "DNS discovery: Google DoH lookup failed; independent nameserver verification unavailable; reconciliation held",
    "DNS_DISCOVERY_MULTIPLE": "DNS discovery: both Google and Quad9 DoH reported lookup failures; reconciliation held",
    "DNS_DISCOVERY_AGREEMENT": "DNS discovery: independent resolver agreement unavailable; reconciliation held",
    "DNS_AUTHORITATIVE_INCONCLUSIVE": "Direct authoritative AAAA queries: incomplete, changing or conflicting answers; reconciliation held",
    "DESEC_DNS_CONTROL_FAILED": "deSEC authoritative SOA control check failed; withdrawal not permitted (DNS check, not deSEC API)",
    "CF_PREFIX_VALIDATION_FAILED": "Cloudflare IPv6 prefix validation failed; publication held",
    "MAINTENANCE_CHANGED": "START/STOP control changed or could not be rechecked; reconciliation held",
    "DESEC_API_TRANSPORT": "deSEC API transport failure; reconciliation stopped",
    "DESEC_API_RESPONSE": "deSEC API returned invalid or unexpected data; reconciliation stopped",
    "DESEC_API_RETRY_EXHAUSTED": "deSEC API retry budget exhausted; reconciliation stopped",
    "DESEC_API_WRITE_VERIFY": "deSEC API write verification failed; a write may have committed; inspect current state before retrying",
    "DESEC_API_WRITE_UNCERTAIN": "deSEC API write response uncertain; a write may have committed; inspect current state before retrying",
    "AUTO_WITHDRAWN_NODATA": "Direct Cloudflare authoritative AAAA queries confirmed NODATA in all four rounds; deSEC API verified withdrawal",
    "AUTO_WITHDRAWN_DNS_DOWN": "Cloudflare authoritative DNS endpoints unreachable in all four rounds; independent deSEC DNS controls passed; deSEC API verified withdrawal",
}
# Only bounded HTTP status numbers may enter a notification. Never copy response bodies.
for _http_code in range(100, 600):
    REASONS[f"DESEC_API_HTTP_{_http_code}"] = f"deSEC API returned HTTP {_http_code}; reconciliation stopped"
    REASONS[f"DESEC_API_HTTP_{_http_code}_UNCERTAIN"] = (
        f"deSEC API returned HTTP {_http_code}; a write may have committed; inspect current state before retrying"
    )
REASONS["DESEC_API_HTTP_429"] = "deSEC API rate-limited (HTTP 429); no retry in this run"



DUAL_REASONS = {
    "DUAL_SYNC": "Managed addresses obtained from the Cloudflare source shown above; see destination verification",
    "DUAL_STOP": "STOP requested; managed apex AAAA withdrawal",
    "DUAL_SOURCE_NODATA": "Both authorities for {source} returned NODATA throughout the confirmation window",
    "DUAL_DNS_DOWN": "Cloudflare source AAAA and zone SOA unreachable throughout confirmation; independent authoritative root SOA control passed",
    "DUAL_STATE_HOLD": "Persistent reconciliation state unavailable or could not be safely invalidated; no DNS writes authorized",
    "DUAL_STATE_SAVE_FAILED": "DNS operation result shown; reconciliation checkpoint upload failed; next run will reinitialize safely",
    "DUAL_APEX_NODATA": "Cloudflare apex AAAA repeatedly absent and could not be restored; deSEC withdrawal",
    "DUAL_APEX_HOLD": "Cloudflare publication not confirmed; retain deSEC unless withdrawal is independently justified",
    "DUAL_DISCOVERY_HOLD": "Independent nameserver discovery did not agree; reconciliation held",
    "DUAL_DNS_INCONCLUSIVE": "Authoritative observations were inconclusive; reconciliation held",
    "DUAL_PREFIX_HOLD": "Cloudflare IPv6 prefix validation failed; publication held",
    "DUAL_CONTROL_HOLD": "Maintenance or ownership guard did not permit reconciliation",
    "DUAL_AAAA_OWNERSHIP_HOLD": "Legacy managed apex AAAA rows still require the managed comment",
    "DUAL_INTERNAL_ERROR": "Controller execution failed; inspect the linked run",
    "AAAA_HTTPS_HOLD": "Cloudflare IPv6 candidate failed direct HTTPS or redirect verification",
    "A_HTTPS_HOLD": "Cloudflare IPv4 candidate failed direct HTTPS or redirect verification",
    "A_CREDENTIALS_MISSING": "Apex A reconciliation credentials unavailable",
}
PROVIDER_REASONS = {
    "CF_READY": "API read succeeded; reconciliation not yet verified",
    "CF_VERIFIED": "Destination state verified",
    "CF_RETAINED": "Retained; no write authorized",
    "CF_RETAINED_DNS_DOWN": "Existing Cloudflare configuration retained during authoritative DNS outage",
    "CF_CONFIG_GUARD": "Check the apex DNS-only and TTL settings and the proxied {target} source CNAME",
    "CF_CONCURRENT_CHANGE": "Apex records changed during sampling; held",
    "CF_PUBLICATION_PENDING": "API state verified, but authoritative apex AAAA/TTL publication not yet confirmed",
    "CF_API_MISSING": "Cloudflare token unavailable",
    "CF_API_TRANSPORT": "Cloudflare API transport failure after read retries",
    "CF_API_RESPONSE": "Cloudflare API returned unexpected data",
    "CF_API_WRITE_UNCERTAIN": "Cloudflare write may have committed; reread before retrying",
    "CF_API_WRITE_VERIFY": "Cloudflare write could not be verified; reread before retrying",
    "CF_SCOPE_GUARD": "Cloudflare API scope guard rejected request",
    "CF_UNCONFIRMED": "Cloudflare state unconfirmed",
    "DESEC_READY": "API read succeeded; reconciliation not yet verified",
    "DESEC_VERIFIED": "Destination state verified",
    "DESEC_PUBLICATION_PENDING": "API state verified, but authoritative apex AAAA/TTL publication not yet confirmed",
    "DESEC_RETAINED": "Retained; no write authorized",
    "DESEC_API_MISSING": "deSEC token unavailable",
    "DESEC_TTL_BLOCKED": "deSEC minimum TTL exceeds 900; publication held",
    "DESEC_UNCONFIRMED": "deSEC state unconfirmed",
    "DESEC_A_UNMANAGED_ADDRESSES": "deSEC apex A has unexpected addresses; reconciliation held",
    "DESEC_AAAA_UNMANAGED_ADDRESSES": "deSEC apex AAAA has unexpected addresses; reconciliation held",
    "DESEC_A_CONFIG_GUARD": "deSEC returned an unexpected apex A record set",
    "DESEC_A_CONCURRENT_CHANGE": "deSEC apex A changed during verification; held",
    "DESEC_A_CONTROL_HOLD": "START/STOP or the ordinary A source changed during verification; held",
    "DESEC_A_WRITE_VERIFY": "deSEC apex A write verification failed; inspect next reconciliation",
}
for _http_code in range(100, 600):
    PROVIDER_REASONS[f"CF_API_HTTP_{_http_code}"] = f"Cloudflare API HTTP {_http_code}; reconciliation stopped"
for _code, _message in REASONS.items():
    if _code.startswith("DESEC_API_"):
        PROVIDER_REASONS[_code] = _message
REASONS.update(DUAL_REASONS)


class NotificationError(Exception):
    """Only fixed, non-secret messages may be used here."""


def utcnow():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parsed_time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise NotificationError("Invalid notification timestamp")
    try:
        answer = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if answer.tzinfo is None:
            raise ValueError()
        return answer.astimezone(timezone.utc)
    except ValueError as exc:
        raise NotificationError("Invalid notification timestamp") from exc


def integer(value, minimum=0, maximum=10**18):
    return type(value) is int and minimum <= value <= maximum


def canonical_records(values, rrtype="AAAA"):
    if not isinstance(values, (list, tuple)):
        raise NotificationError("Invalid notification address set")
    records = set()
    address_type = ipaddress.IPv4Address if rrtype == "A" else ipaddress.IPv6Address
    for value in values:
        if not isinstance(value, str) or len(value) > 45:
            raise NotificationError("Invalid notification address set")
        try:
            address = address_type(value)
        except ValueError as exc:
            raise NotificationError("Invalid notification address set") from exc
        if (not address.is_global or address.is_multicast or getattr(address, "ipv4_mapped", None) is not None
                or getattr(address, "scope_id", None) is not None):
            raise NotificationError("Invalid notification address set")
        records.add(str(address))
    return sorted(records)


def fingerprint(state):
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def desec_failure_reason(result, decision):
    """Translate only known controller error messages, never raw API responses."""
    reason = decision.get("reason")
    if not isinstance(reason, str):
        return None
    uncertain = result.get("write_may_have_occurred") is True
    if reason == "deSEC API rate-limited (429); no retry in this run":
        return "DESEC_API_HTTP_429_UNCERTAIN" if uncertain else "DESEC_API_HTTP_429"
    http = re.fullmatch(r"deSEC API returned HTTP ([1-5][0-9]{2}); stopping", reason)
    if http:
        return "DESEC_API_HTTP_" + http.group(1) + ("_UNCERTAIN" if uncertain else "")
    if reason in {
        "Write returned success but API verification failed; inspect current state before retrying",
        "Write returned success but deSEC API state differs; inspect competing writers",
    }:
        return "DESEC_API_WRITE_VERIFY"
    if reason == "deSEC API transport failure":
        return "DESEC_API_WRITE_UNCERTAIN" if uncertain else "DESEC_API_TRANSPORT"
    if reason in {
        "deSEC API returned invalid JSON", "deSEC returned an unexpected domain",
        "Invalid or missing deSEC minimum_ttl", "deSEC returned an unexpected RRset",
        "deSEC returned an invalid RRset TTL", "deSEC returned an invalid RRset revision",
    }:
        return "DESEC_API_WRITE_UNCERTAIN" if uncertain else "DESEC_API_RESPONSE"
    if reason == "deSEC API retry budget exhausted":
        return "DESEC_API_WRITE_UNCERTAIN" if uncertain else "DESEC_API_RETRY_EXHAUSTED"
    return None


def hold_reason(result, decision, control):
    reason = decision.get("reason")
    reason = reason if isinstance(reason, str) else ""
    summary = result.get("result")
    summary = summary if isinstance(summary, str) else ""
    if control == "unknown":
        return "MAINTENANCE_UNKNOWN"
    if reason == "Maintenance changed or is unknown before write" or summary == "held: maintenance issue changed or could not be rechecked":
        return "MAINTENANCE_CHANGED"
    if "changed during sampling" in summary or "another writer" in summary:
        return "CONCURRENT_CHANGE"
    if reason == "Independent resolver agreement unavailable; fallback is observation-only":
        diagnostic = result.get("bootstrap_diagnostics")
        providers = {}
        if isinstance(diagnostic, dict):
            for host in ("hazel.ns.cloudflare.com", "nick.ns.cloudflare.com"):
                observation = diagnostic.get(host)
                if not isinstance(observation, dict) or observation.get("agreed") is not False:
                    continue
                resolvers = observation.get("resolvers")
                if not isinstance(resolvers, list):
                    continue
                for source in resolvers[:3]:
                    if not isinstance(source, dict):
                        continue
                    provider = {
                        "https://dns.google/dns-query": "GOOGLE",
                        "https://dns.quad9.net/dns-query": "QUAD9",
                        "https://dns.opendns.com/dns-query": "OPENDNS",
                    }.get(source.get("resolver") if isinstance(source.get("resolver"), str) else "")
                    detail = source.get("detail")
                    if provider and isinstance(detail, str) and detail != "ok":
                        providers.setdefault(provider, set()).add(
                            "CONNECT" if detail == "DoH failure: ConnectError" else "OTHER")
        if len(providers) > 1:
            return "DNS_DISCOVERY_QUORUM_FAILED"
        if len(providers) == 1:
            provider, failures = next(iter(providers.items()))
            return "DNS_DISCOVERY_" + provider + ("_CONNECT" if failures == {"CONNECT"} else "")
        return "DNS_DISCOVERY_AGREEMENT"
    if reason == "Partial, changing, or uncertain DNS health; retain current deSEC AAAA":
        rounds = result.get("rounds")
        if isinstance(rounds, list) and len(rounds) == 4 and all(isinstance(r, dict) for r in rounds):
            probes = [r.get("cloudflare") for r in rounds]
            if all(isinstance(p, list) and len(p) == 2 and all(isinstance(x, dict) for x in p) for p in probes):
                for state in ("down", "nodata"):
                    if all(x.get("state") == state for p in probes for x in p) and any(r.get("control_ok") is False for r in rounds):
                        return "DESEC_DNS_CONTROL_FAILED"
        return "DNS_AUTHORITATIVE_INCONCLUSIVE"
    if reason in {
        "Cloudflare IPv6 prefix list unavailable; publishing held",
        "Unexpected Cloudflare IPv6 prefix list", "Invalid Cloudflare IPv6 prefix list",
        "Publishing requires a nonempty validated Cloudflare AAAA set",
        "An observed AAAA address is outside Cloudflare's published IPv6 ranges",
    }:
        return "CF_PREFIX_VALIDATION_FAILED"
    return "CHECKS_INCONCLUSIVE"


def classify_dual(result, outcome, state, decision):
    providers = result.get("providers")
    if not isinstance(providers, dict) or set(providers) != {"cloudflare", "desec"}:
        raise NotificationError("Invalid dual-provider result")
    codes = {}
    for name, provider in providers.items():
        if (not isinstance(provider, dict) or provider.get("code") not in PROVIDER_REASONS
                or type(provider.get("verified")) is not bool or type(provider.get("changed")) is not bool
                or provider.get("action") not in {None, "sync", "withdraw"}):
            raise NotificationError("Invalid provider result")
        codes[name] = provider["code"]
    state["providers"] = codes
    reason = result.get("notification_reason")
    if reason not in DUAL_REASONS:
        reason = "DUAL_INTERNAL_ERROR"
    state.update(reason=reason)
    if outcome in {"failure", "cancelled", "timed_out"} or reason in {"DUAL_INTERNAL_ERROR", "DUAL_STATE_SAVE_FAILED"}:
        state.update(status="ERROR")
    elif result.get("mode") == "observe":
        state.update(status="OBSERVE")
    elif result.get("mode") == "apply":
        state.update(status="HOLD")
        action = decision.get("action")
        cf_ok = providers["cloudflare"]["verified"] and codes["cloudflare"] == "CF_VERIFIED"
        ds_ok = providers["desec"]["verified"] and codes["desec"] == "DESEC_VERIFIED"
        confirmed = result.get("destinations_verified", result.get("api_verified")) is True
        if (action == "sync" and cf_ok and ds_ok and confirmed
                and state["control"] == "open"):
            rrtype = state.get("rrtype", "AAAA")
            records = canonical_records(decision.get("records"), rrtype)
            if (not records and rrtype == "AAAA" and result.get("ordinary_covers_managed_source") is not True
                    or result.get("target_ttl") != 900):
                raise NotificationError("Invalid dual-provider verified records")
            state.update(status="ACTIVE", records=records, ttl=900, verified=True)
        elif (action == "withdraw" and ds_ok and confirmed
                and state["control"] in {"open", "closed"}
                and (cf_ok or (state["control"] == "open" and codes["cloudflare"] == "CF_RETAINED_DNS_DOWN"))):
            state.update(status="STOPPED" if state["control"] == "closed" else "AUTO_WITHDRAWN", verified=True)
        elif any(code.startswith(("CF_API_", "DESEC_API_")) or code == "DESEC_A_WRITE_VERIFY" for code in codes.values()):
            state.update(status="ERROR")
    return state


def classify(result, outcome, rrtype="AAAA"):
    """Build a small allowlisted state; raw diagnostic strings never leave GitHub."""
    result = result if isinstance(result, dict) else {}
    if result and (result.get("domain") != DOMAIN or result.get("rrtype") != rrtype or result.get("subname") != ""):
        raise NotificationError("Controller result is outside the expected apex scope")
    control = result.get("maintenance", {}).get("state", "unknown") if isinstance(result.get("maintenance"), dict) else "unknown"
    if control not in {"open", "closed", "unknown"}:
        control = "unknown"
    state = {"status": "UNKNOWN", "control": control, "records": [], "ttl": None,
             "reason": "RESULT_UNAVAILABLE", "verified": False}
    if rrtype == "A":
        state["rrtype"] = "A"
    decision = result.get("decision") if isinstance(result.get("decision"), dict) else {}
    if result.get("dual_provider") is True:
        return classify_dual(result, outcome, state, decision)
    api_reason = desec_failure_reason(result, decision)
    if result.get("write_may_have_occurred") is True:
        state.update(status="ERROR", reason=api_reason or "WRITE_UNCERTAIN")
    elif api_reason and result.get("api_verified") is not True:
        state.update(status="ERROR", reason=api_reason)
    elif outcome in {"failure", "cancelled", "timed_out"}:
        state.update(status="ERROR", reason="CONTROLLER_CANCELLED" if outcome == "cancelled" else "CONTROLLER_FAILED")
    elif result.get("mode") == "observe":
        state.update(status="OBSERVE", reason="OBSERVE")
    elif result.get("mode") == "apply":
        action = decision.get("action")
        if result.get("api_verified") is True and control in {"open", "closed"}:
            if action == "sync" and control == "open":
                records = canonical_records(decision.get("records"))
                ttl = result.get("target_ttl")
                if not records or not integer(ttl, 1, 604800):
                    raise NotificationError("Invalid verified controller result")
                state.update(status="ACTIVE", reason="VERIFIED", records=records, ttl=ttl, verified=True)
            elif action == "withdraw":
                status = "STOPPED" if control == "closed" else "AUTO_WITHDRAWN"
                reason = status
                if status == "AUTO_WITHDRAWN":
                    if decision.get("reason") == "Both Cloudflare authorities confirmed apex AAAA NODATA in all four rounds; independent deSEC SOA controls succeeded":
                        reason = "AUTO_WITHDRAWN_NODATA"
                    elif decision.get("reason") == "Cloudflare endpoints unreachable in all four rounds; independent deSEC SOA controls succeeded":
                        reason = "AUTO_WITHDRAWN_DNS_DOWN"
                state.update(status=status, reason=reason, verified=True)
        if not state["verified"]:
            state.update(status="HOLD", reason=hold_reason(result, decision, control))
    return state


RESOLVER_HOSTS = (("hazel.ns.cloudflare.com", "CF hazel"),
                  ("nick.ns.cloudflare.com", "CF nick"),
                  ("ns1.desec.io", "deSEC ns1"),
                  ("ns2.desec.org", "deSEC ns2"))
CF_RESOLVER_HOSTS = RESOLVER_HOSTS[:2]
RESOLVER_LABELS = (("https://dns.google/dns-query", "Google"),
                   ("https://dns.quad9.net/dns-query", "Quad9"),
                   ("https://dns.opendns.com/dns-query", "OpenDNS"))
RESOLVER_FLAGS = {"Y", "N", "DIFF", "N/A"}


def resolver_metadata(result):
    """Summarize existing discovery observations, without new network requests.

    Y means a usable matching answer (or a lone usable answer if no quorum).
    DIFF means a usable but differing address set; N means a failed lookup.
    N/A means no usable diagnostic was recorded for that provider.
    """
    diag = result.get("bootstrap_diagnostics") if isinstance(result, dict) else None
    if not isinstance(diag, dict) or not diag:
        return [None] * len(CF_RESOLVER_HOSTS)
    rows = []
    for hostname, _ in CF_RESOLVER_HOSTS:
        observation = diag.get(hostname)
        if not isinstance(observation, dict) or not isinstance(observation.get("resolvers"), list):
            rows.append(None)
            continue
        sources = observation["resolvers"]
        flags, sets, votes = [], [], {}
        for endpoint, _ in RESOLVER_LABELS:
            found = [s for s in sources if isinstance(s, dict) and s.get("resolver") == endpoint]
            if len(found) != 1:
                flags.append("N/A")
                sets.append(None)
                continue
            item = found[0]
            values = item.get("addresses")
            key = None
            if item.get("detail") == "ok" and isinstance(values, (list, tuple)) and 0 < len(values) <= 12:
                try:
                    parsed = [ipaddress.ip_address(v) for v in values if isinstance(v, str)]
                    if len(parsed) == len(values) and all(a.version == 4 and a.is_global for a in parsed):
                        key = tuple(sorted({a.compressed for a in parsed}))
                except ValueError:
                    pass
            flags.append("Y" if key else "N")
            sets.append(key)
            if key:
                votes[key] = votes.get(key, 0) + 1
        best = max(votes.values(), default=0)
        majority = next((key for key, count in votes.items() if count >= 2), None)
        if len(votes) > 1:
            for i, key in enumerate(sets):
                if key and (majority is None or key != majority):
                    flags[i] = "DIFF"
        rows.append({"votes": best, "passed": best >= 2 and observation.get("agreed") is True,
                     "flags": flags})
    return rows


def resolver_quorum(checks):
    """Only confirmed threshold crossings change the persistent resolver alarm."""
    if checks is None:
        return None
    if any(row is not None and not row["passed"] and "N/A" not in row["flags"] for row in checks):
        return "FAIL"
    if all(row is not None and row["passed"] for row in checks):
        return "PASS"
    return None


def notification_fingerprint(state):
    # A different failed resolver is not a new DNS incident while quorum is lost.
    if state["status"] == "HOLD" and state["reason"].startswith("DNS_DISCOVERY_"):
        state = {**state, "reason": "DNS_DISCOVERY_QUORUM_FAILED"}
    return fingerprint(state)


def resolver_lines(checks):
    if checks is None:
        return ["Resolver discovery: Not checked / unavailable"]
    if len(checks) == len(CF_RESOLVER_HOSTS):
        # The count is the weakest per-nameserver agreement, not the number
        # of providers that happened to answer both hosts. Quorum is evaluated
        # independently for each nameserver.
        known = [row for row in checks if row is not None and "N/A" not in row["flags"]]
        quorum = resolver_quorum(checks)
        votes = min((row["votes"] for row in known), default=None)
        if votes is None:
            summary = "N/A (not checked / unavailable)"
        else:
            summary = f"{votes}/3 {quorum or 'UNCONFIRMED'} (minimum agreement)"
        lines = ["Cloudflare resolver agreement: " + summary]
        for i, (_, provider) in enumerate(RESOLVER_LABELS):
            flags = [row["flags"][i] if row is not None else "N/A" for row in checks]
            if "N/A" in flags:
                flag = "N/A"
            elif "DIFF" in flags:
                flag = "DIFF"
            elif all(value == "Y" for value in flags):
                flag = "Y"
            elif all(value == "N" for value in flags):
                flag = "N"
            else:
                flag = "PARTIAL (1/2)"
            lines.append(provider + ": " + flag)
        return lines
    # Keep older frozen four-host messages exactly as originally queued.
    rows = []
    for (_, host), row in zip(RESOLVER_HOSTS, checks):
        if row is None:
            rows.append(host + ": N/A | Google N/A | Quad9 N/A | OpenDNS N/A")
            continue
        votes = str(row["votes"]) + "/3"
        outcome = "PASS" if row["passed"] else "FAIL" if "N/A" not in row["flags"] else "UNCONFIRMED"
        providers = " | ".join(label + " " + flag for (_, label), flag in zip(RESOLVER_LABELS, row["flags"]))
        rows.append(host + ": " + votes + " " + outcome + " | " + providers)
    return ["Resolver agreement (matching sets; need 2/3):"] + rows


def validate_resolver_metadata(checks):
    if checks is None:
        return
    if not isinstance(checks, list) or len(checks) not in (len(CF_RESOLVER_HOSTS), len(RESOLVER_HOSTS)):
        raise NotificationError("Invalid saved resolver summary")
    for row in checks:
        if row is None:
            continue
        if (not isinstance(row, dict) or set(row) != {"votes", "passed", "flags"}
                or not integer(row["votes"], 0, 3) or type(row["passed"]) is not bool
                or (row["passed"] and row["votes"] < 2)
                or not isinstance(row["flags"], list) or len(row["flags"]) != len(RESOLVER_LABELS)
                or any(not isinstance(flag, str) or flag not in RESOLVER_FLAGS for flag in row["flags"])
                or row["votes"] > sum(flag in {"Y", "DIFF"} for flag in row["flags"])):
            raise NotificationError("Invalid saved resolver summary")


def display_metadata(result, state):
    verified_change = isinstance(result, dict) and result.get("changed") is True and state["verified"]
    duration = result.get("duration_ms") if isinstance(result, dict) else None
    if not integer(duration, 0, 3600000):
        duration = None
    meta = {"changed": bool(verified_change), "duration_ms": duration,
            "dry_run": isinstance(result, dict) and result.get("mode") == "observe"}
    if "providers" in state:
        if result.get("source_query") in (MANAGED_SOURCE, LEGACY_MANAGED_SOURCE):
            meta["source_name"] = result["source_query"]
        providers = result["providers"]
        changes = {name: item["action"] for name, item in providers.items()
                   if item["changed"] and item["verified"] and item["action"] in {"sync", "withdraw"}}
        meta.update(changed=bool(changes), provider_changes=changes)
        decision = result.get("decision", {})
        if decision.get("action") == "sync" and decision.get("reason") == "DUAL_SYNC":
            source = canonical_records(decision.get("records"), state.get("rrtype", "AAAA"))
            if source:
                meta["source_records"] = source
        if all(item.get("verification") in ("NONE", "DNS", "API", "API_AND_DNS", "CHECKPOINT") for item in providers.values()):
            meta["provider_verification"] = {name: item["verification"] for name, item in providers.items()}
    meta["resolver_checks"] = resolver_metadata(result)
    return meta


@dataclass(frozen=True)
class ManagedObservation:
    """Provider-specific evidence for the shared managed DNS alert template."""

    source: str
    message: str
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    redirect: bool = False


def render_message(event, *, observation=None):
    """Plain-text Worker-style template, deliberately isolated from transport/state."""
    state, meta = event["state"], event["display"]
    rrtype = state.get("rrtype", "AAAA")
    address_family = "IPv4" if rrtype == "A" else "IPv6"

    def address_message(message):
        return message.replace("AAAA", rrtype).replace("IPv6", address_family)

    status, kind = state["status"], event["kind"]
    headings = {"ACTIVE": "✅ DNS sync completed.", "STOPPED": "⏹️ DNS sync STOP confirmed.",
                "AUTO_WITHDRAWN": "⚠️ DNS sync automatic withdrawal.", "HOLD": "⚠️ DNS sync on hold.",
                "ERROR": "❌ DNS sync ERROR", "OBSERVE": "ℹ️ DNS sync observation only.",
                "UNKNOWN": "⚠️ DNS sync status unconfirmed."}
    heading = headings[status]
    if kind == "recovery" and status == "ACTIVE":
        heading = "✅ DNS sync recovered."
    elif kind == "resolver_failure":
        heading = "⚠️ DNS resolver quorum failed."
    elif kind == "resolver_recovery":
        heading = "✅ DNS resolver quorum recovered."
    when = parsed_time(event["observed_at"]).astimezone(ZoneInfo("Asia/Manila")).strftime("%Y-%m-%d %H:%M:%S PHT")
    duration = "Unknown" if meta["duration_ms"] is None else str(meta["duration_ms"]) + " ms"
    lines = [heading, "Time: " + when, "Zone: " + DOMAIN]
    if observation:
        lines.append("Source: " + observation.source)
    if "providers" in state:
        # Saved messages from before the switch must still render identically.
        # Notifications predating explicit source labels used the R2 alias.
        source = meta.get("source_name", MANAGED_SOURCE)
        target = MANAGED_SOURCE_TARGET if source == MANAGED_SOURCE else "sevenangelsmassage.pages.dev"
        changes = meta["provider_changes"]
        created = len(observation.added) if observation else sum(a == "sync" for a in changes.values())
        deleted = len(observation.removed) if observation else sum(a == "withdraw" for a in changes.values())
        count = created + deleted if observation else len(changes)
        lines += ["Changes: " + str(count), "Created/updated: " + str(created),
                  "Deleted: " + str(deleted),
                  "Dry-run: " + str(meta["dry_run"]).lower(), "Duration: " + duration]
        for name, label in (("cloudflare", "Cloudflare"), ("desec", "deSEC")):
            lines.append(label + ": " + address_message(PROVIDER_REASONS[state["providers"][name]].format(target=target)))
            if observation:
                lines.append(label + " verification: Authoritative DNS confirmed")
            elif "provider_verification" in meta:
                evidence = {"NONE": "Not verified", "DNS": "Authoritative DNS (no API call)",
                            "API": "API confirmed", "API_AND_DNS": "API and authoritative DNS confirmed",
                            "CHECKPOINT": "Last successful API operation (no current API call)"}
                lines.append(label + " verification: " + evidence[meta["provider_verification"][name]])
            if name in changes:
                lines.append(label + " API change: " + (rrtype + (" updated" if changes[name] == "sync" else " withdrawn")))
        if "source_records" in meta:
            lines.append(source + " source: CONFIRMED (" + str(len(meta["source_records"])) + " " + address_family + " addresses)")
            if not state["verified"]:
                lines.extend(meta["source_records"])
                lines.append("Desired TTL: 900 seconds")
        if observation:
            lines += ["Message: " + observation.message,
                      "Added: " + (", ".join(observation.added) or "None"),
                      "Removed: " + (", ".join(observation.removed) or "None")]
        else:
            lines.append("Message: " + address_message(REASONS[state["reason"]].format(source=source)))
    elif status == "ERROR":
        lines += ["Duration: " + duration, "Message: " + address_message(REASONS[state["reason"]])]
    else:
        change = int(meta["changed"])
        created = change if status == "ACTIVE" else 0
        deleted = change if status in {"STOPPED", "AUTO_WITHDRAWN"} else 0
        counts = [str(change), str(created), str(deleted)] if status != "UNKNOWN" else ["Unconfirmed"] * 3
        dry_run = str(meta["dry_run"]).lower() if status != "UNKNOWN" else "Unknown"
        lines += ["Changes: " + counts[0], "Created/updated: " + counts[1],
                  "Deleted: " + counts[2], "Dry-run: " + dry_run,
                  "Duration: " + duration]
    labels = {"ACTIVE": "ACTIVE", "STOPPED": "STOPPED", "AUTO_WITHDRAWN": "AUTOMATIC WITHDRAWAL",
              "HOLD": "ON HOLD", "ERROR": "ERROR", "OBSERVE": "OBSERVATION ONLY", "UNKNOWN": "UNCONFIRMED"}
    status_label = "RECOVERED" if observation and observation.redirect and status == "ACTIVE" else labels[status]
    lines += ["Record: @ " + rrtype, "Status: " + status_label]
    if kind == "baseline":
        lines.append("Baseline: initial observed status.")
    verification = ("deSEC API confirmed" if state["verified"] else "Unconfirmed")
    if "providers" in state:
        verification = ("Both provider APIs confirmed" if state["verified"] and state["providers"]["cloudflare"] == "CF_VERIFIED"
                        else "deSEC API confirmed; Cloudflare retained" if state["verified"] else "See individual provider states")
    if "provider_verification" in meta:
        verification = "See individual provider verification" if state["verified"] else "See individual provider states"
    record_count = str(len(state["records"])) if state["verified"] else "Unconfirmed"
    if observation:
        verification = "Pinned HTTPS redirect checks" if observation.redirect else "Authoritative DNS confirmed on both providers"
        if observation.redirect:
            record_count = str(len(state["records"])) + " affected"
    lines += ["Verification: " + verification, address_family + " records: " + record_count]
    lines.extend(state["records"])
    if state["ttl"] is not None:
        lines.append("TTL: " + str(state["ttl"]) + " seconds")
    if observation and observation.redirect:
        lines.append("Message: " + observation.message)
    elif "providers" not in state and status in {"HOLD", "OBSERVE", "UNKNOWN"}:
        lines.append("Message: " + address_message(REASONS[state["reason"]]))
    # Preserve the exact rendering of older persisted v1 notification events.
    if status == "AUTO_WITHDRAWN" and state["reason"] in {"AUTO_WITHDRAWN_NODATA", "AUTO_WITHDRAWN_DNS_DOWN"}:
        lines.append("Message: " + address_message(REASONS[state["reason"]]))
    # New events carry a bounded snapshot; older frozen v1 events render unchanged.
    if "resolver_transition" in meta:
        lines.append("Resolver quorum: " + ("FAILED" if meta["resolver_transition"] == "FAIL" else "RECOVERED"))
    if "resolver_checks" in meta:
        lines.extend(resolver_lines(meta["resolver_checks"]))
    if event.get("dropped_events", 0):
        lines.append("Notification backlog: " + str(event["dropped_events"]) + " older undelivered events were discarded.")
    lines.append("Run: https://github.com/" + REPOSITORY + "/actions/runs/" + event["run_id"])
    return "\n".join(lines)


def validate_state_item(state):
    base_keys = {"status", "control", "records", "ttl", "reason", "verified"}
    if not isinstance(state, dict) or not (base_keys <= set(state) <= base_keys | {"providers", "rrtype"}):
        raise NotificationError("Invalid saved notification state")
    if "rrtype" in state and state["rrtype"] != "A":
        raise NotificationError("Invalid saved notification address family")
    if "providers" in state:
        providers = state["providers"]
        if (not isinstance(providers, dict) or set(providers) != {"cloudflare", "desec"}
                or any(not isinstance(code, str) or code not in PROVIDER_REASONS for code in providers.values())
                or state["reason"] not in DUAL_REASONS):
            raise NotificationError("Invalid saved provider state")
    if any(not isinstance(state[key], str) for key in ("status", "control", "reason")) or state["status"] not in STATUSES or state["control"] not in {"open", "closed", "unknown"} or state["reason"] not in REASONS or type(state["verified"]) is not bool:
        raise NotificationError("Invalid saved notification state")
    if canonical_records(state["records"], state.get("rrtype", "AAAA")) != state["records"]:
        raise NotificationError("Invalid saved notification state")
    if state["ttl"] is not None and not integer(state["ttl"], 1, 604800):
        raise NotificationError("Invalid saved notification state")
    verified = state["status"] in {"ACTIVE", "STOPPED", "AUTO_WITHDRAWN"}
    if state["verified"] != verified or (not verified and (state["records"] or state["ttl"] is not None)):
        raise NotificationError("Invalid saved notification state")
    if state["status"] == "ACTIVE" and (
            (not state["records"] and state.get("rrtype") != "A" and state["reason"] != "DUAL_SYNC")
            or state["ttl"] is None or state["control"] != "open"):
        raise NotificationError("Invalid saved notification state")
    if state["status"] in {"STOPPED", "AUTO_WITHDRAWN"} and (state["records"] or state["ttl"] is not None):
        raise NotificationError("Invalid saved notification state")
    if state["status"] == "STOPPED" and state["control"] != "closed":
        raise NotificationError("Invalid saved notification state")
    if state["status"] == "AUTO_WITHDRAWN" and state["control"] != "open":
        raise NotificationError("Invalid saved notification state")


def _validate_saved(saved):
    required = {"version", "repository", "domain", "workflow_id", "observed", "last_operation", "pending", "dropped_events", "checkpoint_at"}
    if not isinstance(saved, dict) or not (required <= set(saved) <= required | {"resolver_quorum", "cf_resolver_quorum"}) or type(saved["version"]) is not int or saved["version"] != 1 or saved["repository"] != REPOSITORY or saved["domain"] != DOMAIN or saved["workflow_id"] != WORKFLOW_ID:
        raise NotificationError("Invalid saved notification state")
    for key in ("resolver_quorum", "cf_resolver_quorum"):
        if key in saved and saved[key] not in ("PASS", "FAIL"):
            raise NotificationError("Invalid saved resolver quorum")
    validate_state_item(saved["observed"])
    if not isinstance(saved["last_operation"], str) or not re.fullmatch(r"[0-9]{1,20}:[0-9]{1,6}|", saved["last_operation"]):
        raise NotificationError("Invalid saved notification operation")
    parsed_time(saved["checkpoint_at"])
    if not integer(saved["dropped_events"], 0, 1000000) or not isinstance(saved["pending"], list) or len(saved["pending"]) > MAX_PENDING:
        raise NotificationError("Invalid saved notification backlog")
    ids = set()
    for event in saved["pending"]:
        keys = {"id", "kind", "observed_at", "run_id", "run_attempt", "state", "display", "dropped_events", "message"}
        if not isinstance(event, dict) or set(event) != keys:
            raise NotificationError("Invalid saved notification event")
        try:
            if str(uuid.UUID(event["id"])) != event["id"] or event["id"] in ids:
                raise ValueError()
        except (ValueError, TypeError, AttributeError) as exc:
            raise NotificationError("Invalid saved notification event") from exc
        ids.add(event["id"])
        if event["kind"] not in {"baseline", "transition", "recovery", "repair", "resolver_failure", "resolver_recovery"} or not isinstance(event["run_id"], str) or not re.fullmatch(r"[0-9]{1,20}", event["run_id"]) or not integer(event["run_attempt"], 1, 999999):
            raise NotificationError("Invalid saved notification event")
        parsed_time(event["observed_at"])
        validate_state_item(event["state"])
        display = event["display"]
        display_keys = {"changed", "duration_ms", "dry_run"} | ({"provider_changes"} if "providers" in event["state"] else set())
        if not isinstance(display, dict) or not (display_keys <= set(display) <= display_keys | {"resolver_checks", "resolver_transition", "provider_verification", "source_records", "source_name"}) or type(display["changed"]) is not bool or type(display["dry_run"]) is not bool or (display["duration_ms"] is not None and not integer(display["duration_ms"], 0, 3600000)):
            raise NotificationError("Invalid saved notification display")
        if "source_name" in display and ("providers" not in event["state"] or display["source_name"] not in (MANAGED_SOURCE, LEGACY_MANAGED_SOURCE)):
            raise NotificationError("Invalid saved source hostname")
        if "resolver_checks" in display:
            validate_resolver_metadata(display["resolver_checks"])
        if "resolver_transition" in display:
            if (display["resolver_transition"] not in ("FAIL", "PASS") or "resolver_checks" not in display
                    or resolver_quorum(display["resolver_checks"]) != display["resolver_transition"]):
                raise NotificationError("Invalid saved resolver transition")
        if event["kind"] in ("resolver_failure", "resolver_recovery"):
            expected = "FAIL" if event["kind"] == "resolver_failure" else "PASS"
            if display.get("resolver_transition") != expected:
                raise NotificationError("Missing saved resolver transition")
        if "source_records" in display:
            if ("providers" not in event["state"] or event["state"]["reason"] not in ("DUAL_SYNC", "DUAL_STATE_SAVE_FAILED")
                    or not isinstance(display["source_records"], list) or not display["source_records"]
                    or canonical_records(display["source_records"], event["state"].get("rrtype", "AAAA")) != display["source_records"]):
                raise NotificationError("Invalid saved source records")
        if "provider_verification" in display:
            evidence = display["provider_verification"]
            if ("providers" not in event["state"] or not isinstance(evidence, dict) or set(evidence) != {"cloudflare", "desec"}
                    or any(value not in ("NONE", "DNS", "API", "API_AND_DNS", "CHECKPOINT") for value in evidence.values())):
                raise NotificationError("Invalid saved provider verification")
        if "provider_changes" in display:
            changes = display["provider_changes"]
            if (not isinstance(changes, dict) or not set(changes) <= {"cloudflare", "desec"}
                    or any(a not in {"sync", "withdraw"} for a in changes.values())
                    or display["changed"] != bool(changes)):
                raise NotificationError("Invalid saved provider changes")
        if not integer(event["dropped_events"], 0, 1000000) or not isinstance(event["message"], str) or len(event["message"]) > 6000 or event["message"] != render_message(event):
            raise NotificationError("Invalid saved notification message")
    return saved


def validate_saved(saved):
    try:
        return _validate_saved(saved)
    except (TypeError, KeyError, AttributeError, ValueError) as exc:
        raise NotificationError("Invalid saved notification state") from exc


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Http:
    def __init__(self, timeout=5):
        self.opener = build_opener(NoRedirect())
        self.timeout = timeout

    def request(self, method, url, headers=None, body=None):
        try:
            request = Request(url, data=body, headers=headers or {}, method=method)
            try:
                response = self.opener.open(request, timeout=self.timeout)
            except HTTPError as exc:
                response = exc
            with response:
                data = response.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    raise NotificationError("Notification response exceeded the size limit")
                return response.code, dict(response.headers), data
        except (OSError, URLError, ValueError) as exc:
            raise NotificationError("Notification transport unavailable") from exc


def decode_json(data):
    if len(data) > MAX_BYTES:
        raise NotificationError("Notification JSON exceeded the size limit")
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise NotificationError("Notification JSON is invalid") from exc


class GitHub:
    def __init__(self, token, repository_id, http=None, *, artifact_name=ARTIFACT_NAME, validator=None):
        if not token or not re.fullmatch(r"[0-9]{1,20}", repository_id):
            raise NotificationError("GitHub notification state credentials are unavailable")
        self.headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        self.repository_id = int(repository_id)
        self.http = http or Http()
        self.listing_truncated = False
        self.artifact_name = artifact_name
        self.validator = validator or validate_saved

    def get(self, path):
        status, _, body = self.http.request("GET", API + path, self.headers)
        if status != 200:
            raise NotificationError("GitHub notification state read failed (HTTP " + str(status) + ")")
        return decode_json(body)

    def artifacts(self):
        result = self.get("/actions/artifacts?name=" + self.artifact_name + "&per_page=100")
        if not isinstance(result, dict) or not isinstance(result.get("artifacts"), list):
            raise NotificationError("Invalid GitHub artifact listing")
        total = result.get("total_count", len(result["artifacts"]))
        if not integer(total) or len(result["artifacts"]) > 100:
            raise NotificationError("Invalid GitHub artifact listing")
        self.listing_truncated = total > len(result["artifacts"])
        answer = []
        for artifact in result["artifacts"]:
            if not isinstance(artifact, dict) or artifact.get("name") != self.artifact_name or artifact.get("expired") is not False:
                continue
            origin = artifact.get("workflow_run", {})
            if not isinstance(origin, dict) or origin.get("head_branch") != "main" or origin.get("repository_id") != self.repository_id or origin.get("head_repository_id") != self.repository_id:
                continue
            if not integer(artifact.get("id"), 1) or not integer(origin.get("id"), 1) or not integer(artifact.get("size_in_bytes"), 1, MAX_BYTES):
                continue
            parsed_time(artifact.get("created_at"))
            answer.append(artifact)
        return sorted(answer, key=lambda item: (parsed_time(item["created_at"]), item["id"]), reverse=True)

    def trusted(self, artifact):
        run = self.get("/actions/runs/" + str(artifact["workflow_run"]["id"]))
        return (isinstance(run, dict) and run.get("workflow_id") == WORKFLOW_ID and run.get("path") == WORKFLOW_PATH
                and run.get("head_branch") == "main" and isinstance(run.get("event"), str) and run.get("event") in EVENTS
                and isinstance(run.get("repository"), dict) and run["repository"].get("id") == self.repository_id
                and isinstance(run.get("head_repository"), dict) and run["head_repository"].get("id") == self.repository_id)

    def restore(self):
        candidates = self.artifacts()
        for artifact in candidates[:20]:
            if not self.trusted(artifact):
                continue
            status, headers, body = self.http.request("GET", API + "/actions/artifacts/" + str(artifact["id"]) + "/zip", self.headers)
            if status in {302, 307}:
                location = next((v for k, v in headers.items() if k.lower() == "location"), "")
                parsed = urlsplit(location)
                host = parsed.hostname or ""
                if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port or not (host.endswith(".blob.core.windows.net") or host.endswith(".githubusercontent.com")):
                    raise NotificationError("Untrusted artifact download redirect")
                status, _, body = self.http.request("GET", location, {})
            if status != 200:
                raise NotificationError("GitHub notification checkpoint download failed")
            try:
                with zipfile.ZipFile(io.BytesIO(body)) as archive:
                    members = archive.infolist()
                    if len(members) != 1 or members[0].filename != "state.json" or members[0].file_size > MAX_BYTES:
                        raise NotificationError("Invalid notification checkpoint archive")
                    saved = self.validator(decode_json(archive.read(members[0])))
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                raise NotificationError("Invalid notification checkpoint archive") from exc
            return saved, parsed_time(artifact["created_at"])
        if len(candidates) > 20:
            raise NotificationError("Notification checkpoint search limit reached; previous state is unknown")
        if self.listing_truncated:
            raise NotificationError("Notification checkpoint listing was truncated; previous state is unknown")
        return None, None

    def prune(self):
        trusted = [item for item in self.artifacts()[:20] if self.trusted(item)]
        for artifact in trusted[2:]:
            status, _, _ = self.http.request("DELETE", API + "/actions/artifacts/" + str(artifact["id"]), self.headers)
            if status not in {204, 404}:
                raise NotificationError("GitHub notification checkpoint cleanup failed")
        return max(0, len(trusted) - 2)


def webhook_url(value):
    try:
        parsed = urlsplit(value)
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
        if parsed.scheme != "https" or parsed.hostname != "chat.googleapis.com" or parsed.username or parsed.password or parsed.port or parsed.fragment or not re.fullmatch(r"/v1/spaces/[A-Za-z0-9_-]+/messages", parsed.path):
            raise ValueError()
        if len(pairs) != 2 or {key for key, _ in pairs} != {"key", "token"} or any(not val or len(val) > 4096 for _, val in pairs):
            raise ValueError()
        return parsed, pairs
    except (ValueError, TypeError) as exc:
        raise NotificationError("Google Chat webhook URL is invalid") from exc


def chat_error_detail(body):
    """Return fixed diagnostic labels only; Google can echo webhook credentials."""
    try:
        decoded = decode_json(body)
    except NotificationError:
        return ""
    error = decoded.get("error", decoded) if isinstance(decoded, dict) else None
    if not isinstance(error, dict):
        return ""
    labels = []
    statuses = {"CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
                "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "UNAUTHENTICATED",
                "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE",
                "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS"}
    status = error.get("status")
    if isinstance(status, str) and status in statuses:
        labels.append(status)
    reasons = {"API_KEY_INVALID", "API_KEY_SERVICE_BLOCKED", "API_KEY_IP_ADDRESS_BLOCKED",
               "API_KEY_HTTP_REFERRER_BLOCKED", "API_KEY_ANDROID_APP_BLOCKED",
               "API_KEY_IOS_APP_BLOCKED", "API_KEY_NOT_FOUND", "SERVICE_DISABLED",
               "API_DISABLED", "ACCESS_TOKEN_SCOPE_INSUFFICIENT", "CREDENTIALS_MISSING",
               "AUTH_TOKEN_INVALID", "AUTH_TOKEN_EXPIRED", "RATE_LIMIT_EXCEEDED"}
    fields = {"requestId": "requestId", "request_id": "requestId", "text": "text",
              "message.text": "message.text", "parent": "parent", "key": "key",
              "token": "token", "message": "message", "messageId": "messageId",
              "message_id": "messageId", "threadKey": "threadKey", "thread_key": "threadKey"}
    details = error.get("details", [])
    if isinstance(details, list):
        for detail in details[:16]:
            if not isinstance(detail, dict):
                continue
            if detail.get("@type") == "type.googleapis.com/google.rpc.ErrorInfo":
                reason = detail.get("reason")
                if isinstance(reason, str) and reason in reasons:
                    labels.append(reason)
            if detail.get("@type") == "type.googleapis.com/google.rpc.BadRequest":
                violations = detail.get("fieldViolations", [])
                if isinstance(violations, list):
                    for violation in violations[:16]:
                        field = violation.get("field") if isinstance(violation, dict) else None
                        if isinstance(field, str) and field in fields:
                            labels.append("field=" + fields[field])
    # Text wording is not an API contract. These labels aid diagnosis only and
    # never change retry behavior, credentials, or request parameters.
    message = error.get("message")
    if isinstance(message, str):
        lowered = message.lower()
        hints = {
            "API key rejected": ("api key not valid", "invalid api key"),
            "token rejected": ("invalid token", "token is invalid", "invalid authentication credentials"),
            "requestId mentioned": ("requestid", "request_id", "request id"),
            "unknown field indicated": ("unknown name", "cannot find field", "could not be found in request message"),
            "unsupported operation indicated": ("not supported", "unsupported"),
            "JSON payload rejected": ("invalid json payload",),
            "empty message indicated": ("message cannot be empty", "message must not be empty"),
            "webhook mentioned": ("webhook",),
            "space mentioned": ("space",),
        }
        for label, phrases in hints.items():
            if any(phrase in lowered for phrase in phrases):
                labels.append(label)
    return "; ".join(dict.fromkeys(labels))


def deliver(event, webhook, http, sleep=time.sleep, *, authorized=None):
    parsed, pairs = webhook_url(webhook)
    # Incoming webhooks rejected requestId in the live diagnostic run. Use the
    # documented key/token URL. Event IDs still deduplicate our saved queue;
    # webhook delivery itself cannot promise exactly-once acknowledgment.
    url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))
    payload = json.dumps({"text": event["message"]}, ensure_ascii=False).encode()
    for attempt in range(3):
        if authorized is not None and not authorized():
            return False
        body = b""
        try:
            status, _, body = http.request("POST", url, {"Content-Type": "application/json; charset=UTF-8"}, payload)
        except NotificationError:
            status = 0
        if 200 <= status < 300:
            try:
                acknowledgment = decode_json(body)
                space = parsed.path.split("/")[3]
                name = acknowledgment.get("name") if isinstance(acknowledgment, dict) else None
                if isinstance(name, str) and re.fullmatch(r"spaces/" + re.escape(space) + r"/messages/[A-Za-z0-9._~-]{1,256}", name):
                    return
            except NotificationError:
                pass
            # A successful HTTP status alone cannot confirm a delivered message.
            status = 0
        if status not in {0, 408, 429, 500, 502, 503, 504} or attempt == 2:
            detail = chat_error_detail(body) if status else ""
            raise NotificationError("Google Chat notification delivery failed"
                                    + (" (HTTP " + str(status) + ")" if status else "")
                                    + (" [" + detail + "]" if detail else ""))
        sleep(2 ** attempt)


def note(message, env, warning=False):
    print(("::warning::" if warning else "") + message)
    path = env.get("GITHUB_STEP_SUMMARY")
    if path:
        try:
            with Path(path).open("a", encoding="utf-8") as stream:
                stream.write("\n### Google Chat notifications\n\n" + message + "\n")
        except OSError:
            print("::warning::Notification summary could not be saved")


def output(persist, env):
    path = env.get("GITHUB_OUTPUT")
    if path:
        with Path(path).open("a", encoding="utf-8") as stream:
            stream.write("persist_state=" + str(persist).lower() + "\n")


def build_event(current, old, result, run_id, attempt, now, dropped, *, resolver_transition=None, resolver_only=False):
    kind = "baseline" if old is None else "transition"
    if old is not None and fingerprint(old) == fingerprint(current):
        kind = "repair"
    elif old is not None and current["status"] == "ACTIVE" and old["status"] in {"HOLD", "ERROR", "UNKNOWN", "AUTO_WITHDRAWN", "STOPPED", "OBSERVE"}:
        kind = "recovery"
    if resolver_only:
        kind = "resolver_failure" if resolver_transition == "FAIL" else "resolver_recovery"
    identity = REPOSITORY + ":" + run_id + ":" + str(attempt) + ":" + fingerprint(current) + ":" + kind
    observed = now
    if isinstance(result, dict) and result.get("observed_at"):
        try:
            candidate = parsed_time(result["observed_at"])
            if now - timedelta(days=1) <= candidate <= now + timedelta(minutes=5):
                observed = candidate
        except NotificationError:
            pass
    event = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)), "kind": kind,
             "observed_at": stamp(observed), "run_id": run_id, "run_attempt": attempt,
             "state": current, "display": display_metadata(result, current), "dropped_events": dropped}
    if resolver_transition is not None:
        event["display"]["resolver_transition"] = resolver_transition
    event["message"] = render_message(event)
    return event


def save_checkpoint(saved, env, now):
    saved["checkpoint_at"] = stamp(now)
    validate_saved(saved)
    path = Path(env.get("STATE_PATH", ""))
    if path.name != "state.json":
        raise NotificationError("Notification state path must end in state.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(saved, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)
    output(True, env)


def notify(env, github, http, now=None, sleep=time.sleep, *, rrtype="AAAA"):
    now = now or utcnow()
    run_id, attempt_text = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "1")
    if not re.fullmatch(r"[0-9]{1,20}", run_id) or not re.fullmatch(r"[1-9][0-9]{0,5}", attempt_text):
        raise NotificationError("GitHub notification run identity is unavailable")
    saved, checkpoint = github.restore()
    original = json.dumps(saved, sort_keys=True)
    try:
        result_path = Path(env.get("APEX_" + rrtype + "_RESULT_PATH", ""))
        if not result_path.is_file() or result_path.stat().st_size > MAX_BYTES:
            result = None
        else:
            result = decode_json(result_path.read_bytes())
    except (OSError, NotificationError):
        result = None
    if isinstance(result, dict) and result.get("dual_provider") is True and env.get("DNS_STATE_UPLOAD_OUTCOME") == "failure":
        result["notification_reason"] = "DUAL_STATE_SAVE_FAILED"
    current = classify(result, env.get("CONTROLLER_OUTCOME", "unknown"), rrtype)
    old = saved["observed"] if saved else None
    if saved is None:
        saved = {"version": 1, "repository": REPOSITORY, "domain": DOMAIN, "workflow_id": WORKFLOW_ID,
                 "observed": current, "last_operation": "", "pending": [], "dropped_events": 0,
                 "checkpoint_at": stamp(now)}
    operation = run_id + ":" + attempt_text
    meta = display_metadata(result, current)
    repair = meta["changed"] and saved["last_operation"] != operation
    previous_quorum = saved.get("cf_resolver_quorum")
    # An old four-host PASS proves CF passed. An old FAIL may be deSEC-only;
    # do not manufacture a Cloudflare recovery when migrating the alarm scope.
    if previous_quorum is None and saved.get("resolver_quorum") == "PASS":
        previous_quorum = "PASS"
    measured_quorum = resolver_quorum(meta["resolver_checks"])
    resolver_transition = None
    if measured_quorum is not None:
        if (measured_quorum == "FAIL" and previous_quorum != "FAIL"
                or measured_quorum == "PASS" and previous_quorum == "FAIL"):
            resolver_transition = measured_quorum
        saved["cf_resolver_quorum"] = measured_quorum
        saved.pop("resolver_quorum", None)
    dns_event = old is None or notification_fingerprint(old) != notification_fingerprint(current) or repair
    if dns_event or resolver_transition is not None:
        if len(saved["pending"]) >= MAX_PENDING:
            saved["pending"].pop(0)
            saved["dropped_events"] += 1
            note("Notification backlog limit reached; the oldest undelivered event was discarded.", env, True)
        event = build_event(current, old, result, run_id, int(attempt_text), now, saved["dropped_events"],
                            resolver_transition=resolver_transition, resolver_only=not dns_event)
        if not any(item["id"] == event["id"] for item in saved["pending"]):
            saved["pending"].append(event)
        saved["observed"] = current
    if repair:
        saved["last_operation"] = operation
    refresh = checkpoint is None or now - checkpoint >= timedelta(days=7)
    persisted = original
    persist = original != json.dumps(saved, sort_keys=True) or refresh
    if persist:
        # Save new observations before delivery so an ordinary step timeout still
        # leaves a pending queue for the workflow's always-run artifact upload.
        save_checkpoint(saved, env, now)
        persisted = json.dumps(saved, sort_keys=True)
    delivered, problem = 0, None
    # Bound one invocation's traffic; a remaining backlog is retried by later runs.
    for _ in range(min(len(saved["pending"]), 4)):
        try:
            deliver(saved["pending"][0], env["GOOGLE_CHAT_WEBHOOK_URL"], http, sleep)
        except NotificationError as exc:
            problem = str(exc)
            break
        saved["pending"].pop(0)
        delivered += 1
        if saved["pending"]:
            sleep(1)
    if persisted != json.dumps(saved, sort_keys=True):
        save_checkpoint(saved, env, now)
        persist = True
    if not persist:
        output(False, env)
    message = ("Google Chat: " + str(delivered) + " notification(s) delivered; "
               + str(len(saved["pending"])) + " event(s) pending. "
               + ("Checkpoint will be saved." if persist else "Status unchanged; no checkpoint upload needed."))
    note(message, env)
    if problem:
        note(problem + "; pending events will be retried by a later controller run. DNS execution was not repeated.", env, True)
        return 1
    return 0


def retry_pending(env, github, http, now=None, sleep=time.sleep):
    """Retry frozen messages only. Never read results or create an observation."""
    now = now or utcnow()
    saved, _ = github.restore()
    if saved is None or not saved["pending"]:
        output(False, env)
        note("Google Chat: no pending notifications to retry. DNS controller was not run.", env)
        return 0
    # The existing remote checkpoint already protects the queue. A local copy
    # also lets the always-run upload preserve partial progress after a timeout.
    save_checkpoint(saved, env, now)
    delivered, problem = 0, None
    for _ in range(min(len(saved["pending"]), 4)):
        try:
            deliver(saved["pending"][0], env["GOOGLE_CHAT_WEBHOOK_URL"], http, sleep)
        except NotificationError as exc:
            problem = str(exc)
            break
        saved["pending"].pop(0)
        delivered += 1
        save_checkpoint(saved, env, now)
        if saved["pending"]:
            sleep(1)
    note("Google Chat delivery-only retry: " + str(delivered) + " notification(s) delivered; "
         + str(len(saved["pending"])) + " event(s) pending. DNS controller was not run.", env)
    if problem:
        note(problem + "; the original notification remains queued for a later retry.", env, True)
        return 1
    return 0


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prune", action="store_true", help="Remove older trusted checkpoints after a successful upload")
    mode.add_argument("--retry-pending", action="store_true", help="Retry queued messages without observing or changing DNS")
    parser.add_argument("--rrtype", choices=("A", "AAAA"), default="AAAA")
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        if not args.prune and not env.get("GOOGLE_CHAT_WEBHOOK_URL"):
            note("Google Chat notifications are not configured; no message or state operation was attempted.", env)
            output(False, env)
            return 0
        if (env.get("GITHUB_REPOSITORY") != REPOSITORY or env.get("GITHUB_REF") != "refs/heads/main"
                or env.get("GITHUB_EVENT_NAME") not in EVENTS
                or env.get("GITHUB_WORKFLOW_REF") != REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/main"):
            raise NotificationError("Notification execution is restricted to the trusted main workflow")
        if not args.prune and (args.retry_pending != (env.get("GITHUB_EVENT_NAME") == "push")):
            raise NotificationError("Push runs may only retry pending notifications; DNS observations require a controller event")
        if not args.prune:
            webhook_url(env["GOOGLE_CHAT_WEBHOOK_URL"])
        http = Http()
        artifact = A_ARTIFACT_NAME if args.rrtype == "A" else ARTIFACT_NAME
        github = GitHub(env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY_ID", ""), http, artifact_name=artifact)
        if args.prune:
            removed = github.prune()
            note("Notification checkpoint cleanup completed; removed " + str(removed) + " older checkpoint(s).", env)
            return 0
        if args.retry_pending:
            return retry_pending(env, github, http)
        return notify(env, github, http, rrtype=args.rrtype)
    except (NotificationError, OSError) as exc:
        safe = str(exc) if isinstance(exc, NotificationError) else "Notification state could not be saved"
        note(safe + ". DNS execution was not repeated or changed.", env, True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
