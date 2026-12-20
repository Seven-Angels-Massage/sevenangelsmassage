"""Versioned, non-secret switch evidence and common publication alert formatting."""

from math import isfinite
from zoneinfo import ZoneInfo

import chat_notify as chat
import controller as dns
from desec_atomic import PROTECTED_A as PROTECTED, PROTECTED_ADDRESSES

PROVIDERS = {"cloudflare": "Cloudflare", "desec": "deSEC"}
FAMILIES = ("A", "AAAA")
GROUPS = {4: "Cloudflare-managed", 25: "Bunny-managed", 32: "Ordinary"}


def make_receipt(targets, previous, number, expected, event_time, elapsed):
    return {
        "version": 1,
        **targets,
        "operation": {"issue": number, "state": expected, "event_at": chat.stamp(event_time),
                      "api_verified_seconds": elapsed},
        "changes": {
            provider: {kind: {
                "added": sorted(set(targets[provider][kind]) - set(previous[provider][kind])),
                "removed": sorted(set(previous[provider][kind]) - set(targets[provider][kind])),
            } for kind in FAMILIES} for provider in PROVIDERS
        },
    }


def validate_receipt(receipt, event, normalize):
    """Bind the artifact to the exact event and require both complete providers/families."""
    number, expected, _, event_time = event
    def invalid():
        raise dns.ControllerError("Invalid or mismatched switch publication receipt")

    if (not isinstance(receipt, dict) or set(receipt) !=
            {"version", "cloudflare", "desec", "operation", "changes"}
            or type(receipt["version"]) is not int or receipt["version"] != 1):
        invalid()
    op = receipt["operation"]
    if (not isinstance(op, dict) or set(op) != {"issue", "state", "event_at", "api_verified_seconds"}
            or op["issue"] != number or number not in GROUPS or op["state"] != expected
            or op["event_at"] != chat.stamp(event_time)
            or type(op["api_verified_seconds"]) not in (int, float)
            or not isfinite(op["api_verified_seconds"]) or op["api_verified_seconds"] < 0):
        invalid()
    changes = receipt["changes"]
    if not isinstance(changes, dict) or set(changes) != set(PROVIDERS):
        invalid()
    targets = {}
    for provider in PROVIDERS:
        values, difference = receipt[provider], changes[provider]
        if any(not isinstance(group, dict) or set(group) != set(FAMILIES)
               for group in (values, difference)):
            invalid()
        targets[provider] = {}
        for kind in FAMILIES:
            delta = difference[kind]
            if not isinstance(delta, dict) or set(delta) != {"added", "removed"}:
                invalid()
            if any(not isinstance(items, list) or not all(isinstance(ip, str) for ip in items)
                   or len(items) != len(set(items)) for items in (values[kind], *delta.values())):
                invalid()
            target = normalize[kind](values[kind])
            added, removed = (set(normalize[kind](delta[key])) for key in ("added", "removed"))
            if (not added.issubset(target) or removed.intersection(target)
                    or (kind == "A" and not PROTECTED_ADDRESSES.issubset(target))):
                invalid()
            targets[provider][kind] = target
    return targets


def render_publication(receipt, stage, seconds, operational, run_url, now, *, cloudflare_gate=False):
    op = receipt["operation"]
    number, expected = op["issue"], op["state"]
    request = "START" if expected == "open" else "STOP"
    title = {
        "api": ("🟢" if expected == "open" else "🟦") + f" {request} — Both APIs Verified",
        "cloudflare": ("🟢" if expected == "open" else "🟦") + f" {request} — Cloudflare DNSSEC Verified",
        "pending": "⏳ Authoritative Publication Pending",
        "operational": ("ℹ️ Background Three-Authority Observation" if cloudflare_gate else
                        ("🟢" if expected == "open" else "🟦") + f" {request} — Operationally Verified"),
        "full": "✅ Full Authoritative Convergence",
        "warning": "⚠️ Authoritative Publication Delayed",
        "escalated": "🔴 Persistent DNS Inconsistency",
        "superseded": "ℹ️ Observation Only — Switch Superseded",
        "target_changed": "⚠️ Publication Target Changed — Review Current State",
    }[stage]
    status = (("Ordinary DNS write/readback complete; independent DNSSEC monitoring remains active"
               if number == 32 else
               "DNS write/readback complete; Cloudflare DNSSEC verification pending" if cloudflare_gate else
               "DNS write/readback complete; authoritative publication is monitored independently")
              if stage == "api" else
              "All four authoritative nameservers cryptographically verified" if stage == "full" else
              "Hazel and Nick cryptographically verified; deSEC publication monitored in background" if stage == "cloudflare" else
              "Hazel, Nick and deSEC NS1 cryptographically verified in a background sample; historical comparison only" if stage == "operational" and cloudflare_gate else
              "Observation no longer applies to the current issue" if stage == "superseded" else
              "Latest verified broker target differs from the original receipt; current publication is unverified" if stage == "target_changed" else
              ("Hazel and Nick previously verified; full four-authority convergence pending" if cloudflare_gate else
               "Hazel, Nick and deSEC NS1 cryptographically verified; full convergence pending") if operational else
              "Cloudflare authoritative DNSSEC verification pending" if cloudflare_gate else
              "Operational authoritative publication pending")
    maximum = 15 if number == 32 else 30
    lines = [
        title,
        "Time: " + now.astimezone(ZoneInfo("Asia/Manila")).strftime("%Y-%m-%d %H:%M:%S PHT"),
        "Zone: " + dns.DOMAIN,
        f"Group: #{number} {GROUPS[number]}",
        "Request: " + request,
        "Status: " + status,
        f"Elapsed: {seconds:.3f} seconds from issue event",
    ]
    if stage == "api":
        lines.extend(["Cloudflare API — Verified for this switch", "deSEC API — Verified for this switch"])
        lines.append("API performance: " + (
            "Within 10 seconds" if seconds <= 10 else "Exceeded 10 seconds") +
            (" (ordinary API completion)" if number == 32 else " (not authoritative publication verification)"))
    if stage == "cloudflare":
        lines.append("Cloudflare foreground performance: " + (
            "Within 10 seconds" if seconds <= 10 else "Exceeded 10 seconds") +
            " (deSEC authoritative convergence not implied)")
    if stage == "operational":
        lines.append(("Historical three-authority timing: " if cloudflare_gate else "Performance: ") + (
            "10-second objective met" if seconds <= 10 else
            f"Within {maximum}-second interim limit" if seconds <= maximum else
            f"Exceeded {maximum}-second interim limit"))
    for provider, label in PROVIDERS.items():
        for kind in FAMILIES:
            delta = receipt["changes"][provider][kind]
            lines.extend([
                f"{label} {kind} added: " + (", ".join(delta["added"]) or "None"),
                f"{label} {kind} removed: " + (", ".join(delta["removed"]) or "None"),
                f"{label} {kind} switch target: " + (", ".join(receipt[provider][kind]) or "Empty"),
            ])
    lines.append("Run: " + run_url)
    return "\n".join(lines)
