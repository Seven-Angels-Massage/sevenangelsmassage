#!/usr/bin/env python3
"""Gated dual-provider apex AAAA reconciliation. Never writes apex A or www."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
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

TTL = 900
SOURCE = "www." + c.DOMAIN
SOURCE_OWNER = dns.name.from_text(SOURCE)
ZONE_ID = "71c82fe983658e4aea213fc38acfe425"
CF_URL = f"https://api.cloudflare.com/client/v4/zones/{ZONE_ID}/dns_records"
APEX_A = "75.2.60.5"
PAGES = "sevenangelsmassage.pages.dev"
CF_ATTEMPTS = 4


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

    def matches(self, desired):
        return (self.ready and tuple(sorted(r.address for r in self.records)) == desired
                and all(r.ttl == TTL and not r.proxied for r in self.records))


class Cloudflare:
    """Scope every request to one fixed zone, and every write to exact apex AAAA."""
    def __init__(self, token, session=None, sleep=time.sleep):
        if not token or "\r" in token or "\n" in token:
            raise CFError("CF_API_MISSING")
        self.token = token
        self.session = session or requests.Session()
        self.sleep = sleep

    def request(self, method, *, name=None, payload=None):
        if method == "GET" and name in (c.DOMAIN, SOURCE) and payload is None:
            url = CF_URL
            params = {"name": name, "per_page": 100, "page": 1}
        elif method == "POST" and name is None and isinstance(payload, dict):
            url, params = CF_URL + "/batch", None
        else:
            raise CFError("CF_SCOPE_GUARD")
        attempts = CF_ATTEMPTS if method == "GET" else 1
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
        data = self.request("GET", name=name)
        rows, info = data.get("result"), data.get("result_info")
        if (not isinstance(rows, list) or len(rows) >= 100
                or not isinstance(info, dict) or info.get("total_pages") not in (0, 1)
                or type(info.get("total_count")) is not int or info["total_count"] != len(rows)
                or any(not isinstance(row, dict) or row.get("name") != name for row in rows)):
            raise CFError("CF_API_RESPONSE")
        return rows

    def snapshot(self):
        apex = self.list_name(c.DOMAIN)
        www = self.list_name(SOURCE)
        a = [r for r in apex if r.get("type") == "A"]
        cn = [r for r in www if r.get("type") in {"A", "AAAA", "CNAME"}]
        ready = (len(a) == 1 and a[0].get("content") == APEX_A and a[0].get("proxied") is False
                 and a[0].get("ttl") == TTL and len(cn) == 1 and cn[0].get("type") == "CNAME"
                 and cn[0].get("content") == PAGES and cn[0].get("proxied") is True)
        records = []
        for row in apex:
            if row.get("type") != "AAAA":
                continue
            identifier, ttl, proxied = row.get("id"), row.get("ttl"), row.get("proxied")
            if (not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier)
                    or type(ttl) is not int or not 1 <= ttl <= 86400 or type(proxied) is not bool):
                raise CFError("CF_API_RESPONSE")
            try:
                address = c.ipv6_records([row.get("content")])[0]
            except (c.ControllerError, IndexError) as exc:
                raise CFError("CF_API_RESPONSE") from exc
            records.append(CFRecord(identifier, address, ttl, proxied))
        if len(records) > 32 or len({r.id for r in records}) != len(records):
            raise CFError("CF_API_RESPONSE")
        return CFState(tuple(sorted(records, key=lambda r: r.id)), ready)

    def replace(self, initial, desired):
        """Read again before the batch; never use arbitrary IDs or modify A/www."""
        desired = c.ipv6_records(desired)
        current = self.snapshot()
        if current != initial:
            raise CFError("CF_CONCURRENT_CHANGE")
        if not current.ready:
            raise CFError("CF_CONFIG_GUARD")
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
                          "ttl": TTL, "proxied": False})
        # The batch is constructed solely from the fresh validated apex AAAA read.
        self.request("POST", payload={"deletes": deletes, "patches": patches, "posts": posts})
        try:
            after = self.snapshot()
        except c.ControllerError as exc:
            raise CFError("CF_API_WRITE_VERIFY", uncertain=True) from exc
        if not after.matches(desired):
            raise CFError("CF_API_WRITE_VERIFY", uncertain=True)
        return True


def probe(address, owner):
    """Direct authoritative lookup, not a cached recursive answer."""
    query = dns.message.make_query(owner, "AAAA", want_dnssec=True)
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
        rrsets = [rr for rr in response.answer if rr.name == owner and rr.rdtype == dns.rdatatype.AAAA]
        if len(rrsets) == 1:
            rrset = rrsets[0]
            records = c.ipv6_records([r.address for r in rrset])
            if not records:
                return c.Probe("unknown"), False
            sigs = [r for rr in response.answer if rr.name == owner and rr.rdtype == dns.rdatatype.RRSIG
                    for r in rr if r.type_covered == dns.rdatatype.AAAA]
            ttl_ok = rrset.ttl == TTL and bool(sigs) and all(r.original_ttl == TTL for r in sigs)
            return c.Probe("healthy", records), ttl_ok
        soa = [rr for rr in response.authority if rr.name == c.OWNER and rr.rdtype == dns.rdatatype.SOA]
        if not rrsets and not response.answer and len(soa) == 1 and len(soa[0]) == 1:
            return c.Probe("nodata", detail="Authoritative NOERROR/NODATA with zone SOA"), False
        return c.Probe("unknown", detail="Incomplete or unexpected answer"), False
    except (dns.exception.Timeout, OSError):
        return c.Probe("down", detail="No authoritative reply over UDP or TCP"), False
    except (c.ControllerError, dns.exception.DNSException, ValueError, AttributeError):
        return c.Probe("unknown", detail="Invalid or unexpected authoritative reply"), False


@dataclass(frozen=True)
class Sample:
    source: tuple[c.Probe, c.Probe]
    apex: tuple[c.Probe, c.Probe]
    apex_ttl_ok: bool
    cf_soa_ok: bool
    control_ok: bool


def sample(endpoints):
    cf_jobs = [(h, a) for h in c.CF_NS for a in endpoints.get(h, ())]
    ds_jobs = [a for h in c.DESEC_NS for a in endpoints.get(h, ())]
    with ThreadPoolExecutor(max_workers=32) as pool:
        sources = [(h, pool.submit(probe, a, SOURCE_OWNER)) for h, a in cf_jobs]
        apexes = [(h, pool.submit(probe, a, c.OWNER)) for h, a in cf_jobs]
        cf_soa = [pool.submit(c.control_address, a) for _, a in cf_jobs]
        ds_soa = [pool.submit(c.control_address, a) for a in ds_jobs]
        def grouped(jobs):
            results = [(h, f.result()) for h, f in jobs]
            return (tuple(c.combine_probes([p[0] for host, p in results if host == h])
                          for h in c.CF_NS), bool(results) and all(p[1] for _, p in results))
        src, _ = grouped(sources)
        apex, ttl_ok = grouped(apexes)
        return Sample(src, apex, ttl_ok, any(f.result() for f in cf_soa), any(f.result() for f in ds_soa))


def consistent(samples, field, state):
    probes = [p for s in samples for p in getattr(s, field)]
    return bool(probes) and all(p.state == state for p in probes)


def common_records(samples, field):
    probes = [p for s in samples for p in getattr(s, field)]
    if probes and all(p.state == "healthy" and p.records for p in probes) and len({p.records for p in probes}) == 1:
        return probes[0].records
    return ()


def decide(samples, trusted):
    if not trusted:
        return "hold", (), "DUAL_DISCOVERY_HOLD"
    if len(samples) != c.ROUNDS:
        return "hold", (), "DUAL_DNS_INCONCLUSIVE"
    source = common_records(samples, "source")
    if source and all(s.cf_soa_ok for s in samples):
        return "sync", source, "DUAL_SYNC"
    controls = all(s.control_ok for s in samples)
    if controls and consistent(samples, "source", "nodata"):
        return "withdraw", (), "DUAL_SOURCE_NODATA"
    if (controls and consistent(samples, "source", "down") and consistent(samples, "apex", "down")
            and not any(s.cf_soa_ok for s in samples)):
        return "withdraw", (), "DUAL_DNS_DOWN"
    return "hold", (), "DUAL_DNS_INCONCLUSIVE"


def publication_matches(endpoints, desired):
    """Check CF authoritative apex after mutation; no cached resolver result."""
    jobs = [a for h in c.CF_NS for a in endpoints.get(h, ())]
    if not jobs or any(not endpoints.get(h) for h in c.CF_NS):
        return False
    with ThreadPoolExecutor(max_workers=16) as pool:
        values = list(pool.map(lambda a: probe(a, c.OWNER), jobs))
    if desired:
        return all(p.state == "healthy" and p.records == desired and ttl for p, ttl in values)
    return all(p.state == "nodata" for p, _ in values)


def status(code, *, verified=False, changed=False, action=None):
    return {"code": code, "verified": verified, "changed": changed, "action": action}


def ds_error(exc):
    code = n.desec_failure_reason({"write_may_have_occurred": isinstance(exc, c.ApiError) and exc.uncertain},
                                  {"reason": str(exc)})
    return status(code or "DESEC_API_RESPONSE")


def cf_error(exc):
    if isinstance(exc, CFError):
        return status("CF_API_WRITE_UNCERTAIN" if exc.uncertain and exc.code != "CF_API_WRITE_VERIFY" else exc.code)
    return status("CF_API_RESPONSE")


def read_cf(api):
    if api is None:
        return None, status("CF_API_MISSING")
    try:
        state = api.snapshot()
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


def run(apply=False, environ=None, *, maintenance_only=False, maintenance_reader=None,
        cf_api=None, ds_api=None):
    env = os.environ if environ is None else environ
    reader = maintenance_reader or (lambda: c.read_maintenance_state(env.get("GITHUB_TOKEN", "")))
    maintenance = c.checked_maintenance(reader)
    result = {"domain": c.DOMAIN, "rrtype": "AAAA", "subname": "", "mode": "apply" if apply else "observe",
        "dual_provider": True, "source_query": SOURCE, "target_ttl": TTL,
        "maintenance": {**asdict(maintenance), "issue_url": c.MAINTENANCE_ISSUE_URL},
        "api_verified": False, "changed": False, "rounds": [], "bootstrap_diagnostics": {},
        "providers": {"cloudflare": status("CF_RETAINED"), "desec": status("DESEC_RETAINED")}}
    def finish(action, desired, reason, cf, ds):
        result.update(decision={"action": action, "records": list(desired), "reason": reason},
                      notification_reason=reason, providers={"cloudflare": cf, "desec": ds},
                      changed=cf["changed"] or ds["changed"],
                      api_verified=ds["verified"] and (cf["verified"] or cf["code"] == "CF_RETAINED_DNS_DOWN"))
        result["result"] = ("changed; provider state verified" if result["changed"] and result["api_verified"] else
            "already matches" if result["api_verified"] else "held or partial; inspect provider states")
        return result
    if (maintenance.state == "unknown" or (maintenance_only and maintenance.state != "closed")
            or (apply and (env.get("EXCLUSIVE_APEX_AAAA_OWNER") != "true" or env.get("APEX_AAAA_DUAL_MODE") != "enabled"))):
        return finish("hold", (), "DUAL_CONTROL_HOLD", status("CF_RETAINED"), status("DESEC_RETAINED"))
    cf_token, ds_token = env.get("CLOUDFLARE_APEX_AAAA_TOKEN", ""), env.get("DESEC_APEX_AAAA_TOKEN", "")
    cf_api = cf_api or (Cloudflare(cf_token) if cf_token else None)
    ds_api = ds_api or (c.DeSEC(ds_token) if ds_token else None)
    diag = result["bootstrap_diagnostics"]
    closed = maintenance.state == "closed"
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_cf, f_ds = pool.submit(read_cf, cf_api), pool.submit(read_ds, ds_api)
        if not closed:
            f_discover = pool.submit(c.discover, diag)
            f_ranges = pool.submit(c.fetch_cf_ipv6_ranges)
            endpoints, trusted = f_discover.result()
            if not trusted:
                # One immediate recovery attempt for intermittent DoH connection errors.
                # The independent agreement criterion is never weakened.
                endpoints, trusted = c.discover(diag)
            samples = [sample(endpoints)]
            initial_cf, cf = f_cf.result()
            initial_ds, ds = f_ds.result()
            source = common_records(samples, "source")
            try:
                ranges = f_ranges.result()
            except c.ControllerError:
                ranges = ()
            fast = (trusted and source and ranges and initial_cf is not None and initial_cf.matches(source)
                    and ds["code"] == "DESEC_READY" and c.matches(initial_ds, source, TTL)
                    and common_records(samples, "apex") == source and samples[0].apex_ttl_ok
                    and samples[0].cf_soa_ok)
            if fast:
                try:
                    c.validate_publish(source, ranges)
                except c.ControllerError:
                    fast = False
            if fast:
                result.update(fast_path=True, rounds=[asdict(s) for s in samples], trusted_bootstrap=trusted)
                if not apply:
                    return finish("sync", source, "DUAL_SYNC", cf, ds)
                # Read-only no-change path: both API snapshots and direct apex agree.
                return finish("sync", source, "DUAL_SYNC", status("CF_VERIFIED", verified=True),
                              status("DESEC_VERIFIED", verified=True))
            for _ in range(c.ROUNDS - 1):
                time.sleep(c.ROUND_INTERVAL)
                samples.append(sample(endpoints))
            action, desired, reason = decide(samples, trusted)
            if action == "sync":
                try:
                    c.validate_publish(desired, ranges)
                except c.ControllerError:
                    action, desired, reason = "hold", (), "DUAL_PREFIX_HOLD"
        else:
            endpoints, trusted, samples = {}, False, []
            initial_cf, cf = f_cf.result()
            initial_ds, ds = f_ds.result()
            action, desired, reason = "withdraw", (), "DUAL_STOP"
    result.update(fast_path=False, rounds=[asdict(s) for s in samples], trusted_bootstrap=trusted)
    if not apply or action == "hold":
        return finish(action, desired, reason, cf, ds)
    # A confirmed DNS outage affects the standby provider independently of the CF API.
    # Preserve CF's configured AAAA during an outage so it can recover without another write.
    if reason == "DUAL_DNS_DOWN":
        if cf["code"] in ("CF_READY", "CF_CONFIG_GUARD"):
            cf = status("CF_RETAINED_DNS_DOWN")
    elif cf["code"] == "CF_READY":
        if c.checked_maintenance(reader).state != maintenance.state:
            return finish("hold", (), "DUAL_CONTROL_HOLD", status("CF_RETAINED"), status("DESEC_RETAINED"))
        try:
            changed = cf_api.replace(initial_cf, desired)
            cf = status("CF_VERIFIED", verified=True, changed=changed, action=action)
        except c.ControllerError as exc:
            cf = cf_error(exc)
    # Only publish at deSEC when CF's actual apex has converged, not merely its API.
    # If CF API is unavailable, keep existing dS data unless authoritative absence/outage
    # is independently confirmed. Never infer a DNS outage from an HTTP API error.
    if action == "sync":
        if cf["verified"] and publication_matches(endpoints, desired):
            pass
        elif (trusted and consistent(samples, "apex", "nodata") and all(s.control_ok for s in samples)
              and not cf["verified"] and cf["code"] not in {"CF_CONFIG_GUARD", "CF_API_WRITE_UNCERTAIN", "CF_API_WRITE_VERIFY", "CF_CONCURRENT_CHANGE"}
              and publication_matches(endpoints, ())):
            action, desired, reason = "withdraw", (), "DUAL_APEX_NODATA"
        else:
            if cf["verified"]:
                cf["code"] = "CF_PUBLICATION_PENDING"
            return finish("hold", (), "DUAL_APEX_HOLD", cf, ds if ds["code"] != "DESEC_READY" else status("DESEC_RETAINED"))
    if ds["code"] == "DESEC_READY" or (action == "withdraw" and ds["code"] == "DESEC_TTL_BLOCKED"):
        try:
            d = c.reconcile(ds_api, initial_ds, c.Decision(action, desired, reason), TTL, True,
                            maintenance=maintenance, maintenance_reader=reader)
            ds = (status("DESEC_VERIFIED", verified=True, changed=d["changed"], action=action)
                  if d.get("api_verified") else status("DESEC_RETAINED"))
        except c.ControllerError as exc:
            ds = ds_error(exc)
    return finish(action, desired, reason, cf, ds)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--maintenance-only", action="store_true")
    parser.add_argument("--result-file")
    args = parser.parse_args(argv)
    started = time.monotonic()
    try:
        result = run(args.apply, maintenance_only=args.maintenance_only)
    except (c.ControllerError, requests.RequestException, ValueError):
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
