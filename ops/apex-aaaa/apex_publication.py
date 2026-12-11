"""Cryptographic publication verification for exact apex A and AAAA answers."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdataclass
import dns.rdatatype as rrtype
import dns.rrset
import httpx

import controller as control


QUERY_ERRORS = (control.ControllerError, dns.exception.DNSException, httpx.HTTPError,
                OSError, ValueError, TypeError)


def unique_rrset(section, owner, kind, covers=rrtype.NONE):
    matches = [record for record in section if record.name == owner and record.rdtype == kind
               and record.rdclass == dns.rdataclass.IN and record.covers == covers]
    if len(matches) != 1 or not matches[0]:
        raise control.ControllerError(f"Missing or ambiguous DNS {kind.name} RRset")
    return matches[0]


def recursive(resolver, kind):
    question = dns.message.make_query(control.OWNER, kind, want_dnssec=True)
    reply = dns.query.https(question, resolver, timeout=4, verify=True)
    control.checked_response(question, reply, authoritative=False)
    if not reply.flags & dns.flags.AD:
        raise control.ControllerError("Recursive DNSSEC authentication unavailable")
    return reply


def trusted_ds():
    """Trust a matching DS RRset from two independent authenticated DoH peers."""
    def observe(resolver):
        try:
            reply = recursive(resolver, rrtype.DS)
            return frozenset(unique_rrset(reply.answer, control.OWNER, rrtype.DS))
        except QUERY_ERRORS:
            return None

    with ThreadPoolExecutor(max_workers=len(control.DOH_RESOLVERS)) as pool:
        votes = Counter(ds for ds in pool.map(observe, control.DOH_RESOLVERS) if ds)
    if not votes or votes.most_common(1)[0][1] < control.DISCOVERY_QUORUM:
        raise control.ControllerError("Parent DS authentication quorum unavailable")
    return votes.most_common(1)[0][0]


def verify_signature(section, record, keys, *, ttl=None):
    signatures = unique_rrset(section, record.name, rrtype.RRSIG, record.rdtype)
    for signature in signatures:
        if (signature.signer != control.OWNER or signature.labels != len(record.name.labels) - 1
                or record.ttl > signature.original_ttl
                or (ttl is not None and signature.original_ttl != ttl)):
            continue
        try:
            dns.dnssec.validate_rrsig(record, signature, {control.OWNER: keys})
            return
        except (dns.exception.DNSException, ValueError):
            continue
    raise control.ControllerError(f"No valid DNSSEC signature for {record.rdtype.name}")


def authenticated_keys(reply, parent_ds):
    keys = unique_rrset(reply.answer, control.OWNER, rrtype.DNSKEY)
    trusted = set()
    for key in keys:
        for ds in parent_ds:
            if ds.key_tag != dns.dnssec.key_id(key) or ds.algorithm != key.algorithm:
                continue
            try:
                if dns.dnssec.make_ds(control.OWNER, key, ds.digest_type, validating=True) == ds:
                    trusted.add(key)
            except (dns.exception.DNSException, ValueError):
                continue
    if not trusted:
        raise control.ControllerError("No DNSKEY matches the authenticated parent DS")
    anchors = dns.rrset.from_rdata_list(control.OWNER, keys.ttl, list(trusted))
    verify_signature(reply.answer, keys, anchors)
    return keys


def bitmap_has(windows, kind):
    window, offset = divmod(kind, 256)
    octet, bit = divmod(offset, 8)
    return any(number == window and len(bits) > octet and bits[octet] & (128 >> bit)
               for number, bits in windows)


def verify_absence(reply, kind, keys):
    if reply.answer:
        raise control.ControllerError("DNS NODATA reply has unexpected answers")
    soa = unique_rrset(reply.authority, control.OWNER, rrtype.SOA)
    if len(soa) != 1:
        raise control.ControllerError("DNS NODATA reply has an ambiguous zone SOA")
    verify_signature(reply.authority, soa, keys)
    for proof in reply.authority:
        if proof.rdclass != dns.rdataclass.IN or len(proof) != 1:
            continue
        data = proof[0]
        if proof.rdtype == rrtype.NSEC:
            if proof.name != control.OWNER or not data.next.is_subdomain(control.OWNER):
                continue
        elif proof.rdtype == rrtype.NSEC3:
            if (data.algorithm != 1 or data.flags & ~1 or data.iterations > 150
                    or len(data.next) != 20):
                continue
            digest = dns.dnssec.nsec3_hash(control.OWNER, data.salt, data.iterations, data.algorithm)
            if proof.name != dns.name.from_text(digest, origin=control.OWNER):
                continue
        else:
            continue
        if (not bitmap_has(data.windows, rrtype.SOA) or bitmap_has(data.windows, kind)
                or bitmap_has(data.windows, rrtype.CNAME)):
            continue
        try:
            verify_signature(reply.authority, proof, keys)
            return
        except control.ControllerError:
            continue
    raise control.ControllerError("No authenticated proof of apex address-family absence")


def verify_answer(reply, kind, keys, normalize, ttl):
    if not reply.answer:
        verify_absence(reply, kind, keys)
        return ()
    if any(record.rdtype not in (kind, rrtype.RRSIG) or record.name != control.OWNER
           for record in reply.answer):
        raise control.ControllerError("Unexpected apex answer while verifying publication")
    record = unique_rrset(reply.answer, control.OWNER, kind)
    if record.ttl != ttl:
        raise control.ControllerError("Unexpected published apex TTL")
    verify_signature(reply.answer, record, keys, ttl=ttl)
    return normalize([item.address for item in record])


def at_endpoint(address, parent_ds, targets, validators, ttl):
    families = {kind: rrtype.from_text(kind) for kind in validators}
    try:
        keys = authenticated_keys(control.exchange(address, "DNSKEY"), parent_ds)
    except QUERY_ERRORS as exc:
        return [{"type": kind, "records": [], "signed": False, "verified": False,
                 "reason": str(exc) if isinstance(exc, control.ControllerError) else type(exc).__name__}
                for kind in families]

    def probe(item):
        kind, code = item
        try:
            records = verify_answer(control.exchange(address, kind), code, keys, validators[kind], ttl)
            return {"type": kind, "records": records, "signed": True,
                    "verified": records == targets[kind]}
        except QUERY_ERRORS as exc:
            return {"type": kind, "records": [], "signed": False, "verified": False,
                    "reason": str(exc) if isinstance(exc, control.ControllerError) else type(exc).__name__}

    with ThreadPoolExecutor(max_workers=len(families)) as pool:
        return list(pool.map(probe, families.items()))


def report_recursive(targets, validators):
    def probe(job):
        resolver, family = job
        kind = rrtype.from_text(family)
        row = {"resolver": control.DOH_NAMES[resolver], "type": family, "verified": False}
        try:
            reply = recursive(resolver, kind)
            if reply.answer:
                record = unique_rrset(reply.answer, control.OWNER, kind)
                records = validators[family]([item.address for item in record])
            else:
                unique_rrset(reply.authority, control.OWNER, rrtype.SOA)
                records = ()
            row["records"] = records
            row["verified"] = any(records == provider[family] for provider in targets.values())
        except QUERY_ERRORS:
            pass
        return row

    jobs = [(resolver, kind) for resolver in control.DOH_RESOLVERS for kind in validators]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        rows = list(pool.map(probe, jobs))
    print(json.dumps({"recursive_visibility": rows}), flush=True)
