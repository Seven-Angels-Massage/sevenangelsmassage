"""Cryptographic publication verification for exact apex A and AAAA answers."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json

import dns.dnssec
import dns.edns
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
                OSError, ValueError, TypeError, ImportError)


def unique_rrset(section, owner, kind, covers=rrtype.NONE):
    matches = [record for record in section if record.name == owner and record.rdtype == kind
               and record.rdclass == dns.rdataclass.IN and record.covers == covers]
    if len(matches) != 1 or not matches[0]:
        raise control.ControllerError(f"Missing or ambiguous DNS {kind.name} RRset")
    return matches[0]


def recursive(resolver, kind):
    if resolver not in control.DOH_RESOLVERS:
        raise control.ControllerError("Unapproved DoH resolver")
    question = dns.message.make_query(control.OWNER, kind, want_dnssec=True)
    question.flags |= dns.flags.AD
    wire = base64.urlsafe_b64encode(question.to_wire()).rstrip(b"=").decode("ascii")
    # dnspython 2.9.2's optional DoH transport uses httpx2, not the
    # installed httpx[http2]. Reuse the already exercised TLS HTTP/2
    # DNS-message transport; all DNS parsing and signature validation
    # remain in dnspython.
    with httpx.Client(http2=True, verify=True, follow_redirects=False, trust_env=False,
                      timeout=httpx.Timeout(4, connect=3)) as client:
        response = client.get(resolver, params={"dns": wire},
                              headers={"Accept": "application/dns-message"})
    if response.status_code != 200:
        raise control.ControllerError(f"DoH HTTP {response.status_code}")
    if (len(response.content) > 65535 or
            response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/dns-message"):
        raise control.ControllerError("Invalid DoH response envelope")
    reply = dns.message.from_wire(response.content)
    control.checked_response(question, reply, authoritative=False)
    if not reply.flags & dns.flags.AD:
        raise control.ControllerError("Recursive DNSSEC authentication unavailable")
    return reply


def trusted_ds(diagnostics=None):
    """Trust a matching DS RRset from two independent authenticated DoH peers."""
    def observe(resolver):
        try:
            reply = recursive(resolver, rrtype.DS)
            ds = frozenset(unique_rrset(reply.answer, control.OWNER, rrtype.DS))
            return ds, {"authenticated": True, "key_tags": sorted({r.key_tag for r in ds})}
        except QUERY_ERRORS as exc:
            return None, {"authenticated": False, "reason": (
                str(exc) if isinstance(exc, control.ControllerError) else type(exc).__name__)}

    with ThreadPoolExecutor(max_workers=len(control.DOH_RESOLVERS)) as pool:
        observations = list(pool.map(observe, control.DOH_RESOLVERS))
    if diagnostics is not None:
        diagnostics.update({control.DOH_NAMES[resolver]: detail for resolver, (_, detail)
                            in zip(control.DOH_RESOLVERS, observations)})
    votes = Counter(ds for ds, _ in observations if ds)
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


def response_nsid(reply):
    """Bounded, unsigned server identity metadata for distribution diagnostics."""
    values = [option.nsid for option in reply.options if isinstance(option, dns.edns.NSIDOption)]
    return values[0].hex() if len(values) == 1 and 0 < len(values[0]) <= 64 else None


def at_endpoint(address, parent_ds, targets, validators, ttl):
    """Fetch fresh DNSKEY/A/AAAA in parallel; trust nothing before validation.

    parent_ds supplies the current authenticated DS quorum. It can still be
    in flight when a discovered endpoint is queried. None of the raw answers
    are returned as verified unless the DNSKEY chain and RRset proofs pass.
    """
    families = {kind: rrtype.from_text(kind) for kind in validators}

    def read(kind):
        try:
            return control.exchange(address, kind, nsid=True), None
        except QUERY_ERRORS as exc:
            return None, exc

    def rejected(kind, exc):
        return {"type": kind, "records": [], "signed": False, "verified": False,
                "reason": str(exc) if isinstance(exc, control.ControllerError) else type(exc).__name__}

    with ThreadPoolExecutor(max_workers=1 + len(families)) as pool:
        jobs = {kind: pool.submit(read, kind) for kind in ("DNSKEY", *families)}
        try:
            anchors = parent_ds()
            reply, error = jobs["DNSKEY"].result()
            if error is not None:
                raise error
            keys = authenticated_keys(reply, anchors)
        except QUERY_ERRORS as exc:
            return [rejected(kind, exc) for kind in families]

        def verify(kind, code):
            reply, error = jobs[kind].result()
            if error is not None:
                return rejected(kind, error)
            try:
                records = verify_answer(reply, code, keys, validators[kind], ttl)
                row = {"type": kind, "records": records, "signed": True,
                       "verified": records == targets[kind]}
                # NSIDs may differ per query on distributed/anycast backends.
                # They are diagnostic only and never a DNSSEC trust input.
                if (nsid := response_nsid(reply)) is not None:
                    row["observed_nsid_hex"] = nsid
                return row
            except QUERY_ERRORS as exc:
                return rejected(kind, exc)

        return [verify(kind, code) for kind, code in families.items()]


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
