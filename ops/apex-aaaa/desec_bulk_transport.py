"""Apex-only bulk transport adapter. No automatic retries or credential fallback."""
from desec_atomic import BULK_URL, AtomicUpdateError, PROTECTED_ADDRESSES
from ipaddress import ip_address

class BulkAPIError(AtomicUpdateError):
    def __init__(self, message, uncertain=False):
        super().__init__(message)
        self.uncertain = uncertain

class BulkTransport:
    def __init__(self, token, session, transport_error):
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise AtomicUpdateError('Dedicated bulk credential required')
        self._token = token
        self._session = session
        self._transport_error = transport_error

    def snapshot_pair(self):
        """Read both apex RRsets from one bounded, complete collection response."""
        import controller as dns
        import dual_controller as cf
        try:
            response = self._session.request("GET", BULK_URL, params={"subname": ""},
                headers={"Authorization": "Token " + self._token, "Accept": "application/json"},
                timeout=(5, 10), allow_redirects=False, verify=True)
        except self._transport_error:
            raise dns.ControllerError("deSEC combined apex read unavailable") from None
        if response.status_code != 200 or response.headers.get("Link"):
            # No paginated or truncated result can establish authenticated absence.
            raise dns.ControllerError("deSEC combined apex read incomplete or rejected")
        try:
            rows = response.json()
            if not isinstance(rows, list) or len(rows) > 500:
                raise ValueError()
            result = {"A": None, "AAAA": None}
            seen = set()
            for row in rows:
                if (not isinstance(row, dict) or row.get("domain") != dns.DOMAIN
                        or row.get("subname") != "" or not isinstance(row.get("type"), str)):
                    raise ValueError()
                kind = row["type"]
                if kind not in result:
                    continue
                if kind in seen:
                    raise ValueError()
                seen.add(kind)
                ttl, touched = row.get("ttl"), row.get("touched")
                records = (cf.apex_ipv4_records if kind == "A" else dns.ipv6_records)(row.get("records"))
                if (not records or type(ttl) is not int or not 1 <= ttl <= 86400
                        or not isinstance(touched, str) or not touched):
                    raise ValueError()
                result[kind] = dns.Snapshot(records, ttl, touched)
            return result
        except (ValueError, TypeError, KeyError, dns.ControllerError):
            raise dns.ControllerError("Invalid combined deSEC apex inventory") from None

    def request(self, method, url, payload):
        if method != 'PATCH' or url != BULK_URL or not isinstance(payload, list) or not payload:
            raise AtomicUpdateError('Bulk scope rejected')
        seen = set()
        for item in payload:
            if not isinstance(item, dict):
                raise AtomicUpdateError('Bulk scope rejected')
            kind = item.get('type')
            records = item.get('records')
            if (kind not in ('A','AAAA') or kind in seen or item.get('subname') != ''
                or not isinstance(records,list) or set(item) != ({'subname','type','records','ttl'} if records else {'subname','type','records'})):
                raise AtomicUpdateError('Bulk scope rejected')
            seen.add(kind)
            if records and (type(item['ttl']) is not int or item['ttl'] != 60):
                raise AtomicUpdateError('Unexpected TTL')
            try:
                parsed = [ip_address(v) for v in records if isinstance(v,str)]
            except ValueError:
                raise AtomicUpdateError('Malformed address') from None
            if len(parsed)!=len(records) or any(v.version != (4 if kind=='A' else 6) or getattr(v,'scope_id',None) is not None for v in parsed):
                raise AtomicUpdateError('Malformed address')
            if kind=='A' and not PROTECTED_ADDRESSES.issubset(records):
                raise AtomicUpdateError('Protected address missing')
        return self._send(payload)

    def reconcile_ttl(self, observed):
        """Existing apex RRsets only. Never send a value, create or withdrawal."""
        if (set(observed) != {"A", "AAAA"} or
                any(not x or not x.records or x.ttl not in (900, 60) for x in observed.values())
                or not PROTECTED_ADDRESSES.issubset(observed["A"].records)):
            raise AtomicUpdateError("Missing apex TTL source")
        if self.snapshot_pair() != observed:
            raise AtomicUpdateError("Apex changed before TTL update")
        payload = [dict(subname="", type=k, ttl=60) for k in ("A", "AAAA")
                   if observed[k].ttl != 60]
        if payload:
            self._send(payload)
        after = self.snapshot_pair()
        if any(not after[k] or after[k].records != observed[k].records or
               after[k].ttl != 60 for k in observed):
            raise BulkAPIError("Apex TTL readback unconfirmed", True)

    def _send(self, payload):
        method, url = "PATCH", BULK_URL
        from apex_priority import guard_mutation
        guard_mutation()
        try:
            response = self._session.request(method,url,headers={'Authorization':'Token '+self._token,'Accept':'application/json'},json=payload,timeout=(5,10),allow_redirects=False,verify=True)
        except self._transport_error:
            raise BulkAPIError('Bulk transport failure',True) from None
        if response.status_code not in (200,201,204):
            raise BulkAPIError(f'Bulk API HTTP {response.status_code}',response.status_code>=500)
