"""Transport-injected atomic apex update; caller must hold shared writer lock.

No credentials, network client, or production entry point in this module.
"""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from time import sleep

from provider_settlement import readback_matches

KINDS = ('A', 'AAAA')
BULK_URL = 'https://desec.io/api/v1/domains/sevenangelsmassage.com/rrsets/'
PROTECTED_A = '75.2.60.5'
PROTECTED_ADDRESSES = frozenset((PROTECTED_A, '99.83.231.61'))

class AtomicUpdateError(Exception):
    pass


def prepare_atomic(*, request, bulk_url, readers, initial, targets, ttl,
                 api_error, guard, read_error=(), wait=sleep, read_pair=None, retry_current=False,
                 settlement_guard=None):
    """Return a commit callable after validating both RRsets; optional bounded current-intent retry.

    readers return existing Snapshot objects or None for absent RRsets.
    guard rechecks the caller's control and Cloudflare source preconditions.
    Caller must authenticate source RRsets; parsing here is syntax only.
    No address prefix or arbitrary RRset count policy is imposed here.
    """
    if bulk_url != BULK_URL:
        raise AtomicUpdateError('Unexpected deSEC bulk endpoint')
    if (any(set(mapping) != set(KINDS) for mapping in (initial, targets))
            or (read_pair is None and set(readers) != set(KINDS))):
        raise AtomicUpdateError('Both apex families required')
    if type(ttl) is not int or ttl != 900:
        raise AtomicUpdateError('Invalid TTL')
    normalized = {}
    for kind in KINDS:
        try:
            addresses = [ip_address(value) for value in targets[kind]]
        except (ValueError, TypeError):
            raise AtomicUpdateError('Invalid address') from None
        if any(ip.version != (4 if kind == 'A' else 6) for ip in addresses):
            raise AtomicUpdateError('Address family mismatch')
        if any(getattr(ip, 'scope_id', None) is not None for ip in addresses):
            raise AtomicUpdateError('Scoped address not permitted')
        normalized[kind] = tuple(sorted({str(ip) for ip in addresses}))
    if not PROTECTED_ADDRESSES.issubset(normalized['A']):
        raise AtomicUpdateError('Protected apex address missing')
    def matches(snapshot, kind):
        target = normalized[kind]
        return snapshot is None if not target else (
            snapshot is not None and snapshot.ttl == ttl and
            {str(ip_address(ip)) for ip in snapshot.records} == set(target))
    def read_both():
        if read_pair is not None:
            result = read_pair()
            if set(result) != set(KINDS):
                raise AtomicUpdateError("Combined deSEC read must contain both families")
            return result
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {kind: pool.submit(readers[kind]) for kind in KINDS}
            return {kind: futures[kind].result() for kind in KINDS}
    if not guard():
        raise AtomicUpdateError('Control or source changed')
    current = read_both()
    if current != initial:
        raise AtomicUpdateError('deSEC revision changed')
    if not guard():
        raise AtomicUpdateError('Control or source changed')
    payload = []
    for kind in KINDS:
        if not matches(current[kind], kind):
            item = {'subname': '', 'type': kind, 'records': list(normalized[kind])}
            if normalized[kind]:
                item['ttl'] = ttl
            payload.append(item)
    def check_pending_intent():
        if settlement_guard is not None:
            settlement_guard()
        if not guard():
            raise AtomicUpdateError("Superseded deSEC settlement; no further readback retry")
    def commit():
        if not payload:
            return False
        for attempt in range(2 if retry_current else 1):
            uncertain = False
            try:
                request('PATCH', bulk_url, payload)
            except api_error as exc:
                if not exc.uncertain:
                    raise AtomicUpdateError('deSEC rejected bulk update: ' + str(exc)) from None
                uncertain = True
            if readback_matches(read_both, lambda after: all(matches(after[kind], kind) for kind in KINDS),
                                uncertain=uncertain, read_error=read_error, wait=wait,
                                before_retry=check_pending_intent):
                return True
            # Only retry an idempotent full-RRset PATCH in the current
            # operation when the entire inventory still equals the original
            # snapshot and the current source/STOP guard still authorizes it.
            # No retry after unexpected external changes or a stale intent.
            if retry_current and attempt == 0 and uncertain:
                check_pending_intent()
            if not (retry_current and attempt == 0 and uncertain and guard() and read_both() == initial and guard()):
                detail = ('deSEC bulk write settlement remains unknown' if uncertain else
                          'deSEC bulk readback differs from the switch target')
                raise AtomicUpdateError(detail)
        raise AssertionError("unreachable")

    return commit


def apply_atomic(**kwargs):
    """Validate then perform one atomic request and verify both families."""
    return prepare_atomic(**kwargs)()
