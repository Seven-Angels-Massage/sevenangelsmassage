"""Bridge the existing apex switch plan to the atomic writer.
Caller retains the existing cross-run writer lock and verifies Cloudflare first.
"""
from desec_atomic import apply_atomic, BULK_URL, AtomicUpdateError
from desec_bulk_transport import BulkTransport, BulkAPIError
from controller import ControllerError, same_issue_revision
from apex_priority import guard_mutation
from time import sleep
from concurrent.futures import ThreadPoolExecutor


def apply_verified_switch(*, clients, snapshots, plan, inventory, read_control,
                          expected, token, session, transport_error, ttl, wait=sleep, transport=None):
    # Each guard still rechecks the current issue and the complete CF
    # target before/after the atomic revision read. They are independent
    # observations, so overlap their network waits.
    with ThreadPoolExecutor(max_workers=2) as pool:
        def guard():
            control = pool.submit(read_control)
            current = pool.submit(inventory)
            revision, rows = control.result(), current.result()
            return (same_issue_revision(revision, expected) and
                    {ip: row for ip, (_, row) in rows.items()} == plan.cloudflare_target)
        combined = transport is not None
        transport = transport or BulkTransport(token, session, transport_error)
        return apply_atomic(request=transport.request, bulk_url=BULK_URL,
                            readers={kind: client.snapshot for kind, client in clients.items()},
                            initial=snapshots, targets=plan.desec_targets, ttl=ttl,
                            api_error=BulkAPIError, guard=guard, read_error=ControllerError, wait=wait,
                            read_pair=transport.snapshot_pair if combined else None,
                            settlement_guard=guard_mutation)
