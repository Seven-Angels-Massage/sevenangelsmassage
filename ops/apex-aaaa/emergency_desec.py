"""Offline-only RC2 Northflank emergency protocol. No workflow, API client or keys.

Trust inputs (identity, fresh deSEC policy audit, stable inventory, controls,
clock and durable compare-and-swap ledger) must come from independent
adapters, never from dispatch inputs. No Cloudflare call or fallback mode.
"""
from copy import deepcopy
from hashlib import sha256
import json
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from desec_atomic import BULK_URL, PROTECTED_A, PROTECTED_ADDRESSES, KINDS
from controller import DOMAIN, ipv6_records
from dual_controller import TTL, apex_ipv4_records

PROFILE = 'sam-apex-northflank-manual-rc2'
SCOPE = ((DOMAIN, '', 'A'), (DOMAIN, '', 'AAAA'))
GROUPS = ('4', '25', '32')


class Held(Exception):
    pass


def require(condition):
    if not condition:
        raise Held('Emergency authority or evidence unconfirmed')


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def snapshot(pair):
    require(set(pair) == set(KINDS))
    result = {}
    for kind, validate in zip(KINDS, (apex_ipv4_records, ipv6_records)):
        item = pair[kind]
        if item is None:
            result[kind] = []
            continue
        require(set(item) == {'ttl', 'records', 'touched'} and type(item['ttl']) is int and item['ttl'] == TTL
                and isinstance(item['touched'], str) and item['touched'])
        records = validate(item['records'])
        require(records and len(records) == len(item['records']))
        result[kind] = list(records)
    require(PROTECTED_ADDRESSES.issubset(result['A']))
    return result


def plan(pair, inventory, issue, mode):
    """Only one signed group can change. Preserve all unrelated addresses."""
    require(issue in GROUPS and mode in ('START', 'STOP') and set(inventory) == set(GROUPS))
    initial = snapshot(pair)
    target = deepcopy(initial)
    for kind, validate in zip(KINDS, (apex_ipv4_records, ipv6_records)):
        seen = set(PROTECTED_ADDRESSES)
        for group in GROUPS:
            require(set(inventory[group]) == set(KINDS))
            values = inventory[group][kind]
            owned = set(validate(values))
            require(len(owned) == len(values) and not seen.intersection(owned))
            seen.update(owned)
            if group == issue:
                active = set(initial[kind])
                if mode == 'START':
                    require(issue == '32' or owned)
                    target[kind] = sorted(active | owned)
                else:
                    target[kind] = sorted(active - owned)
    return target


def signed_bytes(ticket):
    return b'sam-apex-northflank-emergency-rc2\n' + encode(ticket)


def execute(ticket, signatures, *, trusted_keys, revision, identity, audit,
            inventory, controls, read, ledger, clock, send, witnesses=None):
    """One protected manual run per decision. Test doubles only in this draft.

    ledger.claim must be durable and atomic across job retries and restarts.
    Failure after claim leaves the incident held for independent resolution.
    A signed handback records reconciliation only and never grants access.
    """
    t = deepcopy(ticket)
    require(set(t) == {'phase', 'run', 'revision', 'issued', 'serial', 'issue', 'mode',
                       'control', 'inventory', 'baseline', 'target', 'grant', 'incident'})
    require(t['phase'] in ('switch', 'handback') and re.fullmatch('[0-9a-f]{40}', revision)
            and revision == t['revision'] and re.fullmatch('[1-9][0-9]{0,19}', t['run'])
            and re.fullmatch('[0-9a-f]{32}', t['incident']) and type(t['issued']) is int
            and type(t['serial']) is int and t['serial'] > 0)
    require(set(trusted_keys) == set(signatures) == {'operator', 'verifier'}
            and len(set(trusted_keys.values())) == 2)
    for role, pin in trusted_keys.items():
        Ed25519PublicKey.from_public_bytes(pin).verify(signatures[role], signed_bytes(t))
    handback = t['phase'] == 'handback'
    if handback:
        require(t['issue'] is None and t['mode'] is None and t['grant'] is None)
    else:
        require(t['issue'] in GROUPS and t['mode'] in ('START', 'STOP')
                and re.fullmatch('[0-9a-f]{64}', t['grant']))

    def guard():
        now = clock()
        require(identity() == ('northflank', PROFILE, revision, 'manual',
                               t['incident'], t['run'], '1'))
        evidence = audit()
        # The audit can block. Check age after it returns, including handback.
        sampled = clock()
        require(type(sampled) is int and type(now) is int and sampled >= now
                and type(evidence['at']) is int)
        now = sampled
        require(type(now) is int and 0 <= now - t['issued'] <= 120
                and 0 <= now - evidence['at'] <= 15 and evidence['incident'] == t['incident']
                and evidence['broker_revoked'] is True and evidence['drained'] is True
                and evidence['audit_complete'] is True
                and evidence['normal_writers_excluded'] is True
                and evidence['local_recovery_verified'] is True)
        require(evidence['writers'] == ([] if handback else [t['grant']]))
        if handback:
            require(evidence['emergency_revoked'] is True and evidence['reconciled'] is True)
        else:
            require(evidence['controller'] == 'northflank' and evidence['scope'] == SCOPE
                    and evidence['default_deny'] is True and evidence['admin'] is False
                    and now < evidence['expires'] <= t['issued'] + 900)
        vector = controls()
        require(set(vector) == set(GROUPS) and digest(vector) == t['control'])
        if not handback:
            require(vector[t['issue']]['mode'] == t['mode'])
        approved = inventory()
        require(digest(approved) == t['inventory'] and evidence['inventory_verified'] is True)
        if not handback and t['mode'] == 'START' and t['issue'] in ('4','25'):
            # A pre-outage archive alone cannot authorize a managed START.
            require(evidence['eligible'] == (t['issue'], digest(approved[t['issue']])))
        # Re-reading local controls or inventory can itself exhaust the grant.
        end = clock()
        require(type(end) is int and now <= end <= min(t['issued'] + 120, evidence['at'] + 15)
                and (handback or (type(evidence['expires']) is int and end < evidence['expires'])))
        return approved

    approved = guard()
    grant = None
    if not handback and t['mode'] == 'START' and t['issue'] in ('4','25'):
        require(witnesses is not None and witnesses.actor == 'northflank')
        grant = witnesses.current(int(t['issue']))
        require(grant is not None and grant.emergency and grant.grant_id == t['grant']
                and grant.issue == int(t['issue']) and grant.revision == controls()[t['issue']]['revision'])
        started = witnesses.clock()
        witnesses.qualify(grant, expected=approved[t['issue']])
    before = read()
    require(digest(before) == t['baseline'])
    initial = snapshot(before)
    target = initial if handback else plan(before, approved, t['issue'], t['mode'])
    require(digest(target) == t['target'])
    claim = digest(t)
    # The ledger consumes the decision before any send. Never retry
    # across a timeout, process restart or changed provider snapshot.
    require(ledger.claim(t['incident'], t['serial'], t['run'], t['phase'], claim) is True)
    require(digest(read()) == t['baseline'])
    guard()
    payload = [{'subname': '', 'type': k, 'records': target[k].copy(),
                **({'ttl': TTL} if target[k] else {})} for k in KINDS if target[k] != initial[k]]
    if grant is not None:
        witnesses.check(grant)
        require(0 <= witnesses.clock() - started < witnesses.timeout)
    if payload:
        # Final independent exclusion check after the last witness callback.
        guard()
        if grant is not None:
            require(0 <= witnesses.clock() - started < witnesses.timeout)
        require(send('PATCH', BULK_URL, payload, t['grant']) is True)
    require(snapshot(read()) == target)
    guard()
    result = 'ready-for-reviewed-handback' if handback else 'desec-only-verified'
    require(ledger.finish(claim, result) is True)
    return result


class RehearsalLedger:
    """Local rehearsal only. A runner-local file cannot fence separate jobs."""
    def __init__(self, db):
        self.db = db
        db.execute('CREATE TABLE IF NOT EXISTS decisions (serial INTEGER PRIMARY KEY, '
                   'incident TEXT, run TEXT UNIQUE, phase TEXT, claim TEXT UNIQUE, result TEXT)')

    def claim(self, incident, serial, run, phase, claim):
        with self.db as db:
            db.execute('BEGIN IMMEDIATE')
            prev = db.execute('SELECT serial,incident,result FROM decisions ORDER BY serial DESC LIMIT 1').fetchone()
            if prev:
                if prev[2] is None or serial != prev[0] + 1:
                    return False
                if prev[2] == 'ready-for-reviewed-handback':
                    if phase != 'switch' or db.execute('SELECT 1 FROM decisions WHERE incident=?', (incident,)).fetchone():
                        return False
                elif prev[1] != incident:
                    return False
            elif phase != 'switch' or serial != 1:
                return False
            return db.execute('INSERT OR IGNORE INTO decisions VALUES(?,?,?,?,?,NULL)',
                              (serial, incident, run, phase, claim)).rowcount == 1

    def finish(self, claim, result):
        with self.db as db:
            return db.execute('UPDATE decisions SET result=? WHERE claim=? AND result IS NULL',
                              (result, claim)).rowcount == 1
