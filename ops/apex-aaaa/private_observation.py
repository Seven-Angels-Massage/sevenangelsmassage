"""Private protocol adapter only. No listener, DNS credentials or key files."""
import json
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from independent_observer import observe

REQUEST = b'sam-apex-observer-request-v1\n'
RESPONSE = b'sam-apex-observation-v1\n'
AUDIT = b'sam-apex-ledger-audit-v1\n'


def check(ok):
    if not ok:
        raise ValueError('Private evidence held')


class RoleSigner:
    """One externally pinned signing handle per independent trust role.

    Construct each role in its own context. The handle signs only internal
    evidence. Never expose this object or a generic signing method by RPC.
    """
    def __init__(self, role, pins, handle):
        check(set(pins) == {'observer', 'audit', 'broker'} and
              all(type(v) is bytes and len(v) == 32 for v in pins.values()) and
              len(set(pins.values())) == 3 and role in ('observer', 'audit'))
        self.prefix = RESPONSE if role == 'observer' else AUDIT
        self.verify = Ed25519PublicKey.from_public_bytes(pins[role]).verify
        self.handle = handle

    def sign(self, raw):
        try:
            check(type(raw) is bytes and raw.startswith(self.prefix) and
                  len(self.prefix) < len(raw) <= 65536 + len(self.prefix))
            signature = self.handle(raw)
            self.verify(signature, raw)
            return signature
        except Exception:
            raise ValueError('Evidence signing unavailable') from None


def claim_once(db, nonce, at, now):
    """Dedicated local SQLite rehearsal only. Fail closed across restarts."""
    check(not db.in_transaction and type(now) is int and type(at) is int and 0 <= now-at <= 30000)
    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS observer_nonce (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS observer_time (id INTEGER PRIMARY KEY, stamp INTEGER NOT NULL)')
        previous = db.execute('SELECT stamp FROM observer_time WHERE id=1').fetchone()
        check(previous is None or previous[0] <= now)
        db.execute('INSERT OR REPLACE INTO observer_time VALUES (1,?)', (now,))
        db.execute('DELETE FROM observer_nonce WHERE expires < ?', (now,))
        check(db.execute('SELECT count(*) FROM observer_nonce').fetchone()[0] < 256)
        db.execute('INSERT INTO observer_nonce VALUES (?,?)', (nonce, at+30000))
    return True


class Receiver:
    def __init__(self, *, pins, handle, claim, clock, planner, probes, checkpoint):
        self.signer = RoleSigner('observer', pins, handle)
        self.verify = Ed25519PublicKey.from_public_bytes(pins['broker']).verify
        self.clock, self.claim = clock, claim
        self.dependencies = dict(planner=planner, probes=probes, checkpoint=checkpoint)

    def receive(self, message, reserve):
        try:
            check(type(message) is dict and set(message) == {'body', 'signature'})
            raw = message['body'].encode('utf-8')
            check(0 < len(raw) <= 524288 and re.fullmatch('[0-9a-f]{128}', message['signature']))
            self.verify(bytes.fromhex(message['signature']), REQUEST+raw)
            data = json.loads(raw)
            check(set(data) == {'challenge','initial','sample'})
            q = data['challenge']
            now = self.clock()
            check(type(now) is int and type(q['at']) is int and 0 <= now-q['at'] <= 30000
                  and re.fullmatch('[0-9a-f]{64}', q['nonce'])
                  and q['scope'] in ('routine','bunny','4','25'))
            check(type(data['initial']) is dict and type(data['sample']) is dict)
            check(self.claim(q['nonce'],q['at'],now) is True)
            def debit(n):
                check(type(n) is int and 1 <= n <= 4 and 0 <= self.clock()-q['at'] <= 30000)
                check(reserve(n) is True and 0 <= self.clock()-q['at'] <= 30000)
                return True
            return observe(q, signer=self.signer, reserve=debit, now=self.clock,
                           settled_pair=data['initial'], apex_sample=data['sample'], **self.dependencies)
        except Exception:
            raise ValueError('Private observation unavailable') from None


class BoundReceiver:
    """Observer side of a private request with signed, ordered pre-spend.

    The binding adapter must wait for charge() to return the matching signed
    acknowledgement. No retry or refund when the transport is uncertain.
    """

    def __init__(self, *, pins, handle, **dependencies):
        self.receiver = Receiver(pins=pins, handle=handle, **dependencies)
        self._sign = handle
        self._verify = Ed25519PublicKey.from_public_bytes(pins['observer']).verify

    def observe(self, message, charge):
        from hashlib import sha256
        from threading import Lock

        sequence = 0
        lock = Lock()
        failed = False
        # Bind the callback to the same bytes that Receiver authenticates.
        check(type(message) is dict and type(message.get('body')) is str and len(message['body']) <= 524288)
        message = dict(message)
        request = sha256(message['body'].encode()).hexdigest()

        def reserve(count):
            nonlocal sequence, failed
            with lock:
                check(not failed and sequence < 250)
                failed = True
                sequence += 1
                body = f'{request}\n{sequence}\n{count}'.encode()
                data = b'sam-apex-debit-v1\n' + body
                sig = self._sign(data)
                self._verify(sig, data)
                ack = charge(dict(sequence=sequence, count=count, signature=sig.hex()))
                check(type(ack) is dict and set(ack) == {'signature'} and
                      re.fullmatch('[0-9a-f]{128}', ack['signature']))
                self.receiver.verify(bytes.fromhex(ack['signature']), b'sam-apex-debited-v1\n' + body)
                failed = False
                return True

        result = self.receiver.receive(message, reserve)
        check(not failed)
        return result
