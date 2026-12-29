"""Disposable local Unix-socket database only. Never take a remote DSN."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import sys
import getpass
import psycopg
from time import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import controller as dns
import ordinary_state
import rc2_storage as storage
import emergency_desec as e
import northflank_ledger as ledger
import test_emergency_desec as fixture

def connect():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    directory = Path(sys.argv[1]).resolve(strict=True)
    if directory.parent != root or not directory.name.startswith("rc2-pg."):
        raise RuntimeError("runner socket required")
    return psycopg.connect(host=str(directory), port=5432, dbname="postgres",
                           user=getpass.getuser(),
                           connect_timeout=3)

def independent_host(test):
    actor = "northflank"
    controls = {k:dict(mode="START",revision="2026-12-13T00:00:00Z") for k in e.GROUPS}
    rows = [dict(name=dns.DOMAIN,type=k,content=test.inv["32"][k][0],ttl=60,proxied=False)
            for k in e.KINDS]
    raw = ordinary_state.encode(ordinary_state.initial(rows))
    with connect() as db:
        db.execute(storage.SCHEMA)
        db.execute("INSERT INTO apex_host VALUES (%s,%s,%s)",
                   storage.seed(actor,test.revision,controls,raw))
    key = Ed25519PrivateKey.generate()
    request = dict(actor=actor,release=test.revision,issue="32",mode="STOP",issued=int(time()),
                   revision="2026-12-13T00:00:01Z",previous=storage.digest(controls))
    sig = key.sign(storage.command_bytes(request))
    def reopen():
        return storage.Local(connect,actor,test.revision)
    def compete(_):
        try:
            reopen().accept(request,sig,key=key.public_key())
            return True
        except dns.ControllerError as err:
            if str(err) != "Stale local command":
                raise
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(compete,range(4))) == 1
    assert reopen().snapshot()["controls"]["32"]["mode"] == "STOP"
    with reopen().transaction() as row:
        row["pending"] = {"epoch":123,"receipts":{"desec":"unconfirmed"}}
    assert reopen().snapshot()["pending"]["receipts"]["desec"] == "unconfirmed"
    assert ordinary_state.encode(reopen().read()[0]) == raw
    print("PG_HOST signed-control=1/4 recovery=60 restart=pending-held DNS=mock")


def check():
    test = fixture.Emergency()
    test.setUp()
    try:
        with connect() as db:
            assert db.execute("SELECT inet_server_addr() IS NULL").fetchone() == (True,)
            db.execute(ledger.SCHEMA)
        independent_host(test)
        def run(group):
            opts = dict(test.options, ledger=ledger.PostgresLedger(connect))
            return e.execute(*test.request(group), **opts)
        for i, mode in enumerate(("STOP","START"),1):
            test.run = str(i)
            test.vector['32']['mode'] = mode
            assert run('32') == 'desec-only-verified'
        test.run = '3'
        test.audit.update(writers=[],emergency_revoked=True,reconciled=True)
        assert run(None) == 'ready-for-reviewed-handback'
        assert len(test.calls) == 2
        def compete(i):
            return ledger.PostgresLedger(connect).claim('c'*32,4,str(i),'switch',str(i))
        with ThreadPoolExecutor(max_workers=8) as pool:
            won = list(pool.map(compete,range(4,12)))
        assert sum(won) == 1
        winner = str(4 + won.index(True))
        reopened = ledger.PostgresLedger(connect)
        assert not reopened.claim('c'*32,5,'12','switch','12')
        assert not reopened.finish('unknown','desec-only-verified')
        assert reopened.finish(winner,'desec-only-verified')
        assert not reopened.finish(winner,'desec-only-verified')
        assert not reopened.claim('c'*32,5,'1','switch','12')
        assert not reopened.claim('d'*32,5,'12','switch','12')
        assert reopened.claim('c'*32,5,'12','switch','12')
        print("PG_SHADOW single-winner=1/8 handback=verified pending=held DNS=mock")
    finally:
        test.doCleanups()

if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("checks required")
    check()
