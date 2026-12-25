"""Disposable local Unix-socket database only. Never take a remote DSN."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import sys
import getpass
import psycopg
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

def check():
    test = fixture.Emergency()
    test.setUp()
    try:
        with connect() as db:
            assert db.execute("SELECT inet_server_addr() IS NULL").fetchone() == (True,)
            db.execute(ledger.SCHEMA)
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
