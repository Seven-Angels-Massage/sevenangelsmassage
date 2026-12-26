"""Independent PostgreSQL emergency ledger. No account, issuer or DNS driver.

Supply a trusted factory opening a new psycopg 3 connection per transaction.
The operator creates the table separately. Do not auto-create missing storage
on a live writer. The database must be private, writable by one fenced
controller, and protected against restore to an earlier snapshot.
"""
from emergency_desec import require

SCHEMA = """
CREATE TABLE public.apex_emergency (
    serial bigint PRIMARY KEY CHECK (serial > 0),
    incident text NOT NULL,
    run text UNIQUE NOT NULL,
    phase text NOT NULL CHECK (phase IN ('switch','handback')),
    claim text UNIQUE NOT NULL,
    result text CHECK (
        (phase = 'switch' AND result = 'desec-only-verified') OR
        (phase = 'handback' AND result = 'ready-for-reviewed-handback'))
)
"""


class PostgresLedger:
    def __init__(self, connect):
        self.connect = connect

    def _locked(self, db):
        require(db.autocommit is False)
        db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        db.execute("SET LOCAL statement_timeout = '2s'")
        db.execute("SET LOCAL lock_timeout = '1s'")
        db.execute("SET LOCAL synchronous_commit = on")
        # Serialize even the first claim, when there is no row to lock.
        db.execute("LOCK TABLE public.apex_emergency IN SHARE ROW EXCLUSIVE MODE")

    def claim(self, incident, serial, run, phase, claim):
        with self.connect() as db:
            self._locked(db)
            previous = db.execute(
                "SELECT serial,incident,result FROM public.apex_emergency "
                "ORDER BY serial DESC LIMIT 1").fetchone()
            if previous is None:
                if phase != 'switch' or serial != 1:
                    return False
            else:
                last, active, result = previous
                if serial != last + 1 or result is None:
                    return False
                if result == 'ready-for-reviewed-handback':
                    if phase != 'switch' or db.execute(
                        "SELECT 1 FROM public.apex_emergency WHERE incident=%s",
                        (incident,)).fetchone():
                        return False
                elif incident != active or result != 'desec-only-verified':
                    return False
            return db.execute(
                "INSERT INTO public.apex_emergency (serial,incident,run,phase,claim) "
                "VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (serial, incident, run, phase, claim)).rowcount == 1

    def finish(self, claim, result):
        with self.connect() as db:
            self._locked(db)
            return db.execute(
                "UPDATE public.apex_emergency SET result=%s WHERE claim=%s "
                "AND serial=(SELECT max(serial) FROM public.apex_emergency) "
                "AND result IS NULL", (result, claim)).rowcount == 1
