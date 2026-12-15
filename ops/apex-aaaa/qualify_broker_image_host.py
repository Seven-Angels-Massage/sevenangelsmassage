"""CI-only Unix socket bridge to the real SQLite coordinator transaction.
No network listener, external providers or credentials. One temporary CI job.
"""
import json
import os
from pathlib import Path
import re
import socketserver
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
KEYS = {"APEX_ADMISSION_ACTIONS_KEY", "APEX_ADMISSION_NORTHFLANK_KEY",
        "APEX_OPERATOR_APPROVAL_PUBLIC_KEY", "APEX_OPERATOR_VERIFIER_PUBLIC_KEY", "SHADOW_BROKER_KEY"}
LIMIT = 400 * 1024


def main(directory):
    root = Path(directory).resolve()
    root.mkdir(mode=0o700, exist_ok=True)
    # Directory is writable only by the host; container receives just the socket.
    counts = {}
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(20)
            try:
                raw = self.rfile.readline(LIMIT + 1)
                assert len(raw) <= LIMIT and raw.endswith(b"\n")
                v = json.loads(raw)
                assert set(v) == {"run", "now", "expires", "keys", "envelope"}
                run, now, expires, keys = (v[k] for k in ("run","now","expires","keys"))
                assert re.fullmatch(r"[a-f0-9]{32}", run)
                assert type(now) is int and type(expires) is int
                assert set(keys) == KEYS and all(re.fullmatch(r"[a-f0-9]{64}", k) for k in keys.values())
                if run not in counts:
                    assert len(counts) < 12
                    counts[run] = 0
                counts[run] += 1
                assert counts[run] <= 1000
                env = {"PATH":os.environ["PATH"], **keys, "SHADOW_RUN":run, "SHADOW_EXPIRES":str(expires)}
                out = subprocess.run(["node",str(ROOT/"apex-coordinator/broker_service_sqlite_fixture.mjs"),
                                      str(root/(run+".db")),str(now)],
                    input=json.dumps(v["envelope"],separators=(",",":")),capture_output=True,
                    text=True,env=env,timeout=15,check=True)
                response = {"result":json.loads(out.stdout)}
            except Exception:
                # Never print test keys or arbitrary client data.
                response = {"error":"fixture transaction rejected"}
            self.wfile.write(json.dumps(response,separators=(",",":")).encode()+b"\n")
    sock = root/"broker.sock"
    with socketserver.UnixStreamServer(str(sock), Handler) as server:
        sock.chmod(0o666)
        server.serve_forever(poll_interval=.1)

if __name__ == "__main__":
    main(sys.argv[1])
