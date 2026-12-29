"""One bounded, private, synthetic SQLite fixture process per resident boot.

No listener and no production credentials. A broken/ambiguous exchange is
terminal for this fixture session: never reconnect or retry a transaction.
The real production broker remains the separate remote implementation.
"""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time


REQUEST_LIMIT = 300 * 1024
RESPONSE_LIMIT = 2 * 1024 * 1024
FIXTURE_KEYS = {"APEX_ADMISSION_ACTIONS_KEY", "APEX_ADMISSION_NORTHFLANK_KEY",
                "APEX_OPERATOR_APPROVAL_PUBLIC_KEY", "APEX_OPERATOR_VERIFIER_PUBLIC_KEY", "SHADOW_BROKER_KEY"}


class ResidentTransport:
    def __init__(self, database, *, keys, run, timeout=15):
        if (set(keys) != FIXTURE_KEYS or len(set(keys.values())) != len(FIXTURE_KEYS)
                or not all(isinstance(key, str) and re.fullmatch(r"[a-f0-9]{64}", key) for key in keys.values())
                or not isinstance(run, str) or not re.fullmatch(r"[a-f0-9]{32}", run)
                or not 0 < timeout <= 30):
            raise ValueError("resident synthetic broker configuration rejected")
        self.timeout = timeout
        self.requests = 0
        self.failed = False
        script = Path(__file__).parent / "apex-coordinator/broker_service_sqlite_fixture.mjs"
        # Exclude every unrelated environment variable, including API tokens.
        env = {"PATH": os.environ["PATH"], **keys, "SHADOW_RUN": run}
        self.process = subprocess.Popen(["node", str(script), str(database), "--stream"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, env=env, bufsize=0)
        for stream in (self.process.stdin, self.process.stdout):
            os.set_blocking(stream.fileno(), False)

    def alive(self):
        return not self.failed and self.process.poll() is None

    def exchange(self, frame):
        # LocalCoordinator serializes exchanges and timestamps under clock_lock.
        if not self.alive():
            raise RuntimeError("resident synthetic broker unavailable")
        raw = json.dumps(frame, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        if len(raw) > REQUEST_LIMIT:
            raise ValueError("resident synthetic broker request too large")
        deadline = time.monotonic() + self.timeout
        try:
            source, target = self.process.stdout.fileno(), self.process.stdin.fileno()
            sent = 0
            while sent < len(raw):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([], [target], [], remaining)[1]:
                    raise TimeoutError("resident synthetic broker write timeout")
                try:
                    sent += os.write(target, raw[sent:])
                except BlockingIOError:
                    continue
            reply = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([source], [], [], remaining)[0]:
                    raise TimeoutError("resident synthetic broker read timeout")
                try:
                    chunk = os.read(source, min(65536, RESPONSE_LIMIT + 1 - len(reply)))
                except BlockingIOError:
                    continue
                if not chunk:
                    raise EOFError("resident synthetic broker closed")
                reply.extend(chunk)
                if len(reply) > RESPONSE_LIMIT:
                    raise ValueError("resident synthetic broker response too large")
                if b"\n" in reply:
                    if reply.count(b"\n") != 1 or not reply.endswith(b"\n"):
                        raise ValueError("resident synthetic broker framing")
                    result = json.loads(reply)
                    if not isinstance(result, dict) or type(result.get("accepted")) is not bool:
                        raise ValueError("resident synthetic broker response")
                    self.requests += 1
                    return result
        except Exception:
            # Any reply loss may mean a committed transition. No replay/restart.
            self.failed = True
            self.close()
            raise RuntimeError("resident synthetic broker exchange held") from None

    def close(self):
        process = self.process
        if process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        for stream in (process.stdin, process.stdout):
            if stream and not stream.closed:
                stream.close()
