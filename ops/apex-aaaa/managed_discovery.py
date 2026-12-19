"""Interruptible read-only managed discovery; never run for ordinary switches.

Only the parent writer may mutate DNS. A new STOP terminates the probe
process group (including curl children); already-submitted API mutations
remain subject to normal bounded readback and latest-intent reconciliation.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from time import monotonic

import apex_priority as priority
import chat_notify as chat
import controller as dns
import ipv6_witness


def enabled():
    return (os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("APEX_DISTRIBUTED_STOP_PRIORITY") == "true")


def control_snapshot():
    def read(number):
        return dns.read_maintenance_state(os.environ["GITHUB_TOKEN"], issue_number=number,
                                          issue_id=priority.ISSUES[number])
    with ThreadPoolExecutor(max_workers=3) as pool:
        states = dict(zip(priority.ISSUES, pool.map(read, priority.ISSUES)))
    unavailable = sorted(n for n,s in states.items() if s.state not in {"open", "closed"})
    if unavailable:
        # Never log response bodies or retry while a STOP may be pending.
        raise dns.ControllerError("Managed discovery control unavailable: " +
                                  ", ".join(f"#{n}" for n in unavailable))
    return {n: (s.state, s.closed_at) for n, s in states.items()}


def ensure_no_stop(before, after):
    if any(state[0] == "closed" and state != before[n] for n, state in after.items()):
        raise dns.ControllerError("STOP superseded managed discovery")


def terminate(process):
    # Always signal the process group, even if the Python leader has exited.
    # Its DNS/curl descendants are read-only and may still be alive.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        pass
    # The leader may have exited before a descendant that ignores TERM.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=1)


def run(task, payload, *, snapshot=control_snapshot, guard=priority.guard_mutation, poll=0.5):
    before = snapshot()
    guard()
    with tempfile.TemporaryDirectory(prefix="sam-managed-probe-") as tmp:
        request = Path(tmp) / "input.json"
        result = Path(tmp) / "output.json"
        request.write_text(json.dumps({"task": task, "payload": payload}), encoding="utf-8")
        # Strip DNS mutation credentials and outgoing notification webhooks.
        allowed = {"GITHUB_TOKEN", "GITHUB_REPOSITORY_ID", "CLOUDFLARE_APEX_AAAA_TOKEN",
                   "PATH", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
                   "CURL_CA_BUNDLE", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"}
        # Only enabled managed START or Cloudflare AAAA discovery children
        # receive the selected ephemeral OIDC configuration. The unchanged AAAA
        # routine fast path never invokes it; A, Bunny routine and ordinary
        # children never receive it.
        if ((task == "AAAA" or (task == "switch" and payload.get("number") in {4, 25}))
                and ipv6_witness.enabled()):
            allowed.add(ipv6_witness.ENABLE)
            if ipv6_witness.RUNTIME in os.environ:
                allowed.update({ipv6_witness.RUNTIME, ipv6_witness.NF_TOKEN_FILE})
            else:
                allowed.update({*ipv6_witness.OIDC_ENV, *ipv6_witness.CONTEXT_ENV})
        env = {k: v for k, v in os.environ.items() if k in allowed}
        process = subprocess.Popen([sys.executable, "-u", str(Path(__file__).resolve()),
                                    str(request), str(result)], env=env, start_new_session=True)
        deadline = monotonic() + 180
        try:
            while True:
                try:
                    code = process.wait(timeout=poll)
                    break
                except subprocess.TimeoutExpired:
                    if monotonic() >= deadline:
                        raise dns.ControllerError("Managed discovery deadline exceeded")
                    ensure_no_stop(before, snapshot())
            ensure_no_stop(before, snapshot())
            guard()
            if code != 0 or not result.is_file():
                raise dns.ControllerError("Managed discovery failed")
            return json.loads(result.read_text(encoding="utf-8"))
        except BaseException:
            terminate(process)
            raise


def child(task, payload):
    if task == "switch":
        import apex_switch as switch
        token = os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"]
        return switch.candidates(payload["number"], token=token)
    state, now = payload["state"], chat.parsed_time(payload["now"])
    if task in {"A", "AAAA"}:
        import dual_controller as dual
        import apex_ipv4 as ipv4
        diagnostics = {}
        if task == "A":
            answer = ipv4.observe(state, now, diagnostics=diagnostics)
        else:
            answer = dual.observe_managed_source(state, now, diagnostics)
        return {"state": state, "diagnostics": diagnostics, "answer": answer}
    if task == "bunny":
        import bunny_watch as bunny
        from dataclasses import asdict
        checks, alerts, desired = bunny.observe(state, now, published=payload["published"])
        return {"state": state, "checks": checks, "alerts": [asdict(a) for a in alerts],
                "desired": {k: sorted(v) for k, v in desired.items()}}
    raise dns.ControllerError("Unsupported managed discovery task")


if __name__ == "__main__":
    spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    Path(sys.argv[2]).write_text(json.dumps(child(spec["task"], spec["payload"])), encoding="utf-8")
