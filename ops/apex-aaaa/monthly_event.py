"""Capture sanitized record counts and non-healthy DNSSEC observations."""
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ARTIFACT = "sam-dns-monthly-event-v1"
DNSSEC_STATUSES = {"CHANGE_DETECTED", "DEGRADED", "UNSTABLE", "RECOVERED"}


def record_delta(before, after, changed):
    if not changed:
        return (0, 0)
    before, after = set(before), set(after)
    # The provider confirmed a write with unchanged membership, e.g. a TTL repair.
    return (len(after - before) if before != after else 1, len(before - after))


def save(event):
    path = Path(os.environ["RUNNER_TEMP"]) / "sam-dns-monthly-event.json"
    path.write_text(json.dumps(dict(event, schema=1), sort_keys=True) + "\n", encoding="utf-8")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        day = datetime.now(timezone.utc).date().isoformat()
        suffix = "apex" if event["kind"] == "apex" else event["status"].lower()
        output.write(f"monthly_event={ARTIFACT}-{day}-{suffix}\n")


def capture_apex():
    events = {}
    for family, name in (("A", "apex-a-result.json"), ("AAAA", "apex-aaaa-result.json")):
        path = Path(os.environ["RUNNER_TEMP"]) / name
        if path.is_file():
            result = json.loads(path.read_text(encoding="utf-8"))
            changes = result.get("monthly_record_changes")
            if changes and any(sum(delta) for delta in changes.values()):
                events[family] = changes
    if events:
        save({"kind": "apex", "families": events})


def capture_dnssec(status, recovered):
    if status == "HEALTHY" and recovered:
        status = "RECOVERED"
    if status in DNSSEC_STATUSES:
        save({"kind": "dnssec", "status": status})


def due(now):
    return now.hour == 0 and 12 <= now.minute < 35


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "due":
        print("true" if due(datetime.now(timezone.utc)) else "false")
    else:
        capture_apex()
