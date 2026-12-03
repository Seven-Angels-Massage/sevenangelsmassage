#!/usr/bin/env python3
"""Send a previous-UTC-month Apex DNS and DNSSEC digest to Google Chat."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener
import zipfile

import chat_notify as chat
from monthly_event import ARTIFACT, DNSSEC_STATUSES

REPORT_WORKFLOW = ".github/workflows/dns-monthly.yml"
APEX_WORKFLOW = "apex-aaaa.yml"
DNSSEC_WORKFLOW = "dnssec-monitor.yml"
PAGE = 100
MAX_RESPONSE = 4 * 1024 * 1024


class Http:
    def __init__(self):
        self.opener = build_opener(chat.NoRedirect())

    def request(self, method, url, headers=None, body=None):
        for attempt in range(3 if method == "GET" else 1):
            try:
                request = Request(url, headers=headers or {}, data=body, method=method)
                try:
                    response = self.opener.open(request, timeout=10)
                except HTTPError as error:
                    response = error
                with response:
                    data = response.read(MAX_RESPONSE + 1)
                    if len(data) > MAX_RESPONSE:
                        raise chat.NotificationError("Oversize monthly report response")
                    if response.code not in {429, 500, 502, 503, 504} or method != "GET":
                        return response.code, dict(response.headers), data
            except (OSError, URLError) as error:
                if method != "GET":
                    raise chat.NotificationError("Google Chat delivery unavailable") from error
            time.sleep(2 ** attempt)
        raise chat.NotificationError("Monthly report HTTP request retry budget exhausted")


def utc(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def period(now):
    end = now.date().replace(day=1)
    start = (end - timedelta(days=1)).replace(day=1)
    return start, end


class GitHub:
    def __init__(self, token, repository_id):
        if not token or not repository_id.isdigit():
            raise chat.NotificationError("GitHub reporting credentials unavailable")
        self.repository_id = int(repository_id)
        self.http = Http()
        self.headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def get(self, path, **parameters):
        query = "?" + urlencode(parameters) if parameters else ""
        status, _, body = self.http.request("GET", chat.API + path + query, self.headers)
        if status != 200:
            raise chat.NotificationError(f"GitHub reporting read failed (HTTP {status})")
        return json.loads(body)

    def pages(self, path, key, *, first=None, **parameters):
        for number in range(1, 101):
            values = (first if number == 1 and first is not None else
                      self.get(path, per_page=PAGE, page=number, **parameters))[key]
            yield from values
            if len(values) < PAGE:
                return
        raise chat.NotificationError("GitHub reporting pagination limit reached")

    def runs(self, workflow, start, end):
        path = f"/actions/workflows/{workflow}/runs"
        low = datetime.combine(start, datetime.min.time(), timezone.utc)
        stop = datetime.combine(end, datetime.min.time(), timezone.utc)
        span = timedelta(hours=12)
        allowed = {"workflow_dispatch", "schedule", "issues"} if workflow == APEX_WORKFLOW else {"workflow_dispatch", "schedule"}

        def interval(lower, upper):
            high = upper - timedelta(seconds=1)
            params = {"branch": "main", "created": f"{lower.isoformat()}..{high.isoformat()}"}
            first = self.get(path, per_page=PAGE, page=1, **params)
            if first["total_count"] >= 1000:
                middle = lower + timedelta(seconds=int((upper - lower).total_seconds()) // 2)
                if upper - lower < timedelta(minutes=5):
                    raise chat.NotificationError("GitHub run search exceeded its completeness limit")
                yield from interval(lower, middle)
                yield from interval(middle, upper)
                return
            yield from self.pages(path, "workflow_runs", first=first, **params)

        while low < stop:
            upper = min(low + span, stop)
            for run in interval(low, upper):
                if (run["event"] in allowed and run["head_branch"] == "main"
                        and run["head_repository"]["id"] == self.repository_id
                        and low <= utc(run["created_at"]) < upper):
                    yield run
            low = upper

    def artifacts(self, name):
        return (
            item for item in self.pages("/actions/artifacts", "artifacts", name=name)
            if item["name"] == name and not item["expired"] and item.get("workflow_run")
            and item["workflow_run"]["head_branch"] == "main"
            and item["workflow_run"]["repository_id"] == self.repository_id
            and item["workflow_run"]["head_repository_id"] == self.repository_id
        )

    def report_artifact(self, name):
        for artifact in self.artifacts(name):
            run = self.get(f'/actions/runs/{int(artifact["workflow_run"]["id"])}')
            if run["path"] == REPORT_WORKFLOW:
                return artifact
        return None

    def event(self, artifact, filename="sam-dns-monthly-event.json"):
        url = chat.API + f'/actions/artifacts/{int(artifact["id"])}/zip'
        status, headers, body = self.http.request("GET", url, self.headers)
        if status in {302, 307}:
            location = next((value for key, value in headers.items() if key.lower() == "location"), "")
            target = urlsplit(location)
            if (target.scheme != "https" or target.username or target.password or target.port
                    or not (target.hostname or "").endswith((".blob.core.windows.net", ".githubusercontent.com"))):
                raise chat.NotificationError("Untrusted monthly event download redirect")
            status, _, body = self.http.request("GET", location)
        if status != 200:
            raise chat.NotificationError("Monthly event download failed")
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            members = archive.infolist()
            if (len(members) != 1 or members[0].filename != filename
                    or members[0].file_size > 4096):
                raise chat.NotificationError("Invalid monthly event archive")
            return json.loads(archive.read(members[0]))


def run_stats(runs):
    counts = Counter(run.get("conclusion") or "in progress" for run in runs.values())
    durations = []
    for run in runs.values():
        if run.get("conclusion") and run.get("run_started_at") and run.get("updated_at"):
            duration = (utc(run["updated_at"]) - utc(run["run_started_at"])).total_seconds()
            if duration >= 0:
                durations.append(duration * 1000)
    return {
        "runs": sum(counts.values()),
        "ok": counts["success"],
        "errors": sum(counts[key] for key in ("failure", "timed_out", "startup_failure", "action_required")),
        "in_progress": counts["in progress"],
        "duration_count": len(durations),
        "total_ms": sum(durations),
        "max_ms": max(durations, default=0),
    }


def merge_run_stats(rows):
    totals = run_stats({})
    for row in rows:
        for field in totals:
            totals[field] = (max(totals[field], row[field]) if field == "max_ms"
                             else totals[field] + row[field])
    return totals


def section(title, stats):
    total, successes, errors = (stats[field] for field in ("runs", "ok", "errors"))
    other = total - successes - errors
    completed = total - stats["in_progress"]
    rate = f"{successes / completed:.1%}" if completed else "n/a"
    count = stats["duration_count"]
    return [
        title,
        f"Logged runs: {total} | Successes: {successes} | Errors: {errors} | Other: {other}",
        f"Logged success rate: {rate}",
        (f"Average logged duration: {stats['total_ms'] / count:.1f} ms | Max: {stats['max_ms']:.1f} ms"
         if count else "Average/max logged duration: n/a"),
    ]


def verified_changes(github, runs, month):
    totals = {"A": [0, 0], "AAAA": [0, 0]}
    changed_runs = set()
    for artifact in github.artifacts(f"{ARTIFACT}-{month}-apex"):
        identifier = artifact["workflow_run"]["id"]
        if identifier not in runs or identifier in changed_runs:
            continue
        value = github.event(artifact)
        if value.get("schema") != 1 or value.get("kind") != "apex":
            raise chat.NotificationError("Invalid apex event")
        for family, providers in value["families"].items():
            if family not in totals or not providers.keys() <= {"Cloudflare", "deSEC"}:
                raise chat.NotificationError("Invalid apex event scope")
            for delta in providers.values():
                if len(delta) != 2 or any(type(count) is not int or not 0 <= count <= 10000 for count in delta):
                    raise chat.NotificationError("Invalid apex event count")
                totals[family][0] += delta[0]
                totals[family][1] += delta[1]
        changed_runs.add(identifier)
    return totals, len(changed_runs)


def observations(github, runs, month):
    counts = Counter()
    for status in sorted(DNSSEC_STATUSES):
        runs_with_status = {
            artifact["workflow_run"]["id"]
            for artifact in github.artifacts(f"{ARTIFACT}-{month}-{status.lower()}")
            if artifact["workflow_run"]["id"] in runs
        }
        counts[status] = len(runs_with_status)
    return counts


def format_report(now, start, end, daily, *, partial=False):
    apex = merge_run_stats(day["apex"] for day in daily)
    dnssec = merge_run_stats(day["dnssec"] for day in daily)
    totals = {"A": [0, 0], "AAAA": [0, 0]}
    statuses = Counter()
    changed_runs = 0
    for day in daily:
        changed_runs += day["changed_runs"]
        statuses.update(day["statuses"])
        for family, counts in day["changes"].items():
            for index, count in enumerate(counts):
                totals[family][index] += count
    additions = sum(delta[0] for delta in totals.values())
    deletions = sum(delta[1] for delta in totals.values())
    deadline = (f"{now:%Y-%m-%d %H:%M UTC}" if partial else f"{end.isoformat()} (UTC)")
    coverage_note = " (includes today's partial day)" if partial else ""
    run_sources = "available daily rollups and today's live GitHub Actions history" if partial else "available daily GitHub Actions rollups"
    heading = f"📊 DNS monthly summary ({start:%B %Y})"
    if partial:
        heading = f"🧪 MANUAL TEST — MONTH TO DATE\n{heading}"
    return "\n".join([
        heading,
        f"Time: {now:%Y-%m-%d %H:%M UTC}",
        f"Period: {start.isoformat()} 00:00 UTC → {deadline}" if partial
        else f"Period: {start.isoformat()} → {deadline}",
        f"Zone: {chat.DOMAIN}",
        f"Reporting coverage: {len(daily)} of {(end - start).days} UTC days{coverage_note}",
        "",
        *section("🌐 Python managed apex A + AAAA", apex),
        f"Total changes: {additions + deletions}",
        f"Created/updated: {additions}",
        f"Deleted: {deletions}",
        f"A: {totals['A'][0]} created/updated, {totals['A'][1]} deleted",
        f"AAAA: {totals['AAAA'][0]} created/updated, {totals['AAAA'][1]} deleted",
        f"Top changed hostnames: {chat.DOMAIN} ({changed_runs} runs)" if changed_runs else "Top changed hostnames: none recorded",
        "",
        *section("🔐 DNSSEC key + parent DS monitor", dnssec),
        f"Key/DS change observations: {statuses['CHANGE_DETECTED']}",
        f"Degraded observations: {statuses['DEGRADED']} | Unstable: {statuses['UNSTABLE']} | Recoveries: {statuses['RECOVERED']}",
        "DNSSEC writes: 0 (read-only monitor)",
        "",
        f"Run totals reflect the {run_sources}. Managed record changes and DNSSEC incidents count recorded telemetry. A provider write is counted separately at Cloudflare and deSEC.",
    ])


def collect(github, day, *, cutoff=None):
    end = day + timedelta(days=1)
    def history(workflow):
        return {run["id"]: run for run in github.runs(workflow, day, end)
                if cutoff is None or utc(run["created_at"]) <= cutoff}

    apex = history(APEX_WORKFLOW)
    dnssec = history(DNSSEC_WORKFLOW)
    changes, changed_runs = verified_changes(github, apex, day.isoformat())
    statuses = observations(github, dnssec, day.isoformat())
    return {"schema": 1, "day": day.isoformat(), "apex": run_stats(apex),
            "dnssec": run_stats(dnssec), "changes": changes, "changed_runs": changed_runs,
            "statuses": dict(statuses)}


def read_month(github, start, end):
    results = []
    day = start
    while day < end:
        name = f"sam-dns-monthly-daily-{day.isoformat()}"
        if artifact := github.report_artifact(name):
            value = github.event(artifact, "sam-dns-monthly-daily.json")
            if value.get("schema") != 1 or value.get("day") != day.isoformat():
                raise chat.NotificationError("Invalid daily rollup date")
            results.append(value)
        day += timedelta(days=1)
    return results


def output(name, value):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"{name}={value}\n")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    mode = args.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true")
    mode.add_argument("--send", action="store_true")
    mode.add_argument("--send-test", action="store_true")
    parsed = args.parse_args()
    if (os.environ.get("GITHUB_REPOSITORY") != chat.REPOSITORY
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_WORKFLOW_REF") != f"{chat.REPOSITORY}/{REPORT_WORKFLOW}@refs/heads/main"):
        raise SystemExit("Monthly reporting is restricted to the trusted main workflow.")
    if parsed.send_test and os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
        raise SystemExit("Month-to-date tests require a manual workflow dispatch.")
    now = datetime.now(timezone.utc)
    start, end = period(now)
    month = start.strftime("%Y-%m")
    receipt = f"sam-dns-monthly-sent-{month}"
    github = GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"])
    if parsed.collect:
        day = now.date() - timedelta(days=1)
        name = f"sam-dns-monthly-daily-{day.isoformat()}"
        if not github.report_artifact(name):
            path = Path(os.environ["RUNNER_TEMP"]) / "sam-dns-monthly-daily.json"
            path.write_text(json.dumps(collect(github, day)) + "\n", encoding="utf-8")
            output("daily", name)
        return
    if parsed.send and now.day != 1:
        return
    if parsed.send and github.report_artifact(receipt):
        print(f"Google Chat summary already acknowledged for {month}.")
        return

    if parsed.send_test:
        today = now.date()
        start = today.replace(day=1)
        rollups = read_month(github, start, today)
        rollups.append(collect(github, today, cutoff=now))
        message = format_report(now, start, today + timedelta(days=1), rollups, partial=True)
    else:
        message = format_report(now, start, end, read_month(github, start, end))
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(message.replace("\n", "\n\n") + "\n")
    if parsed.send or parsed.send_test:
        chat.deliver({"message": message}, os.environ["GOOGLE_CHAT_WEBHOOK_URL"], github.http)
    if parsed.send_test:
        print(message)
        print("Google Chat acknowledged the manual month-to-date test.")
    elif parsed.send:
        path = Path(os.environ["RUNNER_TEMP"]) / "sam-dns-monthly-receipt.txt"
        path.write_text(f"{month}\n", encoding="utf-8")
        output("receipt", receipt)
        print(f"Google Chat acknowledged the {month} summary.")
    else:
        print(message)


if __name__ == "__main__":
    main()
