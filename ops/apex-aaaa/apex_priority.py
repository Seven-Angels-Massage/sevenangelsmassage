"""Give pending issue STOPs priority at the shared writer's request boundary."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode

import chat_notify as chat
import controller as dns


ISSUES = {4: dns.MAINTENANCE_ISSUE_ID, 25: 6850530419, 32: 6871017840}
WRITER_JOB = "Apply apex A and AAAA issue switch"
RECEIPT_STEP = "Save verified apex switch targets"

# Workflow-run objects are large (including commit metadata). Stay within
# the existing 256 KiB JSON limit rather than increasing it or bypassing it.
ISSUE_RUN_PAGE_SIZE = 10
ISSUE_RUN_MAX_PAGES = 100


def issue_runs(read_runs, *, since=None):
    """Read newest-first issue workflow runs, with bounded complete pages."""
    total = None
    for page in range(1, ISSUE_RUN_MAX_PAGES + 1):
        query = {"event": "issues", "branch": "main",
                 "per_page": ISSUE_RUN_PAGE_SIZE, "page": page}
        if since is not None:
            query["created"] = f">={since}"
        result = read_runs(f"/actions/workflows/{chat.WORKFLOW_ID}/runs?" + urlencode(query))
        if not isinstance(result, dict):
            raise dns.ControllerError("Invalid apex switch history response")
        count, runs = result.get("total_count"), result.get("workflow_runs")
        if (type(count) is not int or count < 0 or not isinstance(runs, list)
                or any(not isinstance(run, dict) for run in runs)
                or (total is not None and count != total)):
            raise dns.ControllerError("Apex switch history changed or is invalid")
        total = count
        offset = (page - 1) * ISSUE_RUN_PAGE_SIZE
        if len(runs) != min(ISSUE_RUN_PAGE_SIZE, max(0, total - offset)):
            raise dns.ControllerError("Incomplete apex switch history page")
        yield from runs
        if page * ISSUE_RUN_PAGE_SIZE >= total:
            return
    # GitHub caps filtered history at 1000. Never assume an incomplete
    # scan establishes that a pending operation is absent.
    raise dns.ControllerError("Could not verify recent apex switch runs")


def run_issue(title):
    match = re.fullmatch(r"Apex switch #(4|25|32)(?: (?:STOP|START) [^ ]+)?", title or "")
    return int(match[1]) if match else None


def read_event():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    issue = event["issue"]
    number = issue["number"]
    action = event["action"]
    if (action not in ("closed", "reopened") or ISSUES.get(number) != issue["id"]
            or "pull_request" in issue):
        raise dns.ControllerError("Unexpected apex switch event")
    expected = "closed" if action == "closed" else "open"
    stamp = issue["closed_at"] if expected == "closed" else issue["updated_at"]
    return number, expected, issue["closed_at"], chat.parsed_time(stamp)


def writer_settled(run, read_runs):
    """A completed writer receipt is independent of the publication job."""
    run_id = run.get("id")
    if type(run_id) is not int or run_id <= 0:
        return False
    jobs = read_runs(f"/actions/runs/{run_id}/jobs?filter=latest")["jobs"]
    return any(job.get("name") == WRITER_JOB and job.get("conclusion") == "success"
               and any(step.get("name") == RECEIPT_STEP and step.get("conclusion") == "success"
                       for step in job.get("steps", ()))
               for job in jobs)


def check_priority(read_issue, read_runs, event=None):
    if event is not None and event[1] == "closed":
        number, expected, closed_at, _ = event
        issue = read_issue(number)
        if (issue.state, issue.closed_at) != (expected, closed_at):
            raise dns.ControllerError("STOP no longer matches the current issue closure")
        return

    with ThreadPoolExecutor(max_workers=len(ISSUES)) as pool:
        issues = dict(zip(ISSUES, pool.map(read_issue, ISSUES)))
    if any(issue.state not in {"closed", "open"} for issue in issues.values()):
        raise dns.ControllerError("Could not verify all apex switch states")
    if event is not None:
        number, expected, _, timestamp = event
        issue = issues[number]
        if issue.state != expected or chat.parsed_time(issue.updated_at) != timestamp:
            raise dns.ControllerError("START no longer matches the current issue revision")

    closed = {number: issue.closed_at for number, issue in issues.items() if issue.state == "closed"}
    if not closed:
        return
    earliest = min(closed.values(), key=chat.parsed_time)
    pending = {f"Apex switch #{number} STOP {stamp}" for number, stamp in closed.items()}
    for run in issue_runs(read_runs, since=earliest):
        title = run.get("display_title")
        if title in pending and writer_settled(run, read_runs):
            pending.remove(title)
        if not pending:
            return
    raise dns.ControllerError("START and routine writes yielded to a pending or unverified STOP")


def guard_mutation(*, error=dns.ControllerError):
    if os.getenv("APEX_DISTRIBUTED_STOP_PRIORITY") != "true":
        return
    try:
        token = os.environ["GITHUB_TOKEN"]
        store = chat.GitHub(token, os.environ["GITHUB_REPOSITORY_ID"])
        event = read_event() if os.getenv("GITHUB_EVENT_NAME") == "issues" else None

        def read_issue(number):
            return dns.read_maintenance_state(token, issue_number=number, issue_id=ISSUES[number])

        check_priority(read_issue, store.get, event)
    except dns.ControllerError as exc:
        if isinstance(exc, error):
            raise
        raise error(str(exc)) from exc
    except (chat.NotificationError, OSError, TypeError, ValueError, KeyError) as exc:
        raise error("Could not verify distributed apex STOP priority") from exc
