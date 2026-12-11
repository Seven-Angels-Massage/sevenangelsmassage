"""Read-only history sizing test; never invokes any DNS writer or notifier."""
import json
import os
from time import monotonic
from urllib.parse import parse_qs, urlsplit
import apex_priority as priority
import chat_notify as chat

store = chat.GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"])
large = f"/actions/workflows/{chat.WORKFLOW_ID}/runs?event=issues&branch=main&per_page=100&page=1"
try:
    result = store.get(large)
except chat.NotificationError as exc:
    print(json.dumps({"old_page_100": str(exc)}), flush=True)
else:
    print(json.dumps({"old_page_100": "read", "rows": len(result["workflow_runs"])}), flush=True)

pages = []

def get(path):
    started = monotonic()
    result = store.get(path)
    query = parse_qs(urlsplit(path).query)
    if "workflow_runs" in result:
        pages.append({"page": int(query["page"][0]), "size": len(result["workflow_runs"]),
                      "total": result["total_count"], "seconds": round(monotonic() - started, 3)})
    return result

started = monotonic()
found = {}
for run in priority.issue_runs(get):
    number = priority.run_issue(run.get("display_title"))
    if number in priority.ISSUES and number not in found:
        found[number] = {"run_id": run.get("id"), "conclusion": run.get("conclusion")}
    if set(found) == set(priority.ISSUES):
        break
print(json.dumps({"bounded_pages": pages, "latest_controls": found,
                  "elapsed_seconds": round(monotonic() - started, 3)}), flush=True)
if set(found) != set(priority.ISSUES) or any(row["conclusion"] != "success" for row in found.values()):
    raise SystemExit("The newest successful history for all three controls could not be established.")
