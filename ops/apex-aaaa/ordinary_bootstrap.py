"""Explicit one-time durable-state bootstrap; not part of the running workflow.

Default is read-only. --publish is for a separately authorized serialized
cutover after the old writers are quiescent. Never changes DNS, issues, flags,
credentials, workflow schedules, main, or an existing state branch.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re

import requests

import apex_ipv4
import chat_notify as chat
import controller as dns
import dual_controller
import ordinary_apex as ordinary
import ordinary_state

API = "https://api.github.com/repos/" + chat.REPOSITORY
REF = "refs/heads/" + ordinary_state.BRANCH
RULESET = 29334046


def sha(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{40}", value):
        raise dns.ControllerError("Invalid GitHub object identifier")
    return value


class Git:
    def __init__(self, session, token):
        if not token or any(c.isspace() for c in token):
            raise dns.ControllerError("GitHub bootstrap credential unavailable")
        self.session = session
        self.headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                        "Cache-Control": "no-cache"}

    def request(self, method, path, status, *, body=None, absent=False):
        try:
            response = self.session.request(method, API + path, headers=self.headers, json=body,
                                            timeout=(3, 8), allow_redirects=False, verify=True)
        except requests.RequestException:
            raise dns.ControllerError("Bootstrap GitHub response unconfirmed; inspect before retrying") from None
        if absent and response.status_code == 404:
            return None
        if response.status_code != status:
            raise dns.ControllerError(f"Bootstrap GitHub operation held (HTTP {response.status_code})")
        try:
            obj = response.json()
            if not isinstance(obj, dict):
                raise ValueError()
            return obj
        except ValueError:
            raise dns.ControllerError("Bootstrap GitHub response invalid") from None

    def check_main(self):
        branch = self.request("GET", "/branches/main", 200)
        rule = self.request("GET", f"/rulesets/{RULESET}", 200)
        if (branch.get("name") != "main" or branch.get("protected") is not True
                or rule.get("id") != RULESET or rule.get("enforcement") != "active"
                or rule.get("target") != "branch"
                or rule.get("conditions", {}).get("ref_name") != {"exclude": [], "include": ["refs/heads/main"]}
                or not {"update", "deletion", "non_fast_forward"} <= {r.get("type") for r in rule.get("rules", [])}
                or rule.get("bypass_actors") != [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]):
            raise dns.ControllerError("Production main protection is no longer the verified ruleset")
        return sha(branch["commit"]["sha"])

    def check_absent(self):
        if self.request("GET", "/git/ref/heads/" + ordinary_state.BRANCH, 200, absent=True) is not None:
            raise dns.ControllerError("Durable state branch already exists; bootstrap cannot overwrite it")

    def create_objects(self, files):
        entries = []
        if set(files) != {ordinary_state.PATH}:
            raise dns.ControllerError("Unexpected durable bootstrap files")
        for name, data in sorted(files.items()):
            obj = self.request("POST", "/git/blobs", 201,
                               body={"content": base64.b64encode(data).decode(), "encoding": "base64"})
            expected = ordinary_state.blob_sha(data)
            if sha(obj["sha"]) != expected:
                raise dns.ControllerError("Bootstrap inventory blob readback differs")
            entries.append({"path": name, "mode": "100644", "type": "blob", "sha": expected})
        tree = self.request("POST", "/git/trees", 201, body={"tree": entries})
        tree_sha = sha(tree["sha"])
        commit = self.request("POST", "/git/commits", 201, body={
            "message": "Initialize ordinary apex controller state", "tree": tree_sha, "parents": []})
        commit_sha = sha(commit["sha"])
        verified = self.request("GET", "/git/commits/" + commit_sha, 200)
        if (verified.get("sha") != commit_sha or verified.get("parents") != []
                or verified.get("tree", {}).get("sha") != tree_sha):
            raise dns.ControllerError("Bootstrap root commit could not be verified")
        tree = self.request("GET", "/git/trees/" + tree_sha, 200)
        actual = [{k: r.get(k) for k in ("path", "mode", "type", "sha")} for r in tree.get("tree", [])]
        if tree.get("truncated") is not False or sorted(actual, key=lambda r: r["path"]) != entries:
            raise dns.ControllerError("Bootstrap tree differs from the ordinary inventory file")
        return commit_sha

    def create_ref(self, commit_sha):
        # Create-only, never update an existing ref, no blind retry on timeout.
        created = self.request("POST", "/git/refs", 201, body={"ref": REF, "sha": sha(commit_sha)})
        reread = self.request("GET", "/git/ref/heads/" + ordinary_state.BRANCH, 200)
        for obj in (created, reread):
            if obj.get("ref") != REF or obj.get("object", {}).get("sha") != commit_sha:
                raise dns.ControllerError("Bootstrap state branch readback unconfirmed")


def read_snapshot(cf, clients, read_control):
    state = read_control()
    if state.state != "open" or state.closed_at is not None or not state.updated_at:
        raise dns.ControllerError("Initialize ordinary inventory only while #32 is verified START")
    chat.parsed_time(state.updated_at)
    with ThreadPoolExecutor(max_workers=3) as pool:
        cf_read = pool.submit(ordinary.inventory, cf)
        reads = {kind: pool.submit(client.snapshot) for kind, client in clients.items()}
        rows = cf_read.result()
        snapshots = {kind: job.result() for kind, job in reads.items()}
    if set(snapshots) != {"A", "AAAA"}:
        raise dns.ControllerError("Both deSEC families required for bootstrap")
    targets = {kind: tuple(sorted(ip for ip, (_, r) in rows.items() if r["type"] == kind))
               for kind in ("A", "AAAA")}
    for kind in targets:
        if not dns.matches(snapshots[kind], targets[kind], dual_controller.TTL):
            raise dns.ControllerError("Cloudflare/deSEC apex inventories or TTL differ; bootstrap held")
    after = read_control()
    if after != state or after.updated_at != state.updated_at:
        raise dns.ControllerError("Issue #32 changed during bootstrap observation")
    return (state, state.updated_at, rows, snapshots), targets


def initialize(git, *, cf, clients, read_control, publish=False,
               state_readback=None):
    main = git.check_main()
    git.check_absent()
    before, targets = read_snapshot(cf, clients, read_control)
    again, _ = read_snapshot(cf, clients, read_control)
    if before != again:
        raise dns.ControllerError("Apex source or issue changed during bootstrap")
    records = [row for _, row in ordinary.ordinary(before[2]).values()]
    payload = ordinary_state.initial(records)
    files = {ordinary_state.PATH: ordinary_state.encode(payload)}
    if ordinary_state.decode(files[ordinary_state.PATH]) != payload:
        raise dns.ControllerError("Local ordinary inventory bootstrap readback failed")
    if publish:
        if state_readback is None:
            raise dns.ControllerError("Bootstrap readback required")
        commit = git.create_objects(files)
        # The operator must hold the exclusive cutover window; these final
        # checks reduce, but cannot eliminate, races with human DNS edits.
        final, _ = read_snapshot(cf, clients, read_control)
        if final != before or git.check_main() != main:
            raise dns.ControllerError("Bootstrap baseline changed before creating the state ref")
        git.check_absent()
        git.create_ref(commit)
        saved, revision = state_readback()
        if saved != payload or revision != ordinary_state.blob_sha(files[ordinary_state.PATH]):
            raise dns.ControllerError("Bootstrap branch created but inventory readback differs; do not activate")
    return {"mode": "published" if publish else "read-only", "ordinary_A": sum(r["type"] == "A" for r in records),
            "ordinary_AAAA": sum(r["type"] == "AAAA" for r in records),
            "main_sha": main, "api_inventory_verified": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--confirm-serialized-cutover", action="store_true")
    args = parser.parse_args(argv)
    if args.publish != args.confirm_serialized_cutover:
        parser.error("Publishing requires explicit confirmation of a separately authorized exclusive cutover")
    if os.getenv("GITHUB_ACTIONS") == "true" and args.publish:
        parser.error("Do not publish bootstrap state from an unattended workflow")
    token = os.environ["GITHUB_TOKEN"]
    with requests.Session() as session:
        git = Git(session, token)
        result = initialize(git,
            cf=dual_controller.Cloudflare(os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"], read_attempts=1),
            clients={"A": apex_ipv4.DeSECA(os.environ["DESEC_APEX_A_TOKEN"], read_attempts=1),
                     "AAAA": dns.DeSEC(os.environ["DESEC_APEX_AAAA_TOKEN"], read_attempts=1)},
            read_control=lambda: ordinary.control(),
            publish=args.publish, state_readback=ordinary_state.Store(session, token).read)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (dns.ControllerError, chat.NotificationError, KeyError, ValueError, TypeError):
        # Do not emit untrusted API bodies, credentials or inventory.
        raise SystemExit("Bootstrap held; inspect read-only prerequisites and existing state before retry") from None
