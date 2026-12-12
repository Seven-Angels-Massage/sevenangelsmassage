"""Read-only, run/attempt-bound handoff to an already-started publication observer."""
import hashlib
import io
import re
import zipfile
from time import monotonic, sleep
from urllib.parse import urlencode, urlsplit

import chat_notify as chat

PREFIX = "apex-switch-publication-target-attempt-"
FILE = "apex-switch-target.json"


class Handoff:
    def __init__(self, store, run_id, attempt, sha, *, branch="main"):
        if (not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
                or not re.fullmatch(r"[1-9][0-9]{0,8}", attempt)
                or not re.fullmatch(r"[a-f0-9]{40}", sha)):
            raise chat.NotificationError("Invalid publication handoff identity")
        self.store = store
        self.run_id = int(run_id)
        self.name = PREFIX + attempt
        self.sha = sha
        self.branch = branch

    def find(self):
        path = f"/actions/runs/{self.run_id}/artifacts?" + urlencode({"name": self.name, "per_page": 2})
        result = self.store.get(path)
        if (not isinstance(result, dict) or type(result.get("total_count")) is not int
                or not isinstance(result.get("artifacts"), list)
                or result["total_count"] != len(result["artifacts"])
                or result["total_count"] > 1):
            raise chat.NotificationError("Publication artifact is ambiguous or incomplete")
        if not result["artifacts"]:
            return None
        artifact = result["artifacts"][0]
        if not isinstance(artifact, dict):
            raise chat.NotificationError("Invalid publication artifact metadata")
        origin = artifact.get("workflow_run")
        if (not isinstance(origin, dict) or origin.get("id") != self.run_id
                or origin.get("repository_id") != self.store.repository_id
                or origin.get("head_repository_id") != self.store.repository_id
                or origin.get("head_branch") != self.branch or origin.get("head_sha") != self.sha
                or artifact.get("name") != self.name or artifact.get("expired") is not False
                or not chat.integer(artifact.get("id"), 1)
                or not chat.integer(artifact.get("size_in_bytes"), 1, chat.MAX_BYTES)
                or not isinstance(artifact.get("digest"), str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", artifact["digest"])):
            raise chat.NotificationError("Publication artifact identity or digest unverified")
        return artifact

    def download(self, artifact):
        status, headers, body = self.store.http.request(
            "GET", chat.API + f"/actions/artifacts/{artifact['id']}/zip", self.store.headers)
        if status in {302, 307}:
            location = next((v for k, v in headers.items() if k.lower() == "location"), "")
            try:
                parsed = urlsplit(location)
                host = parsed.hostname or ""
                if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port
                        or not (host.endswith(".blob.core.windows.net") or host.endswith(".githubusercontent.com"))):
                    raise ValueError()
            except ValueError:
                raise chat.NotificationError("Untrusted publication artifact download redirect") from None
            # Never forward GitHub credentials to the signed download URL.
            status, _, body = self.store.http.request("GET", location, {})
        if (status != 200 or len(body) != artifact["size_in_bytes"]
                or "sha256:" + hashlib.sha256(body).hexdigest() != artifact["digest"]):
            raise chat.NotificationError("Publication artifact download or digest unverified")
        try:
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                members = archive.infolist()
                if (len(members) != 1 or members[0].filename != FILE
                        or members[0].is_dir() or members[0].file_size > chat.MAX_BYTES):
                    raise chat.NotificationError("Invalid publication artifact archive")
                return chat.decode_json(archive.read(members[0]))
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            raise chat.NotificationError("Invalid publication artifact archive") from exc

    def wait(self, still_current, *, seconds=25, clock=monotonic, pause=sleep):
        deadline = clock() + seconds
        while still_current():
            artifact = self.find()
            if artifact is not None:
                receipt = self.download(artifact)
                return receipt if still_current() else None
            remaining = deadline - clock()
            if remaining <= 0:
                break
            pause(min(2, remaining))
        # The independent observer must never block the writer indefinitely.
        return None
