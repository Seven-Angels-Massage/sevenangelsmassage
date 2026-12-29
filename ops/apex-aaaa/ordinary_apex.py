"""Pause and restore only ordinary, DNS-only apex addresses under issue #32."""
from __future__ import annotations

import argparse
import base64
import binascii
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from desec_atomic import PROTECTED_A, PROTECTED_ADDRESSES
import apex_ipv4
from bunny_cloudflare import COMMENTS as BUNNY_COMMENTS, snapshot as apex_snapshot
import chat_notify as chat
from controller import DOMAIN, ControllerError, read_maintenance_state
from dual_controller import CFError, Cloudflare, MANAGED_A_COMMENT, MANAGED_AAAA_COMMENT, TTL


ISSUE_NUMBER = 32
ISSUE_ID = 6871017840
NETLIFY_ADDRESS = PROTECTED_A
ARTIFACT = "ordinary-apex-switch-state-v1"
PROTECTED_COMMENTS = {MANAGED_A_COMMENT, MANAGED_AAAA_COMMENT, *BUNNY_COMMENTS.values()}
FAMILIES = {"A": 4, "AAAA": 6}


def control():
    return read_maintenance_state(os.environ["GITHUB_TOKEN"], issue_number=ISSUE_NUMBER, issue_id=ISSUE_ID)


def record(raw):
    """Recreate writable Cloudflare record metadata without saving API-only fields."""
    rrtype = raw["type"]
    address = ipaddress.ip_address(raw["content"])
    if (raw["name"] != DOMAIN or address.version != FAMILIES.get(rrtype)
            or not address.is_global or address.is_multicast
            or getattr(address, "ipv4_mapped", None) is not None or getattr(address, "scope_id", None) is not None
            or type(raw.get("ttl")) is not int or raw["ttl"] != TTL or raw.get("proxied") is not False):
        raise ControllerError("Ordinary apex address is outside the supported DNS-only configuration")
    row = {"name": DOMAIN, "type": rrtype, "content": str(address), "ttl": TTL, "proxied": False}
    comment = raw.get("comment")
    tags = raw.get("tags", [])
    settings = raw.get("settings", {})
    if (comment is not None and not isinstance(comment, str) or not isinstance(tags, list)
            or any(not isinstance(tag, str) for tag in tags) or not isinstance(settings, dict)
            or any(key not in {"ipv4_only", "ipv6_only"} or type(value) is not bool
                   for key, value in settings.items())):
        raise ControllerError("Ordinary apex record metadata is unsupported")
    if comment:
        row["comment"] = comment
    if tags:
        row["tags"] = sorted(tags)
    if settings:
        row["settings"] = settings
    return row


def inventory(api):
    return inventory_rows(api.list_name(DOMAIN))


def inventory_rows(rows):
    """Validate a complete live apex listing without another API request."""
    records = {}
    ids = set()
    for raw in rows:
        if raw.get("type") not in FAMILIES:
            continue
        row = record(raw)
        address = row["content"]
        identifier = raw.get("id")
        if (address in records or not isinstance(identifier, str)
                or not re.fullmatch(r"[0-9a-f]{32}", identifier) or identifier in ids):
            raise ControllerError("Duplicate or invalid Cloudflare apex address")
        records[address] = (identifier, row)
        ids.add(identifier)
    if any(ip not in records or records[ip][1].get("comment") in PROTECTED_COMMENTS
           for ip in PROTECTED_ADDRESSES):
        raise ControllerError("The protected DNS-only Netlify apex address is missing")
    return records


def ordinary(rows):
    return {address: (identifier, row) for address, (identifier, row) in rows.items()
            if address not in PROTECTED_ADDRESSES and row.get("comment") not in PROTECTED_COMMENTS}


def validate_journal(data):
    if (not isinstance(data, dict) or set(data) != {"closed_at", "phase", "records"}
            or data["phase"] not in {"paused", "restored"} or not isinstance(data["records"], list)
            or (data["phase"] == "restored" and data["records"])):
        raise ControllerError("Invalid ordinary apex recovery journal")
    chat.parsed_time(data["closed_at"])
    addresses = set()
    for payload in data["records"]:
        row = record(payload)
        address = row["content"]
        if (row != payload or address in PROTECTED_ADDRESSES or address in addresses
                or row.get("comment") in PROTECTED_COMMENTS):
            raise ControllerError("Invalid ordinary apex record in recovery journal")
        addresses.add(address)
    return data


def cipher(token):
    if not token:
        raise ControllerError("Cloudflare credentials are unavailable")
    key = hashlib.sha256(ARTIFACT.encode() + b"\0" + token.encode()).digest()
    return AESGCM(key)


def unseal(envelope, vault):
    if not isinstance(envelope, dict) or set(envelope) != {"sealed"} or not isinstance(envelope["sealed"], str):
        raise ControllerError("Invalid encrypted ordinary apex journal")
    try:
        data = base64.b64decode(envelope["sealed"], validate=True)
        clear = vault.decrypt(data[:12], data[12:], ARTIFACT.encode())
        return validate_journal(json.loads(clear))
    except (InvalidTag, binascii.Error, ValueError) as exc:
        raise ControllerError("Ordinary apex journal could not be verified") from exc


def save(data, vault):
    nonce = os.urandom(12)
    clear = json.dumps(validate_journal(data), sort_keys=True).encode()
    sealed = base64.b64encode(nonce + vault.encrypt(nonce, clear, ARTIFACT.encode())).decode()
    path = Path(os.environ["ORDINARY_STATE_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"sealed": sealed}) + "\n", encoding="utf-8")


def prepare(saved, issue, api, close_event):
    if issue.state == "unknown":
        raise ControllerError("Ordinary apex issue state was not verified")
    if issue.state == "open":
        return saved if saved and saved["phase"] == "paused" else None, False
    if not issue.closed_at:
        raise ControllerError("Ordinary apex closure is missing its timestamp")
    paused = saved and saved["phase"] == "paused"
    same_closure = paused and saved["closed_at"] == issue.closed_at
    if not same_closure and issue.closed_at != close_event:
        raise ControllerError("The current STOP event must save the apex backup before withdrawal")
    current = {ip: row for ip, (_, row) in ordinary(inventory(api)).items()}
    if paused:
        for previous in saved["records"]:
            if previous["content"] in current and current[previous["content"]] != previous:
                raise ControllerError("An ordinary apex record changed during the prior STOP")
            current[previous["content"]] = previous
    prepared = {"closed_at": issue.closed_at, "phase": "paused",
                "records": [current[ip] for ip in sorted(current)]}
    # Ordinary addresses added during STOP must enter the durable journal before withdrawal.
    return prepared, prepared != saved


def planned_changes(rows, saved, issue):
    wanted = {row["content"]: row for row in saved["records"]}
    current = ordinary(rows)
    if any(address in rows and (address not in current or current[address][1] != row)
           for address, row in wanted.items()):
        raise ControllerError("An ordinary apex address conflicts with the recovery journal")
    expected = {address: row for address, (_, row) in rows.items()}
    if issue.state == "closed":
        if saved["closed_at"] != issue.closed_at or current.keys() - wanted.keys():
            raise ControllerError("The current ordinary apex set differs from the saved STOP inventory")
        for address in current:
            del expected[address]
        # Match the private broker's canonical address order regardless of
        # API listing order. Each ID remains bound to its verified address.
        return {"deletes": [{"id": current[ip][0]} for ip in sorted(current)]}, expected
    if issue.state != "open":
        raise ControllerError("Ordinary apex issue state was not verified")
    expected.update(wanted)
    return {"posts": [wanted[ip] for ip in sorted(wanted.keys() - current.keys())]}, expected


def apply(api, saved, issue, read_control=control):
    before = inventory(api)
    batch, expected = planned_changes(before, saved, issue)
    if not any(batch.values()):
        return False
    if inventory(api) != before or read_control() != issue:
        raise ControllerError("Ordinary apex control or Cloudflare changed before write")
    try:
        api.request("POST", payload=batch)
    except CFError as exc:
        if not exc.uncertain:
            raise
    # A lost API response can be successful. Read back before another attempt.
    after = {address: row for address, (_, row) in inventory(api).items()}
    if after != expected:
        raise ControllerError("Ordinary apex Cloudflare write is not verified")
    return True


def audit(api):
    rows = apex_snapshot(api)
    with ThreadPoolExecutor(max_workers=2) as pool:
        checks = [pool.submit(apex_ipv4.verify_publication,
                              tuple(sorted(ip for ip, (kind, _, _) in rows.items() if kind == rrtype)),
                              rrtype=rrtype) for rrtype in FAMILIES]
        return all([check.result() for check in checks])


def output(name, value):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"{name}={value}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["prepare", "apply", "verify", "audit-apex"])
    step = parser.parse_args().step
    if (os.getenv("GITHUB_REPOSITORY") != chat.REPOSITORY or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_WORKFLOW_REF") != f"{chat.REPOSITORY}/{chat.WORKFLOW_PATH}@refs/heads/main"):
        raise ControllerError("Ordinary apex changes require the existing main-branch workflow")
    if (os.getenv("APEX_A_BACKUP_MODE") != "enabled" or os.getenv("APEX_AAAA_DUAL_MODE") != "enabled"
            or os.getenv("EXCLUSIVE_APEX_A_OWNER") != "true" or os.getenv("EXCLUSIVE_APEX_AAAA_OWNER") != "true"):
        raise ControllerError("Both apex reconciliation controllers must be enabled")
    token = os.environ["CLOUDFLARE_APEX_AAAA_TOKEN"]
    api = Cloudflare(token)
    if step == "audit-apex":
        if not audit(api):
            raise ControllerError("Apex A and AAAA publication is not yet verified")
        print("Apex A and AAAA verified on all four authoritative nameservers.")
        return 0
    vault = cipher(token)
    store = chat.GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY_ID"],
                        artifact_name=ARTIFACT, validator=lambda envelope: unseal(envelope, vault))
    saved, _ = store.restore()
    issue = control()

    if step == "prepare":
        if saved is None and issue.state == "open" and os.getenv("ORDINARY_REOPENED") == "true":
            raise ControllerError("Ordinary apex recovery journal unavailable on START")
        saved, upload = prepare(saved, issue, api, os.getenv("ORDINARY_CLOSE_AT"))
        if saved is not None:
            output("active", "true")
            if upload:
                save(saved, vault)
                output("upload", "true")
        return 0

    if saved is None or saved["phase"] != "paused":
        raise ControllerError("Verified ordinary apex recovery journal is unavailable")
    if step == "apply":
        changed = apply(api, saved, issue)
        if changed or issue.state == "open":
            output("audit", "true")
        return 0

    before = inventory(api)
    batch, _ = planned_changes(before, saved, issue)
    if any(batch.values()) or not audit(api) or control() != issue or inventory(api) != before:
        raise ControllerError("Ordinary apex A and AAAA publication is not yet verified")
    print("Ordinary apex A and AAAA verified on all four authoritative nameservers.")
    if issue.state == "open":
        save({"closed_at": saved["closed_at"], "phase": "restored", "records": []}, vault)
        output("restored", "true")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ControllerError, chat.NotificationError, OSError, KeyError, ValueError) as error:
        message = str(error) if isinstance(error, (ControllerError, chat.NotificationError)) else "Ordinary apex control could not read its configuration"
        raise SystemExit(message) from None
