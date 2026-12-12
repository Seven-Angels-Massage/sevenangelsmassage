#!/usr/bin/env python3
"""One-time LOCAL, interactive SAM deSEC bulk-token provisioning.

Run on the owner's own computer from a normal terminal. Credentials are read
without echo, sent only to https://desec.io via verified TLS and kept in memory.
No DNS writes, repo writes, workflow dispatches or edits to existing credentials.
Requires Python 3.9+; GitHub CLI is optional (otherwise Windows clipboard handoff).
The deSEC TOTP step-up endpoints match the public upstream web client and are
subject to change. If unavailable, fail closed instead of disabling MFA.
"""
import getpass
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
import warnings

ORIGIN = "https://desec.io"
PREFIX = "/api/v1/"
NAME = "SAM apex A+AAAA controller"
SECRET = "DESEC_APEX_BULK_TOKEN"
REPO = "Seven-Angels-Massage/sevenangelsmassage"
DOMAIN = "sevenangelsmassage.com"
TOKENS = "auth/tokens/"
MAX_BODY = 2 * 1024 * 1024
DENY = {"domain": None, "subname": None, "type": None, "perm_write": False}
GRANTS = [{"domain": DOMAIN, "subname": "", "type": t, "perm_write": True}
          for t in ("A", "AAAA")]
NO_ADMIN = {"perm_create_domain": False, "perm_delete_domain": False,
            "perm_manage_tokens": False}
# auto_policy true creates default deny atomically; empty subnet list additionally
# prevents authentication until all policies have been verified. No domain-create
# permission means auto_policy cannot grant a domain-wide policy.
CREATE = {"name": NAME, **NO_ADMIN, "auto_policy": True, "allowed_subnets": []}
SUBNETS = ["0.0.0.0/0", "::/0"]


class Halt(Exception):
    """Only safe, authored diagnostic strings are propagated."""


def is_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def check(condition, message):
    if not condition:
        raise Halt(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())

    def request(self, method, path, token=None, body=None, expected=(200,)):
        # Only program-constructed paths; never follow redirects or provider URLs.
        check(isinstance(path, str) and not path.startswith("/") and ".." not in path,
              "Unexpected API path.")
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if token:
            headers["Authorization"] = "Token " + token
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            req = urllib.request.Request(ORIGIN + PREFIX + path, method=method,
                                         headers=headers, data=data)
            with self.opener.open(req, timeout=20) as response:
                status = response.status
                raw = response.read(MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            if status in expected:
                return status, None
            raise Halt(f"deSEC returned HTTP {status}; operation held.") from None
        except (OSError, ValueError, UnicodeError, urllib.error.URLError):
            raise Halt("deSEC connection or response failed; no write will be retried.") from None
        check(status in expected and len(raw) <= MAX_BODY, "Unexpected deSEC response.")
        try:
            return status, json.loads(raw) if raw else None
        except (ValueError, UnicodeError):
            raise Halt("Invalid deSEC response; operation held.") from None


def secret_input(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except (getpass.GetPassWarning, OSError):
            raise Halt("A real terminal with hidden input is required.") from None


def token_metadata_ok(meta, identifier, *, auto, subnets):
    return (isinstance(meta, dict) and is_uuid(identifier) and meta.get("id") == identifier
            and meta.get("name") == NAME and meta.get("is_valid") is True
            and "mfa" in meta and meta["mfa"] is None
            and "user_override" in meta and meta["user_override"] is None
            and all(meta.get(k) is False for k in NO_ADMIN)
            and meta.get("auto_policy") is auto
            and isinstance(meta.get("allowed_subnets"), list)
            and all(isinstance(net, str) for net in meta["allowed_subnets"])
            and sorted(meta["allowed_subnets"]) == sorted(subnets))


def policies_ok(policies, expected):
    if not isinstance(policies, list) or len(policies) != len(expected):
        return False
    seen = set()
    for rule in policies:
        if (not isinstance(rule, dict) or set(rule) != {"id", *DENY}
                or not is_uuid(rule["id"]) or rule["id"] in seen):
            return False
        seen.add(rule["id"])
        if not any(all(type(rule[k]) is type(v) and rule[k] == v
                       for k, v in target.items()) for target in expected):
            return False
    return all(sum(all(type(rule[k]) is type(v) and rule[k] == v
                       for k, v in target.items()) for rule in policies) == 1
               for target in expected)


def login(api, email, password):
    _, result = api.request("POST", "auth/login/", body={"email": email, "password": password})
    check(isinstance(result, dict) and isinstance(result.get("token"), str)
          and bool(result["token"]), "Login did not return a session.")
    return result["token"]


def step_up(api, session, *, hidden=secret_input, choose=input):
    status, _ = api.request("GET", TOKENS, session, expected=(200, 403))
    if status == 200:
        return
    # Current upstream deSEC UI uses GET auth/totp and POST {id}/verify;
    # no TOTP enrollment or change is attempted.
    _, factors = api.request("GET", "auth/totp/", session)
    check(isinstance(factors, list) and bool(factors), "TOTP verification unavailable.")
    check(all(isinstance(f, dict) and is_uuid(f.get("id")) for f in factors),
          "Unexpected authenticator response.")
    if len(factors) > 1:
        for i, factor in enumerate(factors, 1):
            print(f"{i}. {str(factor.get('name', 'Authenticator'))[:60]}")
        choice = choose("Select the existing authenticator number: ").strip()
        check(choice.isdecimal() and 1 <= int(choice) <= len(factors), "Invalid selection.")
        index = int(choice) - 1
    else:
        index = 0
    code = hidden("Current deSEC authenticator code: ")
    check(bool(re.fullmatch(r"[0-9]{6}", code)), "Expected a six-digit code.")
    api.request("POST", "auth/totp/" + factors[index]["id"] + "/verify/", session,
                {"code": code})
    api.request("GET", TOKENS, session)


def provision(api, session):
    """Return the new scoped secret and UUID. Never returns an unsafe token."""
    _, zone = api.request("GET", f"domains/{DOMAIN}/", session)
    check(isinstance(zone, dict) and zone.get("name") == DOMAIN,
          "Expected domain not found in this account.")
    _, existing = api.request("GET", TOKENS, session)
    check(isinstance(existing, list) and len(existing) < 500
          and all(isinstance(t, dict) for t in existing),
          "Token inventory incomplete; no token created.")
    check(not any(t.get("name") == NAME for t in existing),
          "The named credential already exists. Stop; do not replace it.")
    known = {t.get("id") for t in existing}
    identifier = None
    try:
        _, created = api.request("POST", TOKENS, session, CREATE, expected=(201,))
        if isinstance(created, dict) and is_uuid(created.get("id")) and created["id"] not in known:
            identifier = created["id"]
        check(identifier is not None and token_metadata_ok(created, identifier,
              auto=True, subnets=[]), "Creation failed initial scope verification.")
        secret = created.get("token")
        check(isinstance(secret, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]+", secret)),
              "Provider did not return a valid one-time secret.")
        path = TOKENS + identifier + "/"
        policy_path = path + "policies/rrsets/"
        _, policy = api.request("GET", policy_path, session)
        check(policies_ok(policy, [DENY]), "Default denial missing; no permission expansion.")
        for grant in GRANTS:
            api.request("POST", policy_path, session, grant, expected=(201,))
        _, policy = api.request("GET", policy_path, session)
        check(policies_ok(policy, [DENY, *GRANTS]), "Exact grant audit failed.")
        api.request("PATCH", path, session, {"auto_policy": False})
        _, metadata = api.request("GET", path, session)
        _, policy = api.request("GET", policy_path, session)
        check(token_metadata_ok(metadata, identifier, auto=False, subnets=[])
              and policies_ok(policy, [DENY, *GRANTS]), "Scope audit failed before enabling access.")
        # Hosted runners use dynamic client IPs. Only after the scope audit allow
        # connections; DNS write access is still exactly the two verified RRsets.
        api.request("PATCH", path, session, {"allowed_subnets": SUBNETS})
        _, metadata = api.request("GET", path, session)
        _, policy = api.request("GET", policy_path, session)
        check(token_metadata_ok(metadata, identifier, auto=False, subnets=SUBNETS)
              and policies_ok(policy, [DENY, *GRANTS]), "Final scope audit failed.")
        api.request("GET", TOKENS, secret, expected=(403,))
        for family in ("A", "AAAA"):
            status, record = api.request("GET", f"domains/{DOMAIN}/rrsets/@/{family}/",
                                         secret, expected=(200, 404))
            if status == 200:
                check(isinstance(record, dict) and record.get("subname") == ""
                      and record.get("type") == family, "Unexpected apex readback.")
        print("PASS: default deny; exact apex A/AAAA grants; no administrative permissions.")
        return identifier, secret
    except (Exception, KeyboardInterrupt):
        # Only compensate a newly-created ID obtained from this call and absent
        # from the preflight inventory. Never touch an existing token. If creation
        # response was ambiguous, don't repeat it or guess what to delete.
        if identifier:
            try:
                api.request("DELETE", TOKENS + identifier + "/", session, expected=(204,))
                print("Unfinished new token revoked. Existing credentials untouched.")
            except Halt:
                print("Cleanup could not be verified. Inspect the named token in deSEC.")
        else:
            print("If creation was attempted, check the named token before retrying.")
        raise


def gh_env():
    env = os.environ.copy()
    env.pop("GH_DEBUG", None)
    env.update(GH_HOST="github.com", GH_PROMPT_DISABLED="1")
    return env


def github_secret_names(gh):
    try:
        result = subprocess.run([gh, "secret", "list", "--repo", REPO, "--json", "name"],
                                capture_output=True, timeout=30, check=True, env=gh_env())
        entries = json.loads(result.stdout)
        if isinstance(entries, list) and all(isinstance(x, dict) and "name" in x for x in entries):
            return {x["name"] for x in entries}
    except (ValueError, OSError, subprocess.SubprocessError):
        pass
    return None


def main():
    print("SAM apex A+AAAA credential — no DNS changes or production activation.")
    print("Enter credentials only here, on YOUR computer; never send them to chat.")
    gh = shutil.which("gh")
    names = github_secret_names(gh) if gh else None
    if names is not None:
        check(SECRET not in names, "GitHub secret already exists; no replacement allowed.")
    else:
        print("GitHub CLI is unavailable or not authenticated.")
        print("Open https://github.com/" + REPO + "/settings/secrets/actions")
        print("Verify the named secret is absent. The script can copy the verified secret")
        print("to the Windows clipboard for your manual GitHub entry.")
        check(sys.platform == "win32" and shutil.which("clip.exe"),
              "Windows clipboard or authenticated GitHub CLI required.")
        check(input(f"Type ABSENT if {SECRET} does not exist: ").strip() == "ABSENT",
              "GitHub preflight not confirmed.")
    api = API()
    session = None
    try:
        email = input("deSEC account email: ").strip()
        password = secret_input("deSEC password (hidden): ")
        try:
            session = login(api, email, password)
        finally:
            del password
        step_up(api, session)
        identifier, secret = provision(api, session)
        # New token is known scoped; preserve it if secret-saving outcome is
        # ambiguous, rather than revoke a possibly installed secret.
        try:
            if names is not None:
                current = github_secret_names(gh)
                check(current is not None and SECRET not in current,
                      "GitHub secret inventory changed; do not overwrite.")
                subprocess.run([gh, "secret", "set", SECRET, "--repo", REPO],
                               input=secret.encode("ascii"), stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=45, check=True, env=gh_env())
                current = github_secret_names(gh)
                check(current is not None and SECRET in current, "GitHub save not verified.")
                print("PASS: GitHub secret name present after secure upload.")
            else:
                check(input("Copy verified scoped token to clipboard now? (type COPY): ").strip()
                      == "COPY", "Clipboard transfer not confirmed.")
                subprocess.run(["clip.exe"], input=secret.encode("ascii"),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=10, check=True)
                print("Paste into the GitHub Actions secret value field, name " + SECRET + ".")
                print("Save it, then clear clipboard/history. Do not paste elsewhere.")
                input("Press Enter after you save it in GitHub: ")
                print("GitHub's saved secret still requires independent verification.")
        except (Halt, OSError, subprocess.SubprocessError, KeyboardInterrupt):
            print("GitHub storage incomplete or unverified. A scoped token already exists.")
            print("Do not rerun blindly; inspect the GitHub secret and deSEC token first.")
            raise
        finally:
            del secret
        print("No DNS writes were issued; retain both existing legacy credentials.")
    finally:
        if session:
            try:
                api.request("POST", "auth/logout/", session, expected=(200, 204))
                print("Temporary deSEC login session ended.")
            except Halt:
                print("Temporary login cleanup not confirmed; deSEC login expiry still applies.")


if __name__ == "__main__":
    try:
        main()
    except Halt as exc:
        print("HELD:", str(exc))
        sys.exit(1)
    except KeyboardInterrupt:
        print("Interrupted. Inspect token and secret status before retrying.")
        sys.exit(1)
    except Exception:
        print("HELD: unexpected local failure; no sensitive details printed.")
        sys.exit(1)
