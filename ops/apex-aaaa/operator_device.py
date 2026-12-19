"""Offline operator key preparation. No action signatures, network or installer."""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
import warnings

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROLES = ("approval", "verification")
SCOPE = "sam-apex-device-possession-v2"
POLICY = "single-owner-two-devices-v1"
DOMAIN = "sevenangelsmassage.com"
DAY = 86400


def require(ok):
    if not ok:
        raise ValueError("custody check held")


def new_challenge(revision):
    require(re.fullmatch("[0-9a-f]{40}", revision) and int(revision, 16))
    return f"SAM2.{revision}.{int(time.time())}.{secrets.token_hex(24)}"


def check(challenge):
    m = re.fullmatch(r"SAM2\.([0-9a-f]{40})\.([0-9]{10})\.([0-9a-f]{48})", challenge)
    require(m and int(m[1], 16) and int(m[3], 16) and 0 <= int(time.time())-int(m[2]) < DAY)


def message(role, challenge, public):
    check(challenge)
    require(role in ROLES and re.fullmatch("[0-9a-f]{64}", public) and int(public, 16))
    # Deliberately incompatible with every operator, witness and admission signature.
    return "\n".join((SCOPE, POLICY, DOMAIN, role, challenge, public)).encode("ascii")


def proof(key, role, challenge):
    public = key.public_key().public_bytes_raw().hex()
    body = message(role, challenge, public)
    return dict(role=role, challenge=challenge, public=public, signature=key.sign(body).hex())


def verify(row, role, challenge, pin):
    require(type(row) is dict and set(row) == {"role", "challenge", "public", "signature"})
    require(row["role"] == role and row["challenge"] == challenge and row["public"] == pin)
    body = message(role, challenge, pin)
    require(re.fullmatch("[0-9a-f]{128}", row["signature"]))
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(row["signature"]), body)


def review(challenge, approval, verification, approval_pin, verification_pin):
    require(approval_pin != verification_pin)
    verify(approval, "approval", challenge, approval_pin)
    verify(verification, "verification", challenge, verification_pin)
    return {"possession": True, "operator_policy": POLICY,
            "physical_separation": "manual check required", "two_person_control": False,
            "enrolled": False, "authorized_to_write": False}


def practice(role):
    """Local self-test only. No device profile, input, saved key or exported proof."""
    require(role in ROLES)
    challenge = new_challenge(secrets.token_hex(20))
    password = secrets.token_bytes(32)
    encrypted = Ed25519PrivateKey.generate().private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password))
    key = ser.load_pem_private_key(encrypted, password)
    row = proof(key, role, challenge)
    verify(row, role, challenge, row["public"])
    return f"PASS practice {role} | {POLICY} | no key file created | no enrollment"


def exclusive(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def device(root, role, challenge, password, initialize=False):
    check(challenge)
    require(role in ROLES and 24 <= len(password) <= 256)
    if initialize:
        # A fixed directory for both roles prevents second-role creation under this profile.
        root.mkdir(mode=0o700, exist_ok=False)
    require(root.is_dir() and not root.is_symlink())
    path = root / (role + ".private.pem")
    if os.name == "posix":
        require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077)
    if initialize:
        k = Ed25519PrivateKey.generate()
        exclusive(path, k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                        ser.BestAvailableEncryption(password)))
        del k
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 4096)
    if os.name == "posix":
        require(path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o600)
    data = path.read_bytes()
    require(data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
    key = ser.load_pem_private_key(data, password)
    require(isinstance(key, Ed25519PrivateKey))
    row = proof(key, role, challenge)
    verify(row, role, challenge, row["public"])
    return row


def hidden(prompt):
    require(sys.stdin.isatty() and sys.stderr.isatty())
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt).encode("utf-8")


def read_public(path):
    path = Path(path)
    require(path.is_file() and path.stat().st_size < 2048 and path.name.endswith(".public.json"))
    raw = path.read_bytes()
    row = json.loads(raw)
    require(raw == encode(row))
    return row


def encode(row):
    return (json.dumps(row, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("practice", help="Temporary local self-test without key files").add_argument("role", choices=ROLES)
    sub.add_parser("challenge").add_argument("revision")
    for role in ROLES:
        q = sub.add_parser(role)
        q.add_argument("challenge")
        q.add_argument("--initialize", action="store_true")
        q.add_argument("--protected-storage", action="store_true",
                       help="Confirm verified disk protection, separate laptops and separate recovery")
    q = sub.add_parser("review")
    for field in ("challenge", "approval_file", "verification_file", "approval_pin", "verification_pin"):
        q.add_argument(field)
    args = p.parse_args()
    if args.command == "practice":
        print(practice(args.role))
    elif args.command == "challenge":
        print(new_challenge(args.revision))
    elif args.command == "review":
        print(json.dumps(review(args.challenge, read_public(args.approval_file),
                                read_public(args.verification_file), args.approval_pin,
                                args.verification_pin)))
    else:
        if not args.protected_storage:
            p.error("Check both laptops and protected storage before using real keys. Use practice for setup.")
        check(args.challenge)
        require(not any(os.getenv(k) for k in ("CI", "GITHUB_ACTIONS", "CLOUD_SHELL", "NORTHFLANK_SERVICE_ID")))
        role = args.command
        base = Path(os.environ["LOCALAPPDATA"]) if os.name == "nt" else Path.home()
        root = base / "SAM-Apex-Operator"
        require(base.is_absolute() and root.exists() != args.initialize)
        print("Policy", POLICY, "| Check both laptop screens yourself.")
        print("Device role", role, "for", DOMAIN, "review revision", args.challenge.split(".")[1])
        print("Use a unique password manager secret of 24–256 bytes. Keep it and the PEM private.")
        password = hidden("Local key passphrase (hidden) > ")
        if args.initialize:
            require(secrets.compare_digest(password, hidden("Repeat passphrase > ")))
        row = device(root, role, args.challenge, password, args.initialize)
        public_dir = root / "Public"
        public_dir.mkdir(mode=0o700, exist_ok=True)
        require(not public_dir.is_symlink() and public_dir.is_dir())
        public = public_dir / f"{role}-{secrets.token_hex(6)}.public.json"
        exclusive(public, encode(row))
        print("Public proof", public)
        print("Compare this public pin independently", row["public"])


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        sys.exit("HOLD (" + type(e).__name__ + "). Check the role, clock, challenge, device directory and passphrase. Never overwrite a key.")
