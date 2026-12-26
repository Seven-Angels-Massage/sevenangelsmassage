"""Synthetic keys only. Tests do not read any user profile or operator file."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import operator_device as d


class DeviceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.c = d.new_challenge("a"*40)
        self.password = secrets.token_urlsafe(32).encode()
        self.a = d.device(self.root/"one", "approval", self.c, self.password, True)
        self.b = d.device(self.root/"two", "verification", self.c, secrets.token_bytes(32), True)

    def review(self, a, b):
        return d.review(self.c, a, b, self.a["public"], self.b["public"])

    def test_possession_cannot_activate_or_assert_separation(self):
        r = self.review(self.a, self.b)
        self.assertEqual(r, dict(possession=True, operator_policy="single-owner-two-devices-v1",
                                 physical_separation="manual check required", two_person_control=False,
                                 enrolled=False, authorized_to_write=False))
        self.assertEqual(d.device(self.root/"one", "approval", self.c, self.password), self.a)

    def test_practice_never_needs_profile_passphrase_or_exports(self):
        with patch.object(d, "device", side_effect=AssertionError), \
             patch.object(d, "exclusive", side_effect=AssertionError), \
             patch.object(d, "hidden", side_effect=AssertionError):
            for role in d.ROLES:
                self.assertEqual(d.practice(role),
                                 f"PASS practice {role} | {d.POLICY} | no key file created | no enrollment")
            with self.assertRaises(ValueError):
                d.practice("both")

    def test_legacy_challenge_and_cross_policy_signature_are_held(self):
        self.assertTrue(self.c.startswith("SAM2."))
        with self.assertRaises(ValueError):
            d.check(self.c.replace("SAM2.", "SAM1."))
        with patch.object(d, "POLICY", "other"):
            with self.assertRaises(InvalidSignature):
                self.review(self.a, self.b)

    def test_storage_confirmation_required_before_loading_or_creating(self):
        for options in ([], ["--initialize"]):
            with patch.object(d.sys, "argv", ["device", "approval", self.c, *options]), \
                 patch.object(d, "hidden", side_effect=AssertionError), \
                 patch.object(d.sys, "stderr"), self.assertRaises(SystemExit) as error:
                d.main()
            self.assertEqual(error.exception.code, 2)

    def test_no_overwrite_or_second_role(self):
        for role in d.ROLES:
            with self.assertRaises(FileExistsError):
                d.device(self.root/"one", role, self.c, self.password, True)
        with self.assertRaises(ValueError):
            d.device(self.root/"one", "verification", self.c, self.password)
        with self.assertRaises(ValueError):
            d.device(self.root/"one", "approval", self.c, b"X"*25)
        self.assertEqual(d.device(self.root/"one", "approval", self.c, self.password), self.a)

    def test_proof_invalid_after_expiry_or_on_clock_rollback(self):
        stamp = int(self.c.split(".")[2])
        for t in (stamp-1, stamp+d.DAY):
            with patch.object(d.time, "time", return_value=t),self.assertRaises(ValueError):
                self.review(self.a, self.b)

    def test_reject_duplicate_role_wrong_request_untrusted_pins_and_extras(self):
        for row in [self.b, dict(self.a, role="verification"),dict(self.a, extra=True),
                    dict(self.a, challenge=d.new_challenge("a"*40)),
                    dict(self.a, public=self.b["public"]),dict(self.a, signature="a"*128)]:
            with self.assertRaises((ValueError, InvalidSignature)):
                self.review(row,self.b)
        with self.assertRaises(ValueError):
            d.review(self.c,self.a,self.b,self.a["public"],self.a["public"])
        with self.assertRaises(ValueError):
            d.message("approval", '{"op":"activate"}', self.a["public"])

    def test_strict_public_file_and_private_permissions(self):
        p=self.root/"sample.public.json"
        d.exclusive(p,d.encode(self.a))
        self.assertEqual(d.read_public(p),self.a)
        p.write_bytes(b'{"public":"bad",'+d.encode(self.a)[1:])
        with self.assertRaises(ValueError):
            d.read_public(p)
        key=self.root/"one"/"approval.private.pem"
        with self.assertRaises(ValueError):
            d.read_public(key)
        if os.name=="posix":
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                d.device(self.root/"one", "approval", self.c, self.password)

    def test_nonextractable_operator_compatibility_and_domain_separation(self):
        # Throwaway test material stays in anonymous pipes, never command arguments or logs.
        key=ser.load_pem_private_key((self.root/"one"/"approval.private.pem").read_bytes(),self.password)
        self.assertIsInstance(key,Ed25519PrivateKey)
        raw=key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())
        code="""
        import {readFileSync} from 'node:fs';
        import {operatorSigner} from './operator_signer.mjs';
        import {signedBytes,sha256} from './operator_handoff.mjs';
        const {row,der}=JSON.parse(readFileSync(0,'utf8'));
        const sk=await crypto.subtle.importKey('pkcs8',Buffer.from(der,'hex'),'Ed25519',false,['sign']);
        const pk=await crypto.subtle.importKey('raw',Buffer.from(row.public,'hex'),'Ed25519',false,['verify']);
        const check=(s,m)=>crypto.subtle.verify('Ed25519',pk,Buffer.from(s,'hex'),Buffer.from(m));
        const msg=['sam-apex-device-possession-v2','single-owner-two-devices-v1','sevenangelsmassage.com',row.role,row.challenge,row.public].join('\\n');
        const body='synthetic-compatibility-check';
        const signed=signedBytes(row.role,await sha256(body));
        const op=await operatorSigner(row.role,sk,row.public);
        if(!await check(row.signature,msg)||await check(row.signature,signed)||
           !await check(await op(body),signed)||sk.extractable)process.exit(1);
        """
        result=subprocess.run(["node","--input-type=module","-e",code],timeout=10,
                              input=json.dumps({"row":self.a,"der":raw.hex()}).encode(),
                              cwd=Path(__file__).parent/"apex-coordinator",capture_output=True)
        self.assertEqual(result.returncode,0)
