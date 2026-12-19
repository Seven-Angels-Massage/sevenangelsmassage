"""Hosted runner to ephemeral loopback TLS receiver. No live enrollment."""
from datetime import datetime, timedelta, timezone
from http.server import HTTPServer
from ipaddress import ip_address
import os
from pathlib import Path
import secrets
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import requests

import actions_bridge as bridge
import actions_receiver
import controller as dns
import qualify_actions_shadow as shadow


def loopback_tls(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SAM isolated test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=10))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    ca, private = Path(folder)/"cert.pem", Path(folder)/"key.pem"
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ca, private)
    private.unlink()
    return context, str(ca)


class Delivery(unittest.TestCase):
    def test_signed_tls_bunny_and_duplicate(self):
        case = shadow.IntegratedActions("wakes")
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.bunny["A"] = ("84.17.46.52",)
        revision = os.getenv("GITHUB_SHA") or secrets.token_hex(20)
        run = os.getenv("GITHUB_RUN_ID") or "501"
        statuses = []

        def consume(number, nonce, stamp):
            return number == run and case.co.call("consume", dict(
                run=number, nonce=nonce, stamp=stamp))["accepted"]

        handler = actions_receiver.handler(
            key=case.key, revision=revision, consume=consume,
            authorize=lambda k: (k == "bunny" and case.co.state()["owner"] == "actions", None),
            execute=case.execute)

        with TemporaryDirectory() as temp, HTTPServer(("127.0.0.1", 0), handler) as server:
            context, ca = loopback_tls(temp)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            origin = "https://shadow.invalid"

            class Local(requests.Session):
                def send(self, request, **kwargs):
                    if (request.url != origin + bridge.PATH or kwargs.get("verify") is not True
                            or kwargs.get("allow_redirects") is not False or self.trust_env):
                        raise AssertionError("Unexpected transport")
                    request.url = f"https://127.0.0.1:{server.server_port}" + bridge.PATH
                    response = super().send(request, **dict(kwargs, verify=ca))
                    statuses.append(response.status_code)
                    return response

            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with Local() as session:
                    session.trust_env = False
                    for body, code in [(b"x"*2049, 413), (b"x", 400)]:
                        headers = {"Content-Type": "application/json"}
                        if code == 413:
                            headers["X-SAM-Signature"] = "0"*64
                        with session.post(origin+bridge.PATH, data=body, headers=headers,
                                          allow_redirects=False, timeout=5) as response:
                            self.assertEqual(response.status_code, code)
                            self.assertNotIn("X-SAM-Signature", response.headers)

                    def deliver(key):
                        return bridge.submit("bunny", None, origin=origin, key=key,
                                             revision=revision, run=run, session=session)
                    with self.assertRaises(dns.ControllerError):
                        deliver(secrets.token_hex(32))
                    self.assertFalse(case.sink.calls())
                    self.assertIsNone(deliver(case.key))
                    with self.assertRaises(dns.ControllerError):
                        deliver(case.key)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(statuses, [413, 400, 403, 200, 403])
        self.assertEqual(case.sink.calls(), ["cloudflare", "desec"])
        self.assertIn("84.17.46.52", case.sink.snapshot()["A"].records)
        self.assertFalse(case.beats)
