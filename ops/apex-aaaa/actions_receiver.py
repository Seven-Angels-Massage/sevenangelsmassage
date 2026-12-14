"""Private HTTP handler factory. No listener, default enrollment or direct writes.

The host must supply trusted policy, admission and durable run consumption.
Expose only inside the private broker behind authenticated HTTPS.
"""
from http.server import BaseHTTPRequestHandler
import re
from threading import Lock

import actions_bridge as bridge


def handler(*, key, revision, consume, authorize, execute):
    """One executor per owner. Reject contenders without queueing stale work."""
    busy = Lock()

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *args):
            # Do not log headers, request data or receipts.
            pass

        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def reply(self, status, body=b"", signature=None):
            self.close_connection = True
            self.send_response(status)
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store, no-transform")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if signature is not None:
                self.send_header("X-SAM-Signature", signature)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            h = self.headers
            if (self.path != bridge.PATH or h.get_all("Content-Type") != ["application/json"]
                    or "Transfer-Encoding" in h or "Content-Encoding" in h
                    or len(h.get_all("Content-Length", [])) != 1
                    or len(h.get_all("X-SAM-Signature", [])) != 1):
                return self.reply(400)
            if not re.fullmatch("[1-9][0-9]{0,3}", h["Content-Length"]):
                return self.reply(400)
            size = int(h["Content-Length"])
            if size > 2048:
                return self.reply(413)
            raw = self.rfile.read(size)
            if len(raw) != size:
                return self.reply(400)
            if not busy.acquire(blocking=False):
                return self.reply(503)
            try:
                body, sig = bridge.receive(raw, h["X-SAM-Signature"], key=key,
                    revision=revision, consume=consume, authorize=authorize, execute=execute)
            except Exception:
                # A failure can occur after dispatch. Never issue a receipt or retry.
                return self.reply(403)
            finally:
                busy.release()
            self.reply(200, body, sig)

    return Receiver
