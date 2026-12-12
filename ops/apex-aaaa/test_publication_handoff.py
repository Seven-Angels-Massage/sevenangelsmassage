import hashlib
import io
import json
import unittest
import zipfile
from unittest.mock import Mock

import chat_notify as chat
from publication_handoff import FILE, Handoff


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock(repository_id=42, headers={"Authorization": "test-only"})
        self.handoff = Handoff(self.store, "123", "2", "a"*40)
        self.receipt = {"test": "synthetic"}
        self.body = self.zip(FILE)
        self.artifact = {"id": 1, "name": self.handoff.name, "expired": False,
                         "workflow_run": {"id": 123, "repository_id": 42, "head_repository_id": 42,
                                          "head_branch": "main", "head_sha": "a"*40}}
        self.set_body(self.body)
        self.store.get.return_value = {"total_count": 1, "artifacts": [self.artifact]}

    def zip(self, member):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(member, json.dumps(self.receipt))
        return buffer.getvalue()

    def set_body(self, body):
        self.artifact.update(size_in_bytes=len(body), digest="sha256:" + hashlib.sha256(body).hexdigest())
        self.store.http.request.return_value = (200, {}, body)

    def test_late_receipt_verified(self):
        self.store.get.side_effect = [{"total_count": 0, "artifacts": []}, self.store.get.return_value]
        self.assertEqual(self.handoff.wait(lambda: True, pause=Mock()), self.receipt)
        self.assertIn("attempt-2", self.store.get.call_args.args[0])

    def test_receipt_identity_is_strict(self):
        for key, value in (("id", 999), ("repository_id", 43), ("head_repository_id", 44),
                           ("head_branch", "other"), ("head_sha", "b"*40)):
            with self.subTest(key=key):
                original = self.artifact["workflow_run"][key]
                self.artifact["workflow_run"][key] = value
                with self.assertRaises(chat.NotificationError):
                    self.handoff.find()
                self.artifact["workflow_run"][key] = original
        for key, value in (("name", "wrong-attempt"), ("digest", None), ("expired", True)):
            original = self.artifact[key]
            self.artifact[key] = value
            with self.assertRaises(chat.NotificationError):
                self.handoff.find()
            self.artifact[key] = original

    def test_duplicates_refused(self):
        self.store.get.return_value = {"total_count": 2, "artifacts": [self.artifact]*2}
        with self.assertRaises(chat.NotificationError):
            self.handoff.find()

    def test_digest_detects_altered_archive(self):
        self.store.http.request.return_value = (200, {}, bytes([self.body[0] ^ 1]) + self.body[1:])
        with self.assertRaises(chat.NotificationError):
            self.handoff.download(self.artifact)

    def test_wrong_archive_member_refused(self):
        self.set_body(self.zip("../receipt.json"))
        with self.assertRaises(chat.NotificationError):
            self.handoff.download(self.artifact)

    def test_redirect_does_not_forward_token(self):
        url = "https://storage.blob.core.windows.net/private/signed"
        self.store.http.request.side_effect = [(302, {"Location": url}, b""), (200, {}, self.body)]
        self.assertEqual(self.handoff.download(self.artifact), self.receipt)
        self.store.http.request.assert_called_with("GET", url, {})

    def test_untrusted_redirect_refused(self):
        self.store.http.request.return_value = (302, {"Location": "https://example.org/receipt"}, b"")
        with self.assertRaises(chat.NotificationError):
            self.handoff.download(self.artifact)
        self.assertEqual(self.store.http.request.call_count, 1)

    def test_superseded_during_download(self):
        self.assertIsNone(self.handoff.wait(Mock(side_effect=[True, False])))

    def test_wait_is_bounded(self):
        self.store.get.return_value = {"total_count": 0, "artifacts": []}
        elapsed = [0]
        def pause(seconds):
            elapsed[0] += seconds
        self.assertIsNone(self.handoff.wait(lambda: True, seconds=5, clock=lambda: elapsed[0], pause=pause))
        self.assertEqual(elapsed[0], 5)


if __name__ == "__main__":
    unittest.main()
