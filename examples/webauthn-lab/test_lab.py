"""Protocol and loopback tests using disposable test fixtures only."""

from hashlib import sha256
from http.client import HTTPConnection
import json
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import (
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorData,
    CollectedClientData,
)

from ceremony import RP_ID, BackupPolicyError, Trial, bind, json_object
from lab import Lab


ORIGIN = "http://" + RP_ID + ":54321"
FLAGS = AuthenticatorData.FLAG
VERIFIED = FLAGS.UP | FLAGS.UV


class Device:
    """A fresh signing key per test. The browser test uses Chromium separately."""

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.credential = AttestedCredentialData.create(
            bytes(16), b"lab-test", ES256.from_cryptography_key(self.private.public_key())
        )

    def reply(self, trial, step, flags=VERIFIED, counter=0, origin=ORIGIN, **context):
        enrolling = step == "enroll"
        client = CollectedClientData.create(
            "webauthn.create" if enrolling else "webauthn.get",
            trial.state["challenge"], origin, **context
        )
        data = AuthenticatorData.create(
            sha256(RP_ID.encode()).digest(), flags | FLAGS.AT if enrolling else flags,
            counter, self.credential if enrolling else b""
        )
        response = {"clientDataJSON": websafe_encode(client)}
        if enrolling:
            response["attestationObject"] = websafe_encode(AttestationObject.create("none", data, {}))
        else:
            signature = self.private.sign(data + client.hash, ec.ECDSA(hashes.SHA256()))
            response.update(authenticatorData=websafe_encode(data), signature=websafe_encode(signature),
                            userHandle=websafe_encode(trial.handle))
        ident = websafe_encode(self.credential.credential_id)
        return dict(id=ident, rawId=ident, type="public-key",
                    authenticatorAttachment="platform", response=response)


class CeremonyTests(unittest.TestCase):
    def setUp(self):
        self.device = Device()
        self.trial = Trial(ORIGIN, "lab", 60)
        self.options = self.trial.start()

    def enroll(self, **kw):
        return self.trial.complete("enroll", self.device.reply(self.trial, "enroll", **kw))

    def test_pyl6_vector(self):
        # docs/operation-binding.md, service=sshd, account=root
        description = bytes.fromhex("01010104737368640204726f6f74")
        self.assertEqual(bind(bytes(range(32)), description).hex(),
                         "85544f3f25c1b31299f81a3752ecdf8d94b17af73b6650a002cdf9a70a43096d")

    def test_discovery_and_single_use(self):
        request = self.enroll()["options"]
        self.assertNotEqual(request["challenge"], self.options["challenge"])
        self.assertEqual(request["userVerification"], "required")
        self.assertFalse(request.get("allowCredentials"))
        answer = self.device.reply(self.trial, "approve", extraField="tolerated")
        result = self.trial.complete("approve", answer)
        self.assertEqual(self.trial.phase, "verified")
        self.assertEqual(result["sizes"]["authenticatorData"], 37)
        with self.assertRaises(ValueError):
            self.trial.complete("approve", answer)

    def test_require_presence_verification_and_top_level_origin(self):
        for step in ("enroll", "approve"):
            for args in (dict(flags=FLAGS.UP), dict(flags=FLAGS.UV),
                         dict(origin="http://" + RP_ID + ":54322"),
                         dict(cross_origin=True), dict(top_origin=ORIGIN)):
                with self.subTest(step=step, args=args):
                    trial = Trial(ORIGIN, "lab", 60)
                    trial.start()
                    if step == "approve":
                        trial.complete("enroll", self.device.reply(trial, "enroll"))
                    reply = self.device.reply(trial, step, **args)
                    with self.assertRaises(ValueError):
                        trial.complete(step, reply)
                    self.assertEqual(trial.phase, "denied")

    def test_backup_policy(self):
        for step in ("enroll", "approve"):
            for backup in (FLAGS.BE, FLAGS.BS, FLAGS.BE | FLAGS.BS):
                with self.subTest(step=step, backup=backup):
                    trial = Trial(ORIGIN, "lab", 60)
                    trial.start()
                    if step == "approve":
                        trial.complete("enroll", self.device.reply(trial, "enroll"))
                    reply = self.device.reply(trial, step, flags=VERIFIED | backup)
                    with self.assertRaises(BackupPolicyError):
                        trial.complete(step, reply)

    def test_device_selection(self):
        reply = self.device.reply(self.trial, "enroll")
        reply["authenticatorAttachment"] = "cross-platform"
        with self.assertRaises(ValueError):
            self.trial.complete("enroll", reply)

    def test_no_reenrollment(self):
        reply = self.device.reply(self.trial, "enroll")
        self.trial.complete("enroll", reply)
        with self.assertRaises(ValueError):
            self.trial.complete("enroll", reply)
        self.assertEqual(self.trial.phase, "denied")

    def test_counter(self):
        self.enroll(counter=3)
        reply = self.device.reply(self.trial, "approve", counter=3)
        with self.assertRaises(ValueError):
            self.trial.complete("approve", reply)

    def test_wrong_handle(self):
        self.enroll()
        reply = self.device.reply(self.trial, "approve")
        reply["response"]["userHandle"] = websafe_encode(b"other")
        with self.assertRaises(ValueError):
            self.trial.complete("approve", reply)

    def test_wrong_key(self):
        self.enroll()
        reply = Device().reply(self.trial, "approve")
        with self.assertRaises(ValueError):
            self.trial.complete("approve", reply)

    def test_expired(self):
        self.enroll()
        reply = self.device.reply(self.trial, "approve")
        self.trial.deadline = 0
        with self.assertRaises(ValueError):
            self.trial.complete("approve", reply)

    def test_invalid_json(self):
        for raw in (b'{"origin":"a","origin":"a"}', b'{"value":NaN}', b'{"bad":"\xff"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                json_object(raw)


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        self.server = Lab(30)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def post(self, path, **changes):
        headers = {"Host": self.server.authority, "Origin": self.server.trial.origin,
                   "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
        headers.update(changes)
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request("POST", path, "{}", headers)
            reply = conn.getresponse()
            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
            self.assertIsNone(reply.getheader("Access-Control-Allow-Origin"))
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()

    def test_one_session(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(self.post("/start", Origin="null")[0], 403)
        self.assertEqual(self.post("/start", Host="example.org")[0], 403)
        status, body = self.post("/start")
        self.assertEqual(status, 200)
        self.assertEqual(self.post("/start")[0], 409)
        self.assertEqual(self.post("/deny")[0], 403)
        self.assertEqual(self.post("/deny", **{"X-Lab-Key": body["key"]})[0], 200)
        self.assertEqual(self.server.trial.phase, "denied")

    def test_expired_before_request(self):
        self.server.trial.deadline = 0
        self.assertEqual(self.server.wait_for_result(), "expired")
        self.assertEqual(self.post("/start")[0], 409)

    def test_verification_finished_as_wait_timed_out(self):
        def finish_during_timeout(_):
            # The handler completed between the wait timeout and taking the lock.
            self.server.trial.phase = "verified"
            self.server.done.set()
            return False

        with patch.object(self.server.done, "wait", side_effect=finish_during_timeout):
            self.assertEqual(self.server.wait_for_result(), "verified")


if __name__ == "__main__":
    unittest.main()
