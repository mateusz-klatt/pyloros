import http.client
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from loopback import (
    CHALLENGE_LIFETIME_SECONDS,
    CHALLENGE_SIZE,
    CONTENT_TYPE,
    HOST,
    PATH,
    SIGNATURE_SIZE,
    PendingChallenge,
    request_signature,
    serve_simulated_signer,
)


class LoopbackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = Ed25519PrivateKey.generate()
        cls.public_key = key.public_key()
        server = serve_simulated_signer(key)
        cls.port = server.__enter__()
        cls.addClassCleanup(server.__exit__, None, None, None)

    def test_valid_response_can_be_used_once(self):
        pending = PendingChallenge(self.public_key)
        signature = request_signature(self.port, pending.challenge)
        self.assertTrue(pending.verify(signature))
        self.assertFalse(pending.verify(signature))

    def test_changed_response_ends_attempt(self):
        pending = PendingChallenge(self.public_key)
        signature = request_signature(self.port, pending.challenge)
        changed = bytes([signature[0] ^ 1]) + signature[1:]
        self.assertFalse(pending.verify(changed))
        self.assertFalse(pending.verify(signature))

    def test_short_response_is_refused(self):
        pending = PendingChallenge(self.public_key)
        signature = request_signature(self.port, pending.challenge)
        self.assertFalse(pending.verify(signature[:-1]))

    def test_response_for_another_challenge_is_refused(self):
        pending = PendingChallenge(self.public_key)
        other = PendingChallenge(self.public_key)
        self.assertFalse(pending.verify(request_signature(self.port, other.challenge)))

    def test_untrusted_key_is_refused(self):
        other_key = Ed25519PrivateKey.generate().public_key()
        pending = PendingChallenge(other_key)
        self.assertFalse(pending.verify(request_signature(self.port, pending.challenge)))

    def test_response_at_deadline_is_refused(self):
        now = 100.0
        pending = PendingChallenge(self.public_key, clock=lambda: now)
        signature = request_signature(self.port, pending.challenge)
        now += CHALLENGE_LIFETIME_SECONDS
        self.assertFalse(pending.verify(signature))

    def test_signing_endpoint_accepts_only_the_challenge_exchange(self):
        cases = [
            ("/sign", {}, CHALLENGE_SIZE, 404),
            (PATH, {"Host": "example.org"}, CHALLENGE_SIZE, 400),
            (PATH, {"Content-Type": "text/plain"}, CHALLENGE_SIZE, 415),
            (PATH, {"Transfer-Encoding": "chunked"}, CHALLENGE_SIZE, 400),
            (PATH, {}, CHALLENGE_SIZE - 1, 400),
            (PATH, {}, CHALLENGE_SIZE + 1, 400),
        ]
        for path, headers, size, status in cases:
            with self.subTest(path=path, headers=headers, size=size):
                connection = http.client.HTTPConnection(HOST, self.port, timeout=2)
                self.addCleanup(connection.close)
                connection.request("POST", path, bytes(size),
                                   {"Content-Type": CONTENT_TYPE, **headers})
                with connection.getresponse() as response:
                    self.assertEqual(response.status, status)

    def test_signature_is_scoped_to_pyloros_authentication(self):
        challenge = bytes(CHALLENGE_SIZE)
        signature = request_signature(self.port, challenge)
        self.assertEqual(len(signature), SIGNATURE_SIZE)
        with self.assertRaises(InvalidSignature):
            self.public_key.verify(signature, challenge)


if __name__ == "__main__":
    unittest.main()
