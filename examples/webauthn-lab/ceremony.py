"""One disposable local WebAuthn trial. No PAM or persistent account access."""

from hashlib import sha256
import json
import secrets
from time import monotonic

from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    AuthenticationResponse,
    AuthenticatorAttachment,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)


RP_ID = "pyloros-lab.localhost"
SERVICE = "pyloros-lab"
ACCOUNT = "demo"
UV = UserVerificationRequirement.REQUIRED


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Invalid JSON number")


def json_object(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                     parse_constant=_invalid_constant)
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object")
    return obj


def bind(nonce, description):
    """Match the operation-binding.md vectors without activating protocol 4."""
    return sha256(b"Pyloros operation binding v1\0" + nonce + sha256(description).digest()).digest()


def _field(tag, value):
    body = value.encode("ascii")
    return bytes([tag, len(body)]) + body


def _check_client(credential, state):
    # The library checks type, origin, challenge bytes, RP hash, UP and UV.
    # Require a top-level page and an unambiguous original JSON encoding too.
    client = json_object(credential.response.client_data)
    if client.get("crossOrigin", False) is not False or "topOrigin" in client:
        raise ValueError("Unexpected browsing context")
    if client["challenge"] != state["challenge"]:
        raise ValueError("Unexpected challenge encoding")


class BackupPolicyError(ValueError):
    """The device reported a credential eligible for backup or already backed up."""


class Trial:
    def __init__(self, origin, host, timeout):
        self.origin = origin
        self.host = host
        self.deadline = monotonic() + timeout
        self.phase = "new"
        self.key = secrets.token_hex(32)
        self.handle = secrets.token_bytes(32)
        self.user_name = "demo-" + secrets.token_hex(3)
        self.rp = Fido2Server(
            PublicKeyCredentialRpEntity(id=RP_ID, name="Pyloros Lab"),
            verify_origin=lambda value: value == origin,
            verify_top_origin=reject_cross_origin,
            timeout=timeout * 1000,
            allowed_algorithms=[-7],
            attestation="none",
        )
        description = b"\x01\x01" + _field(1, SERVICE) + _field(2, ACCOUNT)
        bound = bind(secrets.token_bytes(32), description)
        # Lab-specific labels. There is no remote host or TLS exporter here.
        context = bound + origin.encode("ascii") + b"\0" + host.encode("utf-8")
        self.challenge = sha256(b"Pyloros WebAuthn lab v1\0" + context).digest()
        check = sha256(b"Pyloros local comparison v1\0" + context).digest()
        digits = f"{int.from_bytes(check, 'big') % 1_000_000:06d}"
        self.code = digits[:3] + " " + digits[3:]

    def remaining(self):
        return max(0, int((self.deadline - monotonic()) * 1000))

    def _live(self):
        if not self.remaining():
            raise ValueError("Expired")

    def start(self):
        if self.phase != "new":
            raise ValueError("Already started")
        self._live()
        options, self.state = self.rp.register_begin(
            PublicKeyCredentialUserEntity(
                id=self.handle, name=self.user_name, display_name=self.user_name,
            ),
            resident_key_requirement=ResidentKeyRequirement.REQUIRED,
            user_verification=UV,
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
        )
        self.phase = "enroll"
        return dict(options)["publicKey"]

    def complete(self, action, payload):
        # Consume before parsing. No retry or downgrade after any failed response.
        current, self.phase = self.phase, "denied"
        self._live()
        if action != current or current not in ("enroll", "approve"):
            raise ValueError("Unexpected step")
        if payload["type"] != "public-key" or payload["id"] != payload["rawId"]:
            raise ValueError("Invalid credential")
        if payload.get("authenticatorAttachment") != "platform":
            raise ValueError("Use the platform authenticator")
        cls = RegistrationResponse if action == "enroll" else AuthenticationResponse
        credential = cls.from_dict(payload)
        if not 1 <= len(credential.raw_id) <= 1023 or credential.id != payload["id"]:
            raise ValueError("Invalid credential ID")
        _check_client(credential, self.state)

        if action == "enroll":
            data = self.rp.register_complete(self.state, credential)
            if data.credential_data.credential_id != credential.raw_id:
                raise ValueError("Credential ID mismatch")
            self.enrolled = data.credential_data
            self.counter = data.counter
        else:
            response = credential.response
            if response.user_handle != self.handle:
                raise ValueError("Wrong account")
            self.rp.authenticate_complete(self.state, [self.enrolled], credential)
            data = response.authenticator_data
            if data.is_attested() or ((self.counter or data.counter) and data.counter <= self.counter):
                raise ValueError("Inconsistent authenticator data")

        # A non-backup-eligible credential still does not prove TPM protection.
        if data.is_backup_eligible() or data.is_backed_up():
            raise BackupPolicyError()
        if action == "enroll":
            options, self.state = self.rp.authenticate_begin(
                user_verification=UV, challenge=self.challenge,
            )
            self._live()
            self.phase = "approve"
            return {"options": dict(options)["publicKey"]}
        sizes = {
            "credentialId": len(credential.raw_id), "userHandle": len(response.user_handle),
            "authenticatorData": len(data), "clientDataJSON": len(response.client_data),
            "signature": len(response.signature),
        }
        self._live()
        self.phase = "verified"
        return {"sizes": sizes}
