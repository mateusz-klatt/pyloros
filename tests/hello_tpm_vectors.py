#!/usr/bin/env python3
"""Independent pure-spec vector generator and activation verifier for Pyloros 1.7.0 TPM.

Follows docs/hello-approval.md and TCG TPM 2.0 Part 1/Part 2 without sharing code with Pyloros C++.
Writes only public test material to tests/hello_tpm_vectors.hpp (zero private keys committed).
"""

import argparse
import base64
import hashlib
import hmac
import pathlib
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
try:
    from cryptography.hazmat.decrepit.ciphers import modes as _cfb_modes
except ImportError:
    from cryptography.hazmat.primitives.ciphers import modes as _cfb_modes

RP_ID = "pyloros-native-lab.invalid"
ORIGIN = "https://" + RP_ID

LOGIN = bytes.fromhex("010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33")
REGISTRATION = b"\x01\x02\x02\x05alice"
NONCE = bytes(range(0x20))
NEXT_NONCE = bytes(range(0x40, 0x60))
E = bytes(range(0x20, 0x40))
CREDENTIAL_ID = hashlib.sha256(b"Pyloros test credential 1").digest()
USER_HANDLE = bytes.fromhex("10203040")
AAGUID = hashlib.sha256(b"Pyloros test authenticator").digest()[:16]
GOOD_FLAGS = 0x05
REG_FLAGS = 0x45

# P-256 domain parameters (SEC 2 / FIPS 186-5).
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

# TPM 2.0 constants (Part 2).
TPM_ALG_RSA = 0x0001
TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA256 = 0x000B
TPM_ALG_NULL = 0x0010
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016

ATTR_FIXED_TPM = 1 << 1
ATTR_FIXED_PARENT = 1 << 4
ATTR_SENSITIVE_DATA_ORIGIN = 1 << 5
ATTR_USER_WITH_AUTH = 1 << 6
ATTR_NO_DA = 1 << 10
ATTR_RESTRICTED = 1 << 16
ATTR_DECRYPT = 1 << 17
ATTR_SIGN = 1 << 18
GOOD_AIK_ATTRS = (
    ATTR_FIXED_TPM
    | ATTR_FIXED_PARENT
    | ATTR_SENSITIVE_DATA_ORIGIN
    | ATTR_USER_WITH_AUTH
    | ATTR_NO_DA
    | ATTR_RESTRICTED
    | ATTR_SIGN
)

# Wire proof tags and pipe frame types (docs/hello-approval.md).
WIRE_PROOF_VERSION = 0x01
WIRE_KIND_TPM_ASSERTION = 0x03
WIRE_KIND_TPM_ATTESTATION = 0x04
WIRE_KIND_TPM_CONFIRMED = 0x05

PIPE_PROTOCOL_VERSION = 0x01
PIPE_TPM_GET_ASSERTION = 0x07
PIPE_TPM_ASSERTION_RESULT = 0x08
PIPE_TPM_MAKE_CREDENTIAL = 0x09
PIPE_TPM_CREDENTIAL_RESULT = 0x0A
PIPE_TPM_ACTIVATE_CONFIRM = 0x0B
PIPE_TPM_ACTIVATE_RESULT = 0x0C


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def ec_add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def ec_mul(k: int, point):
    out = None
    while k:
        if k & 1:
            out = ec_add(out, point)
        point = ec_add(point, point)
        k >>= 1
    return out


def sec1_uncompressed(point) -> bytes:
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def cose_p256_key(point) -> bytes:
    return (
        b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"
        + point[0].to_bytes(32, "big")
        + b"\x22\x58\x20"
        + point[1].to_bytes(32, "big")
    )


def test_p256_key(label: bytes):
    d = int.from_bytes(sha256(b"Pyloros test key " + label), "big") % (N - 1) + 1
    return d, ec_mul(d, G)


def rfc6979_k(priv: int, digest: bytes) -> int:
    seed = priv.to_bytes(32, "big") + (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    k, v = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        k = hmac.digest(k, v + tag + seed, "sha256")
        v = hmac.digest(k, v, "sha256")
    while True:
        v = hmac.digest(k, v, "sha256")
        cand = int.from_bytes(v, "big")
        if 0 < cand < N:
            return cand
        k = hmac.digest(k, v + b"\x00", "sha256")
        v = hmac.digest(k, v, "sha256")


def der_int(value: int) -> bytes:
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return bytes([0x02, len(raw)]) + raw


def der_sig(r: int, s: int) -> bytes:
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def ecdsa_sign(priv: int, msg: bytes, high_s: bool = False) -> bytes:
    digest = sha256(msg)
    k = rfc6979_k(priv, digest)
    r = ec_mul(k, G)[0] % N
    s = pow(k, -1, N) * (int.from_bytes(digest, "big") + r * priv) % N
    s = min(s, N - s)
    if high_s:
        s = N - s
    return der_sig(r, s)


# Pure-spec challenges (docs/hello-approval.md).
def bind_operation(operation: bytes, nonce: bytes) -> bytes:
    return sha256(b"Pyloros operation binding v1\x00" + nonce + sha256(operation))


def derive_webauthn_w(operation: bytes, nonce: bytes, exporter: bytes, profile: int = 1, use: bytes = b"get") -> bytes:
    return sha256(b"Pyloros native WebAuthn " + use + b" v1\x00" + bytes([profile]) + bind_operation(operation, nonce) + exporter)


def derive_tpm_challenge(purpose: str, bound_c: bytes, exporter: bytes, profile: int = 1) -> bytes:
    labels = {
        "approve": b"Pyloros native TPM approve v1\x00",
        "certify": b"Pyloros native TPM certify v1\x00",
        "enroll_confirm": b"Pyloros native TPM enroll confirm v1\x00",
    }
    label = labels[purpose]
    return sha256(label + bytes([profile]) + bound_c + exporter)


def client_data_json(value: bytes, kind: str = "webauthn.get") -> bytes:
    b64 = base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    return f'{{"type":"{kind}","challenge":"{b64}","origin":"{ORIGIN}","crossOrigin":false}}'.encode("ascii")


def auth_data_get(counter: int = 0) -> bytes:
    return sha256(RP_ID.encode("ascii")) + bytes([GOOD_FLAGS]) + struct.pack(">I", counter)


def auth_data_create(pub_point) -> bytes:
    return (
        sha256(RP_ID.encode("ascii"))
        + bytes([REG_FLAGS])
        + struct.pack(">I", 0)
        + AAGUID
        + struct.pack(">H", len(CREDENTIAL_ID))
        + CREDENTIAL_ID
        + cose_p256_key(pub_point)
    )


# Deterministic synthetic RSA-2048 keys (test-only; never written as private PEMs).
_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
)


def _is_probable_prime(n: int) -> bool:
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _deterministic_prime(seed: bytes, bits: int, e: int = 65537) -> int:
    blocks = (bits + 255) // 256
    buf = b"".join(sha256(seed + struct.pack(">I", i)) for i in range(blocks))
    cand = int.from_bytes(buf[: bits // 8], "big")
    cand |= (3 << (bits - 2)) | 1
    while (cand - 1) % e == 0 or not _is_probable_prime(cand):
        cand += 2
    return cand


def deterministic_rsa2048_key(seed: bytes) -> rsa.RSAPrivateKey:
    e = 65537
    p = _deterministic_prime(seed + b":p", 1024, e)
    q = _deterministic_prime(seed + b":q", 1024, e)
    if p == q:
        raise RuntimeError("degenerate primes")
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = pow(q, -1, p)
    pub = rsa.RSAPublicNumbers(e, n)
    return rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub).private_key()


def build_rsa_tpmt_public(
    modulus: int,
    attrs: int = GOOD_AIK_ATTRS,
    name_alg: int = TPM_ALG_SHA256,
    scheme: int = TPM_ALG_RSASSA,
    scheme_hash: int = TPM_ALG_SHA256,
) -> bytes:
    mod_bytes = modulus.to_bytes(256, "big")
    return (
        struct.pack(">HHIH", TPM_ALG_RSA, name_alg, attrs, 0x0000)  # empty authPolicy TPM2B_DIGEST
        + struct.pack(">HHHHIH", TPM_ALG_NULL, scheme, scheme_hash, 2048, 0, len(mod_bytes))
        + mod_bytes
    )


def tpm_name_sha256(public_area: bytes) -> bytes:
    return struct.pack(">H", TPM_ALG_SHA256) + sha256(public_area)


# TCG TPM 2.0 Part 1 section 11.4.9.2 KDFa with HMAC-SHA256.
def kdfa_sha256(key: bytes, label: bytes, context_u: bytes, context_v: bytes, bits: int) -> bytes:
    if bits % 8 != 0:
        raise ValueError("bits must be a multiple of 8")
    out = bytearray()
    counter = 1
    needed = bits // 8
    while len(out) < needed:
        msg = struct.pack(">I", counter) + label + context_u + context_v + struct.pack(">I", bits)
        out.extend(hmac.digest(key, msg, "sha256"))
        counter += 1
    return bytes(out[:needed])


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(sha256(seed + struct.pack(">I", counter)))
        counter += 1
    return bytes(out[:length])


def _rsa_oaep_sha256_encrypt(ek_pub: rsa.RSAPublicKey, message: bytes, label: bytes, oaep_salt: bytes) -> bytes:
    """RFC 8017 section 7.1.1 RSAES-OAEP-ENCRYPT with explicit deterministic seed (test vectors only)."""
    nums = ek_pub.public_numbers()
    k = (nums.n.bit_length() + 7) // 8
    hlen = 32
    if len(oaep_salt) != hlen or len(message) > k - 2 * hlen - 2:
        raise ValueError("invalid OAEP input length")
    lhash = sha256(label)
    ps = bytes(k - len(message) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + message
    db_mask = _mgf1_sha256(oaep_salt, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1_sha256(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(oaep_salt, seed_mask))
    em = b"\x00" + masked_seed + masked_db
    return pow(int.from_bytes(em, "big"), nums.e, nums.n).to_bytes(k, "big")


def make_credential_challenge_py(
    ek_pub: rsa.RSAPublicKey, aik_name: bytes, secret: bytes, seed: bytes, oaep_salt: bytes
) -> bytes:
    if len(secret) != 32 or len(seed) != 32:
        raise ValueError("expected 32-byte secret and seed")
    sym_key = kdfa_sha256(seed, b"STORAGE\x00", aik_name, b"", 128)
    encryptor = Cipher(algorithms.AES(sym_key), _cfb_modes.CFB(bytes(16))).encryptor()
    cv = struct.pack(">H", len(secret)) + secret
    enc_identity = encryptor.update(cv) + encryptor.finalize()
    hmac_key = kdfa_sha256(seed, b"INTEGRITY\x00", b"", b"", 256)
    outer_hmac = hmac.digest(hmac_key, enc_identity + aik_name, "sha256")
    inner = struct.pack(">H", len(outer_hmac)) + outer_hmac + enc_identity
    id_object = struct.pack(">H", len(inner)) + inner
    enc_secret = _rsa_oaep_sha256_encrypt(ek_pub, seed, b"IDENTITY\x00", oaep_salt)
    return id_object + struct.pack(">H", len(enc_secret)) + enc_secret


def activate_credential_py(ek_priv: rsa.RSAPrivateKey, aik_name: bytes, blob: bytes) -> bytes:
    pos = 0
    if len(blob) < 2:
        raise ValueError("truncated TPM2B_ID_OBJECT")
    id_obj_len = struct.unpack_from(">H", blob, pos)[0]
    pos += 2
    if pos + id_obj_len + 2 > len(blob):
        raise ValueError("truncated blob")
    id_object = blob[pos : pos + id_obj_len]
    pos += id_obj_len
    enc_secret_len = struct.unpack_from(">H", blob, pos)[0]
    pos += 2
    if pos + enc_secret_len != len(blob):
        raise ValueError("trailing or truncated encrypted secret")
    enc_secret = blob[pos : pos + enc_secret_len]

    seed = ek_priv.decrypt(
        enc_secret,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=b"IDENTITY\x00",
        ),
    )
    if len(id_object) < 2:
        raise ValueError("truncated integrityHMAC")
    hmac_len = struct.unpack_from(">H", id_object, 0)[0]
    outer_hmac = id_object[2 : 2 + hmac_len]
    enc_identity = id_object[2 + hmac_len :]
    hmac_key = kdfa_sha256(seed, b"INTEGRITY\x00", b"", b"", 256)
    expected_hmac = hmac.digest(hmac_key, enc_identity + aik_name, "sha256")
    if not hmac.compare_digest(outer_hmac, expected_hmac):
        raise ValueError("integrityHMAC verification failed")
    sym_key = kdfa_sha256(seed, b"STORAGE\x00", aik_name, b"", 128)
    decryptor = Cipher(algorithms.AES(sym_key), _cfb_modes.CFB(bytes(16))).decryptor()
    cv = decryptor.update(enc_identity) + decryptor.finalize()
    if len(cv) != 34 or struct.unpack_from(">H", cv, 0)[0] != 32:
        raise ValueError("malformed recovered TPM2B_DIGEST")
    return cv[2:]


# Wire (big-endian lengths) and pipe (little-endian lengths) encoders.
def u16be_bytes(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def u16le_bytes(data: bytes) -> bytes:
    return struct.pack("<H", len(data)) + data


def wire_assertion_body(cred_id: bytes, user_handle: bytes, auth_data: bytes, sig: bytes) -> bytes:
    return u16be_bytes(cred_id) + u16be_bytes(user_handle) + u16be_bytes(auth_data) + u16be_bytes(sig)


def pipe_frame(frame_type: int, request_id: int, body: bytes) -> bytes:
    payload = struct.pack("<BBQ", PIPE_PROTOCOL_VERSION, frame_type, request_id) + body
    return struct.pack("<I", len(payload)) + payload


def generate_vectors():
    # Match hello_vectors.py key 1 for Windows Hello, separate keys for TPM.
    hello_priv, hello_pub = test_p256_key(b"1")
    tpm_priv, tpm_pub = test_p256_key(b"tpm-login")
    other_tpm_priv, _ = test_p256_key(b"tpm-other")

    c_login = bind_operation(LOGIN, NONCE)
    c_reg1 = bind_operation(REGISTRATION, NONCE)
    c_reg2 = bind_operation(REGISTRATION, NEXT_NONCE)
    w_login = derive_webauthn_w(LOGIN, NONCE, E)
    w_reg1 = derive_webauthn_w(REGISTRATION, NONCE, E, use=b"create")
    w_reg2 = derive_webauthn_w(REGISTRATION, NEXT_NONCE, E)
    cd_login = client_data_json(w_login)

    t_get = derive_tpm_challenge("approve", c_login, E)
    t_cert = derive_tpm_challenge("certify", c_reg1, E)
    t_confirm = derive_tpm_challenge("enroll_confirm", c_reg2, E)
    t_bad_profile = derive_tpm_challenge("approve", c_login, E, profile=2)
    t_bad_exporter = derive_tpm_challenge("approve", c_login, E[:-1] + b"\x3e")
    t_bad_nonce = derive_tpm_challenge("approve", bind_operation(LOGIN, NEXT_NONCE), E)

    get_ad = auth_data_get(0)
    reg_ad = auth_data_create(hello_pub)
    hello_sig = ecdsa_sign(hello_priv, get_ad + sha256(cd_login))
    tpm_sig_low = ecdsa_sign(tpm_priv, t_get, high_s=False)
    tpm_sig_high = ecdsa_sign(tpm_priv, t_get, high_s=True)
    tpm_sig_cert = ecdsa_sign(tpm_priv, t_cert)
    tpm_sig_confirm = ecdsa_sign(tpm_priv, t_confirm)
    tpm_sig_webauthn = ecdsa_sign(tpm_priv, w_login)
    tpm_sig_other_key = ecdsa_sign(other_tpm_priv, t_get)
    tpm_sig_same_as_hello = ecdsa_sign(hello_priv, t_get)
    tpm_sig_bad_profile = ecdsa_sign(tpm_priv, t_bad_profile)
    r_val = int.from_bytes(sha256(b"bad-r"), "big") % (N - 1) + 1
    s_val = int.from_bytes(sha256(b"bad-s"), "big") % (N - 1) + 1

    ek_priv = deterministic_rsa2048_key(b"pyloros-test-ek-170-v1")
    ek_pub = ek_priv.public_key()
    ek_spki = ek_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ek_fp = sha256(ek_spki)

    aik_priv = deterministic_rsa2048_key(b"pyloros-test-aik-170-v1")
    aik_mod = aik_priv.public_key().public_numbers().n
    good_aik = build_rsa_tpmt_public(aik_mod)
    aik_name = tpm_name_sha256(good_aik)
    bad_aiks = [
        ("K5 unrestricted", build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS & ~ATTR_RESTRICTED)),
        ("K6 missing fixedTPM", build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS & ~ATTR_FIXED_TPM)),
        ("K6 missing fixedParent", build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS & ~ATTR_FIXED_PARENT)),
        (
            "K6 missing sensitiveDataOrigin",
            build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS & ~ATTR_SENSITIVE_DATA_ORIGIN),
        ),
        ("K6 missing sign", build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS & ~ATTR_SIGN)),
        ("K6 decrypt set", build_rsa_tpmt_public(aik_mod, attrs=GOOD_AIK_ATTRS | ATTR_DECRYPT)),
        ("K6 nameAlg SHA-1", build_rsa_tpmt_public(aik_mod, name_alg=TPM_ALG_SHA1)),
        ("K6 scheme RSAPSS", build_rsa_tpmt_public(aik_mod, scheme=TPM_ALG_RSAPSS)),
        ("K6 scheme hash SHA-1", build_rsa_tpmt_public(aik_mod, scheme_hash=TPM_ALG_SHA1)),
    ]

    sample_secret = sha256(b"pyloros-test-activated-secret-170")
    sample_seed = sha256(b"pyloros-test-oaep-seed-170")
    sample_oaep_salt = sha256(b"pyloros-test-oaep-salt-170")
    sample_blob = make_credential_challenge_py(ek_pub, aik_name, sample_secret, sample_seed, sample_oaep_salt)
    assert activate_credential_py(ek_priv, aik_name, sample_blob) == sample_secret

    # Wire codecs 0x03, 0x04 (0 certs and 2 certs), 0x05.
    base_assert = wire_assertion_body(CREDENTIAL_ID, USER_HANDLE, get_ad, hello_sig)
    wire_03 = bytes([WIRE_PROOF_VERSION, WIRE_KIND_TPM_ASSERTION]) + base_assert + u16be_bytes(tpm_sig_low)
    fake_tpm_pub = b"\x00\x23\x00\x0b"
    fake_cert_info = b"\xff\x54\x43\x47\x80\x17"
    fake_rsa_sig = b"\xaa\xbb\xcc\xdd"
    wire_04_0 = (
        bytes([WIRE_PROOF_VERSION, WIRE_KIND_TPM_ATTESTATION])
        + u16be_bytes(reg_ad)
        + u16be_bytes(ek_spki)
        + bytes([0])
        + u16be_bytes(good_aik)
        + u16be_bytes(fake_tpm_pub)
        + u16be_bytes(fake_cert_info)
        + u16be_bytes(fake_rsa_sig)
    )
    ek_cert_a = b"\x30\x03\x02\x01\x05"
    ek_cert_b = b"\x30\x03\x02\x01\x06"
    wire_04_2 = (
        bytes([WIRE_PROOF_VERSION, WIRE_KIND_TPM_ATTESTATION])
        + u16be_bytes(reg_ad)
        + u16be_bytes(ek_spki)
        + bytes([2])
        + u16be_bytes(ek_cert_a)
        + u16be_bytes(ek_cert_b)
        + u16be_bytes(good_aik)
        + u16be_bytes(fake_tpm_pub)
        + u16be_bytes(fake_cert_info)
        + u16be_bytes(fake_rsa_sig)
    )
    wire_05 = (
        bytes([WIRE_PROOF_VERSION, WIRE_KIND_TPM_CONFIRMED])
        + sample_secret
        + base_assert
        + u16be_bytes(tpm_sig_confirm)
    )

    # Pipe frames 0x07..0x0c.
    pipe_07 = pipe_frame(
        PIPE_TPM_GET_ASSERTION,
        101,
        struct.pack("<I", 25000)
        + w_login
        + t_get
        + u16le_bytes(RP_ID.encode("ascii"))
        + u16le_bytes(ORIGIN.encode("ascii"))
        + u16le_bytes(CREDENTIAL_ID),
    )
    pipe_08_ok = pipe_frame(
        PIPE_TPM_ASSERTION_RESULT,
        101,
        bytes([0])
        + u16le_bytes(CREDENTIAL_ID)
        + u16le_bytes(USER_HANDLE)
        + u16le_bytes(get_ad)
        + u16le_bytes(hello_sig)
        + u16le_bytes(tpm_sig_low),
    )
    pipe_08_err = pipe_frame(PIPE_TPM_ASSERTION_RESULT, 102, bytes([1]))
    pipe_09 = pipe_frame(
        PIPE_TPM_MAKE_CREDENTIAL,
        103,
        struct.pack("<I", 30000)
        + w_reg1
        + t_cert
        + u16le_bytes(RP_ID.encode("ascii"))
        + u16le_bytes(ORIGIN.encode("ascii"))
        + u16le_bytes(USER_HANDLE)
        + u16le_bytes(b"alice"),
    )
    pipe_0a_ok = pipe_frame(
        PIPE_TPM_CREDENTIAL_RESULT,
        103,
        bytes([0])
        + u16le_bytes(CREDENTIAL_ID)
        + u16le_bytes(reg_ad)
        + u16le_bytes(ek_spki)
        + bytes([1])
        + u16le_bytes(ek_cert_a)
        + u16le_bytes(good_aik)
        + u16le_bytes(fake_tpm_pub)
        + u16le_bytes(fake_cert_info)
        + u16le_bytes(fake_rsa_sig),
    )
    pipe_0a_err = pipe_frame(PIPE_TPM_CREDENTIAL_RESULT, 104, bytes([4]))
    pipe_0b = pipe_frame(
        PIPE_TPM_ACTIVATE_CONFIRM,
        105,
        struct.pack("<I", 20000)
        + u16le_bytes(sample_blob)
        + w_reg2
        + t_confirm
        + u16le_bytes(RP_ID.encode("ascii"))
        + u16le_bytes(ORIGIN.encode("ascii"))
        + u16le_bytes(CREDENTIAL_ID),
    )
    pipe_0c_ok = pipe_frame(
        PIPE_TPM_ACTIVATE_RESULT,
        105,
        bytes([0])
        + sample_secret
        + u16le_bytes(CREDENTIAL_ID)
        + u16le_bytes(USER_HANDLE)
        + u16le_bytes(get_ad)
        + u16le_bytes(hello_sig)
        + u16le_bytes(tpm_sig_confirm),
    )
    pipe_0c_timeout = pipe_frame(PIPE_TPM_ACTIVATE_RESULT, 106, bytes([2]))

    dual_cases = [
        ("valid low-s", True, False, tpm_sig_low),
        ("valid high-s", True, False, tpm_sig_high),
        ("K13 certify sig rejected for approve", False, False, tpm_sig_cert),
        ("K13 enroll_confirm sig rejected for approve", False, False, tpm_sig_confirm),
        ("K13 WebAuthn W sig rejected for approve", False, False, tpm_sig_webauthn),
        ("K12 wrong TPM key", False, False, tpm_sig_other_key),
        ("K10 TPM key equals Hello key", False, True, tpm_sig_same_as_hello),
        ("K12 wrong profile 0x02", False, False, tpm_sig_bad_profile),
        ("DER r=0", False, False, der_sig(0, s_val)),
        ("DER s=0", False, False, der_sig(r_val, 0)),
        ("DER trailing byte", False, False, tpm_sig_low + b"\x00"),
    ]

    return {
        "hello_pub": sec1_uncompressed(hello_pub),
        "tpm_pub": sec1_uncompressed(tpm_pub),
        "other_tpm_pub": sec1_uncompressed(ec_mul(other_tpm_priv, G)),
        "c_login": c_login,
        "c_reg1": c_reg1,
        "c_reg2": c_reg2,
        "w_login": w_login,
        "w_reg1": w_reg1,
        "w_reg2": w_reg2,
        "cd_login": cd_login,
        "t_get": t_get,
        "t_cert": t_cert,
        "t_confirm": t_confirm,
        "t_bad_profile": t_bad_profile,
        "t_bad_exporter": t_bad_exporter,
        "t_bad_nonce": t_bad_nonce,
        "get_ad": get_ad,
        "reg_ad": reg_ad,
        "hello_sig": hello_sig,
        "tpm_sig_low": tpm_sig_low,
        "tpm_sig_confirm": tpm_sig_confirm,
        "ek_spki": ek_spki,
        "ek_fp": ek_fp,
        "good_aik": good_aik,
        "aik_name": aik_name,
        "bad_aiks": bad_aiks,
        "sample_secret": sample_secret,
        "sample_blob": sample_blob,
        "fake_tpm_pub": fake_tpm_pub,
        "fake_cert_info": fake_cert_info,
        "fake_rsa_sig": fake_rsa_sig,
        "ek_cert_a": ek_cert_a,
        "ek_cert_b": ek_cert_b,
        "wire_03": wire_03,
        "wire_04_0": wire_04_0,
        "wire_04_2": wire_04_2,
        "wire_05": wire_05,
        "pipe_frames": [
            ("tpm_get_assertion 0x07", False, pipe_07),
            ("tpm_assertion_result 0x08 ok", True, pipe_08_ok),
            ("tpm_assertion_result 0x08 error", True, pipe_08_err),
            ("tpm_make_credential 0x09", False, pipe_09),
            ("tpm_credential_result 0x0a ok", True, pipe_0a_ok),
            ("tpm_credential_result 0x0a unsupported", True, pipe_0a_err),
            ("tpm_activate_confirm 0x0b", False, pipe_0b),
            ("tpm_activate_result 0x0c ok", True, pipe_0c_ok),
            ("tpm_activate_result 0x0c timeout", True, pipe_0c_timeout),
        ],
        "dual_cases": dual_cases,
    }


def _hex_chunks(data: bytes, indent: str = "    ") -> str:
    h = data.hex()
    if len(h) <= 92:
        return f'"{h}"'
    return "\n".join(f'{indent}"{h[i : i + 92]}"' for i in range(0, len(h), 92))


def render_header(v: dict) -> str:
    lines = [
        "#pragma once",
        "",
        "#include <array>",
        "#include <cstddef>",
        "#include <string_view>",
        "",
        "// Generated by tests/hello_tpm_vectors.py from docs/hello-approval.md and TCG TPM 2.0.",
        "// Contains public test material only (no private keys). Regenerate with:",
        "//   python3 tests/hello_tpm_vectors.py --write",
        "namespace hello_tpm_vectors {",
        "",
        "struct DualLoginCase {",
        "    std::string_view name;",
        "    bool accepted;",
        "    bool same_as_hello_key;",
        "    std::string_view tpm_signature;",
        "};",
        "",
        "struct BadAikCase {",
        "    std::string_view name;",
        "    std::string_view attestation_area;",
        "};",
        "",
        "struct PipeFrameCase {",
        "    std::string_view name;",
        "    bool tray_to_proxy;",
        "    std::string_view encoded;",
        "};",
        "",
        f'inline constexpr std::string_view rp_id = "{RP_ID}";',
        f'inline constexpr std::string_view origin = "{ORIGIN}";',
        f'inline constexpr std::string_view login_client_data = R"({v["cd_login"].decode("ascii")})";',
        f'inline constexpr std::string_view credential_id = "{CREDENTIAL_ID.hex()}";',
        f'inline constexpr std::string_view user_handle = "{USER_HANDLE.hex()}";',
        f'inline constexpr std::string_view get_authenticator_data = "{v["get_ad"].hex()}";',
        f'inline constexpr std::string_view reg_authenticator_data =',
        _hex_chunks(v["reg_ad"]) + ";",
        f'inline constexpr std::string_view hello_public_key =',
        _hex_chunks(v["hello_pub"]) + ";",
        f'inline constexpr std::string_view tpm_public_key =',
        _hex_chunks(v["tpm_pub"]) + ";",
        f'inline constexpr std::string_view other_tpm_public_key =',
        _hex_chunks(v["other_tpm_pub"]) + ";",
        f'inline constexpr std::string_view bound_login_c = "{v["c_login"].hex()}";',
        f'inline constexpr std::string_view bound_reg1_c = "{v["c_reg1"].hex()}";',
        f'inline constexpr std::string_view bound_reg2_c = "{v["c_reg2"].hex()}";',
        f'inline constexpr std::string_view exporter_e = "{E.hex()}";',
        f'inline constexpr std::string_view expected_t_get = "{v["t_get"].hex()}";',
        f'inline constexpr std::string_view expected_t_cert = "{v["t_cert"].hex()}";',
        f'inline constexpr std::string_view expected_t_confirm = "{v["t_confirm"].hex()}";',
        f'inline constexpr std::string_view expected_t_bad_profile = "{v["t_bad_profile"].hex()}";',
        f'inline constexpr std::string_view expected_t_bad_exporter = "{v["t_bad_exporter"].hex()}";',
        f'inline constexpr std::string_view expected_t_bad_nonce = "{v["t_bad_nonce"].hex()}";',
        f'inline constexpr std::string_view hello_login_signature =',
        _hex_chunks(v["hello_sig"]) + ";",
        f'inline constexpr std::string_view tpm_login_signature =',
        _hex_chunks(v["tpm_sig_low"]) + ";",
        f'inline constexpr std::string_view tpm_confirm_signature =',
        _hex_chunks(v["tpm_sig_confirm"]) + ";",
        f'inline constexpr std::string_view ek_spki_der =',
        _hex_chunks(v["ek_spki"]) + ";",
        f'inline constexpr std::string_view ek_spki_sha256 = "{v["ek_fp"].hex()}";',
        f'inline constexpr std::string_view good_aik_area =',
        _hex_chunks(v["good_aik"]) + ";",
        f'inline constexpr std::string_view expected_aik_name = "{v["aik_name"].hex()}";',
        f'inline constexpr std::string_view sample_secret = "{v["sample_secret"].hex()}";',
        f'inline constexpr std::string_view sample_activation_blob =',
        _hex_chunks(v["sample_blob"]) + ";",
        f'inline constexpr std::string_view fake_tpm_public_area = "{v["fake_tpm_pub"].hex()}";',
        f'inline constexpr std::string_view fake_tpm_certify_info = "{v["fake_cert_info"].hex()}";',
        f'inline constexpr std::string_view fake_tpm_rsa_signature = "{v["fake_rsa_sig"].hex()}";',
        f'inline constexpr std::string_view ek_cert_a = "{v["ek_cert_a"].hex()}";',
        f'inline constexpr std::string_view ek_cert_b = "{v["ek_cert_b"].hex()}";',
        f'inline constexpr std::string_view wire_tpm_assertion_03 =',
        _hex_chunks(v["wire_03"]) + ";",
        f'inline constexpr std::string_view wire_tpm_attestation_04_no_certs =',
        _hex_chunks(v["wire_04_0"]) + ";",
        f'inline constexpr std::string_view wire_tpm_attestation_04_two_certs =',
        _hex_chunks(v["wire_04_2"]) + ";",
        f'inline constexpr std::string_view wire_tpm_confirmed_05 =',
        _hex_chunks(v["wire_05"]) + ";",
        "",
        f'inline constexpr std::array<DualLoginCase, {len(v["dual_cases"])}> dual_login_cases = {{{{',
    ]
    for name, ok, same_key, sig in v["dual_cases"]:
        ok_s = "true" if ok else "false"
        same_s = "true" if same_key else "false"
        lines.append(f'    {{"{name}", {ok_s}, {same_s},')
        lines.append(_hex_chunks(sig, "     ") + "},")
    lines.append("}};")
    lines.append("")
    lines.append(f'inline constexpr std::array<BadAikCase, {len(v["bad_aiks"])}> bad_aik_cases = {{{{')
    for name, area in v["bad_aiks"]:
        lines.append(f'    {{"{name}",')
        lines.append(_hex_chunks(area, "     ") + "},")
    lines.append("}};")
    lines.append("")
    lines.append(f'inline constexpr std::array<PipeFrameCase, {len(v["pipe_frames"])}> pipe_frame_cases = {{{{')
    for name, t2p, enc in v["pipe_frames"]:
        t2p_s = "true" if t2p else "false"
        lines.append(f'    {{"{name}", {t2p_s},')
        lines.append(_hex_chunks(enc, "     ") + "},")
    lines.append("}};")
    lines.append("")
    lines.append("} // namespace hello_tpm_vectors")
    lines.append("")
    return "\n".join(lines)


def run_self_test() -> None:
    ek_priv = deterministic_rsa2048_key(b"pyloros-test-ek-170-v1")
    ek_pub = ek_priv.public_key()
    aik_priv = deterministic_rsa2048_key(b"pyloros-test-aik-170-v1")
    aik_area = build_rsa_tpmt_public(aik_priv.public_key().public_numbers().n)
    aik_name = tpm_name_sha256(aik_area)
    secret = sha256(b"pyloros-test-activated-secret-170")
    seed = sha256(b"pyloros-test-oaep-seed-170")
    oaep_salt = sha256(b"pyloros-test-oaep-salt-170")
    blob = make_credential_challenge_py(ek_pub, aik_name, secret, seed, oaep_salt)
    assert activate_credential_py(ek_priv, aik_name, blob) == secret

    # Tampered outer HMAC must fail.
    bad_hmac = bytearray(blob)
    bad_hmac[6] ^= 0x01
    try:
        activate_credential_py(ek_priv, aik_name, bytes(bad_hmac))
        raise AssertionError("tampered HMAC accepted")
    except ValueError:
        pass

    # Wrong AIK name must fail.
    bad_name = bytearray(aik_name)
    bad_name[-1] ^= 0x01
    try:
        activate_credential_py(ek_priv, bytes(bad_name), blob)
        raise AssertionError("wrong AIK name accepted")
    except ValueError:
        pass

    # Tampered encrypted identity must fail.
    bad_ct = bytearray(blob)
    bad_ct[40] ^= 0x01
    try:
        activate_credential_py(ek_priv, aik_name, bytes(bad_ct))
        raise AssertionError("tampered encIdentity accepted")
    except ValueError:
        pass

    print("Pure-Python TPM 2.0 MakeCredential/ActivateCredential self-test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write tests/hello_tpm_vectors.hpp")
    parser.add_argument("--check", action="store_true", help="Fail if tests/hello_tpm_vectors.hpp differs")
    parser.add_argument("--self-test", action="store_true", help="Run pure-Python MakeCredential/ActivateCredential tests")
    parser.add_argument(
        "--check-blob",
        nargs=3,
        metavar=("AIK_NAME_HEX", "BLOB_HEX", "EXPECTED_SECRET_HEX"),
        help="Decrypt a C++ make_credential_challenge blob for the deterministic test EK and check tamper refusal",
    )
    args = parser.parse_args()

    out_path = pathlib.Path(__file__).resolve().parent / "hello_tpm_vectors.hpp"
    if args.self_test:
        run_self_test()
    if args.check_blob:
        aik_name = bytes.fromhex(args.check_blob[0])
        blob = bytes.fromhex(args.check_blob[1])
        expected = bytes.fromhex(args.check_blob[2])
        ek_priv = deterministic_rsa2048_key(b"pyloros-test-ek-170-v1")
        recovered = activate_credential_py(ek_priv, aik_name, blob)
        if not hmac.compare_digest(recovered, expected):
            print("Recovered secret mismatch", file=sys.stderr)
            return 1
        bad = bytearray(blob)
        bad[8] ^= 0x80
        try:
            activate_credential_py(ek_priv, aik_name, bytes(bad))
            print("Tampered blob was accepted", file=sys.stderr)
            return 1
        except ValueError:
            pass
        print("Cross-implementation C++ MakeCredential -> Python ActivateCredential PASS (tamper refused).")
    if args.write or args.check:
        rendered = render_header(generate_vectors())
        if args.write:
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Wrote {out_path} ({len(rendered)} bytes)")
        if args.check:
            current = out_path.read_text(encoding="utf-8")
            if current != rendered:
                print(f"{out_path} is out of date", file=sys.stderr)
                return 1
            print(f"{out_path} matches generator output.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
