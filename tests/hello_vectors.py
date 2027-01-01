#!/usr/bin/env python3
"""Writes tests/hello_vectors.hpp, the test vectors for docs/hello-approval.md.

The script follows the document and not the C++ code, so the two can disagree. A refused case
has only the fault that its name says. In particular, the signature is right for the changed
bytes, unless the case is about the signature. All keys are test keys.
"""

import argparse
import base64
import hashlib
import hmac
import pathlib
import sys

RP_ID = "pyloros-native-lab.invalid"
ORIGIN = "https://" + RP_ID

# A login as in the first vector of docs/operation-binding.md, and a registration for the same
# account. A TLS exporter would give E.
LOGIN = bytes.fromhex("010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33")
REGISTRATION = b"\x01\x02\x02\x05alice"
NONCE, NEXT_NONCE = bytes(range(0x20)), bytes(range(0x40, 0x60))
E = bytes(range(0x20, 0x40))

USER_PRESENT, USER_VERIFIED, BACKUP_ELIGIBLE, BACKED_UP = 0x01, 0x04, 0x08, 0x10
ATTESTED_DATA, EXTENSIONS = 0x40, 0x80
GOOD = USER_PRESENT | USER_VERIFIED


def sha256(data):
    return hashlib.sha256(data).digest()


def number(data):
    return int.from_bytes(data, "big")


# P-256 and ECDSA with the nonces of RFC 6979, which make the output the same in every run.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(factor, point):
    result = None
    while factor:
        if factor & 1:
            result = add(result, point)
        point = add(point, point)
        factor >>= 1
    return result


def signing_nonce(key, digest, extra):
    seed = key.to_bytes(32, "big") + (number(digest) % N).to_bytes(32, "big") + extra
    k, v = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        k = hmac.digest(k, v + tag + seed, "sha256")
        v = hmac.digest(k, v, "sha256")
    while True:
        v = hmac.digest(k, v, "sha256")
        if 0 < number(v) < N:
            return number(v)
        k = hmac.digest(k, v + b"\x00", "sha256")
        v = hmac.digest(k, v, "sha256")


def sign(key, message, attempt=0):
    """Returns r and the lower s. Another attempt gives another signature of the same message."""
    digest = sha256(message)
    nonce = signing_nonce(key, digest, attempt.to_bytes(32, "big") if attempt else b"")
    r = multiply(nonce, G)[0] % N
    s = pow(nonce, -1, N) * (number(digest) + r * key) % N
    return r, min(s, N - s)


def field(tag, body):
    return bytes([tag, len(body)]) + body


def integer(value):
    return field(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def der(r, s):
    return field(0x30, integer(r) + integer(s))


def test_key(name):
    key = number(sha256(b"Pyloros test key " + name)) % N
    return key, multiply(key, G)


KEY, PUBLIC = test_key(b"1")
OTHER_KEY, _ = test_key(b"2")

# The first attempts that give the forms which the names say. Another key needs others.
HIGH_BIT_R, SHORT_S, SHORT_R = 3, 59, 628


def bind(operation, nonce):
    return sha256(b"Pyloros operation binding v1\x00" + nonce + sha256(operation))


def challenge(operation=LOGIN, nonce=NONCE, exporter=E, profile=1, use=b"get"):
    return sha256(b"Pyloros native WebAuthn " + use + b" v1\x00" + bytes([profile])
                  + bind(operation, nonce) + exporter)


def client_data(value, kind="webauthn.get", origin=ORIGIN, cross_origin="false"):
    """The serialization of section 5.8.1.1 of WebAuthn: this order, no spaces."""
    text = base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
    return ('{"type":"%s","challenge":"%s","origin":"%s","crossOrigin":%s}'
            % (kind, text, origin, cross_origin)).encode("ascii")


W = challenge()
CLIENT_DATA = client_data(W)

# A registration, and the approval with the new key that ends it.
CREATE_W = challenge(REGISTRATION, use=b"create")
CREATE_CLIENT_DATA = client_data(CREATE_W, kind="webauthn.create")
TEST_W = challenge(REGISTRATION, NEXT_NONCE)
TEST_CLIENT_DATA = client_data(TEST_W)

CREDENTIAL_ID = sha256(b"Pyloros test credential 1")
LONGEST_CREDENTIAL_ID = (CREDENTIAL_ID * 32)[:1023]
AAGUID = sha256(b"Pyloros test authenticator")[:16]


def cose_key(x=PUBLIC[0], y=PUBLIC[1]):
    """ES256 in the canonical form of CTAP2, always 77 bytes: {1: 2, 3: -7, -1: 1, -2: x, -3: y}."""
    return (b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + x.to_bytes(32, "big")
            + b"\x22\x58\x20" + y.to_bytes(32, "big"))


def authenticator_data(rp_id_hash=sha256(RP_ID.encode("ascii")), flags=GOOD, counter=0, rest=b""):
    return rp_id_hash + bytes([flags]) + counter.to_bytes(4, "big") + rest


def signed(data, client=CLIENT_DATA, key=KEY, attempt=0):
    return sign(key, data + sha256(client), attempt)


def logins():
    """Yields name, accepted, authenticator data and signature."""
    good = authenticator_data()
    r, s = signed(good)

    def other_data(name, data, accepted=False):
        return name, accepted, data, der(*signed(data))

    def other_client(name, client):
        return name, False, good, der(*signed(good, client))

    yield "valid", True, good, der(r, s)

    rp_id_hash = good[:32]
    yield other_data("another RP ID", authenticator_data(sha256(b"example.invalid")))
    yield other_data("RP ID hash, first byte", authenticator_data(bytes([rp_id_hash[0] ^ 1]) + rp_id_hash[1:]))
    yield other_data("RP ID hash, last byte", authenticator_data(rp_id_hash[:-1] + bytes([rp_id_hash[-1] ^ 1])))

    yield other_data("no user presence", authenticator_data(flags=USER_VERIFIED))
    yield other_data("no user verification", authenticator_data(flags=USER_PRESENT))
    yield other_data("no flags", authenticator_data(flags=0))
    yield other_data("backup eligible", authenticator_data(flags=GOOD | BACKUP_ELIGIBLE))
    yield other_data("backed up", authenticator_data(flags=GOOD | BACKUP_ELIGIBLE | BACKED_UP))
    yield other_data("backed up but not eligible", authenticator_data(flags=GOOD | BACKED_UP))
    yield other_data("reserved flag 1", authenticator_data(flags=GOOD | 0x02))
    yield other_data("reserved flag 5", authenticator_data(flags=GOOD | 0x20))

    yield other_data("attested data flag without data", authenticator_data(flags=GOOD | ATTESTED_DATA))
    yield other_data("extension flag without data", authenticator_data(flags=GOOD | EXTENSIONS))
    yield other_data("extension data", authenticator_data(flags=GOOD | EXTENSIONS, rest=b"\xa0"))
    yield other_data("one byte more", authenticator_data(rest=b"\x00"))
    yield other_data("one byte less", good[:-1])
    yield other_data("no authenticator data", b"")

    yield other_data("counter 1", authenticator_data(counter=1), accepted=True)
    yield other_data("highest counter", authenticator_data(counter=0xFFFFFFFF), accepted=True)

    yield other_client("another profile", client_data(challenge(profile=2)))
    yield other_client("another account", client_data(challenge(LOGIN.replace(b"\x02\x05alice", b"\x02\x05carol"))))
    yield other_client("another nonce", client_data(challenge(nonce=NEXT_NONCE)))
    yield other_client("another connection", client_data(challenge(exporter=E[:-1] + b"\x3e")))
    yield other_client("test approval of a registration", TEST_CLIENT_DATA)
    yield other_client("the bound operation itself as the challenge", client_data(bind(LOGIN, NONCE)))
    yield other_client("type of a registration", client_data(W, kind="webauthn.create"))
    yield other_client("another origin", client_data(W, origin="https://example.invalid"))
    yield other_client("cross-origin", client_data(W, cross_origin="true"))
    yield other_client("client data with a space", CLIENT_DATA.replace(b",", b", ", 1))

    yield "another key", False, good, der(*signed(good, key=OTHER_KEY))
    yield "signature without the client data", False, good, der(*sign(KEY, good))
    yield "signature of other authenticator data", False, good, der(*signed(authenticator_data(counter=1)))

    yield "high s", True, good, der(r, N - s)
    short = signed(good, attempt=SHORT_R)
    assert short[0] < 1 << 248, "this attempt gives no short r"
    yield "short r", True, good, der(*short)
    short = signed(good, attempt=SHORT_S)
    assert short[1] < 1 << 248, "this attempt gives no short s"
    yield "short s", True, good, der(*short)

    yield "r is zero", False, good, der(0, s)
    yield "s is zero", False, good, der(r, 0)
    yield "r plus the group order", False, good, der(r + N, s)
    yield "s plus the group order", False, good, der(r, s + N)
    long_r, long_s = signed(good, attempt=HIGH_BIT_R)
    assert long_r >> 255, "this attempt gives no r with the highest bit"
    yield "negative r", False, good, field(0x30, field(0x02, long_r.to_bytes(32, "big")) + integer(long_s))
    yield "needless zero byte", False, good, field(0x30, field(0x02, b"\x00" + integer(r)[2:]) + integer(s))
    body = integer(r) + integer(s)
    yield "needless long length", False, good, b"\x30\x81" + bytes([len(body)]) + body
    yield "third number", False, good, field(0x30, body + integer(1))
    yield "byte after the signature", False, good, der(r, s) + b"\x00"
    yield "last byte missing", False, good, der(r, s)[:-1]
    yield "set instead of a sequence", False, good, field(0x31, body)
    yield "r and s without DER", False, good, r.to_bytes(32, "big") + s.to_bytes(32, "big")
    yield "no signature", False, good, b""


def test_approvals():
    """Yields name, accepted and signature, all over the valid authenticator data."""
    good = authenticator_data()
    yield "valid", True, der(*signed(good, TEST_CLIENT_DATA))
    yield "approval of a login", False, der(*signed(good))
    yield "nonce of the registration", False, der(*signed(good, client_data(challenge(REGISTRATION))))
    yield "challenge of the registration", False, der(*signed(good, client_data(CREATE_W)))
    yield "client data of the registration", False, der(*signed(good, CREATE_CLIENT_DATA))


def registrations():
    """Yields name, accepted and authenticator data. Nothing signs them without an attestation."""
    def data(key=cose_key(), flags=GOOD | ATTESTED_DATA, credential=CREDENTIAL_ID, size=None, aaguid=AAGUID,
             rest=b"", **others):
        length = len(credential) if size is None else size
        return authenticator_data(flags=flags, rest=aaguid + length.to_bytes(2, "big") + credential + key + rest,
                                  **others)

    def damaged(old, new):
        key = cose_key()
        assert key.count(old) == 1
        return data(key.replace(old, new))

    yield "valid", True, data()
    yield "another counter", True, data(counter=5)
    yield "AAGUID of zeros", True, data(aaguid=bytes(16))
    yield "shortest credential ID", True, data(credential=CREDENTIAL_ID[:1])
    yield "longest credential ID", True, data(credential=LONGEST_CREDENTIAL_ID)
    yield "another RP ID", False, data(rp_id_hash=sha256(b"example.invalid"))

    with_data = GOOD | ATTESTED_DATA
    for name, flags in (("no user presence", with_data & ~USER_PRESENT),
                        ("no user verification", with_data & ~USER_VERIFIED),
                        ("backup eligible", with_data | BACKUP_ELIGIBLE),
                        ("backed up", with_data | BACKUP_ELIGIBLE | BACKED_UP),
                        ("reserved flag 1", with_data | 0x02),
                        ("reserved flag 5", with_data | 0x20),
                        ("data without its flag", GOOD),
                        ("extension flag without data", with_data | EXTENSIONS)):
        yield name, False, data(flags=flags)
    yield "extension data", False, data(flags=with_data | EXTENSIONS, rest=b"\xa0")
    yield "flag without data", False, authenticator_data(flags=with_data)

    yield "no credential ID", False, data(credential=b"")
    yield "credential ID over the limit", False, data(credential=LONGEST_CREDENTIAL_ID + b"\x00")
    yield "credential ID one byte too short", False, data(size=len(CREDENTIAL_ID) - 1)
    yield "credential ID one byte too long", False, data(size=len(CREDENTIAL_ID) + 1)
    yield "credential ID past the end", False, data(size=0xFFFF)

    x, y = cose_key()[10:42], cose_key()[45:]
    yield "another algorithm", False, damaged(b"\x03\x26", b"\x03\x27")
    yield "another curve", False, damaged(b"\x20\x01", b"\x20\x02")
    yield "another key type", False, damaged(b"\xa5\x01\x02", b"\xa5\x01\x01")
    yield "an RSA key", False, data(b"\xa4\x01\x03\x03\x39\x01\x00\x20\x59\x01\x00" + b"\xc5" * 256
                                    + b"\x21\x43\x01\x00\x01")
    yield "y before x", False, data(cose_key()[:7] + b"\x22\x58\x20" + y + b"\x21\x58\x20" + x)
    yield "needless long number", False, damaged(b"\xa5\x01\x02", b"\xa5\x01\x18\x02")
    yield "one more field", False, damaged(b"\xa5\x01\x02", b"\xa6\x01\x02\x02\x41\x00")
    yield "compressed point", False, data(cose_key()[:42] + (b"\x22\xf5" if PUBLIC[1] & 1 else b"\x22\xf4"))
    yield "point not on the curve", False, data(cose_key(y=PUBLIC[1] ^ 1))
    yield "x is the prime", False, data(cose_key(x=P))
    yield "point of zeros", False, data(cose_key(0, 0))
    yield "byte after the key", False, data(rest=b"\x00")
    yield "last byte missing", False, data()[:-1]


def header():
    lines = [
        "// Written by tests/hello_vectors.py. Do not edit.",
        "#pragma once",
        "",
        "#include <array>",
        "#include <string_view>",
        "",
        "namespace hello_vectors {",
        "",
        "// Binary values are in hex.",
    ]

    def constant(name, value):
        lines.append('inline constexpr std::string_view %s = "%s";' % (name, value))

    def text(name, value):
        lines.extend(["inline constexpr std::string_view %s =" % name, '    R"(%s)";' % value.decode("ascii")])

    def table(comment, name, kind, fields, rows):
        lines.extend(["", comment, "struct %s {" % kind, "    std::string_view name;", "    bool accepted;"])
        lines.extend("    std::string_view %s;" % field for field in fields)
        lines.extend(["};", "", "inline constexpr std::array %s{" % name])
        for row in rows:
            lines.append('    %s{"%s", %s,' % (kind, row[0], "true" if row[1] else "false"))
            values = ['"%s"' % value.hex() for value in row[2:]]
            lines.append("        " + ",\n        ".join(values) + "},")
        lines.append("};")

    constant("rp_id", RP_ID)
    constant("origin", ORIGIN)
    constant("credential_id", CREDENTIAL_ID.hex())
    constant("public_x", "%064x" % PUBLIC[0])
    constant("public_y", "%064x" % PUBLIC[1])
    constant("tls_exporter", E.hex())
    lines += ["", "// A login."]
    constant("login_operation", LOGIN.hex())
    constant("login_nonce", NONCE.hex())
    constant("login_challenge", W.hex())
    text("login_client_data", CLIENT_DATA)
    lines += ["", "// A registration, and the test approval with the new key that ends it."]
    constant("registration_operation", REGISTRATION.hex())
    constant("registration_nonce", NONCE.hex())
    constant("registration_challenge", CREATE_W.hex())
    text("registration_client_data", CREATE_CLIENT_DATA)
    constant("test_approval_nonce", NEXT_NONCE.hex())
    constant("test_approval_challenge", TEST_W.hex())
    text("test_approval_client_data", TEST_CLIENT_DATA)

    table("// What Windows returns for a login.", "logins", "Login",
          ["authenticator_data", "signature"], logins())
    table("// What Windows returns for a new key. An accepted one still needs the test approval.",
          "registrations", "Registration", ["authenticator_data"], registrations())
    table("// What Windows returns for the test approval. The authenticator data is that of the valid login.",
          "test_approvals", "TestApproval", ["signature"], test_approvals())
    return "\n".join(lines + ["", "}  // namespace hello_vectors", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only compare the file")
    parser.add_argument("file", type=pathlib.Path, nargs="?",
                        default=pathlib.Path(__file__).with_name("hello_vectors.hpp"))
    options = parser.parse_args()
    if options.check:
        if options.file.read_text(encoding="ascii") != header():
            sys.exit("%s is not what this script writes" % options.file)
    else:
        options.file.write_text(header(), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
