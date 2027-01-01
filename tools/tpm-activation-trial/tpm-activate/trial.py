"""The verifier's side of the local activation trial. It prints sizes, algorithms and results, no identifiers.

Usage: trial.py <new folder> [--elevated]
Linux (WSL) makes the challenge with tpm2_makecredential, without a TPM. Nothing uses the network.
"""
import os
import struct
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

HERE = Path(__file__).resolve().parent
NAMES = {1: "fixedTPM", 2: "stClear", 4: "fixedParent", 5: "sensitiveDataOrigin", 6: "userWithAuth", 7: "adminWithPolicy",
         10: "noDA", 11: "encryptedDuplication", 16: "restricted", 17: "decrypt", 18: "sign"}


def sized(data, at):
    size = int.from_bytes(data[at:at + 2], "big")
    if at + 2 + size > len(data):
        raise ValueError("a field is longer than the data")
    return data[at + 2:at + 2 + size], at + 2 + size


def attributes(area):
    flags = int.from_bytes(area[4:8], "big")
    return {name for bit, name in NAMES.items() if flags >> bit & 1}


def rsa_area(area):
    """Returns the key in a TPMT_PUBLIC for RSA, and its signature scheme and hash."""
    kind, name_hash = struct.unpack_from("!HH", area)
    _, at = sized(area, 8)
    symmetric, scheme, scheme_hash, bits, exponent = struct.unpack_from("!HHHHI", area, at)
    modulus, end = sized(area, at + 12)
    if (kind, name_hash, symmetric) != (1, 0x0B, 0x10) or end != len(area) or len(modulus) * 8 != bits:
        raise ValueError("not an RSA signing key with a SHA-256 name")
    return rsa.RSAPublicNumbers(exponent or 65537, int.from_bytes(modulus, "big")).public_key(), scheme, scheme_hash


def bcrypt_rsa(blob):
    magic, bits, exponent_size, modulus_size = struct.unpack_from("<4sIII", blob)
    exponent = int.from_bytes(blob[24:24 + exponent_size], "big")
    modulus = int.from_bytes(blob[24 + exponent_size:24 + exponent_size + modulus_size], "big")
    return rsa.RSAPublicNumbers(exponent, modulus).public_key()


def make_credential(folder, pem, secret, name, target):
    """Runs the maintained Linux tool and returns TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET, which it writes after eight header bytes."""
    (folder / "ek.pem").write_bytes(pem)
    (folder / "secret.bin").write_bytes(secret)
    linux = "/mnt/" + folder.as_posix().replace(":", "", 1).replace("C", "c", 1)
    script = "/mnt/c" + (HERE.parent / "tpm-probe" / "env.sh").as_posix()[2:]
    command = (f". '{script}' && cd '{linux}' && tpm2_makecredential -T none -G rsa -u ek.pem -s secret.bin "
               f"-n {name.hex()} -o made.bin 2>made.log")
    (folder / "make.sh").write_text(command + "\n", encoding="ascii", newline="\n")
    done = subprocess.run(["wsl.exe", "-d", "Ubuntu", "--", "bash", linux + "/make.sh"], env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    if done.returncode:
        raise SystemExit("tpm2_makecredential failed, see made.log")
    made = (folder / "made.bin").read_bytes()
    if made[:8] != bytes.fromhex("badcc0de00000001"):
        raise SystemExit("unknown header from tpm2_makecredential")
    (folder / "made.bin").unlink()
    temporary = folder / (target + ".tmp")
    temporary.write_bytes(made[8:])
    temporary.rename(folder / target)


def certificates(folder, endorsement):
    found = {path: x509.load_der_x509_certificate(path.read_bytes()) for path in sorted(folder.glob("*.cer"))}
    numbers = endorsement.public_numbers()
    for path, one in found.items():
        key = one.public_key()
        kind = f"RSA {key.key_size}" if isinstance(key, rsa.RSAPublicKey) else f"EC {key.curve.name}"
        same = isinstance(key, rsa.RSAPublicKey) and key.public_numbers() == numbers
        signed_by = [other.name for other, parent in found.items() if parent.subject == one.issuer and issued(one, parent)]
        organisation = [a.value for a in one.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)]
        print(f"  {path.name}: {kind}, signed with {one.signature_algorithm_oid._name}, valid until {one.not_valid_after_utc.year}, "
              f"is the key that activates: {same}, issuer organisation {organisation}, issuer is here: {bool(signed_by)}, "
              f"self-signed: {one.subject == one.issuer}")


def issued(child, parent):
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def check_claim(folder, attestation):
    claim, nonce = (folder / "claim.bin").read_bytes(), (folder / "nonce.bin").read_bytes()
    magic, version, header, info_size, signature_size, public_size = struct.unpack_from("<4sIIIII", claim)
    info, rest = claim[header:header + info_size], claim[header + info_size:]
    signature, area, tail = rest[:signature_size], rest[signature_size:signature_size + public_size], rest[signature_size + public_size:]
    attestation.verify(signature, info, padding.PKCS1v15(), hashes.SHA256())
    print(f"  signature of the attestation key over certInfo: correct, SHA-256 (sizes {info_size}, {signature_size}, {public_size}, {len(tail)} left)")
    if info[:6] != b"\xffTCG\x80\x17":
        raise SystemExit("  not a TPM2_Certify structure")
    _, at = sized(info, 6)
    extra, at = sized(info, at)
    name, at = sized(info, at + 25)
    _, end = sized(info, at)
    print(f"  extraData is my nonce: {extra == nonce}; name is the certified key: {name == bytes.fromhex('000b') + sha256(area).digest()}; nothing after it: {end == len(info)}")
    print(f"  certified key: {'P-256' if area[:2] == bytes.fromhex('0023') else 'other'}, {', '.join(sorted(attributes(area)))}")


def main():
    folder = Path(sys.argv[1]).absolute()
    folder.mkdir(parents=True)
    program = HERE / "activate.exe"
    if "--elevated" in sys.argv:
        # Start-Process with RunAs shows one UAC window. The program itself opens no window.
        started = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                    f"Start-Process -Wait -WindowStyle Hidden -Verb RunAs -FilePath '{program}' -ArgumentList '\"{folder}\"'"])
    else:
        started = subprocess.Popen([str(program), str(folder)])
    limit = time.monotonic() + (180 if "--elevated" in sys.argv else 30)
    while not (folder / "ready").exists():
        if started.poll() is not None or time.monotonic() > limit:
            print((folder / "report.txt").read_text() if (folder / "report.txt").exists() else "the program did not start")
            return 1
        time.sleep(0.1)

    endorsement = bcrypt_rsa((folder / "ek.pub").read_bytes())
    area, _ = sized((folder / "binding.bin").read_bytes(), 0)
    attestation, scheme, scheme_hash = rsa_area(area)
    name = bytes.fromhex("000b") + sha256(area).digest()
    flags = attributes(area)
    good = {"fixedTPM", "fixedParent", "sensitiveDataOrigin", "restricted", "sign"} <= flags and "decrypt" not in flags
    secret = os.urandom(32)
    pem = endorsement.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    make_credential(folder, pem, secret, name, "challenge.bin")
    other = name[:-1] + bytes([name[-1] ^ 1])
    make_credential(folder, pem, secret, other, "challenge_other.bin")
    started.wait(90)

    print((folder / "report.txt").read_text())
    print("VERIFIER")
    print(f"  endorsement key: RSA {endorsement.key_size}")
    print(f"  attestation key: RSA {attestation.key_size}, scheme {scheme:#06x}, hash {scheme_hash:#06x}, attributes as required: {good} ({', '.join(sorted(flags))})")
    print(f"  Windows reports the same key name that I computed: {(folder / 'name.bin').read_bytes()[-34:] == name}")
    answer = folder / "answer.bin"
    print(f"  ACTIVATION RETURNED MY SECRET: {answer.exists() and answer.read_bytes() == secret}")
    print(f"  a challenge for another key was refused: {not (folder / 'answer_other.bin').exists()}")
    if (folder / "claim.bin").exists():
        check_claim(folder, attestation)
    print("CERTIFICATES OF THE TPM")
    certificates(folder, endorsement)
    return 0


if __name__ == "__main__":
    sys.exit(main())
