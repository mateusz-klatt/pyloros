#pragma once

#include <array>
#include <cstdint>
#include <ctime>
#include <span>
#include <string>
#include <vector>

// Proof that a login key was made inside a TPM and cannot leave it. The TPM signs this statement
// with a second key, the attestation key. There are two reasons to trust that key, and one function
// for each of them:
//  - verify_with_key: the caller makes the TPM prove that it has the key (credential activation).
//  - verify_with_certificates: an authority says so in a certificate. This is the WebAuthn
//    attestation statement format "tpm".
// A prototype for Pyloros 1.7.0: nothing uses it yet.
//
// The login key is an ES256 key, and the attestation key signs with RSASSA (PKCS #1 v1.5) and
// SHA-256. Everything else is refused, and no setting allows SHA-1. If a proof is not valid, both
// functions throw std::runtime_error with the reason. A valid proof does not show who used the
// login key or for what.
namespace pyloros::tpm_attestation {

using Bytes = std::vector<std::uint8_t>;

// The name of a key in the TPM: 000b and the SHA-256 of its public area.
using Name = std::array<std::uint8_t, 34>;

// A point on the curve P-256.
struct LoginKey {
    std::array<std::uint8_t, 32> x{};
    std::array<std::uint8_t, 32> y{};
};

// What the TPM says about the login key.
struct Evidence {
    Bytes public_area;  // TPMT_PUBLIC of the login key
    Bytes certify_info; // TPMS_ATTEST, from TPM2_Certify
    Bytes signature;    // By the attestation key, over certify_info
};

// attestation_area is the TPMT_PUBLIC of the attestation key. The function checks that the TPM made
// this key and signs only its own statements with it.
// challenge is the extraData of TPM2_Certify. The caller must choose a new one for every registration.
//
// Returns the name of the attestation key, made from the same bytes. The proof is complete only when
// the TPM has also activated a credential for exactly this name (TPM2_MakeCredential and
// TPM2_ActivateCredential) with an endorsement key that the caller trusts.
[[nodiscard]] Name verify_with_key(const Evidence& evidence, std::span<const std::uint8_t> attestation_area,
                                   const LoginKey& login_key, const std::array<std::uint8_t, 32>& challenge);

// Encrypted credential-activation challenge (TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET) bound to both
// the TPM's RSA endorsement key and the validated RSA attestation key (K5-K8).
struct ActivationChallenge {
    std::array<std::uint8_t, 32> secret{};
    Bytes blob;
};

// Validate canonical DER SubjectPublicKeyInfo of an RSA 2048..4096 endorsement key (exponent 65537)
// and return its SHA-256 fingerprint (K1, K2).
[[nodiscard]] std::array<std::uint8_t, 32> endorsement_key_sha256(
    std::span<const std::uint8_t> endorsement_spki_der);

// Verify that the endorsement certificate chain leads from endorsement_spki_der to one of trusted_roots
// at the given time, ignoring system roots (K3, K4).
void verify_endorsement_certificates(std::span<const std::uint8_t> endorsement_spki_der,
                                     std::span<const Bytes> certificates,
                                     std::span<const Bytes> trusted_roots,
                                     std::time_t time);

// Validate endorsement_spki_der and attestation_area (K5-K7) before generating a fresh 32-byte secret
// and building the raw TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET challenge for TPM2_ActivateCredential.
[[nodiscard]] ActivationChallenge make_credential_challenge(
    std::span<const std::uint8_t> endorsement_spki_der,
    std::span<const std::uint8_t> attestation_area);

// The values that Windows returns one by one in WEBAUTHN_COMMON_ATTESTATION, unchanged.
struct Statement {
    std::string version;
    std::int32_t algorithm = 0;      // COSE number
    std::vector<Bytes> certificates; // DER, the one of the attestation key first
    Evidence evidence;
};

// The evidence must be for the key in the authenticator data, and for exactly this authenticator
// data and client data hash. The certificates must lead to one of the trusted roots (DER) at the
// given time. The roots of the system do not count, and nobody checks whether a certificate was
// revoked. The authority must give certificates only to attestation keys in real TPMs.
//
// The caller must check the relying party ID, user presence (UP), user verification (UV), the
// backup flags (BE and BS), the counter, the AAGUID and the challenge in the client data.
void verify_with_certificates(const Statement& statement, std::span<const std::uint8_t> authenticator_data,
                              const std::array<std::uint8_t, 32>& client_data_hash,
                              std::span<const Bytes> trusted_roots, std::time_t time);

} // namespace pyloros::tpm_attestation
