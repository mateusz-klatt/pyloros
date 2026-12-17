#pragma once

#include "pyloros/emv.hpp"
#include "pyloros/piv.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pyloros::token {

using Bytes = std::vector<std::uint8_t>;
using Challenge = piv::Challenge;
using Exchange = std::function<Bytes(std::span<const std::uint8_t>)>;

// Versioned domain-separation prefix used to derive the 4-byte EMV
// Unpredictable Number (tag 9F37) deterministically from a 32-byte challenge:
//   emv_challenge = SHA-256("Pyloros EMV authentication v1\0" || challenge)[0..4]
inline constexpr std::string_view emv_challenge_context{"Pyloros EMV authentication v1\0", 30};

enum class Kind {
    piv_p256,
    emv_mastercard_cda,
    emv_visa_fdda,
};

// Stable profile bits shared with the remote reader and the C ABI.
inline constexpr std::uint32_t mask_piv_p256 = 1U;
inline constexpr std::uint32_t mask_emv_mastercard_cda = 2U;
inline constexpr std::uint32_t mask_emv_visa_fdda = 4U;
inline constexpr std::uint32_t mask_all = mask_piv_p256 | mask_emv_mastercard_cda | mask_emv_visa_fdda;

[[nodiscard]] constexpr bool valid_kind_mask(std::uint32_t mask) noexcept
{
    return mask != 0 && (mask & ~mask_all) == 0;
}

class ProfileDenied final : public std::runtime_error {
public:
    ProfileDenied() : std::runtime_error("Token profile denied") {}
};

struct EnrolledKey {
    Kind kind{Kind::piv_p256};
    std::variant<piv::P256PublicKey, emv::RsaPublicKey> public_key;
};

struct Proof {
    Kind kind{Kind::piv_p256};
    Bytes signature;
    Bytes card_authentication_data;
};

// Stable ASCII wire/storage identifiers: "piv-p256", "emv-mastercard-cda", "emv-visa-fdda".
[[nodiscard]] std::string_view kind_name(Kind kind) noexcept;
[[nodiscard]] Kind parse_kind(std::string_view name);

// Deterministically derive the 4-byte EMV challenge from a fresh 32-byte challenge.
[[nodiscard]] emv::Challenge derive_emv_challenge(const Challenge& challenge);

// Parse and serialize SubjectPublicKeyInfo PEM keys for a specific token kind.
[[nodiscard]] EnrolledKey parse_public_key_pem(Kind kind, std::string_view pem);
[[nodiscard]] std::string write_public_key_pem(const EnrolledKey& key);

// Extract an EMV card's ICC public key along with its automatically detected
// credential kind (emv_mastercard_cda or emv_visa_fdda) in one card session.
[[nodiscard]] EnrolledKey extract_emv_key(const Exchange& exchange,
                                          const Challenge& challenge,
                                          const emv::AuthorityLookup& lookup = emv::demo_authority);

// Auto-detect the presented token on one active PC/SC card session without CA keys:
// 1. Send SELECT PIV AID; if status is 90 00, sign challenge with PIV slot 9E (P-256).
//    Any failure after SELECT 90 00 fails closed without falling back to EMV.
// 2. Otherwise collect an EMV Mastercard CDA or Visa fDDA proof over derive_emv_challenge(challenge).
// The first detected profile must be allowed. Otherwise throw ProfileDenied
// before authentication or EMV processing, without trying another application.
[[nodiscard]] Proof sign_challenge(const Exchange& exchange, const Challenge& challenge,
                                   std::uint32_t allowed_token_kinds = mask_all);

// Verify a proof against one enrolled key and the client's 32-byte challenge.
// Throws std::runtime_error on any kind mismatch or verification failure.
void verify_proof(const EnrolledKey& key, const Challenge& challenge, const Proof& proof);

// Verify a proof against all enrolled keys for an account (e.g. Walletmor Mastercard,
// YubiKey PIV and backup Visa interchangeably). Returns true if any matching key verifies.
[[nodiscard]] bool verify_any_key(std::span<const EnrolledKey> keys,
                                  const Challenge& challenge,
                                  const Proof& proof);

} // namespace pyloros::token
