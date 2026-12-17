#include "pyloros/token.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace pyloros::token {
namespace {

constexpr std::size_t max_short_response_size = 258;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool is_piv_selected(std::span<const std::uint8_t> response) noexcept
{
    return response.size() >= 2 && response.size() <= max_short_response_size
        && response[response.size() - 2] == 0x90 && response[response.size() - 1] == 0x00;
}

emv::Profile emv_profile_for(Kind kind) noexcept
{
    return kind == Kind::emv_visa_fdda ? emv::Profile::visa_fdda : emv::Profile::mastercard_cda;
}

} // namespace

std::string_view kind_name(Kind kind) noexcept
{
    if (kind == Kind::piv_p256) {
        return "piv-p256";
    }
    if (kind == Kind::emv_mastercard_cda) {
        return "emv-mastercard-cda";
    }
    return "emv-visa-fdda";
}

Kind parse_kind(std::string_view name)
{
    if (name == "piv-p256") {
        return Kind::piv_p256;
    }
    if (name == "emv-mastercard-cda") {
        return Kind::emv_mastercard_cda;
    }
    if (name == "emv-visa-fdda") {
        return Kind::emv_visa_fdda;
    }
    throw std::runtime_error("Unsupported token credential kind");
}

emv::Challenge derive_emv_challenge(const Challenge& challenge)
{
    std::array<std::uint8_t, emv_challenge_context.size() + sizeof(Challenge)> input{};
    std::ranges::transform(emv_challenge_context, input.begin(),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
    std::ranges::copy(challenge, input.begin() + static_cast<std::ptrdiff_t>(emv_challenge_context.size()));

    std::array<std::uint8_t, 32> digest{};
    unsigned int length = 0;
    require(EVP_Digest(input.data(), input.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not derive EMV challenge digest");
    require(length == digest.size(), "Unexpected EMV challenge digest length");

    emv::Challenge derived{};
    std::ranges::copy(std::span(digest).first(derived.size()), derived.begin());
    return derived;
}

EnrolledKey parse_public_key_pem(Kind kind, std::string_view pem)
{
    if (kind == Kind::piv_p256) {
        return {kind, piv::read_public_key_pem(pem)};
    }
    return {kind, emv::read_public_key(pem)};
}

std::string write_public_key_pem(const EnrolledKey& key)
{
    if (key.kind == Kind::piv_p256) {
        require(std::holds_alternative<piv::P256PublicKey>(key.public_key),
                "PIV enrolled key does not hold a P-256 public key");
        return piv::write_public_key_pem(std::get<piv::P256PublicKey>(key.public_key));
    }
    require(std::holds_alternative<emv::RsaPublicKey>(key.public_key),
            "EMV enrolled key does not hold an RSA public key");
    return emv::write_public_key(std::get<emv::RsaPublicKey>(key.public_key));
}

EnrolledKey extract_emv_key(const Exchange& exchange,
                            const Challenge& challenge,
                            const emv::AuthorityLookup& lookup)
{
    require(static_cast<bool>(exchange), "Missing token APDU exchange callback");
    auto extracted = emv::extract_key(exchange, derive_emv_challenge(challenge), lookup);
    const auto kind = extracted.profile == emv::Profile::visa_fdda ? Kind::emv_visa_fdda
                                                                   : Kind::emv_mastercard_cda;
    return {kind, std::move(extracted.public_key)};
}

Proof sign_challenge(const Exchange& exchange, const Challenge& challenge, std::uint32_t allowed_token_kinds)
{
    require(static_cast<bool>(exchange), "Missing token APDU exchange callback");
    if (!valid_kind_mask(allowed_token_kinds)) {
        throw ProfileDenied{};
    }
    const auto select_reply = exchange(piv::build_select_command());
    if (is_piv_selected(select_reply)) {
        if ((allowed_token_kinds & mask_piv_p256) == 0) {
            throw ProfileDenied{};
        }
        const auto auth_reply = exchange(piv::build_authenticate_command(challenge));
        return {Kind::piv_p256, piv::parse_authenticate_response(auth_reply), {}};
    }

    if ((allowed_token_kinds & (mask_emv_mastercard_cda | mask_emv_visa_fdda)) == 0) {
        throw ProfileDenied{};
    }
    const auto emv_challenge = derive_emv_challenge(challenge);
    auto emv_proof = emv::collect_proof(exchange, emv_challenge, [allowed_token_kinds](emv::Profile profile) {
        const auto bit = profile == emv::Profile::visa_fdda ? mask_emv_visa_fdda : mask_emv_mastercard_cda;
        if ((allowed_token_kinds & bit) == 0) {
            throw ProfileDenied{};
        }
    });
    const auto kind = emv_proof.profile == emv::Profile::visa_fdda ? Kind::emv_visa_fdda
                                                                   : Kind::emv_mastercard_cda;
    return {kind, std::move(emv_proof.signature), std::move(emv_proof.card_authentication_data)};
}

void verify_proof(const EnrolledKey& key, const Challenge& challenge, const Proof& proof)
{
    require(key.kind == proof.kind, "Token proof kind does not match enrolled key");
    if (proof.kind == Kind::piv_p256) {
        require(proof.card_authentication_data.empty(), "Unexpected card authentication data for PIV proof");
        require(std::holds_alternative<piv::P256PublicKey>(key.public_key),
                "PIV enrolled key does not hold a P-256 public key");
        piv::verify_signature(std::get<piv::P256PublicKey>(key.public_key), challenge, proof.signature);
        return;
    }

    require(std::holds_alternative<emv::RsaPublicKey>(key.public_key),
            "EMV enrolled key does not hold an RSA public key");
    const auto emv_challenge = derive_emv_challenge(challenge);
    emv::verify_challenge(std::get<emv::RsaPublicKey>(key.public_key), emv_challenge,
                          emv::Proof{emv_profile_for(proof.kind), proof.signature, proof.card_authentication_data});
}

bool verify_any_key(std::span<const EnrolledKey> keys, const Challenge& challenge, const Proof& proof)
{
    for (const auto& key : keys) {
        if (key.kind != proof.kind) {
            continue;
        }
        try {
            verify_proof(key, challenge, proof);
            return true;
        } catch (const std::runtime_error&) {
            // Try remaining enrolled keys of the same token kind.
        }
    }
    return false;
}

} // namespace pyloros::token
