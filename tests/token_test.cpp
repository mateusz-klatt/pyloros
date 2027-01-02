#include "emv_fixture.hpp"
#include "pyloros/token.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using pyloros::emv::Profile;
using pyloros::token::Bytes;
using pyloros::token::Challenge;
using pyloros::token::EnrolledKey;
using pyloros::token::Kind;
using pyloros::token::Proof;
using pyloros::token::derive_emv_challenge;
using pyloros::token::extract_emv_key;
using pyloros::token::kind_name;
using pyloros::token::parse_kind;
using pyloros::token::parse_public_key_pem;
using pyloros::token::sign_challenge;
using pyloros::token::verify_any_key;
using pyloros::token::verify_proof;
using pyloros::token::write_public_key_pem;

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Operation>
void expect_throws(Operation operation, std::string_view expected_substr)
{
    try {
        operation();
    } catch (const std::runtime_error& error) {
        if (std::string_view(error.what()).find(expected_substr) != std::string_view::npos) {
            return;
        }
        throw std::runtime_error(std::string("Unexpected error: ") + error.what());
    }
    throw std::runtime_error(std::string("Expected error containing: ") + std::string(expected_substr));
}

PkeyPtr make_p256_key()
{
    PkeyPtr key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    require(key != nullptr, "Failed to generate test P-256 key");
    return key;
}

std::string to_pem(EVP_PKEY* key)
{
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to serialize P-256 PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    require(size > 0, "Empty P-256 PEM");
    return {data, static_cast<std::size_t>(size)};
}

Bytes sign_p256_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), &EVP_PKEY_CTX_free);
    require(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
                && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
            "Failed to initialize P-256 signer");
    std::size_t len = 0;
    require(EVP_PKEY_sign(ctx.get(), nullptr, &len, digest.data(), digest.size()) == 1,
            "Failed to measure P-256 signature");
    Bytes sig(len);
    require(EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), digest.size()) == 1,
            "Failed to sign P-256 digest");
    sig.resize(len);
    return sig;
}

Bytes wrap_piv_sig(std::span<const std::uint8_t> sig)
{
    Bytes reply{0x7c, static_cast<std::uint8_t>(sig.size() + 2), 0x82, static_cast<std::uint8_t>(sig.size())};
    reply.insert(reply.end(), sig.begin(), sig.end());
    reply.push_back(0x90);
    reply.push_back(0x00);
    return reply;
}

// Find a 32-byte challenge whose derived 4-byte EMV challenge equals emv_fixture::challenge()
// isn't needed for synthetic tests — instead verify that derive_emv_challenge matches SHA-256
// and build an EMV fixture whose GPO/CDOL accepts our derived challenge, OR test EMV crypto
// with a real synthetic RSA key + signature matching the derived 4-byte challenge!
// Even cleaner: generate an ephemeral 1024-bit RSA key or use emv_fixture::challenge() by
// verifying the exact derived challenge directly! Wait: let's sign real Mastercard CDA and
// Visa fDDA proofs over derive_emv_challenge(challenge_32) using OpenSSL RSA private key!
struct SyntheticEmvCard {
    PkeyPtr rsa_key{nullptr, &EVP_PKEY_free};
    pyloros::emv::RsaPublicKey public_key;

    SyntheticEmvCard() : rsa_key(EVP_RSA_gen(1024), &EVP_PKEY_free)
    {
        require(rsa_key != nullptr, "Failed to generate synthetic EMV RSA key");
        BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
        require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), rsa_key.get()) == 1,
                "Failed to serialize synthetic EMV RSA PEM");
        const char* data = nullptr;
        const auto size = BIO_get_mem_data(bio.get(), &data);
        require(size > 0, "Empty synthetic EMV RSA PEM");
        public_key = pyloros::emv::read_public_key({data, static_cast<std::size_t>(size)});
    }

    Bytes raw_rsa_sign(std::span<const std::uint8_t> block) const
    {
        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        require(EVP_PKEY_get_bn_param(rsa_key.get(), "n", &raw_n) == 1, "Missing RSA n");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n(raw_n, &BN_free);
        require(EVP_PKEY_get_bn_param(rsa_key.get(), "d", &raw_d) == 1, "Missing RSA d");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> d(raw_d, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> sig_bn(BN_new(), &BN_free);
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), &BN_CTX_free);
        require(m != nullptr && sig_bn != nullptr && ctx != nullptr
                    && BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
                "Raw RSA signing failed");
        Bytes sig(public_key.modulus.size());
        require(BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
                    == static_cast<int>(sig.size()),
                "Raw RSA serialization failed");
        return sig;
    }

    // The last 21 bytes of a block are the hash and the trailer.
    std::size_t hash_offset() const { return public_key.modulus.size() - 21; }

    // What the card signs, still without the hash.
    Bytes dynamic_block(std::uint8_t format, const Bytes& dynamic_data) const
    {
        require(4 + dynamic_data.size() <= hash_offset(), "Dynamic data too large for synthetic key");
        Bytes block(public_key.modulus.size(), 0xbb);
        block[0] = 0x6a;
        block[1] = format;
        block[2] = 0x01; // SHA-1
        block[3] = static_cast<std::uint8_t>(dynamic_data.size());
        std::ranges::copy(dynamic_data, block.begin() + 4);
        block.back() = 0xbc;
        return block;
    }

    Bytes sign_block(Bytes block, const Bytes& context_tail) const
    {
        const auto hash = block.begin() + static_cast<std::ptrdiff_t>(hash_offset());
        Bytes to_hash(block.begin() + 1, hash);
        to_hash.insert(to_hash.end(), context_tail.begin(), context_tail.end());
        std::array<std::uint8_t, 20> sha1{};
        require(EVP_Q_digest(nullptr, "SHA1", nullptr, to_hash.data(), to_hash.size(), sha1.data(), nullptr) == 1,
                "SHA-1 failed");
        std::ranges::copy(sha1, hash);
        return raw_rsa_sign(block);
    }

    Bytes build_dynamic_signature(std::uint8_t format, const Bytes& dynamic_data,
                                  const Bytes& context_tail) const
    {
        return sign_block(dynamic_block(format, dynamic_data), context_tail);
    }

    std::vector<Bytes> mastercard_replies(const pyloros::emv::Challenge& un) const
    {
        // Minimal valid Mastercard CDA dynamic payload: len=4, dyn_num(4), CID=0x80, cryptogram(8), tx_hash(20).
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const Bytes context(un.begin(), un.end());
        const auto sig = build_dynamic_signature(0x05, dyn, context);

        auto replies = emv_fixture::replies(Profile::mastercard_cda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                     emv_fixture::tlv("9F4B", sig)})));
        return replies;
    }

    std::vector<Bytes> visa_replies(const pyloros::emv::Challenge& un) const
    {
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        // Demo amount (6 zero bytes) + demo currency (0x09, 0x85) + card_auth_data.
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        const auto sig = build_dynamic_signature(0x95, dyn, context);

        auto replies = emv_fixture::replies(Profile::visa_fdda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                     emv_fixture::tlv("9F69", card_auth_data)})));
        return replies;
    }
};

void test_kinds_and_pem_roundtrips()
{
    require(kind_name(Kind::piv_p256) == "piv-p256", "Wrong PIV kind name");
    require(kind_name(Kind::emv_mastercard_cda) == "emv-mastercard-cda", "Wrong Mastercard kind name");
    require(kind_name(Kind::emv_visa_fdda) == "emv-visa-fdda", "Wrong Visa kind name");
    require(parse_kind("piv-p256") == Kind::piv_p256, "Failed to parse PIV kind");
    require(parse_kind("emv-mastercard-cda") == Kind::emv_mastercard_cda, "Failed to parse Mastercard kind");
    require(parse_kind("emv-visa-fdda") == Kind::emv_visa_fdda, "Failed to parse Visa kind");
    expect_throws([] { static_cast<void>(parse_kind("uid-legacy")); }, "Unsupported token credential kind");

    const auto piv_evp = make_p256_key();
    const auto piv_pem = to_pem(piv_evp.get());
    const auto piv_enrolled = parse_public_key_pem(Kind::piv_p256, piv_pem);
    require(piv_enrolled.kind == Kind::piv_p256
                && write_public_key_pem(piv_enrolled) == piv_pem,
            "PIV PEM round-trip mismatch");

    const SyntheticEmvCard mc_card;
    const auto mc_pem = pyloros::emv::write_public_key(mc_card.public_key);
    const auto mc_enrolled = parse_public_key_pem(Kind::emv_mastercard_cda, mc_pem);
    require(mc_enrolled.kind == Kind::emv_mastercard_cda
                && write_public_key_pem(mc_enrolled) == mc_pem,
            "Mastercard PEM round-trip mismatch");

    const auto visa_enrolled = parse_public_key_pem(Kind::emv_visa_fdda, mc_pem);
    require(visa_enrolled.kind == Kind::emv_visa_fdda
                && write_public_key_pem(visa_enrolled) == mc_pem,
            "Visa PEM round-trip mismatch");

    // Variant/kind mismatch guards in write_public_key_pem and verify_proof.
    const EnrolledKey bad_piv_variant{Kind::piv_p256, mc_card.public_key};
    expect_throws([&] { static_cast<void>(write_public_key_pem(bad_piv_variant)); },
                  "does not hold a P-256 public key");
    const EnrolledKey bad_emv_variant{Kind::emv_mastercard_cda,
                                      std::get<pyloros::piv::P256PublicKey>(piv_enrolled.public_key)};
    expect_throws([&] { static_cast<void>(write_public_key_pem(bad_emv_variant)); },
                  "does not hold an RSA public key");
}

void test_derive_emv_challenge()
{
    Challenge c1{};
    c1[0] = 0x01;
    Challenge c2 = c1;
    c2[31] = 0x02;
    const auto d1 = derive_emv_challenge(c1);
    const auto d1_again = derive_emv_challenge(c1);
    const auto d2 = derive_emv_challenge(c2);
    require(d1 == d1_again, "EMV challenge derivation was non-deterministic");
    require(d1 != d2, "Distinct 32-byte challenges collided on EMV derivation");

    // Verify exact SHA-256("Pyloros EMV authentication v1\0" || c1)[0..4].
    std::array<std::uint8_t, 62> expected_input{};
    std::ranges::transform(pyloros::token::emv_challenge_context, expected_input.begin(),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
    std::ranges::copy(c1, expected_input.begin() + 30);
    std::array<std::uint8_t, 32> digest{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, expected_input.data(), expected_input.size(),
                         digest.data(), nullptr) == 1,
            "SHA-256 test check failed");
    require(std::ranges::equal(d1, std::span(digest).first(4)),
            "EMV challenge derivation did not match versioned SHA-256 prefix");
}

void test_denied_profiles_stop_discovery()
{
    const Challenge challenge{};
    const auto select_piv = pyloros::piv::build_select_command();
    const auto denied = [&](std::uint32_t mask, const Bytes& directory, unsigned int expected_calls) {
        unsigned int calls = 0;
        const auto exchange = [&](std::span<const std::uint8_t> cmd) -> Bytes {
            if (++calls == 1) {
                require(std::ranges::equal(cmd, select_piv), "Expected PIV selection first");
                return {0x6a, 0x82};
            }
            return directory;
        };
        try {
            static_cast<void>(sign_challenge(exchange, challenge, mask));
            throw std::runtime_error("Excluded token was allowed");
        } catch (const pyloros::token::ProfileDenied&) {
            require(calls == expected_calls, "Profile denial was too late");
        }
    };

    denied(0U, {}, 0);
    denied(pyloros::token::mask_all | 8U, {}, 0);
    denied(pyloros::token::mask_piv_p256, {}, 1);

    // Both applications are present. Do not retry with the second one if
    // the first supported application is outside this attempt's policy.
    const auto both = emv_fixture::ok(emv_fixture::hex("4F07A00000000410104F07A0000000031010"));
    denied(pyloros::token::mask_emv_visa_fdda, both, 2);
}

void test_unified_auto_detect_and_multi_key_account()
{
    const auto challenge = pyloros::piv::generate_challenge();
    auto wrong_challenge = challenge;
    wrong_challenge[0] ^= 0x80;

    // Enroll one account with ALL THREE token types: Walletmor Mastercard + YubiKey PIV + Old Visa!
    const auto yubikey_evp = make_p256_key();
    const auto other_piv_evp = make_p256_key();
    const SyntheticEmvCard walletmor_mc;
    const SyntheticEmvCard old_visa;
    const SyntheticEmvCard rogue_mc;

    const auto yubikey = parse_public_key_pem(Kind::piv_p256, to_pem(yubikey_evp.get()));
    const auto other_piv = parse_public_key_pem(Kind::piv_p256, to_pem(other_piv_evp.get()));
    const auto walletmor = parse_public_key_pem(
        Kind::emv_mastercard_cda, pyloros::emv::write_public_key(walletmor_mc.public_key));
    const auto visa = parse_public_key_pem(
        Kind::emv_visa_fdda, pyloros::emv::write_public_key(old_visa.public_key));
    const auto rogue = parse_public_key_pem(
        Kind::emv_mastercard_cda, pyloros::emv::write_public_key(rogue_mc.public_key));

    const std::vector<EnrolledKey> account_keys{other_piv, walletmor, yubikey, visa};

    const auto select_piv = pyloros::piv::build_select_command();
    const auto emv_un = derive_emv_challenge(challenge);

    // 1. Tap YubiKey (PIV slot 9E) -> auto-detect selects PIV and verifies against account_keys.
    const auto piv_exchange = [&](std::span<const std::uint8_t> cmd) -> Bytes {
        if (std::ranges::equal(cmd, select_piv)) {
            return {0x61, 0x00, 0x90, 0x00};
        }
        require(cmd.size() == 44, "Unexpected PIV authenticate APDU length");
        return wrap_piv_sig(sign_p256_digest(yubikey_evp.get(), cmd.subspan(11, 32)));
    };
    const auto piv_proof = sign_challenge(piv_exchange, challenge);
    require(piv_proof.kind == Kind::piv_p256 && piv_proof.card_authentication_data.empty(),
            "Auto-detect failed to classify PIV token");
    verify_proof(yubikey, challenge, piv_proof);
    require(verify_any_key(account_keys, challenge, piv_proof),
            "Multi-key account failed to verify enrolled YubiKey PIV");
    require(!verify_any_key(account_keys, wrong_challenge, piv_proof),
            "PIV proof verified against wrong challenge");

    // 2. Tap hand with Walletmor (Mastercard CDA) -> SELECT PIV returns 6A 82, falls into EMV CDA!
    const auto run_emv_tap = [&](const std::vector<Bytes>& emv_replies, Bytes piv_select_reply) {
        std::size_t emv_index = 0;
        bool saw_piv_select = false;
        return sign_challenge(
            [&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (!saw_piv_select) {
                    saw_piv_select = true;
                    require(std::ranges::equal(cmd, select_piv), "Auto-detect must probe PIV first");
                    return piv_select_reply;
                }
                return emv_replies.at(emv_index++);
            },
            challenge);
    };

    const auto mc_proof = run_emv_tap(walletmor_mc.mastercard_replies(emv_un), {0x6a, 0x82});
    require(mc_proof.kind == Kind::emv_mastercard_cda && mc_proof.card_authentication_data.empty(),
            "Auto-detect failed to classify Mastercard CDA token");
    verify_proof(walletmor, challenge, mc_proof);
    require(verify_any_key(account_keys, challenge, mc_proof),
            "Multi-key account failed to verify enrolled Walletmor Mastercard");
    require(!verify_any_key(account_keys, wrong_challenge, mc_proof),
            "Mastercard proof verified against wrong challenge");

    // 3. Tap old Visa (qVSDC fDDA v1) -> SELECT PIV fails, falls into EMV fDDA!
    const auto visa_proof = run_emv_tap(old_visa.visa_replies(emv_un), {0x6a, 0x82});
    require(visa_proof.kind == Kind::emv_visa_fdda && !visa_proof.card_authentication_data.empty(),
            "Auto-detect failed to classify Visa fDDA token");
    verify_proof(visa, challenge, visa_proof);
    require(verify_any_key(account_keys, challenge, visa_proof),
            "Multi-key account failed to verify enrolled old Visa");
    require(!verify_any_key(account_keys, wrong_challenge, visa_proof),
            "Visa proof verified against wrong challenge");

    // 4. Exercise every short-circuit edge of is_piv_selected (truncated <2, oversized >258, 90 01).
    for (const Bytes& non_piv_select : {Bytes{0x90}, Bytes(259, 0x00), Bytes{0x90, 0x01}}) {
        const auto mc_retry = run_emv_tap(walletmor_mc.mastercard_replies(emv_un), non_piv_select);
        require(mc_retry.kind == Kind::emv_mastercard_cda, "Non-PIV SELECT reply failed EMV fallback");
    }

    // 5. Unenrolled rogue Mastercard is rejected cleanly by verify_any_key.
    const auto rogue_proof = run_emv_tap(rogue_mc.mastercard_replies(emv_un), {0x6a, 0x82});
    require(!verify_any_key(account_keys, challenge, rogue_proof),
            "Unenrolled rogue Mastercard was accepted");
    require(!verify_any_key({}, challenge, piv_proof), "Empty key set accepted a proof");

    // 6. PIV card with empty/PIN-locked slot 9E fails closed and NEVER falls back to EMV!
    unsigned int apdu_count = 0;
    expect_throws(
        [&] {
            static_cast<void>(sign_challenge(
                [&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_count;
                    if (std::ranges::equal(cmd, select_piv)) {
                        return {0x90, 0x00};
                    }
                    return {0x69, 0x82};
                },
                challenge));
        },
        "PIV GENERAL AUTHENTICATE failed");
    require(apdu_count == 2, "Failed PIV slot fell back to EMV probing");

    // 7. UID-only card (rejects both PIV and EMV PPSE) fails closed.
    expect_throws(
        [&] {
            static_cast<void>(sign_challenge([](std::span<const std::uint8_t>) -> Bytes { return {0x6a, 0x82}; },
                                             challenge));
        },
        "EMV SELECT failed");

    // 8. Missing exchange callback and verify_proof validation guards.
    expect_throws([&] { static_cast<void>(sign_challenge({}, challenge)); }, "Missing token APDU exchange");
    expect_throws([&] { verify_proof(walletmor, challenge, piv_proof); }, "does not match enrolled key");

    auto piv_with_extra = piv_proof;
    piv_with_extra.card_authentication_data = {0x01};
    expect_throws([&] { verify_proof(yubikey, challenge, piv_with_extra); },
                  "Unexpected card authentication data");

    const EnrolledKey bad_piv_variant{Kind::piv_p256, rogue_mc.public_key};
    expect_throws([&] { verify_proof(bad_piv_variant, challenge, piv_proof); },
                  "does not hold a P-256 public key");
    const EnrolledKey bad_emv_variant{Kind::emv_mastercard_cda,
                                      std::get<pyloros::piv::P256PublicKey>(yubikey.public_key)};
    expect_throws([&] { verify_proof(bad_emv_variant, challenge, mc_proof); },
                  "does not hold an RSA public key");

    // Cross-profile check: Visa proof cannot verify against Mastercard key (even same RSA modulus).
    const EnrolledKey same_rsa_as_mc{Kind::emv_mastercard_cda, old_visa.public_key};
    expect_throws([&] { verify_proof(same_rsa_as_mc, challenge, visa_proof); },
                  "does not match enrolled key");

    // Automatic profile + key extraction for both Mastercard CDA and Visa fDDA.
    const auto synthetic_ca = [](Profile, std::span<const std::uint8_t>) { return emv_fixture::ca_key(); };
    for (const auto& [profile, expected_kind] : {std::pair{Profile::mastercard_cda, Kind::emv_mastercard_cda},
                                                 std::pair{Profile::visa_fdda, Kind::emv_visa_fdda}}) {
        const auto card_replies = emv_fixture::replies(profile);
        std::size_t idx = 0;
        const auto extracted = extract_emv_key(
            [&](std::span<const std::uint8_t>) -> Bytes { return card_replies.at(idx++); },
            challenge, synthetic_ca);
        require(extracted.kind == expected_kind
                    && std::get<pyloros::emv::RsaPublicKey>(extracted.public_key) == emv_fixture::icc_key(),
                "extract_emv_key returned wrong kind or ICC public key");
    }
    expect_throws([&] { static_cast<void>(extract_emv_key({}, challenge, synthetic_ca)); },
                  "Missing token APDU exchange");
    static_cast<void>(rogue);
}

// Each block has one wrong value. Its hash and its signature are right, so nothing else can refuse it.
void test_signed_block()
{
    const SyntheticEmvCard card;
    const pyloros::emv::Challenge challenge{0xa1, 0xb2, 0xc3, 0xd4};
    const Bytes mastercard_context(challenge.begin(), challenge.end());
    const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
    auto visa_context = mastercard_context;
    visa_context.insert(visa_context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
    visa_context.insert(visa_context.end(), card_auth_data.begin(), card_auth_data.end());
    const auto verify_mastercard = [&](const Bytes& block) {
        pyloros::emv::verify_challenge(card.public_key, challenge,
                                       {Profile::mastercard_cda, card.sign_block(block, mastercard_context), {}});
    };
    const auto verify_visa = [&](const Bytes& block) {
        pyloros::emv::verify_challenge(card.public_key, challenge,
                                       {Profile::visa_fdda, card.sign_block(block, visa_context), card_auth_data});
    };

    // Dynamic number with its length, cryptogram type, cryptogram and transaction hash.
    Bytes data{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
    data.insert(data.end(), 28, 0x55);
    const auto good = card.dynamic_block(0x05, data);
    verify_mastercard(good);
    const auto refuse = [&](std::size_t position, std::uint8_t value, std::string_view reason) {
        auto block = good;
        block[position] = value;
        expect_throws([&] { verify_mastercard(block); }, reason);
    };
    refuse(0, 0x6b, "signature header");
    refuse(1, 0x95, "signature format"); // the format of Visa
    refuse(2, 0x02, "dynamic signature digest");
    refuse(4 + data.size(), 0xba, "dynamic signature padding");
    refuse(card.hash_offset() - 1, 0xba, "dynamic signature padding");
    refuse(good.size() - 1, 0xbd, "signature trailer");

    // The number has 2 to 8 bytes, and the type has to be that of an ARQC.
    refuse(4, 1, "CDA dynamic number");
    refuse(4, 9, "CDA dynamic number");
    refuse(4, 5, "CDA payload length");
    refuse(9, 0x00, "not an ARQC");
    refuse(9, 0x40, "not an ARQC");
    refuse(9, 0xc0, "not an ARQC");
    auto longer = data;
    longer.push_back(0x55);
    expect_throws([&] { verify_mastercard(card.dynamic_block(0x05, longer)); }, "CDA payload length");
    expect_throws([&] { verify_mastercard(card.dynamic_block(0x05, {})); }, "Missing CDA dynamic data");

    // The data may fill the whole block, but no more.
    auto full = card.dynamic_block(0x95, Bytes(card.hash_offset() - 4, 0x55));
    verify_visa(full);
    ++full[3];
    expect_throws([&] { verify_visa(full); }, "dynamic data length");
}

} // namespace

int main()
{
    try {
        test_kinds_and_pem_roundtrips();
        test_derive_emv_challenge();
        test_denied_profiles_stop_discovery();
        test_unified_auto_detect_and_multi_key_account();
        test_signed_block();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
