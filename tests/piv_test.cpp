#include "pyloros/piv.hpp"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using pyloros::piv::Bytes;
using pyloros::piv::Challenge;
using pyloros::piv::P256PublicKey;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Operation>
void expect_rejection(Operation operation, std::string_view expected_fragment, const char* message)
{
    try {
        operation();
    } catch (const std::runtime_error& error) {
        check(std::string_view(error.what()).find(expected_fragment) != std::string_view::npos,
              message);
        return;
    }
    throw std::runtime_error(message);
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> generate_ec_key(const char* curve)
{
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen(curve), EVP_PKEY_free);
    check(key != nullptr, "Failed to generate test EC key");
    return key;
}

std::string encode_pubkey_pem(EVP_PKEY* key, const char* conversion = nullptr)
{
    if (conversion != nullptr) {
        check(EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, conversion) == 1,
              "Failed to set EC point conversion format");
    }
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    check(bio != nullptr, "Failed to allocate PEM buffer");
    check(PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to write test public key PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    check(size > 0, "Empty test PEM");
    return {data, static_cast<std::size_t>(size)};
}

Bytes sign_digest_ecdsa(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr, "Failed to allocate ECDSA signing context");
    check(EVP_PKEY_sign_init(ctx.get()) == 1, "Failed to initialize ECDSA signing");
    check(EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1, "Failed to set SHA-256 digest");
    std::size_t length = 0;
    check(EVP_PKEY_sign(ctx.get(), nullptr, &length, digest.data(), digest.size()) == 1,
          "Failed to query ECDSA signature size");
    Bytes signature(length);
    check(EVP_PKEY_sign(ctx.get(), signature.data(), &length, digest.data(), digest.size()) == 1,
          "Failed to sign digest with test EC key");
    signature.resize(length);
    return signature;
}

Bytes wrap_piv_auth_reply(std::span<const std::uint8_t> signature)
{
    Bytes reply;
    reply.reserve(signature.size() + 6);
    reply.push_back(0x7c);
    reply.push_back(static_cast<std::uint8_t>(signature.size() + 2));
    reply.push_back(0x82);
    reply.push_back(static_cast<std::uint8_t>(signature.size()));
    reply.insert(reply.end(), signature.begin(), signature.end());
    reply.push_back(0x90);
    reply.push_back(0x00);
    return reply;
}

Bytes sha256_bytes(std::span<const std::uint8_t> input)
{
    Bytes digest(32);
    unsigned int length = 0;
    check(EVP_Digest(input.data(), input.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1
              && length == 32,
          "Failed to hash test input");
    return digest;
}

void test_challenge_and_commands()
{
    const auto first = pyloros::piv::generate_challenge();
    const auto second = pyloros::piv::generate_challenge();
    check(first != second, "Two fresh PIV challenges must not be identical");

    const auto message = pyloros::piv::authentication_message(first);
    check(message.size() == 62, "Authentication message must be 62 bytes");
    constexpr std::string_view expected_prefix{"Pyloros PIV authentication v1\0", 30};
    check(std::equal(expected_prefix.begin(), expected_prefix.end(), message.begin(),
                     [](char a, std::uint8_t b) { return static_cast<std::uint8_t>(a) == b; }),
          "Authentication message prefix mismatch");
    check(std::equal(first.begin(), first.end(), message.begin() + 30),
          "Authentication message challenge bytes mismatch");

    const auto select_cmd = pyloros::piv::build_select_command();
    const std::array<std::uint8_t, 17> expected_select{
        0x00, 0xa4, 0x04, 0x00, 0x0b,
        0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
        0x00,
    };
    check(std::ranges::equal(select_cmd, expected_select), "Unexpected SELECT PIV command APDU");

    const auto auth_cmd = pyloros::piv::build_authenticate_command(first);
    const std::array<std::uint8_t, 11> expected_prefix_apdu{
        0x00, 0x87, 0x11, 0x9e, 0x26,
        0x7c, 0x24, 0x82, 0x00, 0x81, 0x20,
    };
    const auto expected_digest = sha256_bytes(message);
    check(auth_cmd.size() == 44, "GENERAL AUTHENTICATE command must be 44 bytes");
    check(std::equal(expected_prefix_apdu.begin(), expected_prefix_apdu.end(), auth_cmd.begin()),
          "Unexpected GENERAL AUTHENTICATE APDU header");
    check(std::equal(expected_digest.begin(), expected_digest.end(), auth_cmd.begin() + 11),
          "Unexpected GENERAL AUTHENTICATE digest payload");
    check(auth_cmd.back() == 0x00, "GENERAL AUTHENTICATE Le byte must be 0x00");
}

void test_public_key_parsing()
{
    const auto p256_key = generate_ec_key("prime256v1");
    const auto uncompressed_pem = encode_pubkey_pem(p256_key.get(), "uncompressed");
    const auto compressed_pem = encode_pubkey_pem(p256_key.get(), "compressed");

    const auto parsed = pyloros::piv::read_public_key_pem(uncompressed_pem);
    check(parsed[0] == 0x04, "Canonical P-256 key must start with 0x04");
    const auto parsed_compressed = pyloros::piv::read_public_key_pem(compressed_pem);
    check(parsed == parsed_compressed, "Compressed and uncompressed P-256 PEMs must yield identical bytes");

    const auto roundtrip_bytes = pyloros::piv::read_public_key_bytes(parsed);
    check(roundtrip_bytes == parsed, "Raw SEC1 P-256 key round-trip mismatch");

    const auto rewritten_pem = pyloros::piv::write_public_key_pem(parsed);
    check(pyloros::piv::read_public_key_pem(rewritten_pem) == parsed,
          "Re-encoded P-256 PEM did not round-trip");

    expect_rejection([] { pyloros::piv::read_public_key_pem(""); }, "empty",
                     "Empty PEM was accepted");
    expect_rejection([] { pyloros::piv::read_public_key_pem(std::string(4097, 'A')); }, "too large",
                     "Oversized PEM was accepted");
    expect_rejection([] { pyloros::piv::read_public_key_pem("not a pem"); }, "Invalid PIV public key PEM",
                     "Malformed PEM was accepted");

    const auto p384_key = generate_ec_key("secp384r1");
    const auto p384_pem = encode_pubkey_pem(p384_key.get());
    expect_rejection([&] { pyloros::piv::read_public_key_pem(p384_pem); }, "P-256",
                     "P-384 public key was accepted");

    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> ed25519_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    check(ed25519_key != nullptr, "Failed to generate test Ed25519 key");
    const auto ed25519_pem = encode_pubkey_pem(ed25519_key.get());
    expect_rejection([&] { pyloros::piv::read_public_key_pem(ed25519_pem); }, "not an EC key",
                     "Non-EC public key was accepted");

    Bytes short_bytes(64, 0x04);
    expect_rejection([&] { pyloros::piv::read_public_key_bytes(short_bytes); }, "length",
                     "64-byte raw key was accepted");
    Bytes bad_prefix(65, 0x02);
    expect_rejection([&] { pyloros::piv::read_public_key_bytes(bad_prefix); }, "uncompressed SEC1",
                     "Compressed raw key bytes were accepted");

    P256PublicKey invalid_point{};
    invalid_point[0] = 0x04;
    expect_rejection([&] { pyloros::piv::read_public_key_bytes(invalid_point); }, "PIV P-256 public key",
                     "Off-curve P-256 point (0, 0) was accepted");
}

void test_response_parsing()
{
    expect_rejection([] { pyloros::piv::parse_authenticate_response({}); }, "Truncated",
                     "Empty response was accepted");
    expect_rejection([] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 1>{0x90}); },
                     "Truncated", "One-byte response was accepted");

    Bytes oversized(259, 0x00);
    oversized[257] = 0x90;
    oversized[258] = 0x00;
    expect_rejection([&] { pyloros::piv::parse_authenticate_response(oversized); }, "Oversized",
                     "Oversized 259-byte response was accepted");

    for (const auto sw : {std::array<std::uint8_t, 2>{0x6a, 0x82},
                          std::array<std::uint8_t, 2>{0x69, 0x82},
                          std::array<std::uint8_t, 2>{0x6a, 0x80},
                          std::array<std::uint8_t, 2>{0x90, 0x01}}) {
        expect_rejection([&] { pyloros::piv::parse_authenticate_response(sw); }, "GENERAL AUTHENTICATE failed",
                         "Non-9000 status word was accepted");
    }

    // Malformed TLV structures with SW=9000.
    expect_rejection([] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 2>{0x90, 0x00}); },
                     "Truncated PIV TLV", "Empty payload was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 6>{0x7d, 0x02, 0x82, 0x00, 0x90, 0x00}); },
        "Unexpected PIV TLV tag", "Wrong outer tag was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 6>{0x7c, 0x80, 0x82, 0x00, 0x90, 0x00}); },
        "Unsupported PIV TLV length", "Indefinite outer TLV length was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 7>{0x7c, 0x81, 0x02, 0x82, 0x00, 0x90, 0x00}); },
        "Unsupported PIV TLV length", "Non-minimal 0x81 outer TLV length was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 6>{0x7c, 0x04, 0x82, 0x00, 0x90, 0x00}); },
        "Invalid PIV TLV length", "Truncated outer TLV value was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 7>{0x7c, 0x02, 0x82, 0x00, 0x00, 0x90, 0x00}); },
        "Invalid PIV TLV length", "Trailing byte after outer 7C TLV was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 7>{0x7c, 0x03, 0x81, 0x01, 0xaa, 0x90, 0x00}); },
        "Unexpected PIV TLV tag", "Wrong inner tag inside 7C was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 8>{0x7c, 0x04, 0x82, 0x01, 0xaa, 0x00, 0x90, 0x00}); },
        "Invalid PIV TLV length", "Trailing byte inside 7C after 82 TLV was accepted");
    expect_rejection(
        [] { pyloros::piv::parse_authenticate_response(std::array<std::uint8_t, 6>{0x7c, 0x02, 0x82, 0x00, 0x90, 0x00}); },
        "Empty PIV signature", "Empty 82 signature was accepted");

    Bytes oversized_sig(73, 0x30);
    const auto oversized_sig_reply = wrap_piv_auth_reply(oversized_sig);
    expect_rejection([&] { pyloros::piv::parse_authenticate_response(oversized_sig_reply); },
                     "Oversized PIV signature", "73-byte signature was accepted");
}

void test_simulated_token_authentication()
{
    const auto token_key = generate_ec_key("prime256v1");
    const auto enrolled_pub = pyloros::piv::read_public_key_pem(encode_pubkey_pem(token_key.get()));
    const auto other_key = generate_ec_key("prime256v1");
    const auto other_pub = pyloros::piv::read_public_key_pem(encode_pubkey_pem(other_key.get()));
    const auto challenge = pyloros::piv::generate_challenge();
    const auto other_challenge = pyloros::piv::generate_challenge();

    const auto expected_select = pyloros::piv::build_select_command();
    const auto expected_auth = pyloros::piv::build_authenticate_command(challenge);

    // 1. Valid simulated token exchange passes end-to-end.
    unsigned step = 0;
    const auto valid_exchange = [&](std::span<const std::uint8_t> command) -> Bytes {
        ++step;
        if (step == 1) {
            check(std::ranges::equal(command, expected_select), "Simulated token received wrong SELECT");
            return {0x61, 0x05, 0x4f, 0x03, 0xa0, 0x00, 0x00, 0x90, 0x00};
        }
        check(step == 2 && std::ranges::equal(command, expected_auth),
              "Simulated token received wrong GENERAL AUTHENTICATE");
        const auto digest = command.subspan(11, 32);
        return wrap_piv_auth_reply(sign_digest_ecdsa(token_key.get(), digest));
    };
    pyloros::piv::authenticate(valid_exchange, enrolled_pub, challenge);
    check(step == 2, "Valid PIV authentication must issue exactly two APDUs");

    // Capture a valid signature for negative verification tests.
    step = 0;
    const auto valid_sig = pyloros::piv::sign_challenge(valid_exchange, challenge);
    pyloros::piv::verify_signature(enrolled_pub, challenge, valid_sig);

    // 2. Altered signature (1-bit flip) rejected.
    auto altered_sig = valid_sig;
    altered_sig.back() ^= 0x01;
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, challenge, altered_sig); },
                     "verification failed", "Altered signature was accepted");

    // 3. Trailing byte appended to a valid DER signature rejected (by OpenSSL or max-size check).
    auto trailing_sig = valid_sig;
    trailing_sig.push_back(0x00);
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, challenge, trailing_sig); },
                     "PIV", "DER signature with trailing byte was accepted");

    // Unvalidated off-curve key passed directly to verify_signature must also be rejected.
    P256PublicKey bad_key{};
    bad_key[0] = 0x04;
    expect_rejection([&] { pyloros::piv::verify_signature(bad_key, challenge, valid_sig); },
                     "PIV P-256 public key", "Off-curve key passed directly to verify_signature was accepted");

    // 4. Empty or oversized signature rejected directly by verify_signature.
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, challenge, {}); },
                     "Missing PIV signature", "Empty signature accepted by verify_signature");
    Bytes too_long_sig(73, 0x30);
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, challenge, too_long_sig); },
                     "Oversized PIV signature", "73-byte signature accepted by verify_signature");

    // 5. Wrong public key rejected.
    expect_rejection([&] { pyloros::piv::verify_signature(other_pub, challenge, valid_sig); },
                     "verification failed", "Signature verified under wrong public key");

    // 6. Different challenge rejected.
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, other_challenge, valid_sig); },
                     "verification failed", "Signature verified for a different challenge");

    // 7. Missing context prefix (raw challenge signed without "Pyloros PIV authentication v1\0") rejected.
    const auto raw_sig = sign_digest_ecdsa(token_key.get(), sha256_bytes(challenge));
    expect_rejection([&] { pyloros::piv::verify_signature(enrolled_pub, challenge, raw_sig); },
                     "verification failed", "Signature without domain separation context was accepted");

    // 8. Non-PIV card (SELECT returns 6A 82) stops before GENERAL AUTHENTICATE.
    unsigned non_piv_calls = 0;
    const auto non_piv_exchange = [&](std::span<const std::uint8_t>) -> Bytes {
        ++non_piv_calls;
        return {0x6a, 0x82};
    };
    expect_rejection([&] { pyloros::piv::authenticate(non_piv_exchange, enrolled_pub, challenge); },
                     "PIV SELECT failed", "Non-PIV card was accepted");
    check(non_piv_calls == 1, "Failed SELECT must not issue GENERAL AUTHENTICATE");

    // 9. Empty slot 9E (6A 80) and PIN-protected slot (69 82) rejected cleanly.
    for (const auto sw : {std::array<std::uint8_t, 2>{0x6a, 0x80},
                          std::array<std::uint8_t, 2>{0x69, 0x82}}) {
        unsigned calls = 0;
        const auto failing_slot = [&](std::span<const std::uint8_t>) -> Bytes {
            ++calls;
            if (calls == 1) {
                return {0x90, 0x00};
            }
            return {sw[0], sw[1]};
        };
        expect_rejection([&] { pyloros::piv::authenticate(failing_slot, enrolled_pub, challenge); },
                         "GENERAL AUTHENTICATE failed", "Failing PIV slot was accepted");
        check(calls == 2, "Expected SELECT followed by GENERAL AUTHENTICATE");
    }

    // 10. Card removal mid-exchange propagates failure cleanly.
    unsigned removed_calls = 0;
    const auto removed_exchange = [&](std::span<const std::uint8_t>) -> Bytes {
        ++removed_calls;
        if (removed_calls == 1) {
            return {0x90, 0x00};
        }
        throw std::runtime_error("Card removed during exchange");
    };
    expect_rejection([&] { pyloros::piv::authenticate(removed_exchange, enrolled_pub, challenge); },
                     "Card removed", "Mid-exchange removal was swallowed");
    check(removed_calls == 2, "Mid-exchange removal did not occur on second APDU");
}

} // namespace

int main()
{
    try {
        test_challenge_and_commands();
        test_public_key_parsing();
        test_response_parsing();
        test_simulated_token_authentication();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
