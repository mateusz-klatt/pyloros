#include "pyloros/piv.hpp"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <numeric>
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

Bytes from_hex(const std::string& digits)
{
    Bytes bytes;
    for (std::size_t at = 0; at < digits.size(); at += 2) {
        bytes.push_back(static_cast<std::uint8_t>(std::stoi(digits.substr(at, 2), nullptr, 16)));
    }
    return bytes;
}

// A change of the OpenSSL version must not change which signatures pass.
void test_signature_limits()
{
    // The key was computed from a signature: r = 5 and s = 1 are valid for it and this challenge.
    const auto key = pyloros::piv::read_public_key_bytes(from_hex(
        "04334164f92f7a648efef2c7922ba586ba2f7ca622794e4e6f6483f082c65fecbb"
        "a4ddb82c22e7bcf2708a2cb7707c30f4da4319abc433cb27b188c3acc3d22bd2"));
    Challenge challenge{};
    std::iota(challenge.begin(), challenge.end(), std::uint8_t{0});
    const auto verify = [&](const std::string& signature) {
        pyloros::piv::verify_signature(key, challenge, from_hex(signature));
    };
    // The order of the group without its last byte, 51, as the start of a DER integer.
    const std::string order = "022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325";

    verify("3006" "020105" "020101");
    verify("3026" "020105" + order + "50"); // s and order - s are both valid

    const auto refuse = [&](const std::string& signature, const char* message) {
        expect_rejection([&] { verify(signature); }, "verification failed", message);
    };
    refuse("3006" "020100" "020101", "r = 0 was accepted");
    refuse("3006" "020105" "020100", "s = 0 was accepted");
    refuse("3026" + order + "51" "020101", "r = order was accepted");
    refuse("3026" + order + "56" "020101", "r + order was accepted");
    refuse("3026" "020105" + order + "51", "s = order was accepted");
    refuse("3026" "020105" + order + "52", "s + order was accepted");
    refuse("3006" "0201fb" "020101", "A negative r was accepted");
    refuse("3006" "020105" "0201ff", "A negative s was accepted");

    // The right numbers, but not in DER.
    refuse("3007" "02020005" "020101", "A needless zero byte in r was accepted");
    refuse("3007" "020105" "02020001", "A needless zero byte in s was accepted");
    refuse("308106" "020105" "020101", "A needless long length was accepted");
    refuse("3007" "02810105" "020101", "A needless long length of r was accepted");
    refuse("3080" "020105" "020101" "0000", "An indefinite length was accepted");
    refuse("3106" "020105" "020101", "A set was accepted in place of a sequence");
    refuse("3006" "0a0105" "020101", "An enumerated value was accepted in place of r");
    refuse("3003" "020105", "A signature without s was accepted");
    refuse("3009" "020105" "020101" "020101", "A third number was accepted");
    refuse("3006" "020105" "020101" "00", "A byte after the signature was accepted");
    refuse("3006" "020105" "0201", "A signature without its last byte was accepted");
    refuse(std::string(62, '0') + "05" + std::string(62, '0') + "01", "r and s without DER were accepted");
}

Bytes make_ber_tlv(std::uint8_t tag, std::span<const std::uint8_t> value)
{
    Bytes out{tag};
    if (value.size() < 0x80) {
        out.push_back(static_cast<std::uint8_t>(value.size()));
    } else if (value.size() <= 0xff) {
        out.push_back(0x81);
        out.push_back(static_cast<std::uint8_t>(value.size()));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<std::uint8_t>((value.size() >> 8) & 0xff));
        out.push_back(static_cast<std::uint8_t>(value.size() & 0xff));
    }
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

Bytes make_self_signed_cert_der(EVP_PKEY* key)
{
    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(cert != nullptr, "Failed to allocate test X509");
    check(X509_set_version(cert.get(), 2) == 1, "Failed to set test X509 version");
    check(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1, "Failed to set test X509 serial");
    check(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) != nullptr, "Failed to set notBefore");
    check(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "Failed to set notAfter");
    check(X509_set_pubkey(cert.get(), key) == 1, "Failed to set X509 pubkey");
    check(X509_sign(cert.get(), key, EVP_sha256()) > 0, "Failed to sign test X509");
    const int der_len = i2d_X509(cert.get(), nullptr);
    check(der_len > 0, "Failed to measure test X509 DER");
    Bytes der(static_cast<std::size_t>(der_len));
    unsigned char* out_ptr = der.data();
    check(i2d_X509(cert.get(), &out_ptr) == der_len, "Failed to encode test X509 DER");
    return der;
}

void test_read_only_key_export()
{
    const auto p256_key = generate_ec_key("prime256v1");
    const auto expected_pub = pyloros::piv::read_public_key_pem(encode_pubkey_pem(p256_key.get()));
    const auto cert_der = make_self_signed_cert_der(p256_key.get());

    // Build standard NIST SP 800-73-4 5FC101 payload: 53 [ 70 <cert_der> | 71 01 00 | FE 00 ].
    Bytes inner = make_ber_tlv(0x70, cert_der);
    const Bytes cert_info{0x71, 0x01, 0x00, 0xfe, 0x00};
    inner.insert(inner.end(), cert_info.begin(), cert_info.end());
    const Bytes cert_object = make_ber_tlv(0x53, inner);

    check(pyloros::piv::parse_card_auth_cert_response(cert_object) == expected_pub,
          "parse_card_auth_cert_response failed on valid 5FC101 X.509 payload");

    // 1. Multi-chunk 61 xx GET RESPONSE chaining for 5FC101 certificate export.
    const auto select_cmd = pyloros::piv::build_select_command();
    const auto get_cert_cmd = pyloros::piv::build_get_card_auth_cert_command();
    const auto get_meta_cmd = pyloros::piv::build_get_slot_metadata_command();
    {
        std::size_t offset = 0;
        const std::size_t chunk_size = 180;
        unsigned int calls = 0;
        const auto chunked_exchange = [&](std::span<const std::uint8_t> cmd) -> Bytes {
            ++calls;
            if (calls == 1) {
                check(std::ranges::equal(cmd, select_cmd), "Expected SELECT PIV first");
                return {0x90, 0x00};
            }
            if (calls == 2) {
                check(std::ranges::equal(cmd, get_cert_cmd), "Expected GET DATA 5FC101 second");
            } else {
                check(cmd.size() == 5 && cmd[0] == 0x00 && cmd[1] == 0xc0, "Expected GET RESPONSE");
            }
            const std::size_t remaining = cert_object.size() - offset;
            const std::size_t take = std::min(chunk_size, remaining);
            Bytes reply(cert_object.begin() + static_cast<std::ptrdiff_t>(offset),
                        cert_object.begin() + static_cast<std::ptrdiff_t>(offset + take));
            offset += take;
            if (offset < cert_object.size()) {
                const auto left = std::min<std::size_t>(255, cert_object.size() - offset);
                reply.push_back(0x61);
                reply.push_back(static_cast<std::uint8_t>(left));
            } else {
                reply.push_back(0x90);
                reply.push_back(0x00);
            }
            return reply;
        };
        const auto exported = pyloros::piv::export_public_key(chunked_exchange);
        check(exported == expected_pub && calls >= 3, "Chunked 5FC101 certificate export failed");
    }

    // 2. 6A 82 on 5FC101 -> read-only Yubico GET METADATA fallback (00 F7 00 9E 00) for bare slot 9E key!
    Bytes pub_tpl = make_ber_tlv(0x86, expected_pub);
    Bytes meta_payload{0x01, 0x01, 0x11, 0x02, 0x02, 0x01, 0x01, 0x03, 0x01, 0x01};
    const Bytes tag04 = make_ber_tlv(0x04, pub_tpl);
    meta_payload.insert(meta_payload.end(), tag04.begin(), tag04.end());
    check(pyloros::piv::parse_slot_metadata_response(meta_payload) == expected_pub,
          "parse_slot_metadata_response failed on valid Yubico metadata");
    {
        unsigned int calls = 0;
        const auto bare_yubikey = [&](std::span<const std::uint8_t> cmd) -> Bytes {
            ++calls;
            if (calls == 1) {
                check(std::ranges::equal(cmd, select_cmd), "Expected SELECT PIV");
                return {0x90, 0x00};
            }
            if (calls == 2) {
                check(std::ranges::equal(cmd, get_cert_cmd), "Expected GET DATA 5FC101");
                return {0x6a, 0x82};
            }
            check(calls == 3 && std::ranges::equal(cmd, get_meta_cmd), "Expected Yubico GET METADATA");
            Bytes reply = meta_payload;
            reply.push_back(0x90);
            reply.push_back(0x00);
            return reply;
        };
        check(pyloros::piv::export_public_key(bare_yubikey) == expected_pub && calls == 3,
              "Yubico GET METADATA fallback failed");
    }

    // 3. Also test 0x81 1-byte extended BER-TLV length (128..255 bytes).
    {
        Bytes medium_inner(150, 0x00);
        medium_inner[0] = 0xfe;
        medium_inner[1] = 0x00;
        const Bytes medium_obj = make_ber_tlv(0x53, medium_inner);
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(medium_obj); },
                         "Missing X.509 certificate", "0x81 TLV without cert accepted");
    }

    // 4. Negative BER-TLV, certificate, metadata, and APDU chaining checks.
    expect_rejection([] { pyloros::piv::export_public_key({}); },
                     "Missing PIV APDU exchange", "Null exchange accepted");
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (std::ranges::equal(cmd, select_cmd)) {
                    return {0x90, 0x00};
                }
                return {0x69, 0x82};
            });
        },
        "PIV GET DATA for slot 9E failed", "Non-6A82 GET DATA failure triggered metadata fallback");
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (std::ranges::equal(cmd, select_cmd)) {
                    return {0x90, 0x00};
                }
                return {0x6a, 0x82};
            });
        },
        "GET METADATA is unavailable", "Missing cert + missing metadata accepted");

    // Chaining bounds: truncated, oversized APDU (>258), oversized total (>4096), too many chunks (>20).
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                return std::ranges::equal(cmd, select_cmd) ? Bytes{0x90, 0x00} : Bytes{0x90};
            });
        },
        "Truncated PIV APDU", "1-byte chained reply accepted");
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                return std::ranges::equal(cmd, select_cmd) ? Bytes{0x90, 0x00} : Bytes(259, 0x00);
            });
        },
        "Oversized PIV APDU", "259-byte chained reply accepted");
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (std::ranges::equal(cmd, select_cmd)) {
                    return {0x90, 0x00};
                }
                Bytes chunk(258, 0xaa);
                chunk[256] = 0x61;
                chunk[257] = 0x00;
                return chunk;
            });
        },
        "exceeds maximum size", "Over-4096-byte chained object accepted");
    expect_rejection(
        [&] {
            pyloros::piv::export_public_key([&](std::span<const std::uint8_t> cmd) -> Bytes {
                return std::ranges::equal(cmd, select_cmd) ? Bytes{0x90, 0x00} : Bytes{0xaa, 0x61, 0x01};
            });
        },
        "chaining limit exceeded", "Over-20-chunk response accepted");

    // BER-TLV malformed encodings.
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 1>{0x53}); },
                     "Truncated PIV BER-TLV object", "1-byte BER-TLV accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 2>{0x53, 0x81}); },
                     "Truncated 1-byte", "Truncated 0x81 length accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 3>{0x53, 0x82, 0x01}); },
                     "Truncated 2-byte", "Truncated 0x82 length accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 2>{0x53, 0x80}); },
                     "Unsupported PIV BER-TLV length", "Indefinite BER-TLV accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 3>{0x53, 0x05, 0x00}); },
                     "Truncated PIV BER-TLV value", "Truncated value accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 2>{0x54, 0x00}); },
                     "Unexpected PIV certificate data object tag", "Wrong outer tag accepted");
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 3>{0x53, 0x00, 0xff}); },
                     "Trailing bytes", "Trailing outer bytes accepted");

    // Certificate object errors: missing 0x70, duplicate 0x70, compressed 0x71, invalid DER, trailing DER bytes.
    expect_rejection([] { pyloros::piv::parse_card_auth_cert_response(std::array<std::uint8_t, 4>{0x53, 0x02, 0xfe, 0x00}); },
                     "Missing X.509 certificate", "5FC101 without 0x70 accepted");
    {
        Bytes dup = make_ber_tlv(0x70, cert_der);
        dup.insert(dup.end(), dup.begin(), dup.end());
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(make_ber_tlv(0x53, dup)); },
                         "Duplicate PIV certificate", "Duplicate 0x70 accepted");
    }
    {
        Bytes gzip = make_ber_tlv(0x70, cert_der);
        gzip.insert(gzip.end(), {0x71, 0x01, 0x01});
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(make_ber_tlv(0x53, gzip)); },
                         "Compressed PIV certificates", "Gzipped cert accepted");
        Bytes bad_info = make_ber_tlv(0x70, cert_der);
        bad_info.insert(bad_info.end(), {0x71, 0x02, 0x00, 0x00});
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(make_ber_tlv(0x53, bad_info)); },
                         "Compressed PIV certificates", "2-byte 0x71 accepted");
    }
    {
        const Bytes garbage{0x30, 0x03, 0x01, 0x02, 0x03};
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(make_ber_tlv(0x53, make_ber_tlv(0x70, garbage))); },
                         "Invalid X.509 certificate", "Malformed X.509 DER accepted");
        Bytes with_tail = cert_der;
        with_tail.push_back(0x00);
        expect_rejection([&] { pyloros::piv::parse_card_auth_cert_response(make_ber_tlv(0x53, make_ber_tlv(0x70, with_tail))); },
                         "Trailing bytes in PIV slot 9E certificate", "X.509 DER with trailing byte accepted");
    }

    // Metadata response errors: empty, wrong algorithm, wrong algorithm length, missing 0x04, missing 0x86.
    expect_rejection([] { pyloros::piv::parse_slot_metadata_response({}); },
                     "Empty PIV slot metadata", "Empty metadata accepted");
    expect_rejection([] { pyloros::piv::parse_slot_metadata_response(std::array<std::uint8_t, 3>{0x01, 0x01, 0x07}); },
                     "not ECDSA P-256", "RSA metadata algorithm accepted");
    expect_rejection([] { pyloros::piv::parse_slot_metadata_response(std::array<std::uint8_t, 4>{0x01, 0x02, 0x11, 0x00}); },
                     "not ECDSA P-256", "2-byte metadata algorithm accepted");
    expect_rejection([] { pyloros::piv::parse_slot_metadata_response(std::array<std::uint8_t, 3>{0x01, 0x01, 0x11}); },
                     "Missing public key", "Metadata without 0x04 accepted");
    expect_rejection(
        [] { pyloros::piv::parse_slot_metadata_response(std::array<std::uint8_t, 5>{0x04, 0x03, 0x81, 0x01, 0x03}); },
        "Missing EC point", "RSA public key template accepted in metadata");
}

} // namespace

int main()
{
    try {
        test_challenge_and_commands();
        test_public_key_parsing();
        test_response_parsing();
        test_simulated_token_authentication();
        test_signature_limits();
        test_read_only_key_export();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
