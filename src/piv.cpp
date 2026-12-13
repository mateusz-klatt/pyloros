#include "pyloros/piv.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <memory>
#include <stdexcept>

namespace pyloros::piv {
namespace {

using View = std::span<const std::uint8_t>;

constexpr std::size_t max_pem_size = 4096;
constexpr std::size_t max_short_response_size = 258;
constexpr std::size_t max_card_object_size = 4096;
constexpr std::size_t max_response_chunks = 20;
constexpr std::size_t max_p256_der_signature_size = 72;
constexpr std::size_t p256_coord_size = 32;
constexpr std::uint8_t uncompressed_point_tag = 0x04;
constexpr std::uint8_t dynamic_auth_template_tag = 0x7c;
constexpr std::uint8_t auth_response_tag = 0x82;
constexpr std::uint8_t short_tlv_length_limit = 0x80;
constexpr std::uint8_t piv_data_object_tag = 0x53;
constexpr std::uint8_t piv_cert_tag = 0x70;
constexpr std::uint8_t piv_cert_info_tag = 0x71;
constexpr std::uint8_t metadata_algorithm_tag = 0x01;
constexpr std::uint8_t metadata_public_key_tag = 0x04;
constexpr std::uint8_t piv_ec_point_tag = 0x86;
constexpr std::uint8_t piv_p256_algorithm = 0x11;
constexpr std::uint16_t sw_ok = 0x9000;
constexpr std::uint16_t sw_not_found = 0x6a82;

constexpr std::array<std::uint8_t, 17> select_piv_apdu{
    0x00, 0xa4, 0x04, 0x00, 0x0b,
    0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
    0x00,
};

constexpr std::array<std::uint8_t, 11> authenticate_apdu_prefix{
    0x00, 0x87, 0x11, 0x9e, 0x26,
    0x7c, 0x24, 0x82, 0x00, 0x81, 0x20,
};

constexpr std::array<std::uint8_t, 11> get_card_auth_cert_apdu{
    0x00, 0xcb, 0x3f, 0xff, 0x05,
    0x5c, 0x03, 0x5f, 0xc1, 0x01, 0x00,
};

constexpr std::array<std::uint8_t, 5> get_slot_metadata_apdu{
    0x00, 0xf7, 0x00, 0x9e, 0x00,
};

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::array<std::uint8_t, 32> sha256(View data)
{
    std::array<std::uint8_t, 32> digest{};
    unsigned int length = 0;
    require(EVP_Digest(data.data(), data.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not calculate PIV challenge digest");
    require(length == digest.size(), "Unexpected PIV challenge digest length");
    return digest;
}

View check_apdu_response(View response, const char* failure_message)
{
    require(response.size() >= 2, "Truncated PIV APDU response");
    require(response.size() <= max_short_response_size, "Oversized PIV APDU response");
    constexpr std::array<std::uint8_t, 2> success{0x90, 0x00};
    require(std::ranges::equal(response.last(2), success), failure_message);
    return response.first(response.size() - 2);
}

View read_strict_tlv(View input, std::uint8_t expected_tag)
{
    require(input.size() >= 2, "Truncated PIV TLV data");
    require(input[0] == expected_tag, "Unexpected PIV TLV tag");
    const std::size_t length = input[1];
    require(length < short_tlv_length_limit, "Unsupported PIV TLV length");
    require(input.size() == length + 2, "Invalid PIV TLV length");
    return input.subspan(2, length);
}

struct BerTlv {
    std::uint8_t tag{0};
    View value;
    View rest;
};

BerTlv next_ber_tlv(View input)
{
    require(input.size() >= 2, "Truncated PIV BER-TLV object");
    const std::uint8_t tag = input[0];
    const std::uint8_t len_byte = input[1];
    std::size_t offset = 2;
    std::size_t length = 0;
    if (len_byte < short_tlv_length_limit) {
        length = len_byte;
    } else if (len_byte == 0x81) {
        require(input.size() >= 3, "Truncated 1-byte PIV BER-TLV length");
        length = input[2];
        offset = 3;
    } else if (len_byte == 0x82) {
        require(input.size() >= 4, "Truncated 2-byte PIV BER-TLV length");
        length = (static_cast<std::size_t>(input[2]) << 8) | input[3];
        offset = 4;
    } else {
        throw std::runtime_error("Unsupported PIV BER-TLV length encoding");
    }
    require(input.size() - offset >= length, "Truncated PIV BER-TLV value");
    return BerTlv{tag, input.subspan(offset, length), input.subspan(offset + length)};
}

struct ChainedReply {
    std::uint16_t status{0};
    Bytes payload;
};

void send_chained_apdu(const Exchange& exchange, View command, ChainedReply& out)
{
    out.payload.clear();
    out.status = 0;
    Bytes reply = exchange(command);
    for (std::size_t chunk = 0; chunk < max_response_chunks; ++chunk) {
        require(reply.size() >= 2, "Truncated PIV APDU response");
        require(reply.size() <= max_short_response_size, "Oversized PIV APDU response");
        const std::size_t data_len = reply.size() - 2;
        require(out.payload.size() + data_len <= max_card_object_size, "PIV response exceeds maximum size");
        out.payload.insert(out.payload.end(), reply.begin(), reply.begin() + static_cast<std::ptrdiff_t>(data_len));
        const std::uint8_t sw1 = reply[reply.size() - 2];
        const std::uint8_t sw2 = reply[reply.size() - 1];
        if (sw1 != 0x61) {
            out.status = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sw1) << 8) | sw2);
            return;
        }
        const std::array<std::uint8_t, 5> get_response{0x00, 0xc0, 0x00, 0x00, sw2};
        reply = exchange(get_response);
    }
    throw std::runtime_error("PIV response chaining limit exceeded");
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> make_p256_pkey(const P256PublicKey& key)
{
    require(key[0] == uncompressed_point_tag, "PIV P-256 public key must use uncompressed SEC1 format");
    OpenSslPtr<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    require(builder != nullptr, "Could not allocate PIV public-key parameters");
    require(OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) == 1,
            "Could not set PIV public-key curve");
    require(OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY, key.data(), key.size()) == 1,
            "Could not set PIV public-key point");
    OpenSslPtr<OSSL_PARAM, OSSL_PARAM_free> params(OSSL_PARAM_BLD_to_param(builder.get()), OSSL_PARAM_free);
    require(params != nullptr, "Could not build PIV public-key parameters");

    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    require(ctx != nullptr, "Could not allocate PIV public-key context");
    require(EVP_PKEY_fromdata_init(ctx.get()) == 1, "Could not initialize PIV public-key import");
    EVP_PKEY* parsed = nullptr;
    const auto status = EVP_PKEY_fromdata(ctx.get(), &parsed, EVP_PKEY_PUBLIC_KEY, params.get());
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> pkey(parsed, EVP_PKEY_free);
    require(status == 1, "Could not import PIV P-256 public key");

    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> check_ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr), EVP_PKEY_CTX_free);
    require(check_ctx != nullptr, "Could not allocate PIV public-key validation context");
    require(EVP_PKEY_public_check(check_ctx.get()) == 1, "Invalid PIV P-256 public key");
    return pkey;
}

P256PublicKey extract_p256_key(EVP_PKEY* key)
{
    require(EVP_PKEY_is_a(key, "EC") == 1, "PIV public key is not an EC key");
    std::array<char, 64> group{};
    std::size_t group_len = 0;
    require(EVP_PKEY_get_utf8_string_param(
                key, OSSL_PKEY_PARAM_GROUP_NAME, group.data(), group.size(), &group_len) == 1,
            "Could not inspect PIV public-key curve");
    require(std::string_view(group.data(), group_len) == "prime256v1",
            "PIV public key must use P-256");

    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> check_ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr), EVP_PKEY_CTX_free);
    require(check_ctx != nullptr, "Could not allocate PIV public-key validation context");
    require(EVP_PKEY_public_check(check_ctx.get()) == 1, "Invalid PIV P-256 public key");

    BIGNUM* raw_x = nullptr;
    BIGNUM* raw_y = nullptr;
    const auto x_ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &raw_x);
    OpenSslPtr<BIGNUM, BN_free> x(raw_x, BN_free);
    require(x_ok == 1, "Could not read PIV public-key X coordinate");
    const auto y_ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &raw_y);
    OpenSslPtr<BIGNUM, BN_free> y(raw_y, BN_free);
    require(y_ok == 1, "Could not read PIV public-key Y coordinate");

    P256PublicKey result{};
    result[0] = uncompressed_point_tag;
    require(BN_bn2binpad(x.get(), result.data() + 1, static_cast<int>(p256_coord_size))
                == static_cast<int>(p256_coord_size),
            "Could not serialize PIV public-key X coordinate");
    require(BN_bn2binpad(y.get(), result.data() + 1 + p256_coord_size, static_cast<int>(p256_coord_size))
                == static_cast<int>(p256_coord_size),
            "Could not serialize PIV public-key Y coordinate");
    return result;
}

} // namespace

Challenge generate_challenge()
{
    Challenge challenge{};
    require(RAND_bytes(challenge.data(), static_cast<int>(challenge.size())) == 1,
            "Could not generate a PIV challenge");
    return challenge;
}

P256PublicKey read_public_key_pem(std::string_view pem)
{
    require(!pem.empty(), "PIV public key PEM is empty");
    require(pem.size() <= max_pem_size, "PIV public key PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not allocate PIV PEM reader");
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(
        PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    require(key != nullptr, "Invalid PIV public key PEM");
    return extract_p256_key(key.get());
}

P256PublicKey read_public_key_bytes(View bytes)
{
    require(bytes.size() == sizeof(P256PublicKey), "Invalid PIV P-256 public key length");
    P256PublicKey key{};
    std::ranges::copy(bytes, key.begin());
    static_cast<void>(make_p256_pkey(key));
    return key;
}

std::string write_public_key_pem(const P256PublicKey& key)
{
    const auto pkey = make_p256_pkey(key);
    OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
    require(bio != nullptr, "Could not allocate PIV PEM buffer");
    require(PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1, "Could not encode PIV public key PEM");
    const char* text = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &text);
    require(size > 0, "Encoded PIV public key PEM is empty");
    return {text, static_cast<std::size_t>(size)};
}

std::array<std::uint8_t, message_size> authentication_message(const Challenge& challenge)
{
    std::array<std::uint8_t, message_size> message{};
    std::ranges::transform(signing_context, message.begin(),
                           [](char ch) { return static_cast<std::uint8_t>(ch); });
    std::ranges::copy(challenge, message.begin() + static_cast<std::ptrdiff_t>(signing_context.size()));
    return message;
}

Bytes build_select_command()
{
    return {select_piv_apdu.begin(), select_piv_apdu.end()};
}

Bytes build_authenticate_command(const Challenge& challenge)
{
    const auto message = authentication_message(challenge);
    const auto digest = sha256(message);
    std::array<std::uint8_t, 44> command{};
    std::ranges::copy(authenticate_apdu_prefix, command.begin());
    std::ranges::copy(digest, command.begin() + static_cast<std::ptrdiff_t>(authenticate_apdu_prefix.size()));
    return {command.begin(), command.end()};
}

Bytes build_get_card_auth_cert_command()
{
    return {get_card_auth_cert_apdu.begin(), get_card_auth_cert_apdu.end()};
}

Bytes build_get_slot_metadata_command()
{
    return {get_slot_metadata_apdu.begin(), get_slot_metadata_apdu.end()};
}

Bytes parse_authenticate_response(View response)
{
    const auto payload = check_apdu_response(response, "PIV GENERAL AUTHENTICATE failed");
    const auto dynamic_auth = read_strict_tlv(payload, dynamic_auth_template_tag);
    const auto signature = read_strict_tlv(dynamic_auth, auth_response_tag);
    require(!signature.empty(), "Empty PIV signature");
    require(signature.size() <= max_p256_der_signature_size, "Oversized PIV signature");
    return {signature.begin(), signature.end()};
}

P256PublicKey parse_card_auth_cert_response(View payload)
{
    const auto outer = next_ber_tlv(payload);
    require(outer.tag == piv_data_object_tag, "Unexpected PIV certificate data object tag");
    require(outer.rest.empty(), "Trailing bytes after PIV certificate data object");

    View cert_der;
    View remaining = outer.value;
    while (!remaining.empty()) {
        const auto item = next_ber_tlv(remaining);
        remaining = item.rest;
        if (item.tag == piv_cert_tag) {
            require(cert_der.empty(), "Duplicate PIV certificate TLV");
            cert_der = item.value;
        } else if (item.tag == piv_cert_info_tag) {
            require(item.value.size() == 1 && item.value[0] == 0x00,
                    "Compressed PIV certificates are not supported");
        }
    }
    require(!cert_der.empty(), "Missing X.509 certificate in PIV slot 9E object");

    const unsigned char* cursor = cert_der.data();
    OpenSslPtr<X509, X509_free> cert(
        d2i_X509(nullptr, &cursor, static_cast<long>(cert_der.size())), X509_free);
    require(cert != nullptr, "Invalid X.509 certificate in PIV slot 9E");
    require(cursor == cert_der.data() + cert_der.size(), "Trailing bytes in PIV slot 9E certificate");
    EVP_PKEY* pubkey = X509_get0_pubkey(cert.get());
    require(pubkey != nullptr, "Missing public key in PIV slot 9E certificate");
    return extract_p256_key(pubkey);
}

P256PublicKey parse_slot_metadata_response(View payload)
{
    require(!payload.empty(), "Empty PIV slot metadata response");
    View pub_template;
    View remaining = payload;
    while (!remaining.empty()) {
        const auto item = next_ber_tlv(remaining);
        remaining = item.rest;
        if (item.tag == metadata_algorithm_tag) {
            require(item.value.size() == 1 && item.value[0] == piv_p256_algorithm,
                    "PIV slot 9E key is not ECDSA P-256");
        } else if (item.tag == metadata_public_key_tag) {
            pub_template = item.value;
        }
    }
    require(!pub_template.empty(), "Missing public key in PIV slot 9E metadata");

    View point;
    View inner = pub_template;
    while (!inner.empty()) {
        const auto item = next_ber_tlv(inner);
        inner = item.rest;
        if (item.tag == piv_ec_point_tag) {
            point = item.value;
        }
    }
    require(!point.empty(), "Missing EC point in PIV slot 9E metadata");
    return read_public_key_bytes(point);
}

P256PublicKey export_public_key(const Exchange& exchange)
{
    require(static_cast<bool>(exchange), "Missing PIV APDU exchange callback");
    const auto select_reply = exchange(build_select_command());
    static_cast<void>(check_apdu_response(select_reply, "PIV SELECT failed"));

    ChainedReply cert_reply;
    send_chained_apdu(exchange, build_get_card_auth_cert_command(), cert_reply);
    if (cert_reply.status == sw_ok) {
        return parse_card_auth_cert_response(cert_reply.payload);
    }
    require(cert_reply.status == sw_not_found, "PIV GET DATA for slot 9E failed");

    ChainedReply meta_reply;
    send_chained_apdu(exchange, build_get_slot_metadata_command(), meta_reply);
    require(meta_reply.status == sw_ok,
            "Slot 9E contains no X.509 certificate and Yubico GET METADATA is unavailable");
    return parse_slot_metadata_response(meta_reply.payload);
}

Bytes sign_challenge(const Exchange& exchange, const Challenge& challenge)
{
    const auto select_reply = exchange(build_select_command());
    static_cast<void>(check_apdu_response(select_reply, "PIV SELECT failed"));
    const auto auth_reply = exchange(build_authenticate_command(challenge));
    return parse_authenticate_response(auth_reply);
}

void verify_signature(const P256PublicKey& key, const Challenge& challenge, View der_signature)
{
    require(!der_signature.empty(), "Missing PIV signature");
    require(der_signature.size() <= max_p256_der_signature_size, "Oversized PIV signature");
    const auto pkey = make_p256_pkey(key);
    const auto message = authentication_message(challenge);
    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(ctx != nullptr, "Could not allocate PIV verification context");
    require(EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1,
            "Could not initialize PIV signature verification");
    require(EVP_DigestVerify(ctx.get(), der_signature.data(), der_signature.size(),
                             message.data(), message.size()) == 1,
            "PIV challenge signature verification failed");
}

void authenticate(const Exchange& exchange, const P256PublicKey& key, const Challenge& challenge)
{
    const auto signature = sign_challenge(exchange, challenge);
    verify_signature(key, challenge, signature);
}

} // namespace pyloros::piv
