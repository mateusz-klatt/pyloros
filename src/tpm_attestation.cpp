#include "pyloros/tpm_attestation.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace pyloros::tpm_attestation {
namespace {

using Hash = std::array<std::uint8_t, 32>;
using View = std::span<const std::uint8_t>;

// COSE numbers of RSASSA with SHA-256 and with SHA-1.
constexpr std::int32_t cose_rs256 = -257;
constexpr std::int32_t cose_rs1 = -65535;

// Anything longer is refused.
constexpr std::size_t max_certificates = 4;
constexpr std::size_t max_certificate_size = 4096;
constexpr std::size_t max_credential_id_size = 1023;
constexpr std::size_t max_name_size = 66;
constexpr std::size_t max_rsa_size = 512;

// Numbers from part 2 of the TPM 2.0 specification.
constexpr std::uint32_t tpm_generated = 0xff544347;
constexpr std::uint32_t type_certify = 0x8017;
constexpr std::uint32_t alg_rsa = 0x0001;
constexpr std::uint32_t alg_sha256 = 0x000b;
constexpr std::uint32_t alg_null = 0x0010;
constexpr std::uint32_t alg_rsassa = 0x0014;
constexpr std::uint32_t alg_ecc = 0x0023;
constexpr std::uint32_t curve_p256 = 0x0003;

// fixedTPM, fixedParent and sensitiveDataOrigin: the TPM made the key and never lets it out.
constexpr std::uint32_t attributes_of_tpm_key = 0x00000002 | 0x00000010 | 0x00000020;
constexpr std::uint32_t attribute_restricted = 0x00010000;
constexpr std::uint32_t attribute_sign = 0x00040000;
// userWithAuth, adminWithPolicy, noDA and encryptedDuplication do not change that.
constexpr std::uint32_t optional_attributes = 0x00000040 | 0x00000080 | 0x00000400 | 0x00000800;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void free_certificates(STACK_OF(X509)* certificates)
{
    sk_X509_pop_free(certificates, X509_free);
}

void free_openssl_bytes(unsigned char* bytes) noexcept
{
    OPENSSL_free(bytes);
}

using Certificate = OpenSslPtr<X509, X509_free>;
using Certificates = OpenSslPtr<STACK_OF(X509), free_certificates>;
using ObjectId = OpenSslPtr<ASN1_OBJECT, ASN1_OBJECT_free>;
using PublicKey = OpenSslPtr<EVP_PKEY, EVP_PKEY_free>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

// Reads one field after the other. Numbers are big-endian.
class Reader {
public:
    Reader(View data, const char* name) : rest_(data), name_(name) {}

    View bytes(std::size_t size)
    {
        require(size <= rest_.size(), " is cut off");
        const auto field = rest_.first(size);
        rest_ = rest_.subspan(size);
        return field;
    }

    std::uint32_t number(std::size_t size)
    {
        std::uint32_t value = 0;
        for (const auto byte : bytes(size)) {
            value = value << 8 | byte;
        }
        return value;
    }

    // Two bytes with the size come before the value.
    View sized(std::size_t max_size)
    {
        const auto size = number(2);
        require(size <= max_size, " has a field that is too long");
        return bytes(size);
    }

    void finish() const
    {
        require(rest_.empty(), " has data after its end");
    }

    // The message starts with the name of the data.
    void require(bool condition, const char* problem) const
    {
        if (!condition) {
            throw std::runtime_error(std::string(name_) + problem);
        }
    }

private:
    View rest_;
    const char* name_;
};

Hash sha256(View data)
{
    Hash hash{};
    unsigned int length = 0;
    require(EVP_Digest(data.data(), data.size(), hash.data(), &length, EVP_sha256(), nullptr) == 1,
            "Could not hash the attestation");
    return hash;
}

Name make_name(View public_area)
{
    const auto hash = sha256(public_area);
    Name name{0x00, alg_sha256};
    std::ranges::copy(hash, name.begin() + 2);
    return name;
}

// The fields that come first in the public area of every key.
void check_key(Reader& reader, std::uint32_t type, std::uint32_t required_attributes)
{
    reader.require(reader.number(2) == type, " has the wrong type");
    reader.require(reader.number(2) == alg_sha256, " does not have a name with SHA-256");
    const auto attributes = reader.number(4);
    const auto missing = required_attributes & ~attributes;
    reader.require((missing & attribute_restricted) == 0, " is not restricted and would sign any data");
    reader.require(missing == 0, " lacks a required attribute");
    reader.require((attributes & ~(required_attributes | optional_attributes)) == 0,
                   " has an attribute that is not allowed");
    reader.sized(32); // Policy
    reader.require(reader.number(2) == alg_null, " has a symmetric algorithm");
}

PublicKey make_rsa_key(View modulus, unsigned long exponent)
{
    constexpr const char* not_prepared = "Could not prepare the attestation key";
    const OpenSslPtr<BIGNUM, BN_free> number(
        BN_bin2bn(modulus.data(), static_cast<int>(modulus.size()), nullptr), BN_free);
    const OpenSslPtr<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    require(number != nullptr, not_prepared);
    require(builder != nullptr, not_prepared);
    require(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, number.get()) == 1, not_prepared);
    require(OSSL_PARAM_BLD_push_ulong(builder.get(), OSSL_PKEY_PARAM_RSA_E, exponent) == 1, not_prepared);
    const OpenSslPtr<OSSL_PARAM, OSSL_PARAM_free> parameters(OSSL_PARAM_BLD_to_param(builder.get()), OSSL_PARAM_free);
    const OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> context(
        EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* key = nullptr;
    require(parameters != nullptr, not_prepared);
    require(context != nullptr, not_prepared);
    require(EVP_PKEY_fromdata_init(context.get()) == 1, not_prepared);
    require(EVP_PKEY_fromdata(context.get(), &key, EVP_PKEY_PUBLIC_KEY, parameters.get()) == 1, not_prepared);
    return PublicKey(key, EVP_PKEY_free);
}

// Nobody vouches for this key. Unless it is restricted, it also signs evidence that somebody made up.
PublicKey read_attestation_key(View public_area)
{
    constexpr std::uint32_t default_exponent = 65537;
    Reader reader{public_area, "The attestation key"};
    check_key(reader, alg_rsa, attributes_of_tpm_key | attribute_restricted | attribute_sign);
    reader.require(reader.number(2) == alg_rsassa && reader.number(2) == alg_sha256,
                   " does not sign with RSASSA and SHA-256");
    const auto bits = reader.number(2);
    const auto exponent = reader.number(4);
    const auto modulus = reader.sized(max_rsa_size);
    reader.finish();
    reader.require(bits >= 2048 && modulus.size() * 8 == bits && modulus.front() >= 0x80,
                   " does not have 2048 to 4096 bits");
    // Zero stands for the default.
    reader.require(exponent == 0 || exponent == default_exponent, " has another exponent than 65537");
    return make_rsa_key(modulus, default_exponent);
}

void check_public_area(View public_area, const LoginKey& login_key)
{
    constexpr const char* not_login_key = " is not the login key";
    Reader reader{public_area, "The TPM key"};
    check_key(reader, alg_ecc, attributes_of_tpm_key | attribute_sign);
    reader.require(reader.number(2) == alg_null, " has a signature scheme");
    reader.require(reader.number(2) == curve_p256, " is not on the curve P-256");
    reader.require(reader.number(2) == alg_null, " has a key derivation scheme");
    reader.require(std::ranges::equal(reader.sized(32), login_key.x), not_login_key);
    reader.require(std::ranges::equal(reader.sized(32), login_key.y), not_login_key);
    reader.finish();
}

void check_certify_info(View certify_info, View public_area, const Hash& extra_data)
{
    const auto name = make_name(public_area);
    Reader reader{certify_info, "The certify info"};
    reader.require(reader.number(4) == tpm_generated, " was not made by a TPM");
    reader.require(reader.number(2) == type_certify, " does not certify a key");
    reader.sized(max_name_size); // Attestation key
    reader.require(std::ranges::equal(reader.sized(extra_data.size()), extra_data), " is for another registration");
    reader.bytes(17); // Clock
    reader.bytes(8); // Firmware version
    reader.require(std::ranges::equal(reader.sized(name.size()), name), " certifies another key");
    reader.sized(max_name_size); // Name together with the parents of the key
    reader.finish();
}

// Both ways end here. The attestation key is already trusted.
void check_evidence(const Evidence& evidence, EVP_PKEY* attestation_key, const LoginKey& login_key,
                    const Hash& extra_data)
{
    check_public_area(evidence.public_area, login_key);
    check_certify_info(evidence.certify_info, evidence.public_area, extra_data);
    require(!evidence.signature.empty() && evidence.signature.size() <= max_rsa_size,
            "The signature is empty or too long");
    const OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    // An RSA key uses PKCS #1 v1.5 unless another padding is set.
    require(context != nullptr, "Could not prepare the check of the signature");
    require(EVP_DigestVerifyInit(context.get(), nullptr, EVP_sha256(), nullptr, attestation_key) == 1,
            "Could not prepare the check of the signature");
    require(EVP_DigestVerify(context.get(), evidence.signature.data(), evidence.signature.size(),
                             evidence.certify_info.data(), evidence.certify_info.size()) == 1,
            "The signature is wrong");
}

struct Credential {
    View aaguid;
    LoginKey key;
};

Credential read_authenticator_data(View data)
{
    constexpr std::uint32_t has_key = 0x40;
    constexpr std::uint32_t has_extensions = 0x80;
    // The only form of an ES256 key in COSE, apart from the two coordinates.
    constexpr std::array<std::uint8_t, 10> before_x{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
    constexpr std::array<std::uint8_t, 3> before_y{0x22, 0x58, 0x20};
    constexpr const char* wrong_form = " does not have an ES256 key in its only valid form";

    Reader reader{data, "The authenticator data"};
    Credential credential;
    reader.bytes(32); // Hash of the relying party ID
    const auto flags = reader.number(1);
    reader.require((flags & has_key) != 0, " has no key");
    reader.require((flags & has_extensions) == 0, " has extensions");
    reader.bytes(4); // Counter
    credential.aaguid = reader.bytes(16);
    reader.require(!reader.sized(max_credential_id_size).empty(), " has an empty credential ID");
    reader.require(std::ranges::equal(reader.bytes(before_x.size()), before_x), wrong_form);
    std::ranges::copy(reader.bytes(credential.key.x.size()), credential.key.x.begin());
    reader.require(std::ranges::equal(reader.bytes(before_y.size()), before_y), wrong_form);
    std::ranges::copy(reader.bytes(credential.key.y.size()), credential.key.y.begin());
    reader.finish();
    return credential;
}

Certificate read_certificate(const Bytes& der, const char* message)
{
    const auto* cursor = der.data();
    Certificate certificate(d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
    require(certificate != nullptr && cursor == der.data() + der.size()
                && (X509_get_extension_flags(certificate.get()) & EXFLAG_INVALID) == 0,
            message);
    return certificate;
}

Certificates read_certificates(std::span<const Bytes> encoded)
{
    constexpr const char* not_stored = "Could not store the certificates";
    require(!encoded.empty() && encoded.size() <= max_certificates, "There is no certificate or there are too many");
    Certificates certificates(sk_X509_new_null(), free_certificates);
    require(certificates != nullptr, not_stored);
    for (const auto& der : encoded) {
        require(der.size() <= max_certificate_size, "A certificate is too long");
        auto certificate = read_certificate(der, "A certificate is malformed");
        require(sk_X509_push(certificates.get(), certificate.get()) > 0, not_stored);
        static_cast<void>(certificate.release());
    }
    return certificates;
}

ObjectId object_id(const char* text)
{
    ASN1_OBJECT* const raw = OBJ_txt2obj(text, 1);
    require(raw != nullptr, "Could not prepare an object identifier");
    return ObjectId(raw, ASN1_OBJECT_free);
}

bool has_attestation_usage(const X509* certificate)
{
    const auto wanted = object_id("2.23.133.8.3");
    const OpenSslPtr<EXTENDED_KEY_USAGE, EXTENDED_KEY_USAGE_free> usages(
        static_cast<EXTENDED_KEY_USAGE*>(X509_get_ext_d2i(certificate, NID_ext_key_usage, nullptr, nullptr)),
        EXTENDED_KEY_USAGE_free);
    for (int index = 0; index < sk_ASN1_OBJECT_num(usages.get()); ++index) {
        if (OBJ_cmp(sk_ASN1_OBJECT_value(usages.get(), index), wanted.get()) == 0) {
            return true;
        }
    }
    return false;
}

// A certificate can say for which kind of authenticator it is.
bool has_other_aaguid(const X509* certificate, View aaguid)
{
    const auto id = object_id("1.3.6.1.4.1.45724.1.1.4");
    Bytes expected{V_ASN1_OCTET_STRING, 16};
    expected.insert(expected.end(), aaguid.begin(), aaguid.end());
    for (int index = X509_get_ext_by_OBJ(certificate, id.get(), -1); index >= 0;
         index = X509_get_ext_by_OBJ(certificate, id.get(), index)) {
        const auto* value = X509_EXTENSION_get_data(X509_get_ext(certificate, index));
        const View actual{ASN1_STRING_get0_data(value), static_cast<std::size_t>(ASN1_STRING_length(value))};
        if (!std::ranges::equal(actual, expected)) {
            return true;
        }
    }
    return false;
}

// The rules of WebAuthn for the certificate of an attestation key.
void check_attestation_certificate(X509* certificate, View aaguid)
{
    require(X509_get_version(certificate) == X509_VERSION_3, "The attestation certificate does not have version 3");
    require(X509_NAME_entry_count(X509_get_subject_name(certificate)) == 0,
            "The attestation certificate has a subject");
    const int names = X509_get_ext_by_NID(certificate, NID_subject_alt_name, -1);
    require(names >= 0 && X509_EXTENSION_get_critical(X509_get_ext(certificate, names)) == 1,
            "The attestation certificate has no critical subject alternative name");
    require(has_attestation_usage(certificate), "The attestation certificate is not for an attestation key");
    require((X509_get_extension_flags(certificate) & (EXFLAG_BCONS | EXFLAG_CA)) == EXFLAG_BCONS,
            "The attestation certificate does not say that it is not a CA");
    require(!has_other_aaguid(certificate, aaguid), "The attestation certificate has another AAGUID");
    const auto* key = X509_get0_pubkey(certificate);
    require(key != nullptr && EVP_PKEY_is_a(key, "RSA") == 1, "The attestation certificate has no RSA key");
}

void check_chain(STACK_OF(X509)* certificates, std::span<const Bytes> trusted_roots, std::time_t time)
{
    constexpr const char* not_prepared = "Could not prepare the check of the certificates";
    // A new store is empty and looks nowhere else.
    const OpenSslPtr<X509_STORE, X509_STORE_free> store(X509_STORE_new(), X509_STORE_free);
    const OpenSslPtr<X509_STORE_CTX, X509_STORE_CTX_free> context(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    require(store != nullptr, not_prepared);
    require(context != nullptr, not_prepared);
    for (const auto& der : trusted_roots) {
        const auto root = read_certificate(der, "A trusted root is malformed");
        require(X509_STORE_add_cert(store.get(), root.get()) == 1, not_prepared);
    }
    require(X509_STORE_CTX_init(context.get(), store.get(), sk_X509_value(certificates, 0), certificates) == 1,
            not_prepared);
    auto* parameters = X509_STORE_CTX_get0_param(context.get());
    X509_VERIFY_PARAM_set_time(parameters, time);
    X509_VERIFY_PARAM_set_auth_level(parameters, 2); // RSA 2048 or better
    if (X509_verify_cert(context.get()) != 1) {
        const int error = X509_STORE_CTX_get_error(context.get());
        throw std::runtime_error(std::string("The attestation certificate is not trusted: ")
                                 + X509_verify_cert_error_string(error));
    }
    // Level 2 still takes SHA-224. The signature of the root itself does not count.
    const auto* chain = X509_STORE_CTX_get0_chain(context.get());
    for (int index = 0; index < sk_X509_num(chain) - 1; ++index) {
        int security_bits = 0;
        require(X509_get_signature_info(sk_X509_value(chain, index), nullptr, nullptr, &security_bits, nullptr) == 1,
                "A certificate is signed with a weaker hash than SHA-256");
        require(security_bits >= 128, "A certificate is signed with a weaker hash than SHA-256");
    }
}

void write_u16_be(Bytes& out, std::size_t value)
{
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void write_u32_be(Bytes& out, std::uint32_t value)
{
    out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

PublicKey read_endorsement_spki(View der)
{
    constexpr std::uint32_t required_exponent = 65537;
    require(!der.empty(), "The endorsement key is malformed");
    require(der.size() <= max_certificate_size, "The endorsement key is too long");
    const auto* cursor = der.data();
    PublicKey key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(der.size())), EVP_PKEY_free);
    require(key != nullptr, "The endorsement key is malformed");
    require(cursor == der.data() + der.size(), "The endorsement key is malformed");
    require(EVP_PKEY_is_a(key.get(), "RSA") == 1, "The endorsement key is not an RSA key");

    BIGNUM* raw_n = nullptr;
    BIGNUM* raw_e = nullptr;
    require(EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_N, &raw_n) == 1,
            "Could not inspect the endorsement key");
    const OpenSslPtr<BIGNUM, BN_free> modulus(raw_n, BN_free);
    require(EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_E, &raw_e) == 1,
            "Could not inspect the endorsement key");
    const OpenSslPtr<BIGNUM, BN_free> exponent(raw_e, BN_free);

    const int bits = BN_num_bits(modulus.get());
    require(bits >= 2048, "The endorsement key does not have 2048 to 4096 bits");
    require(bits <= 4096, "The endorsement key does not have 2048 to 4096 bits");
    require((bits % 8) == 0, "The endorsement key does not have 2048 to 4096 bits");
    require(BN_is_word(exponent.get(), required_exponent) == 1,
            "The endorsement key has another exponent than 65537");

    unsigned char* canonical_ptr = nullptr;
    const int canonical_len = i2d_PUBKEY(key.get(), &canonical_ptr);
    const OpenSslPtr<unsigned char, &free_openssl_bytes> canonical_guard(canonical_ptr, &free_openssl_bytes);
    require(canonical_len > 0, "Could not encode the endorsement key");
    require(std::ranges::equal(View{canonical_ptr, static_cast<std::size_t>(canonical_len)}, der),
            "The endorsement key is not in canonical DER form");
    return key;
}

Hash hmac_sha256(View key, View message)
{
    Hash digest{};
    unsigned int length = 0;
    require(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                 message.data(), message.size(), digest.data(), &length) != nullptr,
            "Could not compute credential HMAC");
    require(length == digest.size(), "Unexpected credential HMAC length");
    return digest;
}

// TPM 2.0 Part 1 section 11.4.9.2 KDFa with SHA-256 (single counter iteration for <= 256 bits).
Hash kdfa_sha256(View seed, std::string_view label_with_nul, View context_u, std::uint32_t bits)
{
    Bytes input;
    input.reserve(4 + label_with_nul.size() + context_u.size() + 4);
    write_u32_be(input, 1);
    for (char ch : label_with_nul) {
        input.push_back(static_cast<std::uint8_t>(ch));
    }
    input.insert(input.end(), context_u.begin(), context_u.end());
    write_u32_be(input, bits);
    return hmac_sha256(seed, input);
}

Bytes encrypt_aes_128_cfb_zero_iv(std::span<const std::uint8_t, 16> sym_key, View plaintext)
{
    const std::array<std::uint8_t, 16> zero_iv{};
    const OpenSslPtr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(ctx != nullptr, "Could not prepare credential encryption");
    require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_cfb128(), nullptr, sym_key.data(), zero_iv.data()) == 1,
            "Could not prepare credential encryption");
    Bytes out(plaintext.size());
    int first_len = 0;
    int final_len = 0;
    require(EVP_EncryptUpdate(ctx.get(), out.data(), &first_len,
                              plaintext.data(), static_cast<int>(plaintext.size())) == 1,
            "Could not encrypt credential");
    require(EVP_EncryptFinal_ex(ctx.get(), out.data() + first_len, &final_len) == 1,
            "Could not finalize credential encryption");
    out.resize(static_cast<std::size_t>(first_len + final_len));
    return out;
}

Bytes oaep_encrypt_identity_seed(EVP_PKEY* ek, View seed)
{
    constexpr std::array<std::uint8_t, 9> identity_label{'I', 'D', 'E', 'N', 'T', 'I', 'T', 'Y', '\0'};
    const OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new(ek, nullptr), EVP_PKEY_CTX_free);
    require(ctx != nullptr, "Could not prepare endorsement key encryption");
    require(EVP_PKEY_encrypt_init(ctx.get()) == 1, "Could not prepare endorsement key encryption");
    require(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) == 1,
            "Could not set OAEP padding");
    require(EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) == 1,
            "Could not set OAEP hash");
    require(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) == 1,
            "Could not set OAEP MGF1 hash");

    auto* label_copy = static_cast<unsigned char*>(OPENSSL_malloc(identity_label.size()));
    OpenSslPtr<unsigned char, &free_openssl_bytes> label_guard(label_copy, &free_openssl_bytes);
    require(label_copy != nullptr, "Could not allocate OAEP label");
    std::memcpy(label_copy, identity_label.data(), identity_label.size());
    require(EVP_PKEY_CTX_set0_rsa_oaep_label(ctx.get(), label_copy, static_cast<int>(identity_label.size())) == 1,
            "Could not set OAEP label");
    static_cast<void>(label_guard.release());

    std::size_t out_len = 0;
    require(EVP_PKEY_encrypt(ctx.get(), nullptr, &out_len, seed.data(), seed.size()) == 1,
            "Could not size encrypted credential seed");
    Bytes encrypted(out_len);
    require(EVP_PKEY_encrypt(ctx.get(), encrypted.data(), &out_len, seed.data(), seed.size()) == 1,
            "Could not encrypt credential seed");
    encrypted.resize(out_len);
    return encrypted;
}

} // namespace

std::array<std::uint8_t, 32> endorsement_key_sha256(View endorsement_spki_der)
{
    static_cast<void>(read_endorsement_spki(endorsement_spki_der));
    return sha256(endorsement_spki_der);
}

void verify_endorsement_certificates(View endorsement_spki_der,
                                     std::span<const Bytes> certificates,
                                     std::span<const Bytes> trusted_roots,
                                     std::time_t time)
{
    static_cast<void>(read_endorsement_spki(endorsement_spki_der));
    const auto parsed = read_certificates(certificates);
    X509* leaf = sk_X509_value(parsed.get(), 0);
    require(X509_get_version(leaf) == X509_VERSION_3,
            "The endorsement certificate does not have version 3");
    require((X509_get_extension_flags(leaf) & (EXFLAG_BCONS | EXFLAG_CA)) == EXFLAG_BCONS,
            "The endorsement certificate does not say that it is not a CA");

    unsigned char* leaf_spki_ptr = nullptr;
    const int leaf_spki_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &leaf_spki_ptr);
    const OpenSslPtr<unsigned char, &free_openssl_bytes> leaf_spki_guard(leaf_spki_ptr, &free_openssl_bytes);
    require(leaf_spki_len > 0, "Could not encode the endorsement certificate key");
    require(std::ranges::equal(View{leaf_spki_ptr, static_cast<std::size_t>(leaf_spki_len)}, endorsement_spki_der),
            "The endorsement certificate is for another endorsement key");

    require((X509_get_extension_flags(leaf) & EXFLAG_KUSAGE) != 0,
            "The endorsement certificate does not allow key encipherment");
    require((X509_get_key_usage(leaf) & KU_KEY_ENCIPHERMENT) != 0,
            "The endorsement certificate does not allow key encipherment");

    const OpenSslPtr<EXTENDED_KEY_USAGE, EXTENDED_KEY_USAGE_free> usages(
        static_cast<EXTENDED_KEY_USAGE*>(X509_get_ext_d2i(leaf, NID_ext_key_usage, nullptr, nullptr)),
        EXTENDED_KEY_USAGE_free);
    if (usages != nullptr) {
        const auto ek_oid = object_id("2.23.133.8.1");
        bool has_ek_usage = false;
        for (int index = 0; index < sk_ASN1_OBJECT_num(usages.get()); ++index) {
            if (OBJ_cmp(sk_ASN1_OBJECT_value(usages.get(), index), ek_oid.get()) == 0) {
                has_ek_usage = true;
            }
        }
        require(has_ek_usage, "The endorsement certificate is not for an endorsement key");
    }

    check_chain(parsed.get(), trusted_roots, time);
}

ActivationChallenge make_credential_challenge(View endorsement_spki_der, View attestation_area)
{
    const auto ek = read_endorsement_spki(endorsement_spki_der);
    static_cast<void>(read_attestation_key(attestation_area));
    const auto aik_name = make_name(attestation_area);

    ActivationChallenge challenge;
    Hash seed{};
    Hash storage_kdf{};
    Hash hmac_key{};
    std::array<std::uint8_t, 34> cv_tpm2b{};
    struct SensitiveGuard {
        Hash& s1;
        Hash& s2;
        Hash& s3;
        std::array<std::uint8_t, 34>& s4;
        ~SensitiveGuard() noexcept
        {
            OPENSSL_cleanse(s1.data(), s1.size());
            OPENSSL_cleanse(s2.data(), s2.size());
            OPENSSL_cleanse(s3.data(), s3.size());
            OPENSSL_cleanse(s4.data(), s4.size());
        }
    } guard{seed, storage_kdf, hmac_key, cv_tpm2b};

    require(RAND_bytes(challenge.secret.data(), static_cast<int>(challenge.secret.size())) == 1,
            "Could not generate credential secret");
    require(RAND_bytes(seed.data(), static_cast<int>(seed.size())) == 1,
            "Could not generate credential seed");

    storage_kdf = kdfa_sha256(seed, std::string_view{"STORAGE\0", 8}, aik_name, 128);
    cv_tpm2b[0] = 0x00;
    cv_tpm2b[1] = static_cast<std::uint8_t>(challenge.secret.size());
    std::ranges::copy(challenge.secret, cv_tpm2b.begin() + 2);
    const auto enc_identity = encrypt_aes_128_cfb_zero_iv(
        std::span<const std::uint8_t, 16>{storage_kdf.data(), 16}, cv_tpm2b);

    hmac_key = kdfa_sha256(seed, std::string_view{"INTEGRITY\0", 10}, {}, 256);
    Bytes hmac_input;
    hmac_input.reserve(enc_identity.size() + aik_name.size());
    hmac_input.insert(hmac_input.end(), enc_identity.begin(), enc_identity.end());
    hmac_input.insert(hmac_input.end(), aik_name.begin(), aik_name.end());
    const auto outer_hmac = hmac_sha256(hmac_key, hmac_input);

    const auto encrypted_seed = oaep_encrypt_identity_seed(ek.get(), seed);

    const std::size_t id_object_size = 2 + outer_hmac.size() + enc_identity.size();
    challenge.blob.reserve(2 + id_object_size + 2 + encrypted_seed.size());
    write_u16_be(challenge.blob, id_object_size);
    write_u16_be(challenge.blob, outer_hmac.size());
    challenge.blob.insert(challenge.blob.end(), outer_hmac.begin(), outer_hmac.end());
    challenge.blob.insert(challenge.blob.end(), enc_identity.begin(), enc_identity.end());
    write_u16_be(challenge.blob, encrypted_seed.size());
    challenge.blob.insert(challenge.blob.end(), encrypted_seed.begin(), encrypted_seed.end());
    return challenge;
}

Name verify_with_key(const Evidence& evidence, View attestation_area, const LoginKey& login_key, const Hash& challenge)
{
    check_evidence(evidence, read_attestation_key(attestation_area).get(), login_key, challenge);
    return make_name(attestation_area);
}

void verify_with_certificates(const Statement& statement, View authenticator_data, const Hash& client_data_hash,
                              std::span<const Bytes> trusted_roots, std::time_t time)
{
    require(statement.version == "2.0", "The attestation does not have version 2.0");
    require(statement.algorithm != cose_rs1, "The attestation uses SHA-1 (RS1)");
    require(statement.algorithm == cose_rs256, "The attestation does not use RS256");
    const auto credential = read_authenticator_data(authenticator_data);

    const auto certificates = read_certificates(statement.certificates);
    X509* certificate = sk_X509_value(certificates.get(), 0);
    check_attestation_certificate(certificate, credential.aaguid);
    check_chain(certificates.get(), trusted_roots, time);

    Bytes registration(authenticator_data.begin(), authenticator_data.end());
    registration.insert(registration.end(), client_data_hash.begin(), client_data_hash.end());
    check_evidence(statement.evidence, X509_get0_pubkey(certificate), credential.key, sha256(registration));
}

} // namespace pyloros::tpm_attestation
