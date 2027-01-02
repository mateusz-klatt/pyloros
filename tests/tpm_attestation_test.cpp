#include "pyloros/tpm_attestation.hpp"
#include "tpm_attestation_vectors.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace tpm = pyloros::tpm_attestation;
using tpm::Bytes;
using tpm_attestation_vectors::CertificateCase;
using tpm_attestation_vectors::KeyCase;
using tpm_attestation_vectors::as_array;
using tpm_attestation_vectors::from_hex;
using View = std::span<const std::uint8_t>;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;
using Key = OpenSslPtr<EVP_PKEY, EVP_PKEY_free>;

constexpr std::time_t now = 1'800'000'000;
constexpr std::time_t day = 86'400;

void check(bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Key own(EVP_PKEY* key)
{
    check(key != nullptr, "Could not make a test key");
    return Key(key, EVP_PKEY_free);
}

// The keys of the invented authority and of the invented TPM.
struct Keys {
    Key root = own(EVP_RSA_gen(2048));
    Key issuer = own(EVP_RSA_gen(2048));
    Key attestation = own(EVP_RSA_gen(2048));
    Key other = own(EVP_RSA_gen(2048));
    Key small = own(EVP_RSA_gen(1024));
};

const Keys& keys()
{
    static const Keys value;
    return value;
}

Bytes digest(View data, const EVP_MD* hash)
{
    Bytes result(static_cast<std::size_t>(EVP_MD_get_size(hash)));
    check(EVP_Digest(data.data(), data.size(), result.data(), nullptr, hash, nullptr) == 1, "Could not hash");
    return result;
}

Bytes sign(EVP_PKEY* key, View data, const EVP_MD* hash, bool pss = false)
{
    const OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_PKEY_CTX* options = nullptr;
    Bytes signature(static_cast<std::size_t>(EVP_PKEY_get_size(key)));
    std::size_t size = signature.size();
    check(EVP_DigestSignInit(context.get(), &options, hash, nullptr, key) == 1
              && (!pss || EVP_PKEY_CTX_set_rsa_padding(options, RSA_PKCS1_PSS_PADDING) == 1)
              && EVP_DigestSign(context.get(), signature.data(), &size, data.data(), data.size()) == 1,
          "Could not sign");
    signature.resize(size);
    return signature;
}

Bytes join(std::initializer_list<View> parts)
{
    Bytes result;
    for (const auto part : parts) {
        result.insert(result.end(), part.begin(), part.end());
    }
    return result;
}

Bytes sized(View value)
{
    const Bytes size{static_cast<std::uint8_t>(value.size() >> 8), static_cast<std::uint8_t>(value.size() & 0xff)};
    return join({size, value});
}

// What a certificate says. The extensions have the form of openssl.cnf.
struct CertificateContent {
    EVP_PKEY* key;
    EVP_PKEY* issuer_key;
    std::string subject;
    std::string issuer;
    std::vector<std::pair<std::string, std::string>> extensions;
    const EVP_MD* hash = EVP_sha256();
    std::time_t from = now - day;
    std::time_t until = now + day;
};

OpenSslPtr<X509_NAME, X509_NAME_free> make_name(const std::string& text)
{
    OpenSslPtr<X509_NAME, X509_NAME_free> name(X509_NAME_new(), X509_NAME_free);
    const auto* bytes = reinterpret_cast<const unsigned char*>(text.c_str());
    check(text.empty() || X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, bytes, -1, -1, 0) == 1,
          "Could not make a name");
    return name;
}

Bytes encode(const CertificateContent& content)
{
    const OpenSslPtr<X509, X509_free> certificate(X509_new(), X509_free);
    X509* target = certificate.get();
    check(X509_set_version(target, X509_VERSION_3) == 1
              && X509_set_subject_name(target, make_name(content.subject).get()) == 1
              && X509_set_issuer_name(target, make_name(content.issuer).get()) == 1
              && X509_set_pubkey(target, content.key) == 1
              && ASN1_TIME_set(X509_getm_notBefore(target), content.from) != nullptr
              && ASN1_TIME_set(X509_getm_notAfter(target), content.until) != nullptr,
          "Could not make a certificate");
    for (const auto& [name, value] : content.extensions) {
        const OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> extension(
            X509V3_EXT_nconf(nullptr, nullptr, name.c_str(), value.c_str()), X509_EXTENSION_free);
        check(extension != nullptr && X509_add_ext(target, extension.get(), -1) == 1, "Could not add " + name);
    }
    check(X509_sign(target, content.issuer_key, content.hash) > 0, "Could not sign a certificate");
    Bytes der(static_cast<std::size_t>(i2d_X509(target, nullptr)));
    auto* cursor = der.data();
    check(i2d_X509(target, &cursor) > 0, "Could not encode a certificate");
    return der;
}

// What a test changes in a proof. Hashes and signatures over a changed part are made afterwards, so
// the proof has no other fault.
struct Changes {
    std::function<void(Bytes&)> attestation_area{};
    std::function<void(Bytes&)> authenticator_data{};
    std::function<void(Bytes&)> public_area{};
    std::function<void(Bytes&)> certify_info{};
    std::function<void(CertificateContent&)> certificate{};
    std::function<void(CertificateContent&)> issuer{};
    std::function<void(CertificateContent&)> root{};
    std::function<void(tpm::Evidence&)> evidence{};
    EVP_PKEY* attestation_key = keys().attestation.get();
    EVP_PKEY* issuer_key = keys().issuer.get();
    EVP_PKEY* root_key = keys().root.get();
    // For the signature and the hash of the registration.
    const EVP_MD* hash = EVP_sha256();
};

template<typename T>
T changed(T value, const std::function<void(T&)>& change)
{
    if (change) {
        change(value);
    }
    return value;
}

struct Certificates {
    Bytes attestation;
    Bytes issuer;
    Bytes root;
};

Certificates make_certificates(const Changes& changes)
{
    const std::string root = "Invented root";
    const std::string issuer = "Invented issuer";
    const std::vector<std::pair<std::string, std::string>> authority{
        {"basicConstraints", "critical,CA:TRUE"}, {"keyUsage", "critical,keyCertSign"}};
    const CertificateContent attestation{changes.attestation_key, changes.issuer_key, "", issuer,
                                         {{"basicConstraints", "critical,CA:FALSE"},
                                          {"keyUsage", "critical,digitalSignature"},
                                          {"extendedKeyUsage", "2.23.133.8.3"},
                                          {"subjectAltName", "critical,DNS:invented.invalid"}}};
    return {encode(changed(attestation, changes.certificate)),
            encode(changed({changes.issuer_key, changes.root_key, issuer, root, authority}, changes.issuer)),
            encode(changed({changes.root_key, changes.root_key, root, root, authority}, changes.root))};
}

const std::string x = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const std::string y = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const std::string aaguid = "000102030405060708090a0b0c0d0e0f";

Bytes make_authenticator_data(const std::string& flags, const Bytes& credential_id)
{
    return join({Bytes(32, 0x41), from_hex(flags + "00000000" + aaguid), sized(credential_id),
                 from_hex("a5010203262001215820" + x + "225820" + y)});
}

// The login key as TPMT_PUBLIC.
Bytes login_area(const std::string& attributes, const Bytes& policy, const std::string& scheme)
{
    return join({from_hex("0023000b" + attributes), sized(policy), from_hex("0010" + scheme + "0003" "0010"),
                 sized(from_hex(x)), sized(from_hex(y))});
}

// An RSA key as TPMT_PUBLIC.
Bytes rsa_area(EVP_PKEY* key, const std::string& attributes, const std::string& scheme)
{
    BIGNUM* number = nullptr;
    check(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &number) == 1, "Could not read a test key");
    const OpenSslPtr<BIGNUM, BN_free> modulus(number, BN_free);
    Bytes bytes(static_cast<std::size_t>(BN_num_bytes(number)));
    BN_bn2bin(number, bytes.data());
    const auto bits = bytes.size() * 8;
    return join({from_hex("0001000b" + attributes), sized(Bytes(32, 0x31)), from_hex("0010" + scheme),
                 Bytes{static_cast<std::uint8_t>(bits >> 8), static_cast<std::uint8_t>(bits & 0xff)}, Bytes(4, 0),
                 sized(bytes)});
}

Bytes certify(View public_area_name, View extra_data)
{
    return join({from_hex("ff544347" "8017"), sized(Bytes(34, 0x52)), sized(extra_data), Bytes(16, 0x53),
                 from_hex("01"), Bytes(8, 0x54), sized(public_area_name), sized(Bytes(34, 0x55))});
}

// The public area says which hash its name uses. A test can cut it off before that.
Bytes name_of(const Bytes& public_area)
{
    const bool is_sha384 = public_area.size() > 3 && public_area[3] == 0x0c;
    return join({from_hex(is_sha384 ? "000c" : "000b"), digest(public_area, is_sha384 ? EVP_sha384() : EVP_sha256())});
}

const std::string attestation_attributes = "00050472";
const std::string rsassa_sha256 = "0014000b";

// The same evidence for both functions. The challenge of the first one is the hash of the second one.
struct Proof {
    KeyCase key;
    CertificateCase certificate;
};

Proof make_proof(const Changes& changes)
{
    const auto attestation_area =
        changed(rsa_area(changes.attestation_key, attestation_attributes, rsassa_sha256), changes.attestation_area);
    const auto authenticator_data =
        changed(make_authenticator_data("45", Bytes(32, 0x42)), changes.authenticator_data);
    const Bytes client_data_hash(32, 0x43);
    const auto registration = digest(join({authenticator_data, client_data_hash}), changes.hash);

    tpm::Evidence evidence;
    evidence.public_area = changed(login_area("00040432", Bytes(32, 0x51), "0010"), changes.public_area);
    evidence.certify_info = changed(certify(name_of(evidence.public_area), registration), changes.certify_info);
    evidence.signature = sign(changes.attestation_key, evidence.certify_info, changes.hash);
    evidence = changed(evidence, changes.evidence);

    static const auto usual = make_certificates({});
    const bool same = !changes.certificate && !changes.issuer && !changes.root
        && changes.attestation_key == keys().attestation.get() && changes.issuer_key == keys().issuer.get()
        && changes.root_key == keys().root.get();
    const auto certificates = same ? usual : make_certificates(changes);

    Proof proof;
    Bytes challenge = registration;
    challenge.resize(32);
    proof.key = {evidence, attestation_area, {as_array<32>(from_hex(x)), as_array<32>(from_hex(y))},
                 as_array<32>(challenge), as_array<34>(name_of(attestation_area))};
    proof.certificate = {{"2.0", -257, {certificates.attestation, certificates.issuer}, evidence}, authenticator_data,
                         as_array<32>(client_data_hash), {certificates.root}, now};
    return proof;
}

// The reason why the proof was refused, or nothing.
std::string result(const KeyCase& proof)
{
    try {
        const auto name =
            tpm::verify_with_key(proof.evidence, proof.attestation_area, proof.login_key, proof.challenge);
        return name == proof.name ? "" : "Accepted with the name of another key";
    } catch (const std::runtime_error& error) {
        return error.what();
    }
}

std::string result(const CertificateCase& proof)
{
    try {
        tpm::verify_with_certificates(proof.statement, proof.authenticator_data, proof.client_data_hash,
                                      proof.trusted_roots, proof.time);
        return "";
    } catch (const std::runtime_error& error) {
        return error.what();
    }
}

// No message means that the proof is valid.
void expect(const std::string& name, const std::string& actual, const std::string& message)
{
    check(actual == message, name + " gave \"" + actual + "\" and not \"" + message + "\"");
}

using Expect = void (*)(const std::string& name, const Changes& changes, const std::string& message);

void with_key(const std::string& name, const Changes& changes, const std::string& message)
{
    expect(name, result(make_proof(changes).key), message);
}

void with_certificates(const std::string& name, const Changes& changes, const std::string& message)
{
    expect(name, result(make_proof(changes).certificate), message);
}

void with_both(const std::string& name, const Changes& changes, const std::string& message)
{
    const auto proof = make_proof(changes);
    expect(name + " (key)", result(proof.key), message);
    expect(name + " (certificates)", result(proof.certificate), message);
}

std::function<void(Bytes&)> put(std::size_t offset, const std::string& hex)
{
    return [offset, bytes = from_hex(hex)](Bytes& data) {
        std::ranges::copy(bytes, std::span(data).subspan(offset).begin());
    };
}

std::function<void(Bytes&)> use(const Bytes& bytes)
{
    return [bytes](Bytes& data) { data = bytes; };
}

// Replaces an extension. No value removes it, and two values put it in twice.
std::function<void(CertificateContent&)> extension(const std::string& name, const std::vector<std::string>& values)
{
    return [name, values](CertificateContent& content) {
        std::erase_if(content.extensions, [&name](const auto& one) { return one.first == name; });
        for (const auto& value : values) {
            content.extensions.emplace_back(name, value);
        }
    };
}

void test_vectors()
{
    expect("The first vector", result(tpm_attestation_vectors::key_case()), "");
    expect("The second vector", result(tpm_attestation_vectors::certificate_case()), "");
}

// The fields of a structure in their order, and what a change of any byte in them leads to.
struct Field {
    std::size_t size;
    std::string message;
};

void test_every_byte(std::function<void(Bytes&)> Changes::*part, Expect expected, const std::string& name,
                     const std::vector<Field>& fields)
{
    const auto change = [&](const std::function<void(Bytes&)>& action, const std::string& what,
                            const std::string& message) {
        Changes changes;
        changes.*part = action;
        expected(name + what, changes, message);
    };
    std::size_t size = 0;
    for (const auto& field : fields) {
        for (const auto end = size + field.size; size < end; ++size) {
            change([size](Bytes& data) { data.at(size) ^= 2; }, " with a change at " + std::to_string(size),
                   field.message);
        }
    }
    change([size, &name](Bytes& data) { check(data.size() == size, name + " has other fields"); }, "", "");
    change([](Bytes& data) { data.push_back(0); }, " and one more byte", name + " has data after its end");
    for (std::size_t shorter = 0; shorter < size; ++shorter) {
        change([shorter](Bytes& data) { data.resize(shorter); }, " with " + std::to_string(shorter) + " bytes",
               name + " is cut off");
    }
}

void test_structures()
{
    const std::string info = "The certify info";
    test_every_byte(&Changes::certify_info, with_both, info,
                    {{4, info + " was not made by a TPM"}, {2, info + " does not certify a key"},
                     {2, info + " has a field that is too long"}, {34, ""},
                     {2, info + " has a field that is too long"}, {32, info + " is for another registration"}, {25, ""},
                     {1, info + " has a field that is too long"}, {35, info + " certifies another key"},
                     {1, info + " has a field that is too long"}, {1, info + " has data after its end"}, {34, ""}});
    const std::string key = "The TPM key";
    test_every_byte(&Changes::public_area, with_both, key,
                    {{2, key + " has the wrong type"}, {2, key + " does not have a name with SHA-256"},
                     {3, key + " has an attribute that is not allowed"}, {1, key + " lacks a required attribute"},
                     {2, key + " has a field that is too long"}, {32, ""}, {2, key + " has a symmetric algorithm"},
                     {2, key + " has a signature scheme"}, {2, key + " is not on the curve P-256"},
                     {2, key + " has a key derivation scheme"}, {2, key + " has a field that is too long"},
                     {32, key + " is not the login key"}, {2, key + " has a field that is too long"},
                     {32, key + " is not the login key"}});
    const std::string attestation = "The attestation key";
    test_every_byte(&Changes::attestation_area, with_key, attestation,
                    {{2, attestation + " has the wrong type"}, {2, attestation + " does not have a name with SHA-256"},
                     {3, attestation + " has an attribute that is not allowed"},
                     {1, attestation + " lacks a required attribute"},
                     {2, attestation + " has a field that is too long"}, {32, ""},
                     {2, attestation + " has a symmetric algorithm"},
                     {4, attestation + " does not sign with RSASSA and SHA-256"},
                     {2, attestation + " does not have 2048 to 4096 bits"},
                     {4, attestation + " has another exponent than 65537"},
                     {1, attestation + " has a field that is too long"}, {1, attestation + " is cut off"},
                     {256, "The signature is wrong"}});
    const std::string data = "The authenticator data";
    const std::string wrong_form = data + " does not have an ES256 key in its only valid form";
    test_every_byte(&Changes::authenticator_data, with_certificates, data,
                    {{32, ""}, {1, ""}, {4, ""}, {16, ""}, {1, data + " is cut off"}, {1, wrong_form}, {32, ""},
                     {10, wrong_form}, {32, key + " is not the login key"}, {3, wrong_form},
                     {32, key + " is not the login key"}});
}

void test_attributes()
{
    constexpr std::uint32_t restricted = 0x00010000;
    constexpr std::uint32_t optional = 0x00000cc0;
    struct Case {
        std::string name;
        std::function<void(Bytes&)> Changes::*part;
        std::uint32_t usual;
        std::uint32_t required;
    };
    for (const auto& one : {Case{"The attestation key", &Changes::attestation_area, 0x00050472, 0x00050032},
                            Case{"The TPM key", &Changes::public_area, 0x00040432, 0x00040032}}) {
        for (std::uint32_t bit = 1; bit != 0; bit <<= 1) {
            std::string message;
            if ((one.required & bit & restricted) != 0) {
                message = one.name + " is not restricted and would sign any data";
            } else if ((one.required & bit) != 0) {
                message = one.name + " lacks a required attribute";
            } else if ((optional & bit) == 0) {
                message = one.name + " has an attribute that is not allowed";
            }
            const auto attributes = one.usual ^ bit;
            Changes changes;
            changes.*one.part = [attributes](Bytes& data) {
                for (std::size_t index = 0; index < 4; ++index) {
                    data[4 + index] = static_cast<std::uint8_t>(attributes >> (24 - 8 * index));
                }
            };
            with_key(one.name + " with another attribute " + std::to_string(bit), changes, message);
        }
    }
}

void test_attestation_key()
{
    auto* usual = keys().attestation.get();
    auto* small = keys().small.get();
    const auto large = own(EVP_RSA_gen(3072));
    const auto area = [](const Bytes& bytes) { return Changes{.attestation_area = use(bytes)}; };
    with_key("A valid attestation key", {}, "");
    with_key("An attestation key that signs any data", area(rsa_area(usual, "00040472", rsassa_sha256)),
             "The attestation key is not restricted and would sign any data");
    with_key("An attestation key that decrypts", area(rsa_area(usual, "00070472", rsassa_sha256)),
             "The attestation key has an attribute that is not allowed");
    with_key("A larger attestation key", {.attestation_key = large.get()}, "");
    with_key("An explicit exponent", {.attestation_area = put(50, "00010001")}, "");

    const std::string wrong_scheme = "The attestation key does not sign with RSASSA and SHA-256";
    with_key("RSASSA with SHA-1", {.attestation_area = use(rsa_area(usual, attestation_attributes, "00140004")),
                                   .hash = EVP_sha1()}, wrong_scheme);
    with_key("RSAPSS", area(rsa_area(usual, attestation_attributes, "0016000b")), wrong_scheme);
    with_key("No scheme", area(rsa_area(usual, attestation_attributes, "0010")), wrong_scheme);

    const std::string wrong_size = "The attestation key does not have 2048 to 4096 bits";
    with_key("A small attestation key", {.attestation_key = small}, wrong_size);
    with_key("A small attestation key with zeros in front",
             {.attestation_area = [](Bytes& data) {
                  const Bytes modulus(data.end() - 128, data.end());
                  data.resize(data.size() - 128 - 2 - 4 - 2);
                  data = join({data, from_hex("0800" "00000000" "0100"), Bytes(128, 0), modulus});
              },
              .attestation_key = small}, wrong_size);
}

void test_evidence()
{
    with_both("Valid evidence", {}, "");
    with_both("An RSA key for logins", {.public_area = use(rsa_area(keys().other.get(), "00040432", "0010"))},
              "The TPM key has the wrong type");
    with_both("A name with SHA-384", {.public_area = put(2, "000c")}, "The TPM key does not have a name with SHA-256");
    with_both("A key for ECDSA only", {.public_area = use(login_area("00040432", Bytes(32, 0x51), "0018000b"))},
              "The TPM key has a signature scheme");
    with_both("A key without a policy", {.public_area = use(login_area("00040472", {}, "0010"))}, "");

    const auto signature = [](const Bytes& bytes) {
        return Changes{.evidence = [bytes](tpm::Evidence& evidence) { evidence.signature = bytes; }};
    };
    const auto info = make_proof({}).key.evidence.certify_info;
    with_both("No signature", signature({}), "The signature is empty or too long");
    with_both("A long signature", signature(Bytes(513, 1)), "The signature is empty or too long");
    with_both("A signature of another key", signature(sign(keys().other.get(), info, EVP_sha256())),
              "The signature is wrong");
    with_both("A signature with SHA-1", signature(sign(keys().attestation.get(), info, EVP_sha1())),
              "The signature is wrong");
    with_both("A signature with PSS", signature(sign(keys().attestation.get(), info, EVP_sha256(), true)),
              "The signature is wrong");
    with_both("Evidence that changed after the signature",
              {.evidence = [](tpm::Evidence& evidence) { evidence.certify_info[90] ^= 1; }}, "The signature is wrong");

    auto proof = make_proof({});
    proof.key.challenge[0] ^= 1;
    proof.certificate.client_data_hash[0] ^= 1;
    expect("Another challenge", result(proof.key), "The certify info is for another registration");
    expect("Other client data", result(proof.certificate), "The certify info is for another registration");
    proof = make_proof({});
    proof.key.login_key.y[31] ^= 1;
    expect("Another login key", result(proof.key), "The TPM key is not the login key");
}

void test_statement()
{
    auto proof = make_proof({}).certificate;
    for (const auto* version : {"", "2", "2.1", "2.0 "}) {
        proof.statement.version = version;
        expect("Another version", result(proof), "The attestation does not have version 2.0");
    }
    struct Algorithm {
        std::int32_t number;
        const EVP_MD* hash;
        std::string message;
    };
    for (const auto& one : {Algorithm{-65535, EVP_sha1(), "The attestation uses SHA-1 (RS1)"},
                            Algorithm{-258, EVP_sha384(), "The attestation does not use RS256"},
                            Algorithm{-259, EVP_sha512(), "The attestation does not use RS256"},
                            Algorithm{-37, EVP_sha256(), "The attestation does not use RS256"},
                            Algorithm{-7, EVP_sha256(), "The attestation does not use RS256"}}) {
        proof = make_proof({.hash = one.hash}).certificate;
        proof.statement.algorithm = one.number;
        expect("Algorithm " + std::to_string(one.number), result(proof), one.message);
    }
    with_certificates("SHA-1 that is called RS256", {.hash = EVP_sha1()},
                      "The certify info is for another registration");

    const auto credential = [](const std::string& flags, const Bytes& id) {
        return Changes{.authenticator_data = use(make_authenticator_data(flags, id))};
    };
    with_certificates("A short credential ID", credential("45", Bytes(1, 1)), "");
    with_certificates("The longest credential ID", credential("45", Bytes(1023, 1)), "");
    with_certificates("A credential ID that is too long", credential("45", Bytes(1024, 1)),
                      "The authenticator data has a field that is too long");
    with_certificates("No credential ID", credential("45", {}), "The authenticator data has an empty credential ID");
    with_certificates("No flag for the key", credential("05", Bytes(32, 1)), "The authenticator data has no key");
    with_certificates("A flag for extensions", credential("c5", Bytes(32, 1)), "The authenticator data has extensions");
}

void test_certificate()
{
    const auto expect_certificate = [](const std::string& name, const std::function<void(CertificateContent&)>& change,
                                       const std::string& message) {
        with_certificates(name, {.certificate = change}, message);
    };
    const std::string certificate = "The attestation certificate";
    const auto usual = make_proof({}).certificate;
    auto proof = usual;
    auto& der = proof.statement.certificates[0];
    der[12] = X509_VERSION_2;
    // OpenSSL always makes version 3 if there are extensions, so sign the changed bytes here.
    const View signed_bytes = View(der).subspan(4, 4 + der[6] * 256U + der[7]);
    std::ranges::copy(sign(keys().issuer.get(), signed_bytes, EVP_sha256()), der.end() - 256);
    expect("A certificate with version 2", result(proof), certificate + " does not have version 3");

    expect_certificate("A subject", [](CertificateContent& content) { content.subject = "TPM"; },
                       certificate + " has a subject");

    const std::string no_name = certificate + " has no critical subject alternative name";
    expect_certificate("No alternative name", extension("subjectAltName", {}), no_name);
    expect_certificate("An alternative name that is not critical",
                       extension("subjectAltName", {"DNS:invented.invalid"}), no_name);

    const std::string no_usage = certificate + " is not for an attestation key";
    expect_certificate("No usage", extension("extendedKeyUsage", {}), no_usage);
    expect_certificate("Another usage", extension("extendedKeyUsage", {"clientAuth,2.23.133.8.1"}), no_usage);
    expect_certificate("Two usages", extension("extendedKeyUsage", {"clientAuth,2.23.133.8.3"}), "");

    const std::string maybe_authority = certificate + " does not say that it is not a CA";
    expect_certificate("No basic constraints", extension("basicConstraints", {}), maybe_authority);
    expect_certificate("An authority", extension("basicConstraints", {"critical,CA:TRUE"}), maybe_authority);

    const std::string id = "1.3.6.1.4.1.45724.1.1.4";
    const std::string same = "DER:0410" + aaguid;
    const std::string other = "DER:0410" + std::string(32, 'f');
    expect_certificate("The same AAGUID", extension(id, {same}), "");
    expect_certificate("Another AAGUID", extension(id, {other}), certificate + " has another AAGUID");
    expect_certificate("Two AAGUIDs", extension(id, {same, other}), certificate + " has another AAGUID");
    expect_certificate("An AAGUID without its DER header", extension(id, {"DER:" + aaguid}),
                       certificate + " has another AAGUID");

    const auto curve_key = own(EVP_EC_gen("P-256"));
    with_certificates("An EC attestation key",
                      {.certificate = [&curve_key](CertificateContent& content) { content.key = curve_key.get(); },
                       .evidence = [&curve_key](tpm::Evidence& evidence) {
                           evidence.signature = sign(curve_key.get(), evidence.certify_info, EVP_sha256());
                       }},
                      certificate + " has no RSA key");

    const std::string malformed = "A certificate is malformed";
    expect_certificate("A malformed extension", extension("basicConstraints", {"critical,DER:0500"}), malformed);
    expect_certificate("Two alternative names",
                       extension("subjectAltName", {"critical,DNS:one.invalid", "critical,DNS:two.invalid"}),
                       malformed);
    for (const auto index : {std::size_t{0}, std::size_t{1}}) {
        proof = usual;
        auto& changed_der = proof.statement.certificates[index];
        changed_der.push_back(0);
        expect("A byte after a certificate", result(proof), malformed);
        changed_der.resize(changed_der.size() - 2);
        expect("A certificate that is cut off", result(proof), malformed);
        changed_der.clear();
        expect("An empty certificate", result(proof), malformed);
    }
}

void test_certificate_limits()
{
    auto proof = make_proof({}).certificate;
    auto& certificates = proof.statement.certificates;
    certificates.resize(4, certificates.back());
    expect("Four certificates", result(proof), "");
    certificates.push_back(certificates.back());
    expect("Five certificates", result(proof), "There is no certificate or there are too many");
    certificates.clear();
    expect("No certificate", result(proof), "There is no certificate or there are too many");

    const auto with_comment = [](std::size_t size) {
        return make_proof({.certificate = extension("nsComment", {std::string(size, 'x')})}).certificate;
    };
    const auto longest = 3000 + 4096 - with_comment(3000).statement.certificates.front().size();
    check(with_comment(longest).statement.certificates.front().size() == 4096, "The size of the certificate is wrong");
    expect("The longest certificate", result(with_comment(longest)), "");
    expect("A certificate that is too long", result(with_comment(longest + 1)), "A certificate is too long");
}

void test_chain()
{
    const auto untrusted = [](int error) {
        return std::string("The attestation certificate is not trusted: ") + X509_verify_cert_error_string(error);
    };
    const auto usual = make_proof({}).certificate;
    auto proof = usual;
    proof.trusted_roots.clear();
    expect("No trusted root", result(proof), untrusted(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY));
    proof.trusted_roots = {usual.statement.certificates[1]};
    expect("An issuer in place of a root", result(proof), untrusted(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT));
    proof.trusted_roots = {Bytes(usual.trusted_roots[0].begin(), usual.trusted_roots[0].end() - 1)};
    expect("A trusted root that is cut off", result(proof), "A trusted root is malformed");
    proof = usual;
    proof.statement.certificates.pop_back();
    expect("No issuer", result(proof), untrusted(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY));

    proof = make_proof({.issuer_key = keys().other.get(), .root_key = keys().other.get()}).certificate;
    expect("Another authority", result(proof), "");
    const auto other_root = std::exchange(proof.trusted_roots, usual.trusted_roots);
    expect("An authority with the name of a trusted one", result(proof), untrusted(X509_V_ERR_CERT_SIGNATURE_FAILURE));
    proof.trusted_roots.clear();
    proof.statement.certificates.push_back(other_root[0]);
    expect("A root that only the sender trusts", result(proof), untrusted(X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN));
    const auto rename = [](CertificateContent& root) { root.subject = root.issuer = "Unrelated root"; };
    proof = make_proof({.root = rename}).certificate;
    expect("An unrelated root", result(proof), untrusted(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY));
    proof.trusted_roots.push_back(usual.trusted_roots[0]);
    expect("Two trusted roots", result(proof), "");

    const auto expired = [](CertificateContent& content) { content.until = now - 1; };
    const auto too_new = [](CertificateContent& content) { content.from = now + 1; };
    const auto weak_hash = [](CertificateContent& content) { content.hash = EVP_sha1(); };
    const auto short_hash = [](CertificateContent& content) { content.hash = EVP_sha224(); };
    const std::string weaker = "A certificate is signed with a weaker hash than SHA-256";
    for (const auto part : {&Changes::certificate, &Changes::issuer, &Changes::root}) {
        const auto change = [part](const std::string& name, const std::function<void(CertificateContent&)>& action,
                                   const std::string& message) {
            Changes changes;
            changes.*part = action;
            with_certificates(name, changes, message);
        };
        const bool is_root = part == &Changes::root;
        change("An expired certificate", expired, untrusted(X509_V_ERR_CERT_HAS_EXPIRED));
        change("A certificate from the future", too_new, untrusted(X509_V_ERR_CERT_NOT_YET_VALID));
        change("A certificate with SHA-1", weak_hash, is_root ? "" : untrusted(X509_V_ERR_CA_MD_TOO_WEAK));
        change("A certificate with SHA-224", short_hash, is_root ? "" : weaker);
    }
    auto* small = keys().small.get();
    with_certificates("A small attestation key", {.attestation_key = small}, untrusted(X509_V_ERR_EE_KEY_TOO_SMALL));
    with_certificates("A small key of the issuer", {.issuer_key = small}, untrusted(X509_V_ERR_CA_KEY_TOO_SMALL));
    with_certificates("A small key of the root", {.root_key = small}, untrusted(X509_V_ERR_CA_KEY_TOO_SMALL));
    with_certificates("An issuer that is not a CA", {.issuer = extension("basicConstraints", {"critical,CA:FALSE"})},
                      untrusted(X509_V_ERR_INVALID_CA));
    with_certificates("An unknown critical extension", {.certificate = extension("1.2.3.4", {"critical,DER:0500"})},
                      untrusted(X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION));
}

} // namespace

int main()
{
    try {
        test_vectors();
        test_structures();
        test_attributes();
        test_attestation_key();
        test_evidence();
        test_statement();
        test_certificate();
        test_certificate_limits();
        test_chain();
        std::cout << "TPM attestation tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
