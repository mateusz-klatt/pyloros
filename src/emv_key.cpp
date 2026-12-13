#include "pyloros/emv.hpp"
#include "emv_demo_parameters.hpp"
#include "emv_legacy_digest.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include <algorithm>
#include <memory>
#include <stdexcept>

namespace pyloros::emv {
namespace {

using View = std::span<const std::uint8_t>;
using Digest = std::array<std::uint8_t, 20>;

void require(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

OpenSslPtr<BIGNUM, BN_free> to_number(View bytes)
{
    require(bytes.size() <= 256, "EMV RSA number is too large");
    auto* number = BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr);
    require(number != nullptr, "Could not read the RSA number");
    return {number, BN_free};
}

void require_modulus_size(int bits)
{
    require(bits >= 1024, "EMV RSA modulus must be at least 1024 bits");
}

Bytes to_bytes(const BIGNUM* number)
{
    std::array<std::uint8_t, 256> buffer{};
    const auto length = BN_num_bytes(number);
    require(length >= 0, "Invalid RSA number size");
    require(static_cast<std::size_t>(length) <= buffer.size(), "EMV RSA number is too large");
    BN_bn2bin(number, buffer.data());
    return {buffer.begin(), buffer.begin() + length};
}

Digest emv_digest(View data)
{
    Digest result{};
    require(detail::legacy_rsa_digest(data, result) == 1, "Could not calculate the EMV digest");
    return result;
}

void append(Bytes& to, View from)
{
    to.insert(to.end(), from.begin(), from.end());
}

Bytes recover_rsa(View signature, const RsaPublicKey& key, std::uint8_t format)
{
    const auto modulus = to_number(key.modulus);
    require_modulus_size(BN_num_bits(modulus.get()));
    require(signature.size() == static_cast<std::size_t>(BN_num_bytes(modulus.get())),
            "Unexpected RSA signature length");
    const auto exponent = to_number(key.exponent);
    const auto signed_number = to_number(signature);
    constexpr std::array<unsigned long, 2> emv_exponents{3, 65537};
    require(std::ranges::find(emv_exponents, BN_get_word(exponent.get())) != emv_exponents.end(),
            "Invalid EMV RSA exponent");
    require(BN_is_odd(modulus.get()) == 1, "Invalid EMV RSA modulus");
    require(BN_cmp(signed_number.get(), modulus.get()) < 0, "Invalid EMV RSA signature");

    OpenSslPtr<BIGNUM, BN_free> recovered(BN_new(), BN_free);
    OpenSslPtr<BN_CTX, BN_CTX_free> context(BN_CTX_new(), BN_CTX_free);
    require(recovered != nullptr, "Could not allocate an RSA value");
    require(context != nullptr, "Could not allocate an RSA context");
    require(BN_mod_exp(recovered.get(), signed_number.get(), exponent.get(), modulus.get(),
                       context.get()) == 1, "RSA recovery failed");
    Bytes result(signature.size());
    const auto size = static_cast<int>(result.size());
    require(BN_bn2binpad(recovered.get(), result.data(), size) == size, "RSA recovery length mismatch");
    require(result[0] == 0x6a, "Invalid EMV signature header");
    require(result[1] == format, "Unexpected EMV signature format");
    require(result.back() == 0xbc, "Invalid EMV signature trailer");
    return result;
}

RsaPublicKey recover_certificate(View recovered, const RsaCertificate& certificate,
                                 std::size_t algorithm_offset, View static_data)
{
    const auto body = recovered.first(recovered.size() - 21);
    require(body[algorithm_offset] == 1, "Unsupported EMV certificate digest");
    require(body[algorithm_offset + 1] == 1, "Unsupported EMV certificate key type");
    const auto modulus_size = body[algorithm_offset + 2];
    require(body[algorithm_offset + 3] == certificate.exponent.size(), "Invalid RSA exponent length");
    const auto key_field = body.subspan(algorithm_offset + 4);
    const auto prefix_size = std::min<std::size_t>(key_field.size(), modulus_size);
    require(prefix_size + certificate.remainder.size() == modulus_size, "Invalid RSA remainder length");
    require(std::ranges::all_of(key_field.subspan(prefix_size), [](auto byte) { return byte == 0xbb; }),
            "Invalid EMV key padding");

    Bytes hashed(body.begin() + 1, body.end());
    append(hashed, certificate.remainder);
    append(hashed, certificate.exponent);
    append(hashed, static_data);
    require(std::ranges::equal(emv_digest(hashed), recovered.subspan(body.size(), 20)),
            "EMV certificate signature mismatch");

    Bytes modulus(key_field.begin(), key_field.begin() + static_cast<std::ptrdiff_t>(prefix_size));
    append(modulus, certificate.remainder);
    RsaPublicKey key{std::move(modulus), certificate.exponent};
    require_modulus_size(rsa_key_bits(key));
    return key;
}

std::string digits(View number)
{
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    for (const auto byte : number) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    const auto end = result.find_last_not_of('f');
    result.resize(end == std::string::npos ? 0 : end + 1);
    require(std::ranges::all_of(result, [](char digit) { return digit <= '9'; }),
            "Invalid certificate account identifier");
    return result;
}

OpenSslPtr<EVP_PKEY, EVP_PKEY_free> make_pkey(const RsaPublicKey& key)
{
    const auto modulus = to_number(key.modulus);
    require_modulus_size(BN_num_bits(modulus.get()));
    const auto exponent = to_number(key.exponent);
    OpenSslPtr<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    require(builder != nullptr, "Could not allocate RSA parameters");
    require(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, modulus.get()) == 1,
            "Could not add the RSA modulus");
    require(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_E, exponent.get()) == 1,
            "Could not add the RSA exponent");
    OpenSslPtr<OSSL_PARAM, OSSL_PARAM_free> params(OSSL_PARAM_BLD_to_param(builder.get()), OSSL_PARAM_free);
    require(params != nullptr, "Could not create RSA parameters");
    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    require(ctx != nullptr, "Could not allocate a public-key context");
    require(EVP_PKEY_fromdata_init(ctx.get()) == 1, "Could not initialize RSA public-key import");
    EVP_PKEY* parsed = nullptr;
    const auto status = EVP_PKEY_fromdata(ctx.get(), &parsed, EVP_PKEY_PUBLIC_KEY, params.get());
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> result(parsed, EVP_PKEY_free);
    require(status == 1, "Could not import the RSA public key");
    return result;
}

Bytes verify_dynamic(const RsaPublicKey& key, const Challenge& challenge, const Proof& proof)
{
    Bytes context(challenge.begin(), challenge.end());
    std::uint8_t format = 0x05;
    if (proof.profile == Profile::visa_fdda) {
        format = 0x95; // Visa fDDA for an ARQC response.
        const auto& card_data = proof.card_authentication_data;
        require(card_data.size() >= 5, "Visa fDDA context is too short");
        require(card_data.size() <= 16, "Visa fDDA context is too long");
        require(card_data.front() == 1, "Unsupported Visa fDDA version");
        append(context, detail::demo_amount);
        append(context, detail::demo_currency);
        append(context, card_data);
    } else {
        require(proof.card_authentication_data.empty(), "Unexpected Mastercard CDA context");
    }

    const auto recovered = recover_rsa(proof.signature, key, format);
    const auto padded_body = View(recovered).first(recovered.size() - 21);
    const auto end = std::size_t{4} + recovered[3];
    require(recovered[2] == 1, "Unsupported EMV dynamic signature digest");
    require(end <= padded_body.size(), "Invalid EMV dynamic data length");
    require(std::ranges::all_of(padded_body.subspan(end), [](auto byte) { return byte == 0xbb; }),
            "Invalid EMV dynamic signature padding");

    Bytes payload(padded_body.begin() + 1, padded_body.end());
    append(payload, context);
    require(std::ranges::equal(emv_digest(payload), View(recovered).subspan(padded_body.size(), 20)),
            "EMV challenge signature mismatch");
    return {recovered.begin() + 4, recovered.begin() + static_cast<std::ptrdiff_t>(end)};
}

struct CdaData {
    std::uint8_t cryptogram_type;
    View transaction_digest;
};

CdaData cda_data(View dynamic)
{
    require(!dynamic.empty(), "Missing CDA dynamic data");
    const auto number_length = dynamic[0];
    require(number_length >= 2, "Invalid CDA dynamic number");
    require(number_length <= 8, "Invalid CDA dynamic number");
    const auto cid_offset = std::size_t{1} + number_length;
    require(dynamic.size() == cid_offset + 29, "Invalid CDA payload length");
    require((dynamic[cid_offset] & 0xc0) == 0x80, "CDA payload is not an ARQC");
    return {dynamic[cid_offset], dynamic.subspan(cid_offset + 9, 20)};
}

} // namespace

int rsa_key_bits(const RsaPublicKey& key)
{
    return BN_num_bits(to_number(key.modulus).get());
}

RsaPublicKey recover_card_key(const RsaPublicKey& authority, const CertificateChain& chain)
{
    const auto account = digits(chain.account_number);
    require(account.size() >= 10, "Invalid certificate account identifier");
    require(account.size() <= 19, "Invalid certificate account identifier");
    const auto issuer = recover_rsa(chain.issuer.signature, authority, 0x02);
    const auto issuer_id = digits(View(issuer).subspan(2, 4));
    require(issuer_id.size() >= 3, "Invalid EMV issuer identifier");
    require(account.starts_with(issuer_id), "EMV issuer certificate identifier mismatch");
    const auto issuer_key = recover_certificate(issuer, chain.issuer, 11, {});
    const auto card = recover_rsa(chain.card.signature, issuer_key, 0x04);
    require(account == digits(View(card).subspan(2, 10)), "EMV card certificate identifier mismatch");
    return recover_certificate(card, chain.card, 17, chain.static_data);
}

std::string write_public_key(const RsaPublicKey& key)
{
    const auto pkey = make_pkey(key);
    OpenSslPtr<BIO, BIO_free> pem(BIO_new(BIO_s_mem()), BIO_free);
    require(pem != nullptr, "Could not allocate the PEM buffer");
    require(PEM_write_bio_PUBKEY(pem.get(), pkey.get()) == 1, "Could not write the public key");
    const char* text = nullptr;
    const auto size = BIO_get_mem_data(pem.get(), &text);
    require(size > 0, "The public key PEM is empty");
    return {text, static_cast<std::size_t>(size)};
}

RsaPublicKey read_public_key(std::string_view pem)
{
    require(pem.size() <= 4096, "The public key PEM is too large");
    OpenSslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    require(bio != nullptr, "Could not read the public key PEM");
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
                                         EVP_PKEY_free);
    require(key != nullptr, "Invalid public key PEM");
    require(EVP_PKEY_is_a(key.get(), "RSA") == 1, "The public key is not RSA");

    BIGNUM* modulus = nullptr;
    BIGNUM* exponent = nullptr;
    const auto modulus_status = EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_N, &modulus);
    OpenSslPtr<BIGNUM, BN_free> n(modulus, BN_free);
    require(modulus_status == 1, "Invalid public key modulus");
    require_modulus_size(BN_num_bits(n.get()));
    const auto exponent_status = EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_RSA_E, &exponent);
    OpenSslPtr<BIGNUM, BN_free> e(exponent, BN_free);
    require(exponent_status == 1, "Invalid public key exponent");
    return {to_bytes(n.get()), to_bytes(e.get())};
}

void verify_challenge(const RsaPublicKey& key, const Challenge& challenge, const Proof& proof)
{
    const auto dynamic = verify_dynamic(key, challenge, proof);
    if (proof.profile == Profile::mastercard_cda) {
        static_cast<void>(cda_data(dynamic));
    }
}

void verify_cda(const RsaPublicKey& key, const Challenge& challenge, const Proof& proof,
                View transaction_data, std::uint8_t cryptogram_type)
{
    require(proof.profile == Profile::mastercard_cda, "The proof is not Mastercard CDA");
    const auto dynamic = verify_dynamic(key, challenge, proof);
    const auto parsed = cda_data(dynamic);
    require(parsed.cryptogram_type == cryptogram_type, "CDA cryptogram type mismatch");
    require(std::ranges::equal(emv_digest(transaction_data), parsed.transaction_digest),
            "CDA transaction digest mismatch");
}

} // namespace pyloros::emv
