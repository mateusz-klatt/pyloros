#pragma once

#include "pyloros/hello.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/tpm_attestation.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace pyloros::test_support {

class SimulatedTpm2 {
public:
    using Bytes = std::vector<std::uint8_t>;
    using View = std::span<const std::uint8_t>;

    template<typename T, auto Free>
    using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> ek_root_key{EVP_RSA_gen(2048), EVP_PKEY_free};
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> ek_issuer_key{EVP_RSA_gen(2048), EVP_PKEY_free};
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> ek_key{EVP_RSA_gen(2048), EVP_PKEY_free};
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> untrusted_root_key{EVP_RSA_gen(2048), EVP_PKEY_free};
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> aik_key{EVP_RSA_gen(2048), EVP_PKEY_free};
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> tpm_p256_key{EVP_EC_gen("prime256v1"), EVP_PKEY_free};

    Bytes ek_spki_der;
    hello::Digest ek_spki_sha256{};
    std::string ek_root_ca_pem;
    Bytes ek_root_ca_der;
    Bytes untrusted_root_ca_der;
    Bytes ek_issuer_cert_der;
    Bytes ek_leaf_cert_der;
    Bytes aik_public_area;
    tpm_attestation::Name aik_name{};
    piv::P256PublicKey tpm_public_key{};
    Bytes tpm_public_area;

    SimulatedTpm2()
    {
        require(ek_root_key && ek_issuer_key && ek_key && untrusted_root_key && aik_key && tpm_p256_key,
                "Failed to generate SimulatedTpm2 keys");

        ek_spki_der = encode_spki_der(ek_key.get());
        ek_spki_sha256 = tpm_attestation::endorsement_key_sha256(ek_spki_der);

        const std::time_t now = std::time(nullptr);
        const auto root_x509 = issue_cert(
            ek_root_key.get(), ek_root_key.get(), "Simulated TPM Root CA", "Simulated TPM Root CA",
            {{"basicConstraints", "critical,CA:TRUE"}, {"keyUsage", "critical,keyCertSign,cRLSign"}},
            now - 3600, now + 86400 * 30);
        ek_root_ca_der = encode_x509_der(root_x509.get());
        ek_root_ca_pem = encode_x509_pem(root_x509.get());

        const auto untrusted_x509 = issue_cert(
            untrusted_root_key.get(), untrusted_root_key.get(), "Other TPM Root CA", "Other TPM Root CA",
            {{"basicConstraints", "critical,CA:TRUE"}, {"keyUsage", "critical,keyCertSign,cRLSign"}},
            now - 3600, now + 86400 * 30);
        untrusted_root_ca_der = encode_x509_der(untrusted_x509.get());

        const auto issuer_x509 = issue_cert(
            ek_issuer_key.get(), ek_root_key.get(), "Simulated TPM Intermediate CA", "Simulated TPM Root CA",
            {{"basicConstraints", "critical,CA:TRUE"}, {"keyUsage", "critical,keyCertSign,cRLSign"}},
            now - 3600, now + 86400 * 30);
        ek_issuer_cert_der = encode_x509_der(issuer_x509.get());

        const auto leaf_x509 = issue_cert(
            ek_key.get(), ek_issuer_key.get(), "Simulated TPM EK", "Simulated TPM Intermediate CA",
            {{"basicConstraints", "critical,CA:FALSE"},
             {"keyUsage", "critical,keyEncipherment"},
             {"extendedKeyUsage", "2.23.133.8.1"}},
            now - 3600, now + 86400 * 30);
        ek_leaf_cert_der = encode_x509_der(leaf_x509.get());

        aik_public_area = build_rsa_aik_area(aik_key.get(), true);
        aik_name = compute_tpm_name(aik_public_area);

        tpm_public_key = extract_p256_public_key(tpm_p256_key.get());
        tpm_public_area = build_ecc_login_area(tpm_public_key);
    }

    [[nodiscard]] static Bytes build_rsa_aik_area(EVP_PKEY* rsa_key, bool restricted)
    {
        BIGNUM* raw_n = nullptr;
        require(EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_N, &raw_n) == 1, "Failed to read AIK modulus");
        const OpenSslPtr<BIGNUM, BN_free> n(raw_n, BN_free);
        Bytes mod(static_cast<std::size_t>(BN_num_bytes(n.get())));
        BN_bn2bin(n.get(), mod.data());
        const auto bits = mod.size() * 8;

        // Attributes: fixedTPM (0x02) | fixedParent (0x10) | sensitiveDataOrigin (0x20) | userWithAuth (0x40)
        //             | noDA (0x400) | sign (0x40000) [+ restricted (0x10000)]
        const std::uint32_t attrs = 0x00040472U | (restricted ? 0x00010000U : 0U);
        Bytes out{
            0x00, 0x01, // TPM_ALG_RSA
            0x00, 0x0b, // TPM_ALG_SHA256
            static_cast<std::uint8_t>((attrs >> 24U) & 0xffU),
            static_cast<std::uint8_t>((attrs >> 16U) & 0xffU),
            static_cast<std::uint8_t>((attrs >> 8U) & 0xffU),
            static_cast<std::uint8_t>(attrs & 0xffU),
            0x00, 0x00, // empty authPolicy
            0x00, 0x10, // symmetric = TPM_ALG_NULL
            0x00, 0x14, // scheme = TPM_ALG_RSASSA
            0x00, 0x0b, // schemeHash = TPM_ALG_SHA256
            static_cast<std::uint8_t>((bits >> 8U) & 0xffU),
            static_cast<std::uint8_t>(bits & 0xffU),
            0x00, 0x00, 0x00, 0x00, // exponent = 0 (default 65537)
        };
        append_sized(out, mod);
        return out;
    }

    [[nodiscard]] static Bytes build_ecc_login_area(const piv::P256PublicKey& pub)
    {
        // Attributes: fixedTPM (0x02) | fixedParent (0x10) | sensitiveDataOrigin (0x20) | noDA (0x400) | sign (0x40000)
        Bytes out{
            0x00, 0x23, // TPM_ALG_ECC
            0x00, 0x0b, // TPM_ALG_SHA256
            0x00, 0x04, 0x04, 0x32,
            0x00, 0x00, // empty authPolicy
            0x00, 0x10, // symmetric = TPM_ALG_NULL
            0x00, 0x10, // scheme = TPM_ALG_NULL
            0x00, 0x03, // curveID = TPM_ECC_NIST_P256
            0x00, 0x10, // kdf = TPM_ALG_NULL
        };
        append_sized(out, View(pub).subspan(1, 32));
        append_sized(out, View(pub).subspan(33, 32));
        return out;
    }

    [[nodiscard]] std::pair<Bytes, Bytes> certify_key(
        const hello::Digest& extra_data,
        std::optional<View> custom_public_area = std::nullopt) const
    {
        const View target_area = custom_public_area.value_or(View(tpm_public_area));
        const auto target_name = compute_tpm_name(target_area);
        Bytes info{0xff, 0x54, 0x43, 0x47, 0x80, 0x17}; // TPM_GENERATED, TPM_ST_ATTEST_CERTIFY
        append_sized(info, aik_name);
        append_sized(info, extra_data);
        info.insert(info.end(), 16, 0x01); // clockInfo (clock + reset + restart)
        info.push_back(0x01);              // safe = YES
        info.insert(info.end(), 8, 0x02);  // firmwareVersion
        append_sized(info, target_name);
        append_sized(info, target_name);   // qualifiedName

        const OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(ctx != nullptr && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, aik_key.get()) == 1,
                "AIK DigestSignInit failed");
        std::size_t sig_len = 0;
        require(EVP_DigestSign(ctx.get(), nullptr, &sig_len, info.data(), info.size()) == 1,
                "AIK DigestSign size failed");
        Bytes sig(sig_len);
        require(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, info.data(), info.size()) == 1,
                "AIK DigestSign failed");
        sig.resize(sig_len);
        return {std::move(info), std::move(sig)};
    }

    [[nodiscard]] hello::Digest activate_credential(View blob) const
    {
        auto read_u16 = [](View& cur) -> std::uint16_t {
            require(cur.size() >= 2, "Truncated u16 in activation blob");
            const auto v = static_cast<std::uint16_t>((cur[0] << 8U) | cur[1]);
            cur = cur.subspan(2);
            return v;
        };

        View cur = blob;
        const auto id_len = read_u16(cur);
        require(cur.size() >= id_len, "Truncated TPM2B_ID_OBJECT");
        View id_obj = cur.first(id_len);
        cur = cur.subspan(id_len);
        const auto enc_sec_len = read_u16(cur);
        require(cur.size() == enc_sec_len, "TPM2B_ENCRYPTED_SECRET size mismatch");
        View enc_sec = cur;

        const auto hmac_len = read_u16(id_obj);
        require(hmac_len == 32 && id_obj.size() > hmac_len, "Invalid integrityHMAC size");
        View outer_hmac = id_obj.first(hmac_len);
        View enc_identity = id_obj.subspan(hmac_len);

        constexpr std::array<std::uint8_t, 9> identity_label{'I', 'D', 'E', 'N', 'T', 'I', 'T', 'Y', '\0'};
        const OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> pctx(
            EVP_PKEY_CTX_new(ek_key.get(), nullptr), EVP_PKEY_CTX_free);
        require(pctx != nullptr && EVP_PKEY_decrypt_init(pctx.get()) == 1
                    && EVP_PKEY_CTX_set_rsa_padding(pctx.get(), RSA_PKCS1_OAEP_PADDING) == 1
                    && EVP_PKEY_CTX_set_rsa_oaep_md(pctx.get(), EVP_sha256()) == 1
                    && EVP_PKEY_CTX_set_rsa_mgf1_md(pctx.get(), EVP_sha256()) == 1,
                "OAEP decrypt init failed");
        auto* lbl = static_cast<unsigned char*>(OPENSSL_malloc(identity_label.size()));
        std::memcpy(lbl, identity_label.data(), identity_label.size());
        require(EVP_PKEY_CTX_set0_rsa_oaep_label(pctx.get(), lbl, static_cast<int>(identity_label.size())) == 1,
                "OAEP set label failed");
        std::size_t seed_len = 0;
        require(EVP_PKEY_decrypt(pctx.get(), nullptr, &seed_len, enc_sec.data(), enc_sec.size()) == 1,
                "OAEP decrypt size failed");
        Bytes seed(seed_len);
        require(EVP_PKEY_decrypt(pctx.get(), seed.data(), &seed_len, enc_sec.data(), enc_sec.size()) == 1,
                "OAEP decrypt failed");
        seed.resize(seed_len);

        auto kdfa = [&](std::string_view label_nul, View ctx_u, std::uint32_t bits) -> Bytes {
            Bytes in{0, 0, 0, 1};
            for (char c : label_nul) {
                in.push_back(static_cast<std::uint8_t>(c));
            }
            in.insert(in.end(), ctx_u.begin(), ctx_u.end());
            in.push_back(static_cast<std::uint8_t>((bits >> 24U) & 0xffU));
            in.push_back(static_cast<std::uint8_t>((bits >> 16U) & 0xffU));
            in.push_back(static_cast<std::uint8_t>((bits >> 8U) & 0xffU));
            in.push_back(static_cast<std::uint8_t>(bits & 0xffU));
            Bytes mac(32);
            unsigned int mac_len = 0;
            require(HMAC(EVP_sha256(), seed.data(), static_cast<int>(seed.size()),
                         in.data(), in.size(), mac.data(), &mac_len) != nullptr && mac_len == 32,
                    "KDFa HMAC failed");
            mac.resize(bits / 8);
            return mac;
        };

        const auto hmac_key = kdfa(std::string_view{"INTEGRITY\0", 10}, {}, 256);
        Bytes hmac_msg(enc_identity.begin(), enc_identity.end());
        hmac_msg.insert(hmac_msg.end(), aik_name.begin(), aik_name.end());
        Bytes calc_hmac(32);
        unsigned int calc_hmac_len = 0;
        require(HMAC(EVP_sha256(), hmac_key.data(), static_cast<int>(hmac_key.size()),
                     hmac_msg.data(), hmac_msg.size(), calc_hmac.data(), &calc_hmac_len) != nullptr,
                "outerHMAC failed");
        require(std::ranges::equal(calc_hmac, outer_hmac), "TPM2_ActivateCredential integrity check failed");

        const auto sym_key = kdfa(std::string_view{"STORAGE\0", 8}, aik_name, 128);
        const std::array<std::uint8_t, 16> zero_iv{};
        const OpenSslPtr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free> cctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        Bytes plain(enc_identity.size());
        int p1 = 0;
        int p2 = 0;
        require(cctx != nullptr
                    && EVP_DecryptInit_ex(cctx.get(), EVP_aes_128_cfb128(), nullptr, sym_key.data(), zero_iv.data()) == 1
                    && EVP_DecryptUpdate(cctx.get(), plain.data(), &p1,
                                         enc_identity.data(), static_cast<int>(enc_identity.size())) == 1
                    && EVP_DecryptFinal_ex(cctx.get(), plain.data() + p1, &p2) == 1,
                "AES-128-CFB decrypt failed");
        plain.resize(static_cast<std::size_t>(p1 + p2));
        require(plain.size() == 34 && plain[0] == 0x00 && plain[1] == 32, "Recovered TPM2B_DIGEST malformed");
        hello::Digest secret{};
        std::ranges::copy(View(plain).subspan(2), secret.begin());
        return secret;
    }

    [[nodiscard]] Bytes sign_tpm_challenge(const hello::Digest& tpm_challenge,
                                           EVP_PKEY* override_signer = nullptr) const
    {
        EVP_PKEY* signer = override_signer != nullptr ? override_signer : tpm_p256_key.get();
        const OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(ctx != nullptr && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, signer) == 1,
                "TPM P-256 DigestSignInit failed");
        std::size_t sig_len = 0;
        require(EVP_DigestSign(ctx.get(), nullptr, &sig_len, tpm_challenge.data(), tpm_challenge.size()) == 1,
                "TPM P-256 DigestSign size failed");
        Bytes sig(sig_len);
        require(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, tpm_challenge.data(), tpm_challenge.size()) == 1,
                "TPM P-256 DigestSign failed");
        sig.resize(sig_len);
        return sig;
    }

private:
    static void require(bool cond, const char* msg)
    {
        if (!cond) {
            throw std::runtime_error(msg);
        }
    }

    static void append_sized(Bytes& dst, View part)
    {
        dst.push_back(static_cast<std::uint8_t>((part.size() >> 8U) & 0xffU));
        dst.push_back(static_cast<std::uint8_t>(part.size() & 0xffU));
        dst.insert(dst.end(), part.begin(), part.end());
    }

    static tpm_attestation::Name compute_tpm_name(View public_area)
    {
        tpm_attestation::Name name{0x00, 0x0b};
        unsigned int len = 0;
        require(EVP_Digest(public_area.data(), public_area.size(), name.data() + 2, &len, EVP_sha256(), nullptr) == 1,
                "SHA-256 TPM Name failed");
        return name;
    }

    static Bytes encode_spki_der(EVP_PKEY* key)
    {
        unsigned char* ptr = nullptr;
        const int len = i2d_PUBKEY(key, &ptr);
        require(len > 0 && ptr != nullptr, "i2d_PUBKEY failed");
        Bytes out(ptr, ptr + len);
        OPENSSL_free(ptr);
        return out;
    }

    static piv::P256PublicKey extract_p256_public_key(EVP_PKEY* key)
    {
        const OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
        require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "PEM_write_bio_PUBKEY failed");
        const char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        require(len > 0, "Empty P-256 PEM");
        return piv::read_public_key_pem(std::string_view(data, static_cast<std::size_t>(len)));
    }

    static OpenSslPtr<X509, X509_free> issue_cert(
        EVP_PKEY* subject_key,
        EVP_PKEY* issuer_key,
        const std::string& subject_cn,
        const std::string& issuer_cn,
        const std::vector<std::pair<std::string, std::string>>& exts,
        std::time_t from_ts,
        std::time_t until_ts)
    {
        OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
        OpenSslPtr<X509_NAME, X509_NAME_free> subj(X509_NAME_new(), X509_NAME_free);
        OpenSslPtr<X509_NAME, X509_NAME_free> iss(X509_NAME_new(), X509_NAME_free);
        require(cert && subj && iss, "X509 alloc failed");
        require(X509_set_version(cert.get(), X509_VERSION_3) == 1
                    && ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 101) == 1
                    && X509_NAME_add_entry_by_txt(
                           subj.get(), "CN", MBSTRING_ASC,
                           reinterpret_cast<const unsigned char*>(subject_cn.c_str()), -1, -1, 0) == 1
                    && X509_NAME_add_entry_by_txt(
                           iss.get(), "CN", MBSTRING_ASC,
                           reinterpret_cast<const unsigned char*>(issuer_cn.c_str()), -1, -1, 0) == 1
                    && X509_set_subject_name(cert.get(), subj.get()) == 1
                    && X509_set_issuer_name(cert.get(), iss.get()) == 1
                    && X509_set_pubkey(cert.get(), subject_key) == 1
                    && ASN1_TIME_set(X509_getm_notBefore(cert.get()), from_ts) != nullptr
                    && ASN1_TIME_set(X509_getm_notAfter(cert.get()), until_ts) != nullptr,
                "X509 fields failed");
        for (const auto& [name, val] : exts) {
            OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
                X509V3_EXT_nconf(nullptr, nullptr, name.c_str(), val.c_str()), X509_EXTENSION_free);
            require(ext != nullptr && X509_add_ext(cert.get(), ext.get(), -1) == 1, "X509_add_ext failed");
        }
        require(X509_sign(cert.get(), issuer_key, EVP_sha256()) > 0, "X509_sign failed");
        return cert;
    }

    static Bytes encode_x509_der(X509* cert)
    {
        unsigned char* ptr = nullptr;
        const int len = i2d_X509(cert, &ptr);
        require(len > 0 && ptr != nullptr, "i2d_X509 failed");
        Bytes out(ptr, ptr + len);
        OPENSSL_free(ptr);
        return out;
    }

    static std::string encode_x509_pem(X509* cert)
    {
        const OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
        require(bio != nullptr && PEM_write_bio_X509(bio.get(), cert) == 1, "PEM_write_bio_X509 failed");
        const char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        require(len > 0, "Empty X509 PEM");
        return std::string(data, static_cast<std::size_t>(len));
    }
};

} // namespace pyloros::test_support
