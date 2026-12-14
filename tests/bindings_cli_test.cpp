#include "bindings_cli.hpp"

#include "pyloros/token.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace pyloros;

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TempDir {
public:
    TempDir()
    {
        char pattern[] = "/tmp/pyloros-bindings-cli.XXXXXX";
        const char* created = ::mkdtemp(pattern);
        require(created != nullptr, "Could not create temp directory");
        path = created;
    }
    ~TempDir()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    fs::path path;
};

struct GeneratedKey {
    token::EnrolledKey enrolled{};
    std::string expected_sha256;
};

GeneratedKey make_key(token::Kind kind, EVP_PKEY* raw_pkey)
{
    const PkeyPtr pkey(raw_pkey, &EVP_PKEY_free);
    require(pkey != nullptr, "Could not generate test EVP_PKEY");

    const BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1,
            "Could not serialize test SPKI PEM");
    const char* pem_data = nullptr;
    const auto pem_len = BIO_get_mem_data(bio.get(), &pem_data);
    require(pem_len > 0, "Empty test SPKI PEM");
    auto enrolled = token::parse_public_key_pem(
        kind, std::string_view(pem_data, static_cast<std::size_t>(pem_len)));

    const int der_len = i2d_PUBKEY(pkey.get(), nullptr);
    require(der_len > 0, "Could not measure SPKI DER");
    std::vector<unsigned char> der(static_cast<std::size_t>(der_len));
    unsigned char* out_ptr = der.data();
    require(i2d_PUBKEY(pkey.get(), &out_ptr) == der_len, "Could not encode SPKI DER");

    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(der.data(), der.size(), digest.data());
    constexpr std::string_view hex = "0123456789abcdef";
    std::string sha256(digest.size() * 2, '0');
    for (std::size_t i = 0; i < digest.size(); ++i) {
        sha256[i * 2] = hex[digest[i] >> 4];
        sha256[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    return GeneratedKey{std::move(enrolled), std::move(sha256)};
}

std::string to_upper(std::string_view text)
{
    std::string out(text);
    for (char& ch : out) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return out;
}

template<typename Fn>
void expect_throws(Fn&& fn, std::string_view expected_substr, const char* message)
{
    try {
        fn();
    } catch (const std::exception& error) {
        if (std::string_view(error.what()).find(expected_substr) != std::string_view::npos) {
            return;
        }
        throw std::runtime_error(std::string(message) + " (got: " + error.what() + ")");
    }
    throw std::runtime_error(message);
}

void test_fingerprints_and_arg_validation(const GeneratedKey& piv_key,
                                          const GeneratedKey& mc_key,
                                          const GeneratedKey& visa_key)
{
    require(key_fingerprint_sha256(piv_key.enrolled) == piv_key.expected_sha256,
            "PIV SPKI SHA-256 fingerprint mismatch");
    require(key_fingerprint_sha256(mc_key.enrolled) == mc_key.expected_sha256,
            "Mastercard SPKI SHA-256 fingerprint mismatch");
    require(key_fingerprint_sha256(visa_key.enrolled) == visa_key.expected_sha256,
            "Visa SPKI SHA-256 fingerprint mismatch");

    // Default 3-arg overloads reject bad arguments before touching /etc/security/pyloros.
    for (const auto& args : std::vector<std::vector<std::string_view>>{
             {},
             {"alice", "extra"},
         }) {
        std::ostringstream out, err;
        require(run_list_keys_cli(args, out, err) == 2 && out.str().empty()
                    && err.str().starts_with("Usage:\n"),
                "Invalid list-keys arg count accepted");
    }
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> bad_user{"../root"};
        require(run_list_keys_cli(bad_user, out, err) == 2 && out.str().empty()
                    && err.str().find("Account names must be") != std::string::npos,
                "Invalid list-keys account name accepted");
    }

    const std::string too_long(65, 'a');
    for (const auto& args : std::vector<std::vector<std::string_view>>{
             {},
             {"alice"},
             {"alice", "--all", "extra"},
             {"alice", "1234567"},
             {"alice", too_long},
             {"alice", "sha256:1234567"},
             {"alice", "1234567/"},
             {"alice", "1234567:"},
             {"alice", "1234567@"},
             {"alice", "1234567G"},
             {"alice", "1234567g"},
         }) {
        std::ostringstream out, err;
        require(run_revoke_key_cli(args, out, err) == 2 && out.str().empty()
                    && err.str().starts_with("Usage:\n"),
                "Invalid revoke-key arguments accepted");
    }
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> bad_user{"../root", "--all"};
        require(run_revoke_key_cli(bad_user, out, err) == 2 && out.str().empty()
                    && err.str().find("Account names must be") != std::string::npos,
                "Invalid revoke-key account name accepted");
    }
}

void test_list_and_revoke_runtime_paths(const GeneratedKey& piv_key,
                                        const GeneratedKey& mc_key,
                                        const GeneratedKey& visa_key)
{
    AccountBinding current{};
    bool removed = false;
    BindingsCliRuntime rt;
    rt.load_binding = [&](std::string_view) { return current; };
    rt.replace_key_binding = [&](std::string_view, std::span<const token::EnrolledKey> keys) {
        current = AccountBinding{BindingKind::keys, {keys.begin(), keys.end()}};
    };
    rt.remove_binding = [&](std::string_view) {
        removed = true;
        current = {};
    };

    // Absent binding.
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> args{"alice"};
        require(run_list_keys_cli(args, out, err, rt) == 0 && err.str().empty()
                    && out.str() == "No binding enrolled.\n",
                "list-keys did not report absent binding");
        const std::vector<std::string_view> rev{"alice", "deadbeef"};
        expect_throws([&] { static_cast<void>(run_revoke_key_cli(rev, out, err, rt)); },
                      "No binding exists", "revoke-key accepted absent binding");
    }

    // Legacy UID binding.
    current = AccountBinding{BindingKind::uid, {}};
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> args{"alice"};
        require(run_list_keys_cli(args, out, err, rt) == 0 && err.str().empty()
                    && out.str() == "legacy-uid\n",
                "list-keys did not report legacy UID binding");
        const std::vector<std::string_view> rev{"alice", "deadbeef"};
        expect_throws([&] { static_cast<void>(run_revoke_key_cli(rev, out, err, rt)); },
                      "legacy UID binding", "revoke-key accepted prefix on legacy UID binding");

        const std::vector<std::string_view> rev_all{"alice", "--all"};
        removed = false;
        require(run_revoke_key_cli(rev_all, out, err, rt) == 0 && removed
                    && out.str().find("Revoked all bindings.") != std::string::npos,
                "revoke-key --all failed on legacy UID");
    }

    // Multi-key account: ambiguous prefix (same RSA key under Mastercard + Visa) rejected.
    const token::EnrolledKey visa_same_rsa{token::Kind::emv_visa_fdda, mc_key.enrolled.public_key};
    current = AccountBinding{BindingKind::keys, {mc_key.enrolled, visa_same_rsa}};
    {
        std::ostringstream out, err;
        const std::string prefix = mc_key.expected_sha256.substr(0, 12);
        const std::vector<std::string_view> rev{"alice", prefix};
        expect_throws([&] { static_cast<void>(run_revoke_key_cli(rev, out, err, rt)); },
                      "matches multiple enrolled keys", "Ambiguous prefix was accepted");
    }

    // Multi-key account: non-matching prefix rejected.
    current = AccountBinding{BindingKind::keys, {mc_key.enrolled, piv_key.enrolled, visa_key.enrolled}};
    {
        std::ostringstream out, err;
        std::string miss = mc_key.expected_sha256.substr(0, 12);
        miss[0] = (miss[0] == '0') ? '1' : '0';
        if (piv_key.expected_sha256.starts_with(miss) || visa_key.expected_sha256.starts_with(miss)) {
            miss[1] = (miss[1] == '0') ? '1' : '0';
        }
        const std::vector<std::string_view> rev{"alice", miss};
        expect_throws([&] { static_cast<void>(run_revoke_key_cli(rev, out, err, rt)); },
                      "No enrolled key matches", "Non-matching prefix was accepted");
    }
}

void test_real_store_round_trip(const GeneratedKey& piv_key,
                                const GeneratedKey& mc_key,
                                const GeneratedKey& visa_key)
{
    const TempDir dir;
    const detail::BindingDirectory store{dir.path.c_str(), ::geteuid(), ::getegid()};

    detail::enroll_key_binding(store, "alice", mc_key.enrolled, true);
    detail::enroll_key_binding(store, "alice", piv_key.enrolled, true);
    detail::enroll_key_binding(store, "alice", visa_key.enrolled, true);

    BindingsCliRuntime rt;
    rt.load_binding = [&](std::string_view user) { return detail::load_binding(store, user); };
    rt.replace_key_binding = [&](std::string_view user, std::span<const token::EnrolledKey> keys) {
        detail::replace_key_binding(store, user, keys);
    };
    rt.remove_binding = [&](std::string_view user) { detail::remove_binding(store, user); };

    // 1. list-keys prints all 3 keys with canonical SHA-256 fingerprints.
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> args{"alice"};
        require(run_list_keys_cli(args, out, err, rt) == 0 && err.str().empty(),
                "list-keys failed on 3-key store");
        const std::string expected =
            "1  emv-mastercard-cda  sha256:" + mc_key.expected_sha256 + "\n"
            "2  piv-p256  sha256:" + piv_key.expected_sha256 + "\n"
            "3  emv-visa-fdda  sha256:" + visa_key.expected_sha256 + "\n";
        require(out.str() == expected, "Unexpected list-keys output for 3-key account");
    }

    // 2. Revoke PIV key using uppercase prefix with sha256: label -> 2 keys remain.
    {
        std::ostringstream out, err;
        const std::string selector = "sha256:" + to_upper(piv_key.expected_sha256.substr(0, 10));
        const std::vector<std::string_view> args{"alice", selector};
        require(run_revoke_key_cli(args, out, err, rt) == 0 && err.str().empty()
                    && out.str().find("2 key(s) remaining.") != std::string::npos,
                "Failed to revoke middle key by uppercase sha256: prefix");
        const auto loaded = detail::load_binding(store, "alice");
        require(loaded.kind == BindingKind::keys && loaded.keys.size() == 2,
                "Store did not retain 2 keys after revoking PIV");
    }

    // 3. Revoke Visa key by full lowercase fingerprint -> 1 key remains.
    {
        std::ostringstream out, err;
        const std::vector<std::string_view> args{"alice", visa_key.expected_sha256};
        require(run_revoke_key_cli(args, out, err, rt) == 0 && err.str().empty()
                    && out.str().find("1 key(s) remaining.") != std::string::npos,
                "Failed to revoke second key by full SHA-256");
    }

    // 4. Revoke final Mastercard key by 8-char prefix -> removes binding file cleanly.
    {
        std::ostringstream out, err;
        const std::string prefix8 = mc_key.expected_sha256.substr(0, 8);
        const std::vector<std::string_view> args{"alice", prefix8};
        require(run_revoke_key_cli(args, out, err, rt) == 0 && err.str().empty()
                    && out.str().find("account binding removed.") != std::string::npos,
                "Failed to revoke final key");
        require(detail::load_binding(store, "alice").kind == BindingKind::none,
                "Binding file still existed after revoking final key");
    }
}

} // namespace

int main()
{
    try {
        const auto piv_key = make_key(token::Kind::piv_p256, EVP_EC_gen("P-256"));
        const auto mc_key = make_key(token::Kind::emv_mastercard_cda, EVP_RSA_gen(1024));
        const auto visa_key = make_key(token::Kind::emv_visa_fdda, EVP_RSA_gen(2048));
        test_fingerprints_and_arg_validation(piv_key, mc_key, visa_key);
        test_list_and_revoke_runtime_paths(piv_key, mc_key, visa_key);
        test_real_store_round_trip(piv_key, mc_key, visa_key);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
