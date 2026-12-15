#include "bindings_cli.hpp"

#include "pyloros/token.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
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
#include <thread>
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
    rt.revoke_key_binding = [&](std::string_view, const KeyIndexSelector& selector) -> std::size_t {
        if (current.kind == BindingKind::none) {
            throw std::runtime_error("No binding exists for this account.");
        }
        if (current.kind == BindingKind::uid) {
            throw std::runtime_error("Account uses a legacy UID binding. Pass --all to revoke it.");
        }
        const std::size_t idx = selector(current.keys);
        current.keys.erase(current.keys.begin() + static_cast<std::ptrdiff_t>(idx));
        if (current.keys.empty()) {
            removed = true;
            current = {};
            return 0;
        }
        return current.keys.size();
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
    rt.revoke_key_binding = [&](std::string_view user, const KeyIndexSelector& selector) {
        return detail::revoke_key_binding(store, user, selector);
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
        const std::vector<std::string_view> args{"alice", "sha256:D0B625A642"};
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

    // 5. revoke-key --all must still remove a damaged 0600 binding file.
    {
        const auto damaged = dir.path / "damaged-alice";
        {
            std::ofstream file(damaged, std::ios::binary);
            file << "PYLOROSKEYS1\ncorrupted-line\n";
        }
        fs::permissions(damaged, fs::perms::owner_read | fs::perms::owner_write);
        std::ostringstream out, err;
        const std::vector<std::string_view> list_args{"damaged-alice"};
        expect_throws([&] { static_cast<void>(run_list_keys_cli(list_args, out, err, rt)); },
                      "Invalid account key binding", "list-keys accepted a damaged binding file");
        const std::vector<std::string_view> rev_all{"damaged-alice", "--all"};
        require(run_revoke_key_cli(rev_all, out, err, rt) == 0 && err.str().empty()
                    && out.str() == "Revoked all bindings.\n",
                "revoke-key --all failed on a damaged 0600 binding file");
        require(!fs::exists(damaged), "Damaged binding file remained after revoke-key --all");

        // Non-binding files (e.g. client.key / remote.conf) must be refused by revoke-key --all.
        const auto client_key = dir.path / "client.key";
        {
            std::ofstream file(client_key, std::ios::binary);
            file << "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n";
        }
        fs::permissions(client_key, fs::perms::owner_read | fs::perms::owner_write);
        const std::vector<std::string_view> rev_key_file{"client.key", "--all"};
        expect_throws([&] { static_cast<void>(run_revoke_key_cli(rev_key_file, out, err, rt)); },
                      "not a Pyloros account binding",
                      "revoke-key --all deleted a non-binding PEM key file");
        require(fs::exists(client_key), "Refused client.key was deleted by revoke-key --all");
    }

    // 6. Concurrent CLI revoke-key and enroll-key --add must not resurrect the revoked key.
    {
        detail::enroll_key_binding(store, "race-alice", mc_key.enrolled, false);
        detail::enroll_key_binding(store, "race-alice", piv_key.enrolled, true);
        std::atomic<int> ready{0};
        std::thread revoker([&] {
            ++ready;
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            std::ostringstream out, err;
            const std::string prefix = mc_key.expected_sha256.substr(0, 12);
            const std::vector<std::string_view> args{"race-alice", prefix};
            require(run_revoke_key_cli(args, out, err, rt) == 0 && err.str().empty(),
                    "Concurrent CLI revoke-key failed");
        });
        std::thread adder([&] {
            ++ready;
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            detail::enroll_key_binding(store, "race-alice", visa_key.enrolled, true);
        });
        revoker.join();
        adder.join();

        const auto loaded = detail::load_binding(store, "race-alice");
        require(loaded.kind == BindingKind::keys && loaded.keys.size() == 2,
                "Concurrent CLI revoke-key + enroll-key --add ended with wrong key count");
        const bool has_mc = std::ranges::any_of(loaded.keys, [&](const auto& k) {
            return k.public_key == mc_key.enrolled.public_key;
        });
        const bool has_piv = std::ranges::any_of(loaded.keys, [&](const auto& k) {
            return k.public_key == piv_key.enrolled.public_key;
        });
        const bool has_visa = std::ranges::any_of(loaded.keys, [&](const auto& k) {
            return k.public_key == visa_key.enrolled.public_key;
        });
        require(!has_mc && has_piv && has_visa,
                "Concurrent CLI revoke-key resurrected revoked key or lost added key");
    }
}

} // namespace

int main()
{
    try {
        // Fixed test public key so the revoke prefix always contains hex letters.
        constexpr char piv_pem[] =
            "-----BEGIN PUBLIC KEY-----\n"
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmleRfgUnNA9YTaiZ0CYZSBINKAKB\n"
            "EQmpjlC6281/PowbBS4ONa1/r10sVzjxTUVtLGIAy4t/aXH6S2pL8HUZYg==\n"
            "-----END PUBLIC KEY-----\n";
        const BioPtr piv_bio(BIO_new_mem_buf(piv_pem, -1), &BIO_free);
        require(piv_bio != nullptr, "Could not open test PIV public key PEM");
        const auto piv_key = make_key(
            token::Kind::piv_p256, PEM_read_bio_PUBKEY(piv_bio.get(), nullptr, nullptr, nullptr));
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
