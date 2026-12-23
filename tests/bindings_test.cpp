#include "bindings.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>

void test_binding_io(const pyloros::detail::BindingDirectory& store);

namespace {

namespace fs = std::filesystem;
using pyloros::BindingKind;
using pyloros::detail::BindingDirectory;
using pyloros::detail::enroll_binding;
using pyloros::detail::enroll_key_binding;
using pyloros::detail::enroll_piv_binding;
using pyloros::detail::load_binding;
using pyloros::detail::matches_binding;
using pyloros::detail::remove_binding;
using pyloros::detail::replace_key_binding;
using pyloros::detail::revoke_key_binding;

struct TestDirectory {
    char path[40] = "/tmp/pyloros-bindings-XXXXXX";
    TestDirectory()
    {
        if (!::mkdtemp(path)) throw std::runtime_error("mkdtemp failed");
    }
    ~TestDirectory()
    {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

void check(bool success, const char* message)
{
    if (!success) throw std::runtime_error(message);
}

template<typename Operation>
void expect_rejection(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

template<typename Operation>
void expect_invalid_argument(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error(message);
}

template<typename Operation>
void expect_unsafe_storage(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const std::system_error&) {
        throw std::runtime_error(message);
    } catch (const std::runtime_error& error) {
        if (std::string_view(error.what()).find("Unsafe UID binding storage")
            != std::string_view::npos) {
            return;
        }
        throw std::runtime_error(message);
    }
    throw std::runtime_error(message);
}

void test_binding_comparison_and_lengths(const BindingDirectory& store, const fs::path& directory)
{
    constexpr std::array<std::uint8_t, 4> uid4{0x01, 0x02, 0x03, 0x04};
    constexpr std::array<std::uint8_t, 4> uid4_first_byte_flipped{0x02, 0x02, 0x03, 0x04};
    enroll_binding(store, "byte-zero", uid4);
    check(matches_binding(store, "byte-zero", uid4), "Enrolled four-byte UID did not match");
    check(!matches_binding(store, "byte-zero", uid4_first_byte_flipped),
          "UID differing only in byte zero matched");

    constexpr std::array<std::uint8_t, 7> uid7{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    enroll_binding(store, "seven-byte", uid7);
    check(matches_binding(store, "seven-byte", uid7), "Enrolled seven-byte UID did not match");
    check(!matches_binding(store, "seven-byte", std::span(uid7).first(4)),
          "Shorter UID prefix matched a seven-byte binding");

    constexpr std::array<std::uint8_t, 5> uid5{0x01, 0x02, 0x03, 0x04, 0x05};
    expect_invalid_argument([&] { enroll_binding(store, "five-byte", uid5); },
                            "Five-byte UID was enrolled");
    check(!fs::exists(directory / "five-byte"), "Rejected five-byte enrollment created a file");
    check(!matches_binding(store, "five-byte", uid5), "Five-byte UID matched");

    expect_invalid_argument([&] { enroll_binding(store, "plus+user", uid4); },
                            "Account name containing '+' was enrolled");
    check(!fs::exists(directory / "plus+user"), "Rejected '+' account enrollment created a file");
    check(!matches_binding(store, "plus+user", uid4), "Account name containing '+' matched");
}

void test_storage_metadata_checks(const BindingDirectory& store, const fs::path& directory)
{
    constexpr std::array<std::uint8_t, 4> uid4{0x01, 0x02, 0x03, 0x04};

    // Changing store directory mode while keeping the binding at 0600 must fail match lookup.
    enroll_binding(store, "dir-mode-check", uid4);
    check(matches_binding(store, "dir-mode-check", uid4), "Valid binding failed before mode test");
    struct RestoreDirMode {
        const char* path;
        ~RestoreDirMode() { ::chmod(path, 0700); }
    };
    {
        RestoreDirMode guard{store.path};
        check(::chmod(store.path, 0770) == 0, "chmod 0770 on store directory failed");
        expect_unsafe_storage([&] { matches_binding(store, "dir-mode-check", uid4); },
                              "Match accepted a binding in a mode-0770 store directory");
    }

    // Owner execute bit (0700) on a binding file must be rejected.
    enroll_binding(store, "exec-binding", uid4);
    check(::chmod((directory / "exec-binding").c_str(), 0700) == 0, "chmod 0700 on binding failed");
    expect_unsafe_storage([&] { matches_binding(store, "exec-binding", uid4); },
                          "Match accepted an owner-executable binding file");

    // Special mode bits (sticky bit -> 01600) on a binding file must be rejected.
    enroll_binding(store, "sticky-binding", uid4);
    const auto sticky_path = directory / "sticky-binding";
    check(::chmod(sticky_path.c_str(), 01600) == 0, "chmod 01600 on binding failed");
    struct stat sticky_stat{};
    check(::stat(sticky_path.c_str(), &sticky_stat) == 0 && (sticky_stat.st_mode & 07777) == 01600,
          "Sticky bit was not preserved on test binding");
    expect_unsafe_storage([&] { matches_binding(store, "sticky-binding", uid4); },
                          "Match accepted a binding with sticky bit set");

    // World permission bits (0604) on a binding file must be rejected.
    enroll_binding(store, "world-binding", uid4);
    check(::chmod((directory / "world-binding").c_str(), 0604) == 0, "chmod 0604 on binding failed");
    expect_unsafe_storage([&] { matches_binding(store, "world-binding", uid4); },
                          "Match accepted a world-readable binding file");
}

void test_piv_bindings(const BindingDirectory& store, const fs::path& directory)
{
    constexpr std::array<std::uint8_t, 4> uid4{0x10, 0x20, 0x30, 0x40};
    constexpr std::array<std::uint8_t, 7> uid7{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70};
    constexpr std::array<std::uint8_t, 10> uid10{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0};
    std::array<std::uint8_t, 65> key_a{};
    key_a[0] = 0x04;
    for (std::size_t i = 1; i < key_a.size(); ++i) {
        key_a[i] = static_cast<std::uint8_t>(i);
    }
    auto key_b = key_a;
    key_b.back() ^= 0xff;

    // Production wrappers reject traversal before opening /etc.
    check(pyloros::load_binding("../root").kind == BindingKind::none,
          "Traversal loaded a binding through production API");
    expect_invalid_argument([&] { pyloros::enroll_piv_binding("../root", key_a); },
                            "Traversal enrolled a PIV binding through production API");

    const auto missing = directory / "missing-piv-dir";
    const BindingDirectory missing_store{missing.c_str(), store.owner, store.group};
    check(load_binding(missing_store, "piv-user").kind == BindingKind::none,
          "Missing directory loaded a binding");
    check(load_binding(store, "absent-piv-user").kind == BindingKind::none,
          "Absent account loaded a binding");

    // UID bindings of all valid lengths report BindingKind::uid.
    enroll_binding(store, "load-uid4", uid4);
    enroll_binding(store, "load-uid7", uid7);
    enroll_binding(store, "load-uid10", uid10);
    check(load_binding(store, "load-uid4").kind == BindingKind::uid, "4-byte UID did not load as UID");
    check(load_binding(store, "load-uid7").kind == BindingKind::uid, "7-byte UID did not load as UID");
    check(load_binding(store, "load-uid10").kind == BindingKind::uid, "10-byte UID did not load as UID");

    // Input validation for PIV enrollment.
    expect_invalid_argument([&] { enroll_piv_binding(store, "short-piv", std::span(key_a).first(64)); },
                            "Short PIV key was enrolled");
    auto compressed = key_a;
    compressed[0] = 0x02;
    expect_invalid_argument([&] { enroll_piv_binding(store, "compressed-piv", compressed); },
                            "Compressed PIV key was enrolled");
    expect_invalid_argument([&] { enroll_piv_binding(store, "../bad-piv", key_a); },
                            "Invalid account name was enrolled for PIV");

    // PIV enrollment stores a 77-byte record and never matches UID lookups.
    enroll_piv_binding(store, "piv-user", key_a);
    check(fs::file_size(directory / "piv-user") == 77, "PIV binding has unexpected file size");
    const auto loaded = load_binding(store, "piv-user");
    check(loaded.kind == BindingKind::keys && loaded.keys.size() == 1
              && loaded.keys[0].kind == pyloros::token::Kind::piv_p256
              && std::ranges::equal(std::get<pyloros::piv::P256PublicKey>(loaded.keys[0].public_key), key_a),
          "Enrolled PIV public key did not round-trip");
    check(!matches_binding(store, "piv-user", uid4), "PIV binding matched a UID lookup");

    // Existing bindings are never silently overwritten across UID/PIV types.
    expect_rejection([&] { enroll_piv_binding(store, "piv-user", key_b); },
                     "PIV enrollment overwrote an existing PIV binding");
    expect_rejection([&] { enroll_binding(store, "piv-user", uid4); },
                     "UID enrollment overwrote an existing PIV binding");
    expect_rejection([&] { enroll_piv_binding(store, "load-uid4", key_a); },
                     "PIV enrollment overwrote an existing UID binding");

    // Explicit UID -> PIV migration requires revoking the old UID binding file first.
    enroll_binding(store, "migrate-user", uid4);
    check(load_binding(store, "migrate-user").kind == BindingKind::uid,
          "Pre-migration binding did not load as UID");
    fs::remove(directory / "migrate-user");
    check(load_binding(store, "migrate-user").kind == BindingKind::none,
          "Removed UID binding still loaded");
    enroll_piv_binding(store, "migrate-user", key_b);
    const auto migrated = load_binding(store, "migrate-user");
    check(migrated.kind == BindingKind::keys && migrated.keys.size() == 1
              && migrated.keys[0].kind == pyloros::token::Kind::piv_p256
              && std::ranges::equal(std::get<pyloros::piv::P256PublicKey>(migrated.keys[0].public_key), key_b),
          "Migrated PIV binding did not load cleanly");
    check(!matches_binding(store, "migrate-user", uid4),
          "Migrated PIV account still matched its revoked UID");

    // Unsupported sizes and corrupted 77-byte PIV records must fail closed.
    const auto write_raw = [&](const char* name, std::span<const std::uint8_t> bytes) {
        const auto target = directory / name;
        std::ofstream out(target, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        out.close();
        fs::permissions(target, fs::perms::owner_read | fs::perms::owner_write);
    };
    const std::array<std::uint8_t, 5> bad_size{1, 2, 3, 4, 5};
    write_raw("bad-size-binding", bad_size);
    expect_rejection([&] { load_binding(store, "bad-size-binding"); },
                     "Unsupported binding size loaded without error");
    std::vector<std::uint8_t> oversized_keys(16385, 'a');
    write_raw("oversized-binding", oversized_keys);
    expect_rejection([&] { load_binding(store, "oversized-binding"); },
                     "Oversized binding loaded without error");

    std::array<std::uint8_t, 77> bad_magic{};
    bad_magic[12] = 0x04;
    write_raw("bad-magic-piv", bad_magic);
    expect_rejection([&] { load_binding(store, "bad-magic-piv"); },
                     "PIV binding with invalid magic loaded");

    std::array<std::uint8_t, 77> bad_tag{};
    constexpr std::string_view magic{"PYLOROSPIV1\0", 12};
    std::ranges::transform(magic, bad_tag.begin(), [](char c) { return static_cast<std::uint8_t>(c); });
    bad_tag[12] = 0x02;
    write_raw("bad-tag-piv", bad_tag);
    expect_rejection([&] { load_binding(store, "bad-tag-piv"); },
                     "PIV binding with invalid SEC1 point tag loaded");

    // Multi-key PYLOROSKEYS1 enrollment, upgrade from legacy PYLOROSPIV1, and validation.
    using pyloros::emv::RsaPublicKey;
    using pyloros::token::EnrolledKey;
    using pyloros::token::Kind;

    auto make_rsa = [](std::size_t bytes, std::uint8_t seed, std::vector<std::uint8_t> exp) {
        std::vector<std::uint8_t> mod(bytes, seed);
        mod.front() = 0x81;
        mod.back() = static_cast<std::uint8_t>(seed | 0x01U);
        return RsaPublicKey{std::move(mod), std::move(exp)};
    };
    const EnrolledKey piv_entry_a{Kind::piv_p256, key_a};
    const EnrolledKey mc_entry{Kind::emv_mastercard_cda, make_rsa(128, 0x2a, {0x03})};
    const EnrolledKey visa_entry{Kind::emv_visa_fdda, make_rsa(256, 0x4c, {0x01, 0x00, 0x01})};

    // Reject invalid key variants, RSA sizes, leading zero, even modulus, and unsupported exponent.
    expect_invalid_argument([&] { pyloros::enroll_key_binding("../root", mc_entry); },
                            "Traversal enrolled multi-key binding through production API");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-var1", EnrolledKey{Kind::piv_p256, make_rsa(128, 1, {3})}); },
                            "Mismatched PIV variant enrolled");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-var2", EnrolledKey{Kind::piv_p256, compressed}); },
                            "Compressed PIV variant enrolled");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-var3", EnrolledKey{Kind::emv_mastercard_cda, key_a}); },
                            "Mismatched EMV variant enrolled");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-rsa1", EnrolledKey{Kind::emv_mastercard_cda, make_rsa(127, 1, {3})}); },
                            "Undersized RSA key enrolled");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-rsa2", EnrolledKey{Kind::emv_mastercard_cda, make_rsa(257, 1, {3})}); },
                            "Oversized RSA key enrolled");
    auto leading_zero = make_rsa(128, 1, {3});
    leading_zero.modulus.front() = 0x00;
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-rsa3", EnrolledKey{Kind::emv_mastercard_cda, leading_zero}); },
                            "Leading-zero RSA modulus enrolled");
    auto even_mod = make_rsa(128, 2, {3});
    even_mod.modulus.back() = 0x02;
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-rsa4", EnrolledKey{Kind::emv_mastercard_cda, even_mod}); },
                            "Even RSA modulus enrolled");
    expect_invalid_argument([&] { enroll_key_binding(store, "bad-rsa5", EnrolledKey{Kind::emv_visa_fdda, make_rsa(128, 1, {5})}); },
                            "Unsupported RSA exponent enrolled");

    // Fresh multi-key account starting with Walletmor Mastercard CDA, adding YubiKey PIV and Visa fDDA.
    enroll_key_binding(store, "multi-user", mc_entry, true);
    expect_rejection([&] { enroll_key_binding(store, "multi-user", visa_entry, false); },
                     "Non-add key enrollment overwrote existing multi-key binding");
    enroll_key_binding(store, "multi-user", piv_entry_a, true);
    enroll_key_binding(store, "multi-user", visa_entry, true);
    const auto multi = load_binding(store, "multi-user");
    check(multi.kind == BindingKind::keys && multi.keys.size() == 3
              && multi.keys[0].kind == Kind::emv_mastercard_cda
              && multi.keys[1].kind == Kind::piv_p256
              && multi.keys[2].kind == Kind::emv_visa_fdda
              && multi.keys[0].public_key == mc_entry.public_key
              && multi.keys[1].public_key == piv_entry_a.public_key
              && multi.keys[2].public_key == visa_entry.public_key,
          "Multi-key binding did not round-trip all 3 credential types");
    check(!matches_binding(store, "multi-user", uid4), "Multi-key binding matched a UID lookup");

    // Duplicate key rejection (same kind & key) and refusal to add keys onto legacy UID binding.
    expect_rejection([&] { enroll_key_binding(store, "multi-user", mc_entry, true); },
                     "Duplicate key added to multi-key binding");
    expect_rejection([&] { enroll_key_binding(store, "load-uid4", mc_entry, true); },
                     "Added cryptographic key onto legacy UID binding");

    // Upgrading an existing 77-byte PYLOROSPIV1 file via add_to_existing preserves the PIV key.
    enroll_key_binding(store, "piv-user", mc_entry, true);
    const auto upgraded = load_binding(store, "piv-user");
    check(upgraded.kind == BindingKind::keys && upgraded.keys.size() == 2
              && upgraded.keys[0].kind == Kind::piv_p256
              && upgraded.keys[1].kind == Kind::emv_mastercard_cda,
          "Upgrading 77-byte PIV binding to multi-key format lost existing PIV key");

    // Enforce max_enrolled_keys limit (16 keys max on disk and during enrollment).
    for (std::size_t i = 0; i < pyloros::max_enrolled_keys; ++i) {
        auto k = key_a;
        k[1] = static_cast<std::uint8_t>(i);
        enroll_key_binding(store, "max-keys-user", EnrolledKey{Kind::piv_p256, k}, i > 0);
    }
    auto seventeenth = key_a;
    seventeenth[1] = 0xff;
    expect_rejection([&] { enroll_key_binding(store, "max-keys-user", EnrolledKey{Kind::piv_p256, seventeenth}, true); },
                     "Enrolled more than max_enrolled_keys keys");
    const auto maxed = load_binding(store, "max-keys-user");
    check(maxed.kind == BindingKind::keys && maxed.keys.size() == pyloros::max_enrolled_keys,
          "Max-keys account did not load 16 keys");

    // Corrupted PYLOROSKEYS1 files must all fail closed.
    const auto write_text = [&](const char* name, std::string_view text) {
        const auto target = directory / name;
        std::ofstream out(target, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.close();
        fs::permissions(target, fs::perms::owner_read | fs::perms::owner_write);
    };
    std::string valid_piv_line = "piv-p256 04" + std::string(128, 'a') + "\n";
    std::string seventeen_lines = "PYLOROSKEYS1\n";
    for (std::size_t i = 0; i <= pyloros::max_enrolled_keys; ++i) {
        constexpr std::string_view hex = "0123456789abcdef";
        std::string line = "piv-p256 04";
        line.push_back(hex[(i >> 4) & 0xf]);
        line.push_back(hex[i & 0xf]);
        line.append(126, 'b');
        line.push_back('\n');
        seventeen_lines.append(line);
    }
    for (const auto& [name, text] : std::initializer_list<std::pair<const char*, std::string>>{
             {"keys-bad-hdr", "WRONGHEADER1\n" + valid_piv_line},
             {"keys-empty", "PYLOROSKEYS1\n"},
             {"keys-no-nl", "PYLOROSKEYS1\npiv-p256 04" + std::string(128, 'a')},
             {"keys-no-space", "PYLOROSKEYS1\npiv-p256\n"},
             {"keys-odd-hex", "PYLOROSKEYS1\npiv-p256 04a\n"},
             {"keys-empty-hex", "PYLOROSKEYS1\npiv-p256 \n"},
             {"keys-bad-hi", "PYLOROSKEYS1\npiv-p256 Z4" + std::string(128, 'a') + "\n"},
             {"keys-bad-lo", "PYLOROSKEYS1\npiv-p256 0Z" + std::string(128, 'a') + "\n"},
             {"keys-bad-lo-low", "PYLOROSKEYS1\npiv-p256 0/" + std::string(128, 'a') + "\n"},
             {"keys-bad-lo-mid", "PYLOROSKEYS1\npiv-p256 0:" + std::string(128, 'a') + "\n"},
             {"keys-bad-lo-high", "PYLOROSKEYS1\npiv-p256 0g" + std::string(128, 'a') + "\n"},
             {"keys-short-piv", "PYLOROSKEYS1\npiv-p256 04" + std::string(126, 'a') + "\n"},
             {"keys-bad-kind", "PYLOROSKEYS1\nunknown-kind 0405\n"},
             {"keys-no-colon", "PYLOROSKEYS1\nemv-mastercard-cda 81" + std::string(254, '1') + "\n"},
             {"keys-bad-mod", "PYLOROSKEYS1\nemv-mastercard-cda ZZ:03\n"},
             {"keys-bad-exp", "PYLOROSKEYS1\nemv-visa-fdda 81" + std::string(254, '1') + ":ZZ\n"},
             {"keys-dup", "PYLOROSKEYS1\n" + valid_piv_line + valid_piv_line},
             {"keys-too-many", seventeen_lines},
         }) {
        write_text(name, text);
        expect_rejection([&] { load_binding(store, name); }, "Corrupted PYLOROSKEYS1 file loaded");
    }

    // Key replacement and binding removal (validation, atomicity, and error paths).
    expect_invalid_argument([&] { pyloros::remove_binding("../root"); },
                            "Traversal removed a binding through production API");
    expect_invalid_argument([&] { pyloros::replace_key_binding("../root", std::array{mc_entry}); },
                            "Traversal replaced a binding through production API");
    expect_invalid_argument([&] { replace_key_binding(store, "../bad", std::array{mc_entry}); },
                            "Invalid account name replaced a binding");
    expect_invalid_argument([&] { replace_key_binding(store, "multi-user", {}); },
                            "Empty key set replaced a binding");
    std::vector<EnrolledKey> too_many_keys(pyloros::max_enrolled_keys + 1, mc_entry);
    expect_invalid_argument([&] { replace_key_binding(store, "multi-user", too_many_keys); },
                            "Oversized key set replaced a binding");
    expect_invalid_argument([&] {
        replace_key_binding(store, "multi-user", std::array{EnrolledKey{Kind::piv_p256, compressed}});
    }, "Invalid key replaced a binding");
    expect_invalid_argument([&] {
        replace_key_binding(store, "multi-user", std::array{mc_entry, mc_entry});
    }, "Duplicate keys replaced a binding");

    replace_key_binding(store, "multi-user", std::array{mc_entry, visa_entry});
    const auto reduced = load_binding(store, "multi-user");
    check(reduced.kind == BindingKind::keys && reduced.keys.size() == 2
              && reduced.keys[0].kind == Kind::emv_mastercard_cda
              && reduced.keys[1].kind == Kind::emv_visa_fdda,
          "replace_key_binding did not update multi-key account cleanly");

    expect_invalid_argument([&] { remove_binding(store, "../bad"); },
                            "Invalid account name removed a binding");
    expect_rejection([&] { remove_binding(missing_store, "multi-user"); },
                     "Missing binding store removed a binding");
    const auto file_as_dir = directory / "not-a-store-dir";
    std::ofstream(file_as_dir).put('x');
    const BindingDirectory bad_dir_store{file_as_dir.c_str(), store.owner, store.group};
    expect_rejection([&] { remove_binding(bad_dir_store, "multi-user"); },
                     "Non-directory store path removed a binding");
    expect_rejection([&] { remove_binding(store, "never-enrolled-user"); },
                     "Absent account removal succeeded");
    const auto sub_as_user = directory / "subdir-user";
    fs::create_directory(sub_as_user);
    expect_rejection([&] { remove_binding(store, "subdir-user"); },
                     "Directory entry removal succeeded via unlinkat");
    fs::remove(sub_as_user);

    remove_binding(store, "multi-user");
    check(load_binding(store, "multi-user").kind == BindingKind::none,
          "Removed multi-key binding still loaded");
    expect_rejection([&] { remove_binding(store, "multi-user"); },
                     "Second removal of already removed binding succeeded");
    remove_binding(store, "load-uid10");
    check(load_binding(store, "load-uid10").kind == BindingKind::none,
          "Removed legacy UID binding still loaded");

    // Atomic revoke_key_binding validation, multi-key reduction, and final-key removal.
    const auto pick_first = [](std::span<const EnrolledKey>) -> std::size_t { return 0; };
    expect_invalid_argument([&] { static_cast<void>(pyloros::revoke_key_binding("../root", pick_first)); },
                            "Traversal revoked key through production API");
    expect_invalid_argument([&] { static_cast<void>(revoke_key_binding(store, "../bad", pick_first)); },
                            "Invalid account name revoked key");
    expect_invalid_argument([&] { static_cast<void>(revoke_key_binding(store, "piv-user", {})); },
                            "Empty selector revoked key");
    expect_rejection([&] { static_cast<void>(revoke_key_binding(missing_store, "piv-user", pick_first)); },
                     "Missing store revoked key");
    expect_rejection([&] { static_cast<void>(revoke_key_binding(store, "never-enrolled-user", pick_first)); },
                     "Absent account revoked key");
    expect_rejection([&] { static_cast<void>(revoke_key_binding(store, "load-uid4", pick_first)); },
                     "Legacy UID binding allowed selective key revocation");
    try {
        static_cast<void>(revoke_key_binding(
            store, "piv-user", [](std::span<const EnrolledKey> keys) { return keys.size(); }));
        throw std::runtime_error("Out-of-range key index was accepted");
    } catch (const std::out_of_range&) {
    }
    check(revoke_key_binding(store, "piv-user", [](std::span<const EnrolledKey>) -> std::size_t { return 0; }) == 1,
          "Revoking first key of 2-key binding did not leave 1 key");
    const auto after_partial = load_binding(store, "piv-user");
    check(after_partial.kind == BindingKind::keys && after_partial.keys.size() == 1
              && after_partial.keys[0].kind == Kind::emv_mastercard_cda,
          "Partial revoke did not retain the expected remaining key");
    check(revoke_key_binding(store, "piv-user", pick_first) == 0,
          "Revoking final key did not return 0 remaining keys");
    check(load_binding(store, "piv-user").kind == BindingKind::none,
          "Final key revocation did not remove binding file");

    // remove_binding refuses non-binding files (e.g. client.key / remote.conf), symlinks, FIFOs,
    // and non-0600 files, while still allowing --all cleanup of valid or damaged Pyloros bindings.
    write_text("damaged-binding", "PYLOROSKEYS1\ncorrupted-line\n");
    expect_rejection([&] { static_cast<void>(load_binding(store, "damaged-binding")); },
                     "Damaged PYLOROSKEYS1 binding unexpectedly loaded");
    remove_binding(store, "damaged-binding");
    check(!fs::exists(directory / "damaged-binding"),
          "remove_binding failed to remove damaged PYLOROSKEYS1 binding");

    remove_binding(store, "bad-tag-piv");
    check(!fs::exists(directory / "bad-tag-piv"),
          "remove_binding failed to remove damaged PYLOROSPIV1 binding");

    remove_binding(store, "load-uid7");
    check(load_binding(store, "load-uid7").kind == BindingKind::none,
          "Removed 7-byte legacy UID binding still loaded");

    write_text("client.key", "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH\n-----END PRIVATE KEY-----\n");
    expect_rejection([&] { remove_binding(store, "client.key"); },
                     "remove_binding deleted a PEM private key file");
    check(fs::exists(directory / "client.key"), "Refused client.key was deleted");
    fs::remove(directory / "client.key");

    write_text("remote.conf", "connect_host = reader.home.internal\nport = 8443\n");
    expect_rejection([&] { remove_binding(store, "remote.conf"); },
                     "remove_binding deleted remote.conf");
    check(fs::exists(directory / "remote.conf"), "Refused remote.conf was deleted");
    fs::remove(directory / "remote.conf");

    write_text("short-nonbinding", "12345");
    expect_rejection([&] { remove_binding(store, "short-nonbinding"); },
                     "remove_binding deleted a 5-byte non-binding file");
    check(fs::exists(directory / "short-nonbinding"), "Refused 5-byte file was deleted");
    fs::remove(directory / "short-nonbinding");

    write_text("twelve-nonbinding", "NOTAPYLOROS!");
    expect_rejection([&] { remove_binding(store, "twelve-nonbinding"); },
                     "remove_binding deleted a 12-byte non-binding file");
    check(fs::exists(directory / "twelve-nonbinding"), "Refused 12-byte file was deleted");
    fs::remove(directory / "twelve-nonbinding");

    expect_rejection([&] { remove_binding(store, "oversized-binding"); },
                     "remove_binding deleted an oversized non-binding file");
    check(fs::exists(directory / "oversized-binding"), "Refused oversized file was deleted");

    enroll_key_binding(store, "sym-target", mc_entry, false);
    fs::create_symlink("sym-target", directory / "sym-remove");
    expect_rejection([&] { remove_binding(store, "sym-remove"); },
                     "remove_binding unlinked a symlink");
    check(fs::is_symlink(directory / "sym-remove") && fs::exists(directory / "sym-target"),
          "Refused symlink removal modified symlink or target");
    fs::remove(directory / "sym-remove");

    const auto mode644 = directory / "mode644-file";
    write_text("mode644-file", "not-0600\n");
    check(::chmod(mode644.c_str(), 0644) == 0, "chmod 0644 failed");
    expect_unsafe_storage([&] { remove_binding(store, "mode644-file"); },
                          "remove_binding removed a 0644 file");
    check(fs::exists(mode644), "Refused 0644 file was removed");
    fs::remove(mode644);

    const auto fifo_remove = directory / "fifo-remove";
    check(::mkfifo(fifo_remove.c_str(), 0600) == 0 && ::chmod(fifo_remove.c_str(), 0600) == 0,
          "Failed to create FIFO for remove_binding test");
    expect_unsafe_storage([&] { remove_binding(store, "fifo-remove"); },
                          "remove_binding removed a FIFO");
    check(fs::exists(fifo_remove), "Refused FIFO was removed");
    fs::remove(fifo_remove);

    check(pyloros::supervisor_owner_uid() == 0,
          "Production supervisor_owner_uid must enforce root (uid 0)");
}

void test_binding_concurrency(const BindingDirectory& store, const fs::path& directory)
{
    using pyloros::token::EnrolledKey;
    using pyloros::token::Kind;

    auto make_piv = [](std::uint8_t tag) {
        pyloros::piv::P256PublicKey key{};
        key[0] = 0x04;
        for (std::size_t i = 1; i < key.size(); ++i) {
            key[i] = static_cast<std::uint8_t>(tag ^ static_cast<std::uint8_t>(i));
        }
        return EnrolledKey{Kind::piv_p256, key};
    };

    // 1. Verify store directory flock physically blocks mutators until released.
    {
        const int hold_fd = ::open(store.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(hold_fd >= 0 && ::flock(hold_fd, LOCK_EX) == 0, "Failed to hold external store flock");
        std::atomic<bool> completed{false};
        std::thread writer([&] {
            enroll_key_binding(store, "lock-blocked", make_piv(0x11), false);
            completed.store(true);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        check(!completed.load(), "enroll_key_binding bypassed active exclusive store flock");
        ::close(hold_fd);
        writer.join();
        check(completed.load() && load_binding(store, "lock-blocked").keys.size() == 1,
              "Blocked enroll_key_binding did not complete after flock release");
    }

    // 1a. A lock that is never released ends every mutator with a clear message and no change.
    {
        enroll_key_binding(store, "lock-timeout", make_piv(0x13), false);
        const int hold_fd = ::open(store.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(hold_fd >= 0 && ::flock(hold_fd, LOCK_EX) == 0, "Failed to hold store flock for the timeout test");
        const BindingDirectory impatient{store.path, store.owner, store.group, &::flock,
                                         std::chrono::milliseconds(60)};
        const auto expect_timeout = [&](const char* label, const auto& change) {
            const auto started = std::chrono::steady_clock::now();
            std::string message;
            try {
                change();
            } catch (const std::runtime_error& error) {
                message = error.what();
            }
            check(message.starts_with("Another pylorosctl command is still changing the account bindings."), label);
            check(std::chrono::steady_clock::now() - started >= impatient.lock_timeout,
                  "Store flock gave up before its time limit");
        };
        const std::array replacement{make_piv(0x14)};
        expect_timeout("enroll_key_binding ignored the lock limit",
                       [&] { enroll_key_binding(impatient, "lock-timeout", make_piv(0x14), true); });
        expect_timeout("replace_key_binding ignored the lock limit",
                       [&] { replace_key_binding(impatient, "lock-timeout", replacement); });
        expect_timeout("revoke_key_binding ignored the lock limit", [&] {
            static_cast<void>(revoke_key_binding(
                impatient, "lock-timeout", [](std::span<const EnrolledKey>) -> std::size_t { return 0; }));
        });
        expect_timeout("remove_binding ignored the lock limit",
                       [&] { remove_binding(impatient, "lock-timeout"); });
        const auto unchanged = load_binding(impatient, "lock-timeout");
        check(unchanged.keys.size() == 1
                  && unchanged.keys.front().public_key == make_piv(0x13).public_key,
              "A command that did not get the store flock changed the binding");
        ::close(hold_fd);
        enroll_key_binding(impatient, "lock-timeout", make_piv(0x14), true);
        check(load_binding(store, "lock-timeout").keys.size() == 2,
              "Store flock stayed unavailable after its owner released it");
    }

    // 1b. Verify store directory flock also serializes across separate OS processes.
    {
        const int hold_fd = ::open(store.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        check(hold_fd >= 0 && ::flock(hold_fd, LOCK_EX) == 0, "Failed to hold cross-process store flock");
        const pid_t child = ::fork();
        check(child >= 0, "fork failed in cross-process flock test");
        if (child == 0) {
            ::close(hold_fd);
            try {
                enroll_key_binding(store, "lock-cross-proc", make_piv(0x12), false);
                ::_exit(0);
            } catch (...) {
                ::_exit(1);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        int status = 0;
        check(::waitpid(child, &status, WNOHANG) == 0,
              "Child process bypassed active exclusive store flock");
        ::close(hold_fd);
        pid_t waited = -1;
        do {
            waited = ::waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        check(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "Child process enroll_key_binding failed after flock release");
        check(load_binding(store, "lock-cross-proc").keys.size() == 1,
              "Cross-process enroll_key_binding did not persist key");
    }

    // 2. Deterministic anti-resurrection race: enroll --add must wait for in-flight revoke_key_binding.
    {
        const auto k0 = make_piv(0x20);
        const auto k1 = make_piv(0x21);
        const auto k2 = make_piv(0x22);
        enroll_key_binding(store, "race-resurrect", k0, false);
        enroll_key_binding(store, "race-resurrect", k1, true);

        std::atomic<bool> in_revoke{false};
        std::thread revoker([&] {
            const auto rem = revoke_key_binding(
                store, "race-resurrect", [&](std::span<const EnrolledKey> keys) -> std::size_t {
                    in_revoke.store(true);
                    std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    for (std::size_t i = 0; i < keys.size(); ++i) {
                        if (keys[i].public_key == k0.public_key) {
                            return i;
                        }
                    }
                    throw std::runtime_error("Expected k0 missing");
                });
            check(rem == 1, "Expected 1 key remaining during anti-resurrection race");
        });
        while (!in_revoke.load()) {
            std::this_thread::yield();
        }
        std::thread adder([&] { enroll_key_binding(store, "race-resurrect", k2, true); });
        revoker.join();
        adder.join();

        const auto final_binding = load_binding(store, "race-resurrect");
        check(final_binding.kind == BindingKind::keys && final_binding.keys.size() == 2,
              "Anti-resurrection race ended with unexpected key count");
        const bool has_k0 = std::ranges::any_of(final_binding.keys, [&](const auto& k) {
            return k.public_key == k0.public_key;
        });
        const bool has_k1 = std::ranges::any_of(final_binding.keys, [&](const auto& k) {
            return k.public_key == k1.public_key;
        });
        const bool has_k2 = std::ranges::any_of(final_binding.keys, [&](const auto& k) {
            return k.public_key == k2.public_key;
        });
        check(!has_k0 && has_k1 && has_k2,
              "Revoked key was resurrected or added key was lost during concurrent revoke + enroll --add");
    }

    // 3. Final-key revoke racing with enroll --add must never resurrect the revoked final key.
    {
        const auto k0 = make_piv(0x30);
        const auto k1 = make_piv(0x31);
        enroll_key_binding(store, "race-final-revoke", k0, false);

        std::atomic<bool> in_revoke{false};
        std::thread revoker([&] {
            const auto rem = revoke_key_binding(
                store, "race-final-revoke", [&](std::span<const EnrolledKey>) -> std::size_t {
                    in_revoke.store(true);
                    std::this_thread::sleep_for(std::chrono::milliseconds(40));
                    return 0;
                });
            check(rem == 0, "Expected final key revoke to remove binding");
        });
        while (!in_revoke.load()) {
            std::this_thread::yield();
        }
        std::thread adder([&] { enroll_key_binding(store, "race-final-revoke", k1, true); });
        revoker.join();
        adder.join();

        const auto final_binding = load_binding(store, "race-final-revoke");
        check(final_binding.kind == BindingKind::keys && final_binding.keys.size() == 1
                  && final_binding.keys[0].public_key == k1.public_key,
              "Final-key revoke race resurrected old key or lost newly added key");
    }

    // 4. Two concurrent threads adding 8 disjoint keys each must produce all 16 distinct keys.
    {
        std::atomic<int> ready{0};
        auto worker = [&](std::uint8_t base) {
            ++ready;
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            for (std::uint8_t i = 0; i < 8; ++i) {
                enroll_key_binding(store, "race-add-16", make_piv(static_cast<std::uint8_t>(base + i)), true);
            }
        };
        std::thread t1(worker, 0x40);
        std::thread t2(worker, 0x50);
        t1.join();
        t2.join();
        const auto all16 = load_binding(store, "race-add-16");
        check(all16.kind == BindingKind::keys && all16.keys.size() == pyloros::max_enrolled_keys,
              "Concurrent enroll --add lost keys (expected all 16)");
    }

    // 5. Mixed concurrent enroll --add and selective revoke stress test.
    {
        for (std::uint8_t i = 0; i < 4; ++i) {
            enroll_key_binding(store, "race-mixed", make_piv(static_cast<std::uint8_t>(0x60 + i)), i > 0);
        }
        std::atomic<int> ready{0};
        std::thread adder([&] {
            ++ready;
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            for (std::uint8_t i = 0; i < 4; ++i) {
                enroll_key_binding(store, "race-mixed", make_piv(static_cast<std::uint8_t>(0x70 + i)), true);
            }
        });
        std::thread revoker([&] {
            ++ready;
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            for (std::uint8_t i = 0; i < 4; ++i) {
                const auto target = make_piv(static_cast<std::uint8_t>(0x60 + i));
                static_cast<void>(revoke_key_binding(
                    store, "race-mixed", [&](std::span<const EnrolledKey> keys) -> std::size_t {
                        for (std::size_t idx = 0; idx < keys.size(); ++idx) {
                            if (keys[idx].public_key == target.public_key) {
                                return idx;
                            }
                        }
                        throw std::runtime_error("Target key missing in mixed stress test");
                    }));
            }
        });
        adder.join();
        revoker.join();

        const auto mixed = load_binding(store, "race-mixed");
        check(mixed.kind == BindingKind::keys && mixed.keys.size() == 4,
              "Mixed concurrent enroll + revoke ended with wrong key count");
        for (std::uint8_t i = 0; i < 4; ++i) {
            const auto revoked = make_piv(static_cast<std::uint8_t>(0x60 + i));
            const auto added = make_piv(static_cast<std::uint8_t>(0x70 + i));
            check(!std::ranges::any_of(mixed.keys, [&](const auto& k) {
                      return k.public_key == revoked.public_key;
                  }),
                  "Revoked key survived mixed stress test");
            check(std::ranges::any_of(mixed.keys, [&](const auto& k) {
                      return k.public_key == added.public_key;
                  }),
                  "Added key lost in mixed stress test");
        }
    }

    for (const auto& entry : fs::directory_iterator(directory)) {
        check(!entry.path().filename().string().starts_with(".enroll-"),
              "Concurrent binding operations left a pending temporary file behind");
    }
}

void test_bindings()
{
    const TestDirectory temp;
    const BindingDirectory store{temp.path, ::geteuid(), ::getegid()};
    const fs::path directory(temp.path);
    constexpr std::array<std::uint8_t, 4> first{0x00, 0xA5, 0x00, 0xFF};
    constexpr std::array<std::uint8_t, 4> second{0x00, 0xA5, 0x00, 0x00};
    constexpr auto account = "_test.user-1";

    // Both production entry points reject traversal before opening /etc.
    check(!pyloros::matches_binding("../root", first), "Traversal matched through production API");
    expect_rejection([&] { pyloros::enroll_binding("../root", first); }, "Traversal enrolled through production API");
    const auto missing = directory / "missing";
    const BindingDirectory missing_store{missing.c_str(), store.owner, store.group};
    check(!matches_binding(missing_store, account, first), "Missing binding directory matched");
    expect_rejection([&] { enroll_binding(missing_store, account, first); }, "Missing directory created");

    check(!matches_binding(store, account, first), "Absent binding matched");
    const auto abandoned = directory / (".enroll-" + std::to_string(::getpid()) + "-0");
    std::ofstream(abandoned).put('x');
    enroll_binding(store, account, first);
    check(fs::file_size(abandoned) == 1, "Enrollment replaced an abandoned temporary file");
    fs::remove(abandoned);
    check(matches_binding(store, account, first), "Enrolled UID did not match");
    check(!matches_binding(store, account, second), "Mismatched UID accepted");
    check(!matches_binding(store, "another", first), "Binding shared between accounts");
    expect_rejection([&] { enroll_binding(store, account, second); }, "Enrollment replaced binding");
    check(matches_binding(store, account, first), "Original binding lost after second enrollment");
    const std::string longest_name(32, 'u');
    enroll_binding(store, longest_name, first);
    check(matches_binding(store, longest_name, first), "32-byte account rejected");
    const auto oversized = longest_name + 'x';
    expect_rejection([&] { enroll_binding(store, oversized, first); }, "Oversized account enrolled");
    check(!matches_binding(store, oversized, first), "Oversized account matched");
    check(!matches_binding(store, std::string(account) + '\0' + "other", first),
          "Account with embedded NUL aliased an enrolled account");

    for (const std::size_t length : {7U, 10U}) {
        std::array<std::uint8_t, 10> data{};
        const auto uid = std::span(data).first(length);
        const std::string user = "test" + std::to_string(length);
        enroll_binding(store, user, uid);
        check(matches_binding(store, user, uid), "Supported UID length did not match");
    }
    const auto short_uid = std::span(first).first(3);
    expect_rejection([&] { enroll_binding(store, "new", short_uid); }, "Invalid UID enrolled");
    check(!matches_binding(store, account, short_uid), "Invalid UID matched");
    for (auto user : {"", ".enroll-1-0", "a/b", "../user", "-user", "user name"}) {
        expect_rejection([&] { enroll_binding(store, user, first); }, "Invalid account enrolled");
        check(!matches_binding(store, user, first), "Invalid account matched");
    }

    std::ofstream(directory / "partial").put('\0');
    fs::permissions(directory / "partial", fs::perms::owner_read | fs::perms::owner_write);
    check(!matches_binding(store, "partial", first), "Short binding matched");
    fs::create_symlink(account, directory / "alias");
    expect_rejection([&] { matches_binding(store, "alias", first); }, "Symlink followed");
    expect_rejection([&] { enroll_binding(store, "alias", second); }, "Symlink overwritten");
    const auto link = directory / "dirlink";
    fs::create_directory_symlink(directory, link);
    BindingDirectory symlink_store{link.c_str(), store.owner, store.group};
    expect_rejection([&] { matches_binding(symlink_store, account, first); }, "Directory symlink followed");

    const BindingDirectory wrong_group{store.path, store.owner, store.group ^ 1U};
    expect_rejection([&] { matches_binding(wrong_group, account, first); }, "Wrong directory group accepted");
    fs::permissions(directory / account, fs::perms::group_read, fs::perm_options::add);
    expect_rejection([&] { matches_binding(store, account, first); }, "Group-readable file accepted");
    fs::permissions(directory, fs::perms::group_exec, fs::perm_options::add);
    expect_rejection([&] { enroll_binding(store, "other", second); }, "Insecure directory accepted");
    fs::permissions(directory, fs::perms::owner_all);
    const BindingDirectory other_owner{store.path, store.owner ^ 1U, store.group};
    expect_rejection([&] { enroll_binding(other_owner, "other", second); }, "Invalid owner accepted");

    std::atomic<int> ready{0};
    std::atomic<int> successes{0};
    auto contender = [&](auto uid) {
        ++ready;
        while (ready.load() < 2) std::this_thread::yield();
        try {
            enroll_binding(store, "race", uid);
            ++successes;
        } catch (const std::system_error& error) {
            if (error.code() != std::errc::file_exists) throw;
        }
    };
    std::thread a(contender, first);
    std::thread b(contender, second);
    a.join();
    b.join();
    check(successes == 1, "Concurrent enrollment did not produce exactly one winner");
    check(matches_binding(store, "race", first) != matches_binding(store, "race", second),
          "Concurrent enrollment left an invalid binding");
    for (const auto& entry : fs::directory_iterator(directory)) {
        check(!entry.path().filename().string().starts_with(".enroll-"), "Pending binding left behind");
    }
    test_binding_comparison_and_lengths(store, directory);
    test_storage_metadata_checks(store, directory);
    test_piv_bindings(store, directory);
    test_binding_concurrency(store, directory);
    test_binding_io(store);
}

} // namespace

int main()
{
    try {
        test_bindings();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
