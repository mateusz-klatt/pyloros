#include "bindings.hpp"
#include "hello_bindings.hpp"
#include "hello_vectors.hpp"

#include <openssl/ec.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace {

namespace fs = std::filesystem;

enum class Fault {
    none,
    mkdir_error,
    open_error,
    openat_error,
    openat_eexist_once,
    openat_create_error,
    fstat_error,
    fake_short_size,
    fchmod_error,
    fsync_error,
    renameat_error,
    unlinkat_error,
    read_eintr,
    read_error,
    short_read,
    eof,
    write_eintr,
    write_error,
    short_write,
    zero_write,
    fcntl_dup_error,
    fdopendir_error,
    readdir_error,
};

thread_local Fault next_fault = Fault::none;
thread_local unsigned int skip_calls = 0;
thread_local std::size_t short_limit = 1;
thread_local const char* mapped_system_directory = nullptr;

void inject(Fault fault, unsigned int skip = 0, std::size_t limit = 1) noexcept
{
    next_fault = fault;
    skip_calls = skip;
    short_limit = limit;
}

bool triggered(Fault fault) noexcept
{
    if (next_fault != fault) {
        return false;
    }
    if (skip_calls > 0) {
        --skip_calls;
        return false;
    }
    next_fault = Fault::none;
    return true;
}

int fail_with(int err) noexcept
{
    errno = err;
    return -1;
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throws(Fn&& fn, const char* context)
{
    bool threw = false;
    try {
        fn();
    } catch (const std::exception&) {
        threw = true;
    }
    inject(Fault::none);
    if (!threw) {
        throw std::runtime_error(std::string("Expected failure: ") + context);
    }
}

template<typename Fn>
void expect_errno(Fn&& fn, int expected_err, const char* context)
{
    try {
        fn();
    } catch (const std::system_error& err) {
        const bool ok = err.code() == std::error_code(expected_err, std::generic_category())
            && next_fault == Fault::none;
        inject(Fault::none);
        require(ok, context);
        return;
    }
    inject(Fault::none);
    throw std::runtime_error(std::string("Expected system_error: ") + context);
}

int hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    return 10 + (ch - 'a');
}

std::string to_hex(std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes) {
        out.push_back(digits[b >> 4U]);
        out.push_back(digits[b & 0x0fU]);
    }
    return out;
}

pyloros::hello::Bytes from_hex(std::string_view hex)
{
    pyloros::hello::Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((hex_nibble(hex[i * 2]) << 4) | hex_nibble(hex[i * 2 + 1]));
    }
    return out;
}

pyloros::piv::P256PublicKey sample_public_key()
{
    pyloros::piv::P256PublicKey key{};
    key[0] = 0x04;
    const auto x = from_hex(hello_vectors::public_x);
    const auto y = from_hex(hello_vectors::public_y);
    std::ranges::copy(x, key.begin() + 1);
    std::ranges::copy(y, key.begin() + 33);
    return pyloros::piv::read_public_key_bytes(key);
}

struct TempWorkspace {
    fs::path root;
    fs::path card_dir;
    fs::path hello_dir;
    std::string card_dir_str;
    std::string hello_dir_str;

    TempWorkspace()
    {
        const auto suffix = std::to_string(::getpid()) + "-" + std::to_string(std::random_device{}());
        root = fs::temp_directory_path() / ("pyloros-hello-bindings-test-" + suffix);
        card_dir = root / "cards";
        hello_dir = root / "hello";
        card_dir_str = card_dir.string();
        hello_dir_str = hello_dir.string();
        fs::create_directories(card_dir);
        require(::chmod(card_dir.c_str(), 0700) == 0, "chmod card_dir failed");
    }

    ~TempWorkspace()
    {
        mapped_system_directory = nullptr;
        inject(Fault::none);
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    [[nodiscard]] pyloros::detail::HelloBindingDirectory hello_store() const
    {
        return {hello_dir_str.c_str(), ::geteuid(), ::getegid()};
    }

    [[nodiscard]] pyloros::detail::BindingDirectory card_store() const
    {
        return {card_dir_str.c_str(), ::geteuid(), ::getegid()};
    }
};

pyloros::HelloKeyRecord make_record(std::string account,
                                    std::string server_dns,
                                    std::uint8_t seed)
{
    pyloros::HelloKeyRecord rec;
    rec.account = std::move(account);
    rec.server_dns_name = std::move(server_dns);
    rec.server_spki_sha256.fill(seed);
    rec.rp_id = std::string(pyloros::hello::default_rp_id);
    rec.origin = std::string(pyloros::hello::default_origin);
    rec.user_handle = {seed, static_cast<std::uint8_t>(seed ^ 0xa5U), 0x01, 0x02};
    rec.credential_id = {0x99, seed, static_cast<std::uint8_t>(seed + 1U), 0x77};
    rec.public_key = sample_public_key();
    rec.policy = pyloros::HelloKeyPolicy::hello_1_6;
    return rec;
}

std::vector<char> read_raw_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    require(static_cast<bool>(in), "Could not open file for raw read");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_mode_0600_file(const fs::path& path, std::string_view content)
{
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        require(static_cast<bool>(out), "write_mode_0600_file failed");
    }
    require(::chmod(path.c_str(), 0600) == 0, "chmod 0600 failed");
}

void test_enroll_lookup_revoke_and_card_isolation()
{
    TempWorkspace ws;
    const auto cards = ws.card_store();
    const auto store = ws.hello_store();

    // E6 & V8: enroll a card key first and verify Hello operations never alter a single byte of it.
    pyloros::detail::enroll_key_binding(
        cards, "alice", pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, sample_public_key()});
    const auto card_bytes_before = read_raw_file(ws.card_dir / "alice");

    // Missing store directory handling across load, find, revoke, revoke_all, and enroll(..., false).
    require(pyloros::detail::load_hello_records(store, "alice").empty(),
            "Missing Hello directory must report no records");
    require(!pyloros::detail::find_hello_record(store, "alice", "reader1.home.internal").has_value(),
            "Missing Hello directory must return nullopt");
    require(!pyloros::detail::revoke_hello_record(store, "alice", "reader1.home.internal"),
            "Revoke on missing directory must return false");
    require(pyloros::detail::revoke_all_hello_records(store, "alice") == 0,
            "Revoke all on missing directory must return 0");
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader1.home.internal", 0x10), false));
        },
        ENOENT,
        "enroll_hello_record with create_store_if_missing=false on missing store must fail ENOENT");

    const auto gen1 = pyloros::detail::enroll_hello_record(
        store, make_record("alice", "reader1.home.internal", 0x11));
    require(gen1 == 1, "First generation must be 1");

    // Existing store directory, missing account file on load / revoke / revoke_all.
    require(pyloros::detail::load_hello_records(store, "nobody").empty(),
            "Missing account file must report no records");
    require(!pyloros::detail::revoke_hello_record(store, "nobody", "reader1.home.internal"),
            "Revoking missing account file must return false");
    require(pyloros::detail::revoke_all_hello_records(store, "nobody") == 0,
            "Revoking all on missing account file must return 0");

    // Case-insensitive server_dns_name lookup + non-matching server lookup.
    const auto found = pyloros::detail::find_hello_record(store, "alice", "READER1.HOME.INTERNAL");
    require(found.has_value() && found->generation == 1 && found->server_dns_name == "reader1.home.internal",
            "Normalized lookup failed");
    require(!pyloros::detail::find_hello_record(store, "alice", "other.home.internal").has_value(),
            "Non-matching server must return nullopt");

    // E8: duplicate (account, server_dns_name) refused even with another SPKI and different-length credential ID.
    auto same_server = make_record("alice", "reader1.home.internal", 0x22);
    same_server.credential_id.push_back(0xfe);
    same_server.user_handle.push_back(0xed);
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, same_server)); },
                  "Duplicate reader host for same account must fail (E8)");

    // Stray temporary file (.hello-tmp-stale) in directory is ignored during scan.
    write_mode_0600_file(ws.hello_dir / ".hello-tmp-stale", "stale");

    // Second distinct reader host for the same account succeeds with generation 2 (and create_store_if_missing=false).
    const auto gen2 = pyloros::detail::enroll_hello_record(
        store, make_record("alice", "reader2.home.internal", 0x22), false);
    require(gen2 == 2, "Second enrollment must get generation 2");
    require(pyloros::detail::load_hello_records(store, "alice").size() == 2,
            "Alice must have 2 records");
    fs::remove(ws.hello_dir / ".hello-tmp-stale");

    // E4: credential_id or user_handle reuse across any account must be refused.
    auto dup_cred_other_user = make_record("bob", "reader1.home.internal", 0x33);
    dup_cred_other_user.credential_id = found->credential_id;
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, dup_cred_other_user)); },
                  "Cross-account credential_id reuse must fail (E4)");

    auto dup_handle_other_user = make_record("bob", "reader1.home.internal", 0x44);
    dup_handle_other_user.user_handle = found->user_handle;
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, dup_handle_other_user)); },
                  "Cross-account user_handle reuse must fail");

    // Revoke reader1, reader2 remains; revoking non-existent reader1 returns false; then revoke reader2 -> unlinked.
    require(pyloros::detail::revoke_hello_record(store, "alice", "READER1.home.internal"),
            "Revoking reader1 must return true");
    require(!pyloros::detail::revoke_hello_record(store, "alice", "reader1.home.internal"),
            "Revoking missing reader1 while reader2 remains must return false");
    require(pyloros::detail::load_hello_records(store, "alice").size() == 1,
            "Reader2 must remain after revoking reader1");

    require(pyloros::detail::revoke_hello_record(store, "alice", "reader2.home.internal"),
            "Revoking reader2 must return true");
    require(!fs::exists(ws.hello_dir / "alice"), "Last revocation must unlink account file (V18)");
    require(pyloros::detail::load_hello_records(store, "alice").empty(),
            "Account with all keys revoked must have no records (V18)");

    // Monotonic ABA-proof generation counter: re-enrolling after full revocation assigns generation 3 (> 2).
    const auto gen3 = pyloros::detail::enroll_hello_record(
        store, make_record("alice", "reader1.home.internal", 0x55));
    require(gen3 == 3, "Re-enrollment after full revocation must advance generation to 3");
    require(pyloros::detail::revoke_all_hello_records(store, "alice") == 1,
            "revoke_all_hello_records must return 1");

    // Exercise all 5 public /etc/security/pyloros-hello entry points via mapped_system_directory.
    mapped_system_directory = ws.hello_dir_str.c_str();
    const auto pub_gen = pyloros::enroll_hello_record(make_record("carol", "reader1.home.internal", 0x66));
    require(pub_gen == 4, "Public enroll_hello_record must advance generation to 4");
    require(pyloros::load_hello_records("carol").size() == 1, "Public load_hello_records failed");
    require(pyloros::find_hello_record("carol", "READER1.HOME.INTERNAL").has_value(),
            "Public find_hello_record failed");
    require(pyloros::revoke_hello_record("carol", "reader1.home.internal"),
            "Public revoke_hello_record failed");
    static_cast<void>(pyloros::enroll_hello_record(make_record("carol", "reader2.home.internal", 0x67)));
    require(pyloros::revoke_all_hello_records("carol") == 1,
            "Public revoke_all_hello_records failed");
    mapped_system_directory = nullptr;

    // E6 & V8 verification: card binding file did not change by a single byte!
    require(read_raw_file(ws.card_dir / "alice") == card_bytes_before,
            "Card binding file changed during Hello operations (E6)");
    const auto card_loaded = pyloros::detail::load_binding(cards, "alice");
    require(card_loaded.kind == pyloros::BindingKind::keys && card_loaded.keys.size() == 1,
            "Card binding load failed (V8)");
}

void test_input_validation_and_corrupt_formats()
{
    TempWorkspace ws;
    const auto store = ws.hello_store();
    static_cast<void>(pyloros::detail::enroll_hello_record(
        store, make_record("alice", "reader1.home.internal", 0x71)));

    // Argument validation across load / enroll / revoke / revoke_all.
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "../bad")); },
                  "Invalid account in load");
    expect_throws([&] { static_cast<void>(pyloros::detail::revoke_hello_record(store, "../bad", "r.internal")); },
                  "Invalid account in revoke");
    expect_throws([&] { static_cast<void>(pyloros::detail::revoke_all_hello_records(store, "../bad")); },
                  "Invalid account in revoke_all");

    auto bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.account = "../bad";
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "bad account");

    bad = make_record("alice", "UPPER.home.internal", 0x72);
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "unnormalized DNS");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.rp_id = "UPPER.invalid";
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "unnormalized RP ID");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.user_handle.clear();
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "empty user_handle");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.user_handle.assign(65, 0x01);
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "oversized user_handle");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.credential_id.clear();
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "empty credential_id");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.credential_id.assign(1024, 0x01);
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "oversized credential_id");

    bad = make_record("alice", "reader2.home.internal", 0x72);
    bad.policy = static_cast<pyloros::HelloKeyPolicy>(99);
    expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad)); }, "unknown policy");

    // Exhaustive corrupt record file parser cases (V15 / E7).
    const std::string spki_hex(64, 'a');
    const std::string pub_hex = to_hex(sample_public_key());
    const std::string valid_line_1 =
        "hello-v1\t1\treader1.home.internal\t" + spki_hex
        + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex;
    const std::string valid_line_2 =
        "hello-v1\t2\treader2.home.internal\t" + spki_hex
        + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0506\t0708\t" + pub_hex;

    const std::vector<std::string> bad_files{
        "WRONGHEADER\n" + valid_line_1 + "\n",
        "PYLOROSHELLO1\n",
        "PYLOROSHELLO1\n" + valid_line_1, // missing newline
        "PYLOROSHELLO1\ntoo\tfew\tfields\n",
        "PYLOROSHELLO1\n" + valid_line_1 + "\textra\n",
        "PYLOROSHELLO1\nbad-policy\t1\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t0\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t01\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t12abc\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t99999999999999999999999999\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        // Hex edge cases: empty, odd, '< 0' ('!'), '9..a' (':'), '> f' ('g'), wrong length
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\ta\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t!0\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t0:\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t0g\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t0a\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t"
            + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\tzz\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\tzz\t" + pub_hex + "\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\tzz\n",
        "PYLOROSHELLO1\nhello-v1\t1\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t04aa\n",
        "PYLOROSHELLO1\nhello-v1\t1\tUPPER.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex + "\n",
        // Duplicate server, credential_id, or user_handle within one account file
        "PYLOROSHELLO1\n" + valid_line_1 + "\nhello-v1\t2\treader1.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0506\t0708\t" + pub_hex + "\n",
        "PYLOROSHELLO1\n" + valid_line_1 + "\nhello-v1\t2\treader2.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0506\t0304\t" + pub_hex + "\n",
        "PYLOROSHELLO1\n" + valid_line_1 + "\nhello-v1\t2\treader2.home.internal\t" + spki_hex
            + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0708\t" + pub_hex + "\n",
    };

    const auto alice_path = ws.hello_dir / "alice";
    for (const auto& payload : bad_files) {
        write_mode_0600_file(alice_path, payload);
        expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                      "Corrupt Hello record file must fail closed");
    }

    // Valid 2-record payload loads cleanly, and corrupt .state fails enrollment.
    write_mode_0600_file(alice_path, "PYLOROSHELLO1\n" + valid_line_1 + "\n" + valid_line_2 + "\n");
    require(pyloros::detail::load_hello_records(store, "alice").size() == 2,
            "Valid 2-record file must load");

    write_mode_0600_file(ws.hello_dir / ".state", "CORRUPT_STATE\n");
    expect_throws(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("bob", "reader3.home.internal", 0x79)));
        },
        "Corrupt .state file must fail closed");
    write_mode_0600_file(ws.hello_dir / ".state", "PYLOROSHELLOSTATE1\n2\n");

    // Unexpected filename in directory must fail closed during scan.
    write_mode_0600_file(ws.hello_dir / "+badname", "x");
    expect_throws(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("bob", "reader3.home.internal", 0x79)));
        },
        "Unexpected filename in Hello directory must fail closed");
    fs::remove(ws.hello_dir / "+badname");
}

void test_permissions_locks_and_posix_fault_injection()
{
    TempWorkspace ws;
    const auto store = ws.hello_store();

    // mkdir failure on new directory
    inject(Fault::mkdir_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader1.home.internal", 0x81)));
        },
        EACCES,
        "mkdir EACCES must throw");

    require(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader1.home.internal", 0x81))
                == 1,
            "Initial enrollment after mkdir fault failed");
    const auto alice_path = ws.hello_dir / "alice";
    const auto original_bytes = read_raw_file(alice_path);

    // E7 & V15: unsafe file mode 0644, unsafe dir mode 0755, wrong owner, wrong group, symlink.
    require(::chmod(alice_path.c_str(), 0644) == 0, "chmod 0644 failed");
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                  "0644 file must fail");
    require(::chmod(alice_path.c_str(), 0600) == 0, "restore chmod 0600 failed");

    require(::chmod(ws.hello_dir.c_str(), 0755) == 0, "chmod 0755 failed");
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                  "0755 directory must fail");
    require(::chmod(ws.hello_dir.c_str(), 0700) == 0, "restore chmod 0700 failed");

    auto wrong_owner = store;
    wrong_owner.owner += 1;
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(wrong_owner, "alice")); },
                  "Wrong owner must fail");

    auto wrong_group = store;
    wrong_group.group += 1;
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(wrong_group, "alice")); },
                  "Wrong group must fail");

    const auto symlink_target = ws.root / "outside";
    std::ofstream(symlink_target) << "PYLOROSHELLO1\n";
    fs::create_symlink(symlink_target, ws.hello_dir / "bob");
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "bob")); },
                  "Symlink Hello binding must fail");
    fs::remove(ws.hello_dir / "bob");

    // Lock paths: EINTR retry, EWOULDBLOCK single retry after sleep, EIO error, and timeout.
    {
        static thread_local int lock_stage = 0;
        pyloros::detail::HelloBindingDirectory retry_lock_store = store;
        retry_lock_store.lock_fn = [](int fd, int op) -> int {
            if (lock_stage == 0) {
                lock_stage = 1;
                errno = EINTR;
                return -1;
            }
            if (lock_stage == 1) {
                lock_stage = 2;
                errno = EWOULDBLOCK;
                return -1;
            }
            return ::flock(fd, op);
        };
        lock_stage = 0;
        require(pyloros::detail::enroll_hello_record(
                    retry_lock_store, make_record("bob", "reader1.home.internal", 0x82))
                    == 2,
                "Lock EINTR + EWOULDBLOCK retry must succeed");
        require(pyloros::detail::revoke_all_hello_records(store, "bob") == 1, "Clean up bob failed");

        pyloros::detail::HelloBindingDirectory eio_lock_store = store;
        eio_lock_store.lock_fn = [](int, int) -> int {
            errno = EIO;
            return -1;
        };
        expect_errno(
            [&] {
                static_cast<void>(pyloros::detail::enroll_hello_record(
                    eio_lock_store, make_record("bob", "reader1.home.internal", 0x82)));
            },
            EIO,
            "Lock EIO must throw system_error");

        pyloros::detail::HelloBindingDirectory timeout_lock_store = store;
        timeout_lock_store.lock_fn = [](int, int) -> int {
            errno = EWOULDBLOCK;
            return -1;
        };
        timeout_lock_store.lock_timeout = std::chrono::milliseconds{25};
        expect_throws(
            [&] {
                static_cast<void>(pyloros::detail::enroll_hello_record(
                    timeout_lock_store, make_record("bob", "reader1.home.internal", 0x82)));
            },
            "Lock contention timeout must throw");
    }

    // Read path faults: open_error, fstat_error, openat_error, read_eintr, short_read, read_error, eof, fake_short_size.
    inject(Fault::open_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                 EACCES, "open EACCES");

    inject(Fault::fstat_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                 EIO, "fstat EIO");

    inject(Fault::openat_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                 EACCES, "openat EACCES");

    inject(Fault::read_eintr);
    require(pyloros::detail::load_hello_records(store, "alice").size() == 1,
            "read EINTR must retry and succeed");

    inject(Fault::short_read, 0, 5);
    require(pyloros::detail::load_hello_records(store, "alice").size() == 1,
            "short read must loop and succeed");

    inject(Fault::read_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                 EIO, "read EIO");

    inject(Fault::eof);
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                  "early EOF must fail closed");

    inject(Fault::fake_short_size);
    expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "alice")); },
                  "concurrent file growth after fstat must fail closed");

    // Directory scan faults: fcntl_dup_error, fdopendir_error, readdir_error.
    inject(Fault::fcntl_dup_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EMFILE,
        "fcntl F_DUPFD_CLOEXEC failure");

    inject(Fault::fdopendir_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        ENOMEM,
        "fdopendir failure");

    inject(Fault::readdir_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EIO,
        "readdir failure");

    // Atomic write faults: openat EEXIST retry, openat create error, fchmod, write EINTR, short write,
    // write error, zero write, file fsync, renameat, dir fsync — existing alice file stays intact!
    inject(Fault::openat_create_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EACCES,
        "temp openat create EACCES");

    inject(Fault::fchmod_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EIO,
        "temp fchmod EIO");

    inject(Fault::write_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        ENOSPC,
        "temp write ENOSPC");

    inject(Fault::zero_write);
    expect_throws(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        "temp zero write");

    // File fsync error on 1st fsync (.state commit) and directory fsync error on 2nd fsync.
    inject(Fault::fsync_error, 0);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EIO,
        "file fsync EIO");

    inject(Fault::renameat_error);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EIO,
        "renameat EIO");

    require(read_raw_file(alice_path) == original_bytes,
            "Alice file changed despite atomic write faults");

    inject(Fault::fsync_error, 1);
    expect_errno(
        [&] {
            static_cast<void>(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x83)));
        },
        EIO,
        "directory fsync EIO");

    // openat EEXIST retry, write EINTR retry, and short write succeed cleanly!
    inject(Fault::openat_eexist_once);
    require(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x84))
                > 0,
            "openat EEXIST retry failed");

    inject(Fault::write_eintr);
    require(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader3.home.internal", 0x85))
                > 0,
            "write EINTR retry failed");

    inject(Fault::short_write, 0, 7);
    require(pyloros::detail::enroll_hello_record(
                store, make_record("bob", "reader1.home.internal", 0x86))
                > 0,
            "short write loop failed");

    // Revoke unlinkat faults in both revoke_hello_record (last key) and revoke_all_hello_records.
    inject(Fault::unlinkat_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::revoke_hello_record(store, "bob", "reader1.home.internal")); },
                 EIO, "revoke_hello_record unlinkat EIO");

    inject(Fault::unlinkat_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::revoke_all_hello_records(store, "bob")); },
                 EIO, "revoke_all_hello_records unlinkat EIO");

    require(pyloros::detail::revoke_all_hello_records(store, "bob") == 1,
            "bob final revoke after unlinkat fault failed");
}

pyloros::piv::P256PublicKey generate_distinct_p256_public_key()
{
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    require(key != nullptr, "EVP_EC_gen failed");
    std::size_t len = 0;
    pyloros::piv::P256PublicKey pub{};
    require(EVP_PKEY_get_octet_string_param(key.get(), "encoded-pub-key", pub.data(), pub.size(), &len) == 1
                && len == pub.size(),
            "EVP_PKEY_get_octet_string_param failed");
    return pyloros::piv::read_public_key_bytes(pub);
}

void test_tpm_records_and_trusted_eks_store()
{
    TempWorkspace ws;
    const auto store = ws.hello_store();
    const auto tpm_pub = generate_distinct_p256_public_key();
    pyloros::hello::Digest ek1{};
    ek1.fill(0xaa);
    pyloros::hello::Digest ek2{};
    ek2.fill(0xbb);

    // 1. Missing directory / missing .eks handling across load / find / untrust.
    require(pyloros::detail::load_trusted_endorsement_keys(store).empty(),
            "Missing directory must return empty trusted EK list");
    require(!pyloros::detail::find_trusted_endorsement_key(store, "reader1.home.internal").has_value(),
            "Missing directory must return nullopt EK");
    require(!pyloros::detail::untrust_endorsement_key(store, "reader1.home.internal"),
            "Untrust on missing directory must return false");

    // Create store via Hello record first so we also test missing .eks inside an existing directory!
    auto tpm_rec = make_record("alice", "reader1.home.internal", 0x91);
    tpm_rec.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
    tpm_rec.tpm_public_key = tpm_pub;
    tpm_rec.tpm_ek_spki_sha256 = ek1;
    require(pyloros::detail::enroll_hello_record(store, tpm_rec) == 1,
            "Enrolling hello_tpm_1_7 record failed");

    require(pyloros::detail::load_trusted_endorsement_keys(store).empty(),
            "Missing .eks in existing directory must return empty list");
    require(!pyloros::detail::untrust_endorsement_key(store, "reader1.home.internal"),
            "Untrust on missing .eks in existing directory must return false");

    const auto loaded_tpm = pyloros::detail::find_hello_record(store, "alice", "reader1.home.internal");
    require(loaded_tpm.has_value()
                && loaded_tpm->policy == pyloros::HelloKeyPolicy::hello_tpm_1_7
                && loaded_tpm->tpm_public_key == tpm_pub
                && loaded_tpm->tpm_ek_spki_sha256 == ek1,
            "Loaded hello_tpm_1_7 record fields mismatch");

    // 2. Trusted EK CRUD (insert, sort, update existing, non-matching untrust, remove 1 of 2, unlinkat fault, remove last).
    expect_throws(
        [&] {
            pyloros::detail::trust_endorsement_key(store, "reader1.home.internal", pyloros::hello::Digest{});
        },
        "All-zero EK digest must be rejected");

    pyloros::detail::trust_endorsement_key(store, "READER2.HOME.INTERNAL", ek2);
    pyloros::detail::trust_endorsement_key(store, "Reader1.Home.Internal", ek1);
    const auto all_eks = pyloros::detail::load_trusted_endorsement_keys(store);
    require(all_eks.size() == 2
                && all_eks[0].server_dns_name == "reader1.home.internal"
                && all_eks[0].ek_spki_sha256 == ek1
                && all_eks[1].server_dns_name == "reader2.home.internal"
                && all_eks[1].ek_spki_sha256 == ek2,
            "Trusted EK list not sorted or mismatched");

    // Ensure .eks does not interfere with account directory scan during subsequent enrollments!
    require(pyloros::detail::enroll_hello_record(
                store, make_record("alice", "reader2.home.internal", 0x92))
                == 2,
            "Mixed hello-tpm-v1 and hello-v1 enrollment with .eks present failed");
    require(pyloros::detail::load_hello_records(store, "alice").size() == 2,
            "Expected both hello-tpm-v1 and hello-v1 records on alice");

    // Update existing reader1 EK in-place.
    pyloros::detail::trust_endorsement_key(store, "reader1.home.internal", ek2, false);
    require(pyloros::detail::find_trusted_endorsement_key(store, "READER1.home.internal") == ek2,
            "In-place EK update failed");
    require(!pyloros::detail::find_trusted_endorsement_key(store, "unknown.home.internal").has_value(),
            "Unknown reader EK lookup must return nullopt");
    require(!pyloros::detail::untrust_endorsement_key(store, "unknown.home.internal"),
            "Untrusting unknown reader while .eks exists must return false");

    require(pyloros::detail::untrust_endorsement_key(store, "READER1.home.internal"),
            "Untrusting reader1 must return true");
    require(pyloros::detail::load_trusted_endorsement_keys(store).size() == 1,
            "Reader2 EK must remain");

    inject(Fault::unlinkat_error);
    expect_errno([&] { static_cast<void>(pyloros::detail::untrust_endorsement_key(store, "reader2.home.internal")); },
                 EIO, "untrust_endorsement_key unlinkat EIO");
    require(pyloros::detail::untrust_endorsement_key(store, "reader2.home.internal"),
            "Untrusting last EK after fault must return true");
    require(!fs::exists(ws.hello_dir / ".eks"), "Last untrust must unlink .eks");

    // Public /etc/security/pyloros-hello EK wrappers via mapped_system_directory.
    mapped_system_directory = ws.hello_dir_str.c_str();
    pyloros::trust_endorsement_key("Reader3.Home.Internal", ek1);
    require(pyloros::load_trusted_endorsement_keys().size() == 1, "Public load_trusted_endorsement_keys failed");
    require(pyloros::find_trusted_endorsement_key("reader3.home.internal") == ek1,
            "Public find_trusted_endorsement_key failed");
    require(pyloros::untrust_endorsement_key("READER3.HOME.INTERNAL"),
            "Public untrust_endorsement_key failed");
    mapped_system_directory = nullptr;

    // 3. Validation errors on hello_1_6 carrying TPM fields and hello_tpm_1_7 missing TPM fields or reusing public_key.
    {
        auto bad_v1_pub = make_record("bob", "r1.home.internal", 0x93);
        bad_v1_pub.tpm_public_key = tpm_pub;
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_v1_pub)); },
                      "hello_1_6 with tpm_public_key");

        auto bad_v1_ek = make_record("bob", "r1.home.internal", 0x93);
        bad_v1_ek.tpm_ek_spki_sha256 = ek1;
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_v1_ek)); },
                      "hello_1_6 with tpm_ek_spki_sha256");

        auto bad_tpm_no_pub = make_record("bob", "r1.home.internal", 0x93);
        bad_tpm_no_pub.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
        bad_tpm_no_pub.tpm_ek_spki_sha256 = ek1;
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_tpm_no_pub)); },
                      "hello_tpm_1_7 missing tpm_public_key");

        auto bad_tpm_no_ek = make_record("bob", "r1.home.internal", 0x93);
        bad_tpm_no_ek.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
        bad_tpm_no_ek.tpm_public_key = tpm_pub;
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_tpm_no_ek)); },
                      "hello_tpm_1_7 missing tpm_ek_spki_sha256");

        auto bad_tpm_same_key = make_record("bob", "r1.home.internal", 0x93);
        bad_tpm_same_key.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
        bad_tpm_same_key.tpm_public_key = bad_tpm_same_key.public_key;
        bad_tpm_same_key.tpm_ek_spki_sha256 = ek1;
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_tpm_same_key)); },
                      "hello_tpm_1_7 with identical Hello and TPM public keys");

        auto bad_tpm_zero_ek = make_record("bob", "r1.home.internal", 0x93);
        bad_tpm_zero_ek.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
        bad_tpm_zero_ek.tpm_public_key = tpm_pub;
        bad_tpm_zero_ek.tpm_ek_spki_sha256 = pyloros::hello::Digest{};
        expect_throws([&] { static_cast<void>(pyloros::detail::enroll_hello_record(store, bad_tpm_zero_ek)); },
                      "hello_tpm_1_7 with all-zero EK digest");
    }

    // 4. Corrupt hello-tpm-v1 record lines and corrupt / full .eks files.
    const std::string spki_hex(64, 'a');
    const std::string ek_hex(64, 'b');
    const std::string pub_hex = to_hex(sample_public_key());
    const std::string tpm_pub_hex = to_hex(tpm_pub);
    const std::string base_9 =
        "\t1\treader1.home.internal\t" + spki_hex
        + "\tpyloros.native.invalid\thttps://pyloros.native.invalid\t0102\t0304\t" + pub_hex;

    for (const std::string& bad_rec : std::vector<std::string>{
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\n", // 9 fields for hello-tpm-v1
             "PYLOROSHELLO1\nhello-v1" + base_9 + "\t" + tpm_pub_hex + "\t" + ek_hex + "\n", // 11 fields for hello-v1
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t" + tpm_pub_hex + "\t" + ek_hex + "\textra\n", // 12 fields
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\tzz\t" + ek_hex + "\n",
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t04aa\t" + ek_hex + "\n",
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t" + tpm_pub_hex + "\tzz\n",
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t" + tpm_pub_hex + "\t0a\n",
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t" + pub_hex + "\t" + ek_hex + "\n", // identical keys
             "PYLOROSHELLO1\nhello-tpm-v1" + base_9 + "\t" + tpm_pub_hex + "\t" + std::string(64, '0') + "\n",
         }) {
        write_mode_0600_file(ws.hello_dir / "corruptuser", bad_rec);
        expect_throws([&] { static_cast<void>(pyloros::detail::load_hello_records(store, "corruptuser")); },
                      "Corrupt hello-tpm-v1 record accepted");
    }
    fs::remove(ws.hello_dir / "corruptuser");

    for (const std::string& bad_ek_file : std::vector<std::string>{
             "WRONGHEADER\nreader1.home.internal\t" + ek_hex + "\n",
             "PYLOROSEK1\n",
             "PYLOROSEK1\nreader1.home.internal\t" + ek_hex, // missing newline
             "PYLOROSEK1\nreader1.home.internal\n", // 1 field
             "PYLOROSEK1\nreader1.home.internal\t" + ek_hex + "\textra\n", // 3 fields
             "PYLOROSEK1\nbad..dns\t" + ek_hex + "\n",
             "PYLOROSEK1\nUPPER.home.internal\t" + ek_hex + "\n",
             "PYLOROSEK1\nreader1.home.internal\tzz\n",
             "PYLOROSEK1\nreader1.home.internal\t0a\n",
             "PYLOROSEK1\nreader1.home.internal\t" + ek_hex + "\nreader1.home.internal\t" + ek_hex + "\n",
             "PYLOROSEK1\nreader1.home.internal\t" + std::string(64, '0') + "\n",
         }) {
        write_mode_0600_file(ws.hello_dir / ".eks", bad_ek_file);
        expect_throws([&] { static_cast<void>(pyloros::detail::load_trusted_endorsement_keys(store)); },
                      "Corrupt .eks file accepted");
    }

    // Max 256 trusted EKs enforced on both parse and trust_endorsement_key!
    std::string full_eks = "PYLOROSEK1\n";
    for (std::size_t i = 0; i < pyloros::max_trusted_endorsement_keys; ++i) {
        full_eks += "r" + std::to_string(i) + ".home.internal\t" + ek_hex + "\n";
    }
    write_mode_0600_file(ws.hello_dir / ".eks", full_eks);
    require(pyloros::detail::load_trusted_endorsement_keys(store).size() == pyloros::max_trusted_endorsement_keys,
            "256 trusted EKs must load");
    expect_throws(
        [&] { pyloros::detail::trust_endorsement_key(store, "extra.home.internal", ek1); },
        "257th trusted EK must be rejected");
    write_mode_0600_file(ws.hello_dir / ".eks", full_eks + "extra.home.internal\t" + ek_hex + "\n");
    expect_throws(
        [&] { static_cast<void>(pyloros::detail::load_trusted_endorsement_keys(store)); },
        "257-line .eks file must be rejected");
}

} // namespace

extern "C" {

int __real_mkdir(const char* path, mode_t mode);
int __real_open(const char* name, int flags, ...);
int __real_fstat(int fd, struct stat* status);
int __real_openat(int dirfd, const char* name, int flags, ...);
int __real_fsync(int fd);
int __real_fchmod(int fd, mode_t mode);
int __real_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath);
int __real_unlinkat(int dirfd, const char* pathname, int flags);
ssize_t __real_read(int fd, void* buffer, std::size_t count);
#ifdef __GLIBC__
ssize_t __real___read_chk(int fd, void* buffer, std::size_t count, std::size_t buflen);
#endif
ssize_t __real_write(int fd, const void* buffer, std::size_t count);
int __real_fcntl(int fd, int cmd, ...);
DIR* __real_fdopendir(int fd);
dirent* __real_readdir(DIR* dirp);

int __wrap_mkdir(const char* path, mode_t mode)
{
    if (triggered(Fault::mkdir_error)) {
        return fail_with(EACCES);
    }
    if (mapped_system_directory != nullptr && std::string_view{path} == "/etc/security/pyloros-hello") {
        return __real_mkdir(mapped_system_directory, mode);
    }
    return __real_mkdir(path, mode);
}

int __wrap_open(const char* name, int flags, ...)
{
    if (triggered(Fault::open_error)) {
        return fail_with(EACCES);
    }
    const char* target = name;
    if (mapped_system_directory != nullptr && std::string_view{name} == "/etc/security/pyloros-hello") {
        target = mapped_system_directory;
    }
    if ((flags & O_CREAT) != 0) {
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        return __real_open(target, flags, mode);
    }
    return __real_open(target, flags);
}

int __wrap_fstat(int fd, struct stat* status)
{
    if (triggered(Fault::fstat_error)) {
        return fail_with(EIO);
    }
    const int rc = __real_fstat(fd, status);
    if (rc == 0 && mapped_system_directory != nullptr) {
        status->st_uid = 0;
        status->st_gid = 0;
    }
    if (rc == 0 && S_ISREG(status->st_mode) && triggered(Fault::fake_short_size)) {
        status->st_size = 4;
    }
    return rc;
}

int __wrap_openat(int dirfd, const char* name, int flags, ...)
{
    if ((flags & O_CREAT) != 0) {
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        if (triggered(Fault::openat_eexist_once)) {
            return fail_with(EEXIST);
        }
        if (triggered(Fault::openat_create_error)) {
            return fail_with(EACCES);
        }
        return __real_openat(dirfd, name, flags, mode);
    }
    if (triggered(Fault::openat_error)) {
        return fail_with(EACCES);
    }
    return __real_openat(dirfd, name, flags);
}

int __wrap_fsync(int fd)
{
    if (triggered(Fault::fsync_error)) {
        return fail_with(EIO);
    }
    return __real_fsync(fd);
}

int __wrap_fchmod(int fd, mode_t mode)
{
    if (triggered(Fault::fchmod_error)) {
        return fail_with(EIO);
    }
    return __real_fchmod(fd, mode);
}

int __wrap_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath)
{
    if (triggered(Fault::renameat_error)) {
        return fail_with(EIO);
    }
    return __real_renameat(olddirfd, oldpath, newdirfd, newpath);
}

int __wrap_unlinkat(int dirfd, const char* pathname, int flags)
{
    if (triggered(Fault::unlinkat_error)) {
        return fail_with(EIO);
    }
    return __real_unlinkat(dirfd, pathname, flags);
}

ssize_t __wrap_read(int fd, void* buffer, std::size_t count)
{
    if (triggered(Fault::read_eintr)) {
        return fail_with(EINTR);
    }
    if (triggered(Fault::read_error)) {
        return fail_with(EIO);
    }
    if (triggered(Fault::eof)) {
        return 0;
    }
    if (triggered(Fault::short_read) && count > short_limit) {
        count = short_limit;
    }
    return __real_read(fd, buffer, count);
}

#ifdef __GLIBC__
ssize_t __wrap___read_chk(int fd, void* buffer, std::size_t count, std::size_t buflen)
{
    if (triggered(Fault::read_eintr)) {
        return fail_with(EINTR);
    }
    if (triggered(Fault::read_error)) {
        return fail_with(EIO);
    }
    if (triggered(Fault::eof)) {
        return 0;
    }
    if (triggered(Fault::short_read) && count > short_limit) {
        count = short_limit;
    }
    return __real___read_chk(fd, buffer, count, buflen);
}
#endif

ssize_t __wrap_write(int fd, const void* buffer, std::size_t count)
{
    if (triggered(Fault::write_eintr)) {
        return fail_with(EINTR);
    }
    if (triggered(Fault::write_error)) {
        return fail_with(ENOSPC);
    }
    if (triggered(Fault::zero_write)) {
        return 0;
    }
    if (triggered(Fault::short_write) && count > short_limit) {
        count = short_limit;
    }
    return __real_write(fd, buffer, count);
}

int __wrap_fcntl(int fd, int cmd, ...)
{
    if (cmd == F_DUPFD_CLOEXEC && triggered(Fault::fcntl_dup_error)) {
        return fail_with(EMFILE);
    }
    va_list args;
    va_start(args, cmd);
    const long arg = va_arg(args, long);
    va_end(args);
    return __real_fcntl(fd, cmd, arg);
}

DIR* __wrap_fdopendir(int fd)
{
    if (triggered(Fault::fdopendir_error)) {
        errno = ENOMEM;
        return nullptr;
    }
    return __real_fdopendir(fd);
}

dirent* __wrap_readdir(DIR* dirp)
{
    if (triggered(Fault::readdir_error)) {
        errno = EIO;
        return nullptr;
    }
    return __real_readdir(dirp);
}

} // extern "C"

int main()
{
    test_enroll_lookup_revoke_and_card_isolation();
    test_input_validation_and_corrupt_formats();
    test_permissions_locks_and_posix_fault_injection();
    test_tpm_records_and_trusted_eks_store();
    std::cout << "All Windows Hello 1.6.0/1.7.0 Linux binding store tests passed.\n";
    return 0;
}
