#include "bindings.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>

namespace pyloros {
namespace {

constexpr detail::BindingDirectory system_store{"/etc/security/pyloros", 0, 0};
constexpr std::array<std::uint8_t, 12> piv_binding_magic{
    'P', 'Y', 'L', 'O', 'R', 'O', 'S', 'P', 'I', 'V', '1', '\0',
};
constexpr std::string_view keys_binding_header = "PYLOROSKEYS1\n";
constexpr std::size_t piv_public_key_size = 65;
constexpr std::size_t piv_binding_size = piv_binding_magic.size() + piv_public_key_size;
constexpr std::size_t max_keys_binding_size = 16384;
constexpr std::uint8_t uncompressed_point_tag = 0x04;

class Fd {
    int value_;

public:
    explicit Fd(int descriptor) : value_(descriptor) {}
    ~Fd()
    {
        if (value_ >= 0) {
            ::close(value_);
        }
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    int get() const { return value_; }
    int release() { return std::exchange(value_, -1); }
};

[[noreturn]] void io_error(const char* operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

bool is_uid_size(std::size_t size)
{
    return size == 4 || size == 7 || size == 10;
}

bool valid_input(std::string_view user, std::span<const std::uint8_t> uid)
{
    return is_uid_size(uid.size()) && detail::valid_account_name(user);
}

bool valid_piv_input(std::string_view user, std::span<const std::uint8_t> public_key)
{
    return public_key.size() == piv_public_key_size
        && public_key[0] == uncompressed_point_tag
        && detail::valid_account_name(user);
}

bool valid_rsa_exponent(std::span<const std::uint8_t> exponent)
{
    constexpr std::array<std::uint8_t, 1> exp3{0x03};
    constexpr std::array<std::uint8_t, 3> exp65537{0x01, 0x00, 0x01};
    return std::ranges::equal(exponent, exp3) || std::ranges::equal(exponent, exp65537);
}

bool valid_enrolled_key(const token::EnrolledKey& entry)
{
    if (entry.kind == token::Kind::piv_p256) {
        const auto* key = std::get_if<piv::P256PublicKey>(&entry.public_key);
        return key != nullptr && (*key)[0] == uncompressed_point_tag;
    }
    const auto* key = std::get_if<emv::RsaPublicKey>(&entry.public_key);
    return key != nullptr
        && key->modulus.size() >= 128 && key->modulus.size() <= 256
        && key->modulus.front() != 0 && (key->modulus.back() & 1U) == 1U
        && valid_rsa_exponent(key->exponent);
}

bool enrolled_key_equals(const token::EnrolledKey& a, const token::EnrolledKey& b)
{
    return a.kind == b.kind && a.public_key == b.public_key;
}

int hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    return -1;
}

void append_hex(std::string& out, std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    const auto start = out.size();
    out.resize(start + bytes.size() * 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        out[start + i * 2] = digits[bytes[i] >> 4];
        out[start + i * 2 + 1] = digits[bytes[i] & 0x0f];
    }
}

bool decode_hex_into(std::string_view text, std::vector<std::uint8_t>& out)
{
    if (text.empty() || (text.size() % 2) != 0) {
        return false;
    }
    out.resize(text.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = hex_nibble(text[i * 2]);
        const int lo = hex_nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string_view key_kind_tag(token::Kind kind)
{
    if (kind == token::Kind::piv_p256) {
        return "piv-p256";
    }
    if (kind == token::Kind::emv_mastercard_cda) {
        return "emv-mastercard-cda";
    }
    return "emv-visa-fdda";
}

bool parse_key_line(std::string_view line, token::EnrolledKey& out)
{
    const auto space = line.find(' ');
    if (space == std::string_view::npos) {
        return false;
    }
    const auto kind_text = line.substr(0, space);
    const auto value_text = line.substr(space + 1);
    if (kind_text == "piv-p256") {
        std::vector<std::uint8_t> raw;
        if (!decode_hex_into(value_text, raw) || raw.size() != piv_public_key_size) {
            return false;
        }
        piv::P256PublicKey key{};
        std::ranges::copy(raw, key.begin());
        out = token::EnrolledKey{token::Kind::piv_p256, key};
        return valid_enrolled_key(out);
    }
    token::Kind emv_kind = token::Kind::emv_visa_fdda;
    if (kind_text == "emv-mastercard-cda") {
        emv_kind = token::Kind::emv_mastercard_cda;
    } else if (kind_text != "emv-visa-fdda") {
        return false;
    }
    const auto colon = value_text.find(':');
    if (colon == std::string_view::npos) {
        return false;
    }
    emv::RsaPublicKey rsa;
    if (!decode_hex_into(value_text.substr(0, colon), rsa.modulus)
        || !decode_hex_into(value_text.substr(colon + 1), rsa.exponent)) {
        return false;
    }
    out = token::EnrolledKey{emv_kind, std::move(rsa)};
    return valid_enrolled_key(out);
}

void parse_keys_payload(std::string_view text, std::vector<token::EnrolledKey>& keys)
{
    if (!text.starts_with(keys_binding_header)) {
        throw std::runtime_error("Invalid account key binding.");
    }
    auto remaining = text.substr(keys_binding_header.size());
    if (remaining.empty()) {
        throw std::runtime_error("Invalid account key binding.");
    }
    while (!remaining.empty()) {
        if (keys.size() >= max_enrolled_keys) {
            throw std::runtime_error("Too many keys in account binding.");
        }
        const auto newline = remaining.find('\n');
        if (newline == std::string_view::npos) {
            throw std::runtime_error("Invalid account key binding.");
        }
        token::EnrolledKey entry;
        if (!parse_key_line(remaining.substr(0, newline), entry)) {
            throw std::runtime_error("Invalid account key binding.");
        }
        if (std::ranges::any_of(keys, [&](const auto& existing) {
                return enrolled_key_equals(existing, entry);
            })) {
            throw std::runtime_error("Duplicate key in account binding.");
        }
        keys.push_back(std::move(entry));
        remaining.remove_prefix(newline + 1);
    }
}

void serialize_keys_payload(std::span<const token::EnrolledKey> keys, std::vector<std::uint8_t>& payload)
{
    std::string text(keys_binding_header);
    for (const auto& entry : keys) {
        text.append(key_kind_tag(entry.kind));
        text.push_back(' ');
        if (entry.kind == token::Kind::piv_p256) {
            append_hex(text, std::get<piv::P256PublicKey>(entry.public_key));
        } else {
            const auto& rsa = std::get<emv::RsaPublicKey>(entry.public_key);
            append_hex(text, rsa.modulus);
            text.push_back(':');
            append_hex(text, rsa.exponent);
        }
        text.push_back('\n');
    }
    payload.resize(text.size());
    std::ranges::transform(text, payload.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
}

struct stat verify(int fd, const detail::BindingDirectory& store, mode_t mode)
{
    struct stat status{};
    if (::fstat(fd, &status) < 0) {
        io_error("Inspect UID binding storage");
    }
    if (status.st_uid != store.owner || status.st_gid != store.group
        || (status.st_mode & (S_IFMT | 07777)) != mode) {
        throw std::runtime_error("Unsafe UID binding storage permissions or file type.");
    }
    return status;
}

void lock_store_directory(int dir_fd, const detail::BindingDirectory& store)
{
    // flock has no timed form. A suspended command would otherwise block every later one.
    const auto deadline = std::chrono::steady_clock::now() + store.lock_timeout;
    while (store.lock_fn(dir_fd, LOCK_EX | LOCK_NB) < 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno != EWOULDBLOCK) {
            io_error("Lock UID binding directory");
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("Another pylorosctl command is still changing the account bindings. "
                                     "Nothing was changed. Try again when it has finished.");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

int open_store(const detail::BindingDirectory& store)
{
    return ::open(store.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
}

int open_verified_store(const detail::BindingDirectory& store, bool allow_missing, bool lock_exclusive)
{
    Fd dir{open_store(store)};
    if (dir.get() < 0) {
        if (allow_missing && errno == ENOENT) {
            return -1;
        }
        io_error("Open UID binding directory");
    }
    verify(dir.get(), store, S_IFDIR | 0700);
    if (lock_exclusive) {
        lock_store_directory(dir.get(), store);
    }
    return dir.release();
}

int open_verified_binding_in_dir(int dir, const detail::BindingDirectory& store,
                                 std::string_view user, struct stat& status)
{
    const std::string name(user);
    Fd file{::openat(dir, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        if (errno == ENOENT) {
            return -1;
        }
        io_error("Open UID binding");
    }
    status = verify(file.get(), store, S_IFREG | 0600);
    return file.release();
}

int open_verified_binding(const detail::BindingDirectory& store, std::string_view user,
                          struct stat& status)
{
    const Fd dir{open_verified_store(store, true, false)};
    if (dir.get() < 0) {
        return -1;
    }
    return open_verified_binding_in_dir(dir.get(), store, user, status);
}

std::size_t read_chunk(int fd, std::uint8_t* dst, std::size_t want)
{
    for (;;) {
        const auto count = ::read(fd, dst, want);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Read UID binding");
        }
        return static_cast<std::size_t>(count);
    }
}

std::size_t read_exact_or_overflow(int fd, std::span<std::uint8_t> buffer, std::size_t expected)
{
    std::size_t done = 0;
    while (done <= expected) {
        const auto want = done < expected ? expected - done : std::size_t{1};
        const auto count = read_chunk(fd, buffer.data() + done, want);
        if (count == 0) {
            break;
        }
        done += count;
    }
    return done;
}

bool has_recognized_binding_header(int fd, off_t st_size)
{
    if (st_size == 4 || st_size == 7 || st_size == 10) {
        return true;
    }
    if (st_size < static_cast<off_t>(piv_binding_magic.size())
        || st_size > static_cast<off_t>(max_keys_binding_size)) {
        return false;
    }
    const auto want = std::min<std::size_t>(
        static_cast<std::size_t>(st_size), keys_binding_header.size());
    std::array<std::uint8_t, keys_binding_header.size()> prefix{};
    std::size_t done = 0;
    while (done < want) {
        const auto count = read_chunk(fd, prefix.data() + done, want - done);
        if (count == 0) {
            break;
        }
        done += count;
    }
    if (done >= piv_binding_magic.size()
        && std::ranges::equal(std::span(prefix).first(piv_binding_magic.size()), piv_binding_magic)) {
        return true;
    }
    return done == keys_binding_header.size()
        && std::ranges::equal(
            std::span(prefix).first(keys_binding_header.size()),
            keys_binding_header,
            [](std::uint8_t byte, char ch) { return byte == static_cast<std::uint8_t>(ch); });
}

void read_binding_keys(int fd, off_t st_size, std::vector<token::EnrolledKey>& keys)
{
    if (st_size == static_cast<off_t>(piv_binding_size)) {
        std::array<std::uint8_t, piv_binding_size + 1> data{};
        const auto done = read_exact_or_overflow(fd, data, piv_binding_size);
        if (done != piv_binding_size
            || !std::ranges::equal(std::span(data).first(piv_binding_magic.size()), piv_binding_magic)
            || data[piv_binding_magic.size()] != uncompressed_point_tag) {
            throw std::runtime_error("Invalid PIV account binding.");
        }
        piv::P256PublicKey key{};
        std::ranges::copy(std::span(data).subspan(piv_binding_magic.size(), piv_public_key_size),
                          key.begin());
        keys.push_back(token::EnrolledKey{token::Kind::piv_p256, key});
        return;
    }
    if (st_size < static_cast<off_t>(keys_binding_header.size())
        || st_size > static_cast<off_t>(max_keys_binding_size)) {
        throw std::runtime_error("Unsupported account binding format.");
    }
    const auto expected = static_cast<std::size_t>(st_size);
    std::vector<std::uint8_t> data(expected + 1);
    const auto done = read_exact_or_overflow(fd, data, expected);
    if (done != expected) {
        throw std::runtime_error("Invalid account key binding.");
    }
    std::string text(expected, '\0');
    std::ranges::transform(std::span(data).first(expected), text.begin(),
                           [](std::uint8_t byte) { return static_cast<char>(byte); });
    parse_keys_payload(text, keys);
}

void sync_store_directory(int dir)
{
    if (::fsync(dir) < 0) {
        io_error("Sync UID binding directory");
    }
}

// Keep incomplete writes under a name that cannot be an account. linkat
// publishes the completed inode only if the destination does not exist;
// replace atomically swaps an existing multi-key binding file via renameat.
class PendingBinding {
    int directory_;
    std::string name_;
    Fd file_;
    bool unlinked_{false};

public:
    explicit PendingBinding(int directory) : directory_(directory), file_(create()) {}
    ~PendingBinding()
    {
        if (!unlinked_) {
            ::unlinkat(directory_, name_.c_str(), 0);
        }
    }

    int fd() const { return file_.get(); }

    void commit(const std::string& user, bool replace_existing)
    {
        if (::fsync(fd()) < 0) {
            io_error("Sync UID binding");
        }
        if (replace_existing) {
            if (::renameat(directory_, name_.c_str(), directory_, user.c_str()) < 0) {
                io_error("Update account key binding");
            }
        } else {
            if (::linkat(directory_, name_.c_str(), directory_, user.c_str(), 0) < 0) {
                io_error("Install new UID binding");
            }
            if (::unlinkat(directory_, name_.c_str(), 0) < 0) {
                io_error("Remove pending UID binding");
            }
        }
        unlinked_ = true;
        sync_store_directory(directory_);
    }

private:
    int create()
    {
        static std::atomic<unsigned long> sequence{0};
        for (;;) {
            name_ = ".enroll-" + std::to_string(::getpid()) + "-" + std::to_string(sequence++);
            int fd = ::openat(directory_, name_.c_str(),
                              O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd >= 0) {
                return fd;
            }
            if (errno != EEXIST) {
                io_error("Create pending UID binding");
            }
        }
    }
};

AccountBinding load_binding_in_dir(int dir, const detail::BindingDirectory& store, std::string_view user)
{
    struct stat status{};
    const Fd file{open_verified_binding_in_dir(dir, store, user, status)};
    if (file.get() < 0) {
        return {};
    }
    if (status.st_size == 4 || status.st_size == 7 || status.st_size == 10) {
        return {BindingKind::uid, {}};
    }
    std::vector<token::EnrolledKey> keys;
    read_binding_keys(file.get(), status.st_size, keys);
    return {BindingKind::keys, std::move(keys)};
}

void write_binding_payload_in_dir(int dir, const detail::BindingDirectory& store, std::string_view user,
                                  std::span<const std::uint8_t> payload, bool replace_existing = false)
{
    PendingBinding pending(dir);
    if (::fchmod(pending.fd(), 0600) < 0) {
        io_error("Set UID binding permissions");
    }
    verify(pending.fd(), store, S_IFREG | 0600);
    while (!payload.empty()) {
        const auto count = ::write(pending.fd(), payload.data(), payload.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Write UID binding");
        }
        if (count == 0) {
            throw std::runtime_error("Incomplete UID binding write.");
        }
        payload = payload.subspan(static_cast<std::size_t>(count));
    }
    pending.commit(std::string(user), replace_existing);
}

void write_binding_payload(const detail::BindingDirectory& store, std::string_view user,
                           std::span<const std::uint8_t> payload, bool replace_existing = false)
{
    const Fd dir{open_verified_store(store, false, true)};
    write_binding_payload_in_dir(dir.get(), store, user, payload, replace_existing);
}

void unlink_binding_in_dir(int dir, std::string_view user)
{
    const std::string name(user);
    if (::unlinkat(dir, name.c_str(), 0) < 0) {
        io_error("Remove account binding");
    }
    sync_store_directory(dir);
}

} // namespace

bool detail::matches_binding(const BindingDirectory& store, std::string_view user,
                             std::span<const std::uint8_t> uid)
{
    if (!valid_input(user, uid)) {
        return false;
    }
    struct stat status{};
    const Fd file{open_verified_binding(store, user, status)};
    if (file.get() < 0) {
        return false;
    }
    if (status.st_size != static_cast<off_t>(uid.size())) {
        return false;
    }
    std::array<std::uint8_t, 11> data{};
    struct Wipe {
        std::array<std::uint8_t, 11>& buffer;
        explicit Wipe(std::array<std::uint8_t, 11>& target) : buffer(target) {}
        ~Wipe()
        {
            for (auto& byte : buffer) {
                static_cast<volatile std::uint8_t&>(byte) = 0;
            }
        }
        Wipe(const Wipe&) = delete;
        Wipe& operator=(const Wipe&) = delete;
    } const wipe{data};
    const auto done = read_exact_or_overflow(file.get(), data, uid.size());
    std::uint8_t diff = done == uid.size() ? 0U : 1U;
    for (std::size_t index = 0; index < uid.size(); ++index) {
        diff |= static_cast<std::uint8_t>(data[index] ^ uid[index]);
    }
    return diff == 0;
}

void detail::enroll_binding(const BindingDirectory& store, std::string_view user,
                            std::span<const std::uint8_t> uid)
{
    if (!valid_input(user, uid)) {
        throw std::invalid_argument("Invalid account name or UID length for enrollment.");
    }
    write_binding_payload(store, user, uid);
}

AccountBinding detail::load_binding(const BindingDirectory& store, std::string_view user)
{
    if (!detail::valid_account_name(user)) {
        return {};
    }
    const Fd dir{open_verified_store(store, true, false)};
    if (dir.get() < 0) {
        return {};
    }
    return load_binding_in_dir(dir.get(), store, user);
}

void detail::enroll_piv_binding(const BindingDirectory& store, std::string_view user,
                                std::span<const std::uint8_t> public_key)
{
    if (!valid_piv_input(user, public_key)) {
        throw std::invalid_argument("Invalid account name or PIV public key for enrollment.");
    }
    std::array<std::uint8_t, piv_binding_size> record{};
    std::ranges::copy(piv_binding_magic, record.begin());
    std::ranges::copy(public_key, record.begin() + static_cast<std::ptrdiff_t>(piv_binding_magic.size()));
    write_binding_payload(store, user, record);
}

void detail::enroll_key_binding(const BindingDirectory& store, std::string_view user,
                                const token::EnrolledKey& key, bool add_to_existing)
{
    if (!detail::valid_account_name(user) || !valid_enrolled_key(key)) {
        throw std::invalid_argument("Invalid account name or public key for enrollment.");
    }
    const Fd dir{open_verified_store(store, false, true)};
    std::vector<token::EnrolledKey> keys;
    bool replace_existing = false;
    if (add_to_existing) {
        const auto existing = load_binding_in_dir(dir.get(), store, user);
        if (existing.kind == BindingKind::uid) {
            throw std::runtime_error(
                "Cannot add a cryptographic key to a legacy UID binding. Remove the UID binding first.");
        }
        if (existing.kind == BindingKind::keys) {
            keys = existing.keys;
            if (std::ranges::any_of(keys, [&](const auto& current) {
                    return enrolled_key_equals(current, key);
                })) {
                throw std::runtime_error("Key is already enrolled for this account.");
            }
            if (keys.size() >= max_enrolled_keys) {
                throw std::runtime_error("Too many keys enrolled for this account.");
            }
            replace_existing = true;
        }
    }
    keys.push_back(key);
    std::vector<std::uint8_t> payload;
    serialize_keys_payload(keys, payload);
    write_binding_payload_in_dir(dir.get(), store, user, payload, replace_existing);
}

void detail::replace_key_binding(const BindingDirectory& store, std::string_view user,
                                 std::span<const token::EnrolledKey> keys)
{
    if (!detail::valid_account_name(user) || keys.empty() || keys.size() > max_enrolled_keys) {
        throw std::invalid_argument("Invalid account name or key set for binding update.");
    }
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (!valid_enrolled_key(keys[i])) {
            throw std::invalid_argument("Invalid public key for binding update.");
        }
        for (std::size_t j = 0; j < i; ++j) {
            if (enrolled_key_equals(keys[j], keys[i])) {
                throw std::invalid_argument("Duplicate key in binding update.");
            }
        }
    }
    std::vector<std::uint8_t> payload;
    serialize_keys_payload(keys, payload);
    write_binding_payload(store, user, payload, true);
}

std::size_t detail::revoke_key_binding(const BindingDirectory& store, std::string_view user,
                                       const KeyIndexSelector& select_index)
{
    if (!detail::valid_account_name(user) || !select_index) {
        throw std::invalid_argument("Invalid account name or key selector for revocation.");
    }
    const Fd dir{open_verified_store(store, true, true)};
    if (dir.get() < 0) {
        throw std::runtime_error("No binding exists for this account.");
    }
    const auto binding = load_binding_in_dir(dir.get(), store, user);
    if (binding.kind == BindingKind::none) {
        throw std::runtime_error("No binding exists for this account.");
    }
    if (binding.kind == BindingKind::uid) {
        throw std::runtime_error("Account uses a legacy UID binding. Pass --all to revoke it.");
    }
    const std::size_t index = select_index(binding.keys);
    if (index >= binding.keys.size()) {
        throw std::out_of_range("Selected key index is out of range.");
    }
    if (binding.keys.size() == 1) {
        unlink_binding_in_dir(dir.get(), user);
        return 0;
    }
    std::vector<token::EnrolledKey> remaining;
    remaining.reserve(binding.keys.size() - 1);
    for (std::size_t i = 0; i < binding.keys.size(); ++i) {
        if (i != index) {
            remaining.push_back(binding.keys[i]);
        }
    }
    std::vector<std::uint8_t> payload;
    serialize_keys_payload(remaining, payload);
    write_binding_payload_in_dir(dir.get(), store, user, payload, true);
    return remaining.size();
}

void detail::remove_binding(const BindingDirectory& store, std::string_view user)
{
    if (!detail::valid_account_name(user)) {
        throw std::invalid_argument("Invalid account name for binding removal.");
    }
    const Fd dir{open_verified_store(store, true, true)};
    if (dir.get() < 0) {
        throw std::runtime_error("No binding exists for this account.");
    }
    {
        struct stat status{};
        const Fd file{open_verified_binding_in_dir(dir.get(), store, user, status)};
        if (file.get() < 0) {
            throw std::runtime_error("No binding exists for this account.");
        }
        if (!has_recognized_binding_header(file.get(), status.st_size)) {
            throw std::runtime_error("Refusing to remove a file that is not a Pyloros account binding.");
        }
    }
    unlink_binding_in_dir(dir.get(), user);
}

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    return detail::matches_binding(system_store, user, uid);
}

void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    detail::enroll_binding(system_store, user, uid);
}

AccountBinding load_binding(std::string_view user)
{
    return detail::load_binding(system_store, user);
}

void enroll_piv_binding(std::string_view user, std::span<const std::uint8_t> public_key)
{
    detail::enroll_piv_binding(system_store, user, public_key);
}

void enroll_key_binding(std::string_view user, const token::EnrolledKey& key, bool add_to_existing)
{
    detail::enroll_key_binding(system_store, user, key, add_to_existing);
}

void replace_key_binding(std::string_view user, std::span<const token::EnrolledKey> keys)
{
    detail::replace_key_binding(system_store, user, keys);
}

std::size_t revoke_key_binding(std::string_view user, const KeyIndexSelector& select_index)
{
    return detail::revoke_key_binding(system_store, user, select_index);
}

void remove_binding(std::string_view user)
{
    detail::remove_binding(system_store, user);
}

uid_t supervisor_owner_uid() noexcept
{
    return system_store.owner;
}

} // namespace pyloros
