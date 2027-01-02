#include "hello_bindings.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <stdexcept>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <utility>

namespace pyloros {
namespace {

constexpr detail::HelloBindingDirectory system_hello_store{"/etc/security/pyloros-hello", 0, 0};
constexpr std::string_view hello_records_header = "PYLOROSHELLO1\n";
constexpr std::string_view hello_state_header = "PYLOROSHELLOSTATE1\n";
constexpr std::string_view hello_ek_header = "PYLOROSEK1\n";
constexpr std::string_view state_file_name = ".state";
constexpr std::string_view ek_file_name = ".eks";
constexpr std::size_t max_hello_file_size = 65536;
constexpr std::size_t max_accounts_scanned = 4096;
constexpr std::size_t p256_public_key_size = 65;

class Fd {
    int value_;

public:
    explicit Fd(int descriptor) noexcept : value_(descriptor) {}
    ~Fd()
    {
        if (value_ >= 0) {
            ::close(value_);
        }
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    [[nodiscard]] int get() const noexcept { return value_; }
    int release() noexcept { return std::exchange(value_, -1); }
};

struct DirCloser {
    void operator()(DIR* dir) const noexcept
    {
        ::closedir(dir);
    }
};

[[noreturn]] void io_error(const char* operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void require_arg(bool condition, const char* message)
{
    if (!condition) {
        throw std::invalid_argument(message);
    }
}

bool equal_constant_time(std::span<const std::uint8_t> lhs, std::span<const std::uint8_t> rhs) noexcept
{
    if (lhs.size() != rhs.size()) {
        return false;
    }
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

bool is_non_zero_digest(const hello::Digest& digest) noexcept
{
    std::uint8_t non_zero = 0;
    for (std::uint8_t byte : digest) {
        non_zero |= byte;
    }
    return non_zero != 0;
}

int hex_nibble(char ch) noexcept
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
        out[start + i * 2] = digits[bytes[i] >> 4U];
        out[start + i * 2 + 1] = digits[bytes[i] & 0x0fU];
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

std::string_view policy_tag(HelloKeyPolicy policy)
{
    if (policy == HelloKeyPolicy::hello_1_6) {
        return "hello-v1";
    }
    if (policy == HelloKeyPolicy::hello_tpm_1_7) {
        return "hello-tpm-v1";
    }
    throw std::invalid_argument("Unsupported Windows Hello key policy.");
}

bool parse_policy_tag(std::string_view text, HelloKeyPolicy& out) noexcept
{
    if (text == "hello-v1") {
        out = HelloKeyPolicy::hello_1_6;
        return true;
    }
    if (text == "hello-tpm-v1") {
        out = HelloKeyPolicy::hello_tpm_1_7;
        return true;
    }
    return false;
}

void validate_record_for_enroll(const HelloKeyRecord& record)
{
    require_arg(detail::valid_account_name(record.account),
                "Invalid account name for Windows Hello enrollment.");
    const auto normalized_dns = hello::normalize_server_dns_name(record.server_dns_name);
    require_arg(normalized_dns == record.server_dns_name,
                "Server DNS name must be normalized lowercase ASCII.");
    const auto normalized_rp = hello::normalize_server_dns_name(record.rp_id);
    require_arg(normalized_rp == record.rp_id,
                "Windows Hello RP ID must be normalized lowercase ASCII.");
    static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, hello::Digest{}, record.origin));
    require_arg(record.user_handle.size() >= hello::min_user_handle_size,
                "Windows Hello user handle length out of range.");
    require_arg(record.user_handle.size() <= hello::max_user_handle_size,
                "Windows Hello user handle length out of range.");
    require_arg(record.credential_id.size() >= hello::min_credential_id_size,
                "Windows Hello credential ID length out of range.");
    require_arg(record.credential_id.size() <= hello::max_credential_id_size,
                "Windows Hello credential ID length out of range.");
    static_cast<void>(piv::read_public_key_bytes(record.public_key));
    static_cast<void>(policy_tag(record.policy));
    if (record.policy == HelloKeyPolicy::hello_1_6) {
        require_arg(!record.tpm_public_key.has_value(),
                    "1.6.0 Windows Hello record must not carry TPM key fields.");
        require_arg(!record.tpm_ek_spki_sha256.has_value(),
                    "1.6.0 Windows Hello record must not carry TPM key fields.");
    } else {
        require_arg(record.tpm_public_key.has_value(),
                    "TPM-attested Windows Hello record requires a TPM public key.");
        require_arg(record.tpm_ek_spki_sha256.has_value(),
                    "TPM-attested Windows Hello record requires a confirmed EK digest.");
        require_arg(is_non_zero_digest(*record.tpm_ek_spki_sha256),
                    "TPM-attested Windows Hello record EK digest must not be all zeros.");
        static_cast<void>(piv::read_public_key_bytes(*record.tpm_public_key));
        require_arg(!equal_constant_time(record.public_key, *record.tpm_public_key),
                    "TPM approval public key must differ from the Windows Hello public key.");
    }
}

std::size_t split_tab_fields(std::string_view line, std::span<std::string_view> fields) noexcept
{
    std::size_t count = 0;
    std::size_t start = 0;
    for (;;) {
        const auto tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            fields[count++] = line.substr(start);
            return count;
        }
        if (count + 1 == fields.size()) {
            return 0;
        }
        fields[count++] = line.substr(start, tab - start);
        start = tab + 1;
    }
}

bool parse_u64_strict(std::string_view text, std::uint64_t& value) noexcept
{
    if (text.empty()) {
        return false;
    }
    if (text.size() > 1 && text.front() == '0') {
        return false;
    }
    std::uint64_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), parsed, 10);
    if (ec != std::errc{} || ptr != text.data() + text.size() || parsed == 0) {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_record_line(std::string_view expected_account, std::string_view line, HelloKeyRecord& out)
{
    std::array<std::string_view, 11> fields{};
    const auto field_count = split_tab_fields(line, fields);
    if (field_count != 9 && field_count != 11) {
        return false;
    }
    HelloKeyRecord parsed;
    parsed.account = std::string(expected_account);
    if (!parse_policy_tag(fields[0], parsed.policy) || !parse_u64_strict(fields[1], parsed.generation)) {
        return false;
    }
    const std::size_t expected_fields = parsed.policy == HelloKeyPolicy::hello_tpm_1_7 ? 11 : 9;
    if (field_count != expected_fields) {
        return false;
    }
    parsed.server_dns_name = std::string(fields[2]);
    std::vector<std::uint8_t> spki_raw;
    if (!decode_hex_into(fields[3], spki_raw) || spki_raw.size() != parsed.server_spki_sha256.size()) {
        return false;
    }
    std::ranges::copy(spki_raw, parsed.server_spki_sha256.begin());
    parsed.rp_id = std::string(fields[4]);
    parsed.origin = std::string(fields[5]);

    if (!decode_hex_into(fields[6], parsed.user_handle)
        || !decode_hex_into(fields[7], parsed.credential_id)) {
        return false;
    }
    std::vector<std::uint8_t> key_raw;
    if (!decode_hex_into(fields[8], key_raw) || key_raw.size() != p256_public_key_size) {
        return false;
    }
    std::ranges::copy(key_raw, parsed.public_key.begin());

    if (parsed.policy == HelloKeyPolicy::hello_tpm_1_7) {
        std::vector<std::uint8_t> tpm_key_raw;
        std::vector<std::uint8_t> ek_raw;
        if (!decode_hex_into(fields[9], tpm_key_raw) || tpm_key_raw.size() != p256_public_key_size
            || !decode_hex_into(fields[10], ek_raw) || ek_raw.size() != sizeof(hello::Digest)) {
            return false;
        }
        piv::P256PublicKey tpm_pub{};
        std::ranges::copy(tpm_key_raw, tpm_pub.begin());
        hello::Digest ek_digest{};
        std::ranges::copy(ek_raw, ek_digest.begin());
        parsed.tpm_public_key = tpm_pub;
        parsed.tpm_ek_spki_sha256 = ek_digest;
    }

    try {
        validate_record_for_enroll(parsed);
    } catch (const std::exception&) {
        return false;
    }
    out = std::move(parsed);
    return true;
}

std::vector<HelloKeyRecord> parse_records_payload(std::string_view account, std::string_view text)
{
    require(text.starts_with(hello_records_header), "Invalid Windows Hello key binding header.");
    auto remaining = text.substr(hello_records_header.size());
    require(!remaining.empty(), "Empty Windows Hello key binding file.");

    std::vector<HelloKeyRecord> records;
    while (!remaining.empty()) {
        require(records.size() < max_hello_records_per_account,
                "Too many Windows Hello keys in account binding.");
        const auto newline = remaining.find('\n');
        require(newline != std::string_view::npos, "Truncated Windows Hello key binding line.");
        HelloKeyRecord entry;
        require(parse_record_line(account, remaining.substr(0, newline), entry),
                "Malformed Windows Hello key binding record.");
        for (const auto& existing : records) {
            require(existing.server_dns_name != entry.server_dns_name,
                    "Duplicate reader host in Windows Hello key binding.");
            require(!equal_constant_time(existing.credential_id, entry.credential_id),
                    "Duplicate credential ID in Windows Hello key binding.");
            require(!equal_constant_time(existing.user_handle, entry.user_handle),
                    "Duplicate user handle in Windows Hello key binding.");
        }
        records.push_back(std::move(entry));
        remaining.remove_prefix(newline + 1);
    }
    return records;
}

std::vector<std::uint8_t> serialize_records_payload(std::span<const HelloKeyRecord> records)
{
    require(!records.empty(), "Cannot serialize an empty Windows Hello binding set.");
    std::string text(hello_records_header);
    for (const auto& entry : records) {
        validate_record_for_enroll(entry);
        require(entry.generation > 0, "Windows Hello record generation must be positive.");
        text.append(policy_tag(entry.policy));
        text.push_back('\t');
        text.append(std::to_string(entry.generation));
        text.push_back('\t');
        text.append(entry.server_dns_name);
        text.push_back('\t');
        append_hex(text, entry.server_spki_sha256);
        text.push_back('\t');
        text.append(entry.rp_id);
        text.push_back('\t');
        text.append(entry.origin);
        text.push_back('\t');
        append_hex(text, entry.user_handle);
        text.push_back('\t');
        append_hex(text, entry.credential_id);
        text.push_back('\t');
        append_hex(text, entry.public_key);
        if (entry.policy == HelloKeyPolicy::hello_tpm_1_7) {
            text.push_back('\t');
            append_hex(text, *entry.tpm_public_key);
            text.push_back('\t');
            append_hex(text, *entry.tpm_ek_spki_sha256);
        }
        text.push_back('\n');
    }
    std::vector<std::uint8_t> raw(text.size());
    std::ranges::transform(text, raw.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
    return raw;
}

std::vector<TrustedEndorsementKey> parse_trusted_eks_payload(std::string_view text)
{
    require(text.starts_with(hello_ek_header), "Invalid Windows Hello trusted EK header.");
    auto remaining = text.substr(hello_ek_header.size());
    require(!remaining.empty(), "Empty Windows Hello trusted EK file.");

    std::vector<TrustedEndorsementKey> entries;
    while (!remaining.empty()) {
        require(entries.size() < max_trusted_endorsement_keys,
                "Too many trusted TPM endorsement keys.");
        const auto newline = remaining.find('\n');
        require(newline != std::string_view::npos, "Truncated Windows Hello trusted EK line.");
        const auto line = remaining.substr(0, newline);
        std::array<std::string_view, 2> fields{};
        require(split_tab_fields(line, fields) == 2, "Malformed Windows Hello trusted EK record.");
        std::string normalized;
        try {
            normalized = hello::normalize_server_dns_name(fields[0]);
        } catch (const std::exception&) {
            throw std::runtime_error("Invalid server DNS name in trusted EK file.");
        }
        require(normalized == fields[0], "Server DNS name in trusted EK file must be lowercase ASCII.");
        std::vector<std::uint8_t> ek_raw;
        require(decode_hex_into(fields[1], ek_raw) && ek_raw.size() == sizeof(hello::Digest),
                "Malformed EK SHA-256 digest in trusted EK file.");
        TrustedEndorsementKey item;
        item.server_dns_name = std::move(normalized);
        std::ranges::copy(ek_raw, item.ek_spki_sha256.begin());
        require(is_non_zero_digest(item.ek_spki_sha256),
                "Zero EK SHA-256 digest in trusted EK file.");
        for (const auto& existing : entries) {
            require(existing.server_dns_name != item.server_dns_name,
                    "Duplicate reader host in trusted EK file.");
        }
        entries.push_back(std::move(item));
        remaining.remove_prefix(newline + 1);
    }
    return entries;
}

std::vector<std::uint8_t> serialize_trusted_eks_payload(std::span<const TrustedEndorsementKey> entries)
{
    require(!entries.empty(), "Cannot serialize an empty trusted EK list.");
    std::string text(hello_ek_header);
    for (const auto& item : entries) {
        text.append(item.server_dns_name);
        text.push_back('\t');
        append_hex(text, item.ek_spki_sha256);
        text.push_back('\n');
    }
    std::vector<std::uint8_t> raw(text.size());
    std::ranges::transform(text, raw.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
    return raw;
}

struct stat verify_fd(int fd, const detail::HelloBindingDirectory& store, mode_t expected_mode)
{
    struct stat status{};
    if (::fstat(fd, &status) < 0) {
        io_error("Inspect Windows Hello binding storage");
    }
    require(status.st_uid == store.owner, "Unsafe Windows Hello binding storage owner.");
    require(status.st_gid == store.group, "Unsafe Windows Hello binding storage group.");
    require((status.st_mode & (S_IFMT | 07777)) == expected_mode,
            "Unsafe Windows Hello binding storage permissions or file type.");
    return status;
}

void lock_store_directory(int dir_fd, const detail::HelloBindingDirectory& store)
{
    const auto deadline = std::chrono::steady_clock::now() + store.lock_timeout;
    while (store.lock_fn(dir_fd, LOCK_EX | LOCK_NB) < 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno != EWOULDBLOCK) {
            io_error("Lock Windows Hello binding directory");
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error(
                "Another command is still changing Windows Hello bindings. Nothing was changed.");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

int open_verified_store(const detail::HelloBindingDirectory& store,
                        bool allow_missing,
                        bool create_if_missing,
                        bool lock_exclusive)
{
    if (create_if_missing) {
        if (::mkdir(store.path, 0700) < 0 && errno != EEXIST) {
            io_error("Create Windows Hello binding directory");
        }
    }
    Fd dir{::open(store.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW)};
    if (dir.get() < 0) {
        if (allow_missing && errno == ENOENT) {
            return -1;
        }
        io_error("Open Windows Hello binding directory");
    }
    static_cast<void>(verify_fd(dir.get(), store, S_IFDIR | 0700));
    if (lock_exclusive) {
        lock_store_directory(dir.get(), store);
    }
    return dir.release();
}

std::size_t read_chunk(int fd, std::uint8_t* dst, std::size_t want)
{
    for (;;) {
        const auto count = ::read(fd, dst, want);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Read Windows Hello binding");
        }
        return static_cast<std::size_t>(count);
    }
}

std::string read_verified_file_text_in_dir(int dir_fd,
                                           const detail::HelloBindingDirectory& store,
                                           const std::string& name,
                                           bool& exists)
{
    Fd file{::openat(dir_fd, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        if (errno == ENOENT) {
            exists = false;
            return {};
        }
        io_error("Open Windows Hello binding file");
    }
    exists = true;
    const auto status = verify_fd(file.get(), store, S_IFREG | 0600);
    require(status.st_size > 0, "Windows Hello binding file size out of range.");
    require(status.st_size <= static_cast<off_t>(max_hello_file_size),
            "Windows Hello binding file size out of range.");
    const auto expected = static_cast<std::size_t>(status.st_size);
    std::vector<std::uint8_t> buffer(expected + 1);
    std::size_t done = 0;
    while (done <= expected) {
        const auto want = done < expected ? expected - done : std::size_t{1};
        const auto count = read_chunk(file.get(), buffer.data() + done, want);
        if (count == 0) {
            break;
        }
        done += count;
    }
    require(done == expected, "Concurrent size change while reading Windows Hello binding.");
    std::string text(expected, '\0');
    std::ranges::transform(std::span(buffer).first(expected), text.begin(),
                           [](std::uint8_t byte) { return static_cast<char>(byte); });
    return text;
}

void sync_store_directory(int dir_fd)
{
    if (::fsync(dir_fd) < 0) {
        io_error("Sync Windows Hello binding directory");
    }
}

class PendingHelloFile {
    int directory_;
    std::string name_;
    Fd file_;
    bool committed_{false};

public:
    explicit PendingHelloFile(int directory) : directory_(directory), file_(create()) {}
    ~PendingHelloFile()
    {
        if (!committed_) {
            ::unlinkat(directory_, name_.c_str(), 0);
        }
    }
    PendingHelloFile(const PendingHelloFile&) = delete;
    PendingHelloFile& operator=(const PendingHelloFile&) = delete;

    [[nodiscard]] int fd() const noexcept { return file_.get(); }

    void commit_replace(const std::string& target)
    {
        if (::fsync(fd()) < 0) {
            io_error("Sync Windows Hello binding file");
        }
        if (::renameat(directory_, name_.c_str(), directory_, target.c_str()) < 0) {
            io_error("Commit Windows Hello binding file");
        }
        committed_ = true;
        sync_store_directory(directory_);
    }

private:
    int create()
    {
        static std::atomic<unsigned long> sequence{0};
        for (;;) {
            name_ = ".hello-tmp-" + std::to_string(::getpid()) + "-" + std::to_string(sequence++);
            const int fd = ::openat(directory_, name_.c_str(),
                                    O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd >= 0) {
                return fd;
            }
            if (errno != EEXIST) {
                io_error("Create temporary Windows Hello binding file");
            }
        }
    }
};

void write_atomic_file_in_dir(int dir_fd,
                              const detail::HelloBindingDirectory& store,
                              const std::string& target,
                              std::span<const std::uint8_t> payload)
{
    PendingHelloFile pending(dir_fd);
    if (::fchmod(pending.fd(), 0600) < 0) {
        io_error("Set Windows Hello binding file permissions");
    }
    static_cast<void>(verify_fd(pending.fd(), store, S_IFREG | 0600));
    while (!payload.empty()) {
        const auto count = ::write(pending.fd(), payload.data(), payload.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Write Windows Hello binding file");
        }
        require(count > 0, "Incomplete Windows Hello binding write.");
        payload = payload.subspan(static_cast<std::size_t>(count));
    }
    pending.commit_replace(target);
}

std::uint64_t read_state_generation_in_dir(int dir_fd, const detail::HelloBindingDirectory& store)
{
    bool exists = false;
    const auto text = read_verified_file_text_in_dir(dir_fd, store, std::string(state_file_name), exists);
    if (!exists) {
        return 0;
    }
    require(text.starts_with(hello_state_header), "Malformed Windows Hello generation state file.");
    require(text.back() == '\n', "Malformed Windows Hello generation state file.");
    const auto body = std::string_view(text).substr(
        hello_state_header.size(), text.size() - hello_state_header.size() - 1);
    std::uint64_t generation = 0;
    require(parse_u64_strict(body, generation), "Invalid Windows Hello generation state counter.");
    return generation;
}

void write_state_generation_in_dir(int dir_fd,
                                   const detail::HelloBindingDirectory& store,
                                   std::uint64_t generation)
{
    std::string text(hello_state_header);
    text.append(std::to_string(generation));
    text.push_back('\n');
    std::vector<std::uint8_t> raw(text.size());
    std::ranges::transform(text, raw.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
    write_atomic_file_in_dir(dir_fd, store, std::string(state_file_name), raw);
}

std::vector<HelloKeyRecord> load_account_in_dir(int dir_fd,
                                                const detail::HelloBindingDirectory& store,
                                                std::string_view user)
{
    bool exists = false;
    const auto text = read_verified_file_text_in_dir(dir_fd, store, std::string(user), exists);
    if (!exists) {
        return {};
    }
    return parse_records_payload(user, text);
}

std::vector<std::string> list_account_files_in_dir(int dir_fd)
{
    const int dup_fd = ::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        io_error("Duplicate Windows Hello directory descriptor");
    }
    std::unique_ptr<DIR, DirCloser> dir_stream(::fdopendir(dup_fd));
    if (dir_stream == nullptr) {
        ::close(dup_fd);
        io_error("Scan Windows Hello binding directory");
    }

    std::vector<std::string> names;
    for (;;) {
        errno = 0;
        const dirent* entry = ::readdir(dir_stream.get());
        if (entry == nullptr) {
            if (errno != 0) {
                io_error("Read Windows Hello directory entry");
            }
            break;
        }
        const std::string_view name{entry->d_name};
        if (name == "." || name == ".." || name == state_file_name || name == ek_file_name
            || name.starts_with(".hello-tmp-")) {
            continue;
        }
        require(detail::valid_account_name(name),
                "Unexpected file name in Windows Hello binding directory.");
        require(names.size() < max_accounts_scanned,
                "Too many account files in Windows Hello binding directory.");
        names.emplace_back(name);
    }
    std::ranges::sort(names);
    return names;
}

} // namespace

std::vector<HelloKeyRecord> detail::load_hello_records(const HelloBindingDirectory& store,
                                                       std::string_view user)
{
    require_arg(detail::valid_account_name(user), "Invalid account name for Windows Hello lookup.");
    const Fd dir{open_verified_store(store, true, false, false)};
    if (dir.get() < 0) {
        return {};
    }
    return load_account_in_dir(dir.get(), store, user);
}

std::optional<HelloKeyRecord> detail::find_hello_record(const HelloBindingDirectory& store,
                                                        std::string_view user,
                                                        std::string_view server_dns_name)
{
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    auto records = load_hello_records(store, user);
    for (auto& entry : records) {
        if (entry.server_dns_name == normalized) {
            return std::move(entry);
        }
    }
    return std::nullopt;
}

std::uint64_t detail::enroll_hello_record(const HelloBindingDirectory& store,
                                          const HelloKeyRecord& record,
                                          bool create_store_if_missing)
{
    validate_record_for_enroll(record);
    const Fd dir{open_verified_store(store, false, create_store_if_missing, true)};

    std::uint64_t max_generation = read_state_generation_in_dir(dir.get(), store);
    std::vector<HelloKeyRecord> target_records;

    for (const auto& account_name : list_account_files_in_dir(dir.get())) {
        auto existing_records = load_account_in_dir(dir.get(), store, account_name);
        for (const auto& existing : existing_records) {
            max_generation = std::max(max_generation, existing.generation);
            require(!equal_constant_time(existing.credential_id, record.credential_id),
                    "Windows Hello credential ID is already enrolled.");
            require(!equal_constant_time(existing.user_handle, record.user_handle),
                    "Windows Hello user handle is already enrolled.");
            if (account_name == record.account) {
                require(existing.server_dns_name != record.server_dns_name,
                        "Account already has a Windows Hello key for this reader host. Revoke it first.");
            }
        }
        if (account_name == record.account) {
            target_records = std::move(existing_records);
        }
    }

    require(target_records.size() < max_hello_records_per_account,
            "Too many Windows Hello keys enrolled for this account.");
    require(max_generation < std::numeric_limits<std::uint64_t>::max(),
            "Windows Hello generation counter exhausted.");

    const std::uint64_t assigned_generation = max_generation + 1;
    write_state_generation_in_dir(dir.get(), store, assigned_generation);

    HelloKeyRecord stored = record;
    stored.generation = assigned_generation;
    target_records.push_back(std::move(stored));

    const auto payload = serialize_records_payload(target_records);
    write_atomic_file_in_dir(dir.get(), store, record.account, payload);
    return assigned_generation;
}

bool detail::revoke_hello_record(const HelloBindingDirectory& store,
                                 std::string_view user,
                                 std::string_view server_dns_name)
{
    require_arg(detail::valid_account_name(user), "Invalid account name for Windows Hello revocation.");
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    const Fd dir{open_verified_store(store, true, false, true)};
    if (dir.get() < 0) {
        return false;
    }

    auto records = load_account_in_dir(dir.get(), store, user);
    if (records.empty()) {
        return false;
    }
    const auto before = records.size();
    std::erase_if(records, [&](const HelloKeyRecord& entry) {
        return entry.server_dns_name == normalized;
    });
    if (records.size() == before) {
        return false;
    }
    if (records.empty()) {
        const std::string account_file(user);
        if (::unlinkat(dir.get(), account_file.c_str(), 0) < 0) {
            io_error("Remove Windows Hello account binding");
        }
        sync_store_directory(dir.get());
        return true;
    }
    const auto payload = serialize_records_payload(records);
    write_atomic_file_in_dir(dir.get(), store, std::string(user), payload);
    return true;
}

std::size_t detail::revoke_all_hello_records(const HelloBindingDirectory& store, std::string_view user)
{
    require_arg(detail::valid_account_name(user), "Invalid account name for Windows Hello revocation.");
    const Fd dir{open_verified_store(store, true, false, true)};
    if (dir.get() < 0) {
        return 0;
    }
    const auto records = load_account_in_dir(dir.get(), store, user);
    if (records.empty()) {
        return 0;
    }
    const std::string account_file(user);
    if (::unlinkat(dir.get(), account_file.c_str(), 0) < 0) {
        io_error("Remove Windows Hello account binding");
    }
    sync_store_directory(dir.get());
    return records.size();
}

std::vector<TrustedEndorsementKey> detail::load_trusted_endorsement_keys(const HelloBindingDirectory& store)
{
    const Fd dir{open_verified_store(store, true, false, false)};
    if (dir.get() < 0) {
        return {};
    }
    bool exists = false;
    const auto text = read_verified_file_text_in_dir(dir.get(), store, std::string(ek_file_name), exists);
    if (!exists) {
        return {};
    }
    return parse_trusted_eks_payload(text);
}

std::optional<hello::Digest> detail::find_trusted_endorsement_key(const HelloBindingDirectory& store,
                                                                  std::string_view server_dns_name)
{
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    for (const auto& entry : load_trusted_endorsement_keys(store)) {
        if (entry.server_dns_name == normalized) {
            return entry.ek_spki_sha256;
        }
    }
    return std::nullopt;
}

void detail::trust_endorsement_key(const HelloBindingDirectory& store,
                                   std::string_view server_dns_name,
                                   const hello::Digest& ek_spki_sha256,
                                   bool create_store_if_missing)
{
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    require_arg(is_non_zero_digest(ek_spki_sha256), "Trusted EK SHA-256 digest must not be all zeros.");

    const Fd dir{open_verified_store(store, false, create_store_if_missing, true)};
    bool exists = false;
    const auto text = read_verified_file_text_in_dir(dir.get(), store, std::string(ek_file_name), exists);
    std::vector<TrustedEndorsementKey> entries = exists ? parse_trusted_eks_payload(text)
                                                        : std::vector<TrustedEndorsementKey>{};

    bool updated = false;
    for (auto& item : entries) {
        if (item.server_dns_name == normalized) {
            item.ek_spki_sha256 = ek_spki_sha256;
            updated = true;
            break;
        }
    }
    if (!updated) {
        require(entries.size() < max_trusted_endorsement_keys,
                "Too many trusted TPM endorsement keys.");
        entries.push_back(TrustedEndorsementKey{normalized, ek_spki_sha256});
        std::ranges::sort(entries, {}, &TrustedEndorsementKey::server_dns_name);
    }

    const auto payload = serialize_trusted_eks_payload(entries);
    write_atomic_file_in_dir(dir.get(), store, std::string(ek_file_name), payload);
}

bool detail::untrust_endorsement_key(const HelloBindingDirectory& store, std::string_view server_dns_name)
{
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    const Fd dir{open_verified_store(store, true, false, true)};
    if (dir.get() < 0) {
        return false;
    }
    bool exists = false;
    const auto text = read_verified_file_text_in_dir(dir.get(), store, std::string(ek_file_name), exists);
    if (!exists) {
        return false;
    }
    auto entries = parse_trusted_eks_payload(text);
    const auto before = entries.size();
    std::erase_if(entries, [&](const TrustedEndorsementKey& item) {
        return item.server_dns_name == normalized;
    });
    if (entries.size() == before) {
        return false;
    }
    if (entries.empty()) {
        if (::unlinkat(dir.get(), std::string(ek_file_name).c_str(), 0) < 0) {
            io_error("Remove Windows Hello trusted EK file");
        }
        sync_store_directory(dir.get());
        return true;
    }
    const auto payload = serialize_trusted_eks_payload(entries);
    write_atomic_file_in_dir(dir.get(), store, std::string(ek_file_name), payload);
    return true;
}

std::vector<HelloKeyRecord> load_hello_records(std::string_view user)
{
    return detail::load_hello_records(system_hello_store, user);
}

std::optional<HelloKeyRecord> find_hello_record(std::string_view user, std::string_view server_dns_name)
{
    return detail::find_hello_record(system_hello_store, user, server_dns_name);
}

std::uint64_t enroll_hello_record(const HelloKeyRecord& record, bool create_store_if_missing)
{
    return detail::enroll_hello_record(system_hello_store, record, create_store_if_missing);
}

bool revoke_hello_record(std::string_view user, std::string_view server_dns_name)
{
    return detail::revoke_hello_record(system_hello_store, user, server_dns_name);
}

std::size_t revoke_all_hello_records(std::string_view user)
{
    return detail::revoke_all_hello_records(system_hello_store, user);
}

std::vector<TrustedEndorsementKey> load_trusted_endorsement_keys()
{
    return detail::load_trusted_endorsement_keys(system_hello_store);
}

std::optional<hello::Digest> find_trusted_endorsement_key(std::string_view server_dns_name)
{
    return detail::find_trusted_endorsement_key(system_hello_store, server_dns_name);
}

void trust_endorsement_key(std::string_view server_dns_name,
                           const hello::Digest& ek_spki_sha256,
                           bool create_store_if_missing)
{
    detail::trust_endorsement_key(system_hello_store, server_dns_name, ek_spki_sha256, create_store_if_missing);
}

bool untrust_endorsement_key(std::string_view server_dns_name)
{
    return detail::untrust_endorsement_key(system_hello_store, server_dns_name);
}

} // namespace pyloros
