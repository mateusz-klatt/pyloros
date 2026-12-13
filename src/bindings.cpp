#include "bindings.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace pyloros {
namespace {

constexpr detail::BindingDirectory system_store{"/etc/security/pyloros", 0, 0};
constexpr std::array<std::uint8_t, 12> piv_binding_magic{
    'P', 'Y', 'L', 'O', 'R', 'O', 'S', 'P', 'I', 'V', '1', '\0',
};
constexpr std::size_t piv_public_key_size = 65;
constexpr std::size_t piv_binding_size = piv_binding_magic.size() + piv_public_key_size;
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

int open_store(const detail::BindingDirectory& store)
{
    return ::open(store.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
}

int open_verified_binding(const detail::BindingDirectory& store, std::string_view user,
                          struct stat& status)
{
    const Fd dir{open_store(store)};
    if (dir.get() < 0) {
        if (errno == ENOENT) {
            return -1;
        }
        io_error("Open UID binding directory");
    }
    verify(dir.get(), store, S_IFDIR | 0700);
    const std::string name(user);
    Fd file{::openat(dir.get(), name.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        if (errno == ENOENT) {
            return -1;
        }
        io_error("Open UID binding");
    }
    status = verify(file.get(), store, S_IFREG | 0600);
    return file.release();
}

std::size_t read_exact_or_overflow(int fd, std::span<std::uint8_t> buffer, std::size_t expected)
{
    std::size_t done = 0;
    while (done <= expected) {
        const auto want = done < expected ? expected - done : std::size_t{1};
        const auto count = ::read(fd, buffer.data() + done, want);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Read UID binding");
        }
        if (count == 0) {
            break;
        }
        done += static_cast<std::size_t>(count);
    }
    return done;
}

// Keep incomplete writes under a name that cannot be an account. linkat
// publishes the completed inode only if the destination does not exist.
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

    void publish(const std::string& user)
    {
        if (::fsync(fd()) < 0) {
            io_error("Sync UID binding");
        }
        if (::linkat(directory_, name_.c_str(), directory_, user.c_str(), 0) < 0) {
            io_error("Install new UID binding");
        }
        if (::unlinkat(directory_, name_.c_str(), 0) < 0) {
            io_error("Remove pending UID binding");
        }
        unlinked_ = true;
        if (::fsync(directory_) < 0) {
            io_error("Sync UID binding directory");
        }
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

void write_binding_payload(const detail::BindingDirectory& store, std::string_view user,
                           std::span<const std::uint8_t> payload)
{
    const Fd dir{open_store(store)};
    if (dir.get() < 0) {
        io_error("Open UID binding directory");
    }
    verify(dir.get(), store, S_IFDIR | 0700);
    PendingBinding pending(dir.get());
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
    pending.publish(std::string(user));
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
    struct stat status{};
    const Fd file{open_verified_binding(store, user, status)};
    if (file.get() < 0) {
        return {};
    }
    if (status.st_size == 4 || status.st_size == 7 || status.st_size == 10) {
        return {BindingKind::uid, {}};
    }
    if (status.st_size != static_cast<off_t>(piv_binding_size)) {
        throw std::runtime_error("Unsupported account binding format.");
    }
    std::array<std::uint8_t, piv_binding_size + 1> data{};
    const auto done = read_exact_or_overflow(file.get(), data, piv_binding_size);
    if (done != piv_binding_size
        || !std::ranges::equal(std::span(data).first(piv_binding_magic.size()), piv_binding_magic)
        || data[piv_binding_magic.size()] != uncompressed_point_tag) {
        throw std::runtime_error("Invalid PIV account binding.");
    }
    AccountBinding binding{BindingKind::piv_p256, {}};
    std::ranges::copy(std::span(data).subspan(piv_binding_magic.size(), piv_public_key_size),
                      binding.piv_public_key.begin());
    return binding;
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

} // namespace pyloros
