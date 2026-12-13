#include "bindings.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace pyloros {
namespace {

constexpr detail::BindingDirectory system_store{"/etc/security/pyloros", 0, 0};

class Fd {
public:
    explicit Fd(int descriptor) : value(descriptor) {}
    ~Fd()
    {
        if (value >= 0) {
            ::close(value);
        }
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    const int value;
};

[[noreturn]] void io_error(const char* operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

bool valid_input(std::string_view user, std::span<const std::uint8_t> uid)
{
    return (uid.size() == 4 || uid.size() == 7 || uid.size() == 10)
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

    int fd() const { return file_.value; }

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

} // namespace

bool detail::matches_binding(const BindingDirectory& store, std::string_view user,
                             std::span<const std::uint8_t> uid)
{
    if (!valid_input(user, uid)) {
        return false;
    }
    const Fd dir{open_store(store)};
    if (dir.value < 0) {
        if (errno == ENOENT) {
            return false;
        }
        io_error("Open UID binding directory");
    }
    verify(dir.value, store, S_IFDIR | 0700);
    const std::string name(user);
    const Fd file{::openat(dir.value, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.value < 0) {
        if (errno == ENOENT) {
            return false;
        }
        io_error("Open UID binding");
    }
    const auto status = verify(file.value, store, S_IFREG | 0600);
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
    std::size_t done = 0;
    while (done <= uid.size()) {
        const auto want = done < uid.size() ? uid.size() - done : std::size_t{1};
        const auto count = ::read(file.value, data.data() + done, want);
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
    const Fd dir{open_store(store)};
    if (dir.value < 0) {
        io_error("Open UID binding directory");
    }
    verify(dir.value, store, S_IFDIR | 0700);
    PendingBinding pending(dir.value);
    if (::fchmod(pending.fd(), 0600) < 0) {
        io_error("Set UID binding permissions");
    }
    verify(pending.fd(), store, S_IFREG | 0600);
    while (!uid.empty()) {
        const auto count = ::write(pending.fd(), uid.data(), uid.size());
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_error("Write UID binding");
        }
        if (count == 0) {
            throw std::runtime_error("Incomplete UID binding write.");
        }
        uid = uid.subspan(static_cast<std::size_t>(count));
    }
    pending.publish(std::string(user));
}

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    return detail::matches_binding(system_store, user, uid);
}

void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    detail::enroll_binding(system_store, user, uid);
}

} // namespace pyloros
