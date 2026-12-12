#include "bindings.hpp"

#include <array>
#include <cerrno>
#include <cstdarg>
#include <fcntl.h>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace {

enum class Fault {
    none, inspect, create, sync, permissions,
    read_error, read_interrupt, short_read, eof,
    write_error, write_interrupt, short_write, stalled_write,
};

thread_local Fault next = Fault::none;
thread_local unsigned int skip_calls = 0;
thread_local const char* mapped_system_directory = nullptr;

void inject(Fault fault, unsigned int skip = 0)
{
    next = fault;
    skip_calls = skip;
}

bool triggered(Fault fault)
{
    if (next != fault) return false;
    if (skip_calls > 0) {
        --skip_calls;
        return false;
    }
    next = Fault::none;
    return true;
}

int fail_with(int error)
{
    errno = error;
    return -1;
}

template<typename Read>
ssize_t simulate_read(size_t count, Read real_read)
{
    if (triggered(Fault::read_error)) return fail_with(EIO);
    if (triggered(Fault::read_interrupt)) return fail_with(EINTR);
    if (triggered(Fault::eof)) return 0;
    if (triggered(Fault::short_read) && count > 1) count = 1;
    return real_read(count);
}

void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

template<typename Operation>
void expect_errno(Operation operation, int expected)
{
    try {
        operation();
    } catch (const std::system_error& error) {
        require(error.code() == std::error_code(expected, std::generic_category()),
                "Binding operation returned an unexpected filesystem error");
        require(next == Fault::none, "Filesystem fault was not reached");
        return;
    }
    throw std::runtime_error("Expected a filesystem error");
}

} // namespace

extern "C" {

int __real_fstat(int fd, struct stat* status);
int __real_open(const char* name, int flags, ...);
int __real_openat(int dir, const char* name, int flags, ...);
int __real_fsync(int fd);
int __real_fchmod(int fd, mode_t mode);
ssize_t __real_read(int fd, void* buffer, size_t count);
#ifdef __GLIBC__
ssize_t __real___read_chk(int fd, void* buffer, size_t count, size_t capacity);
#endif
ssize_t __real_write(int fd, const void* buffer, size_t count);

int __wrap_fstat(int fd, struct stat* status)
{
    if (triggered(Fault::inspect)) return fail_with(EIO);
    const auto result = __real_fstat(fd, status);
    if (result == 0 && mapped_system_directory) {
        status->st_uid = 0;
        status->st_gid = 0;
    }
    return result;
}

int __wrap_open(const char* name, int flags, ...)
{
    if (mapped_system_directory) {
        // Never open a host path while exercising production entry points.
        if (std::string_view{name} != "/etc/security/pyloros") return fail_with(EACCES);
        if ((flags & (O_DIRECTORY | O_NOFOLLOW)) != (O_DIRECTORY | O_NOFOLLOW)) return fail_with(EINVAL);
        return __real_open(mapped_system_directory, flags);
    }
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        return __real_open(name, flags, mode);
    }
    return __real_open(name, flags);
}

int __wrap_openat(int dir, const char* name, int flags, ...)
{
    if (mapped_system_directory && (dir == AT_FDCWD || name[0] == '/')) return fail_with(EACCES);
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        if (triggered(Fault::create)) return fail_with(ENOSPC);
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        return __real_openat(dir, name, flags, mode);
    }
    return __real_openat(dir, name, flags);
}

int __wrap_fsync(int fd)
{
    if (triggered(Fault::sync)) return fail_with(EIO);
    return __real_fsync(fd);
}

int __wrap_fchmod(int fd, mode_t mode)
{
    if (triggered(Fault::permissions)) return fail_with(EPERM);
    return __real_fchmod(fd, mode);
}

ssize_t __wrap_read(int fd, void* buffer, size_t count)
{
    return simulate_read(count, [&](size_t n) { return __real_read(fd, buffer, n); });
}

#ifdef __GLIBC__
ssize_t __wrap___read_chk(int fd, void* buffer, size_t count, size_t capacity)
{
    if (count > capacity) return __real___read_chk(fd, buffer, count, capacity);
    return simulate_read(count, [&](size_t n) { return __real___read_chk(fd, buffer, n, capacity); });
}
#endif

ssize_t __wrap_write(int fd, const void* buffer, size_t count)
{
    if (triggered(Fault::write_error)) return fail_with(ENOSPC);
    if (triggered(Fault::write_interrupt)) return fail_with(EINTR);
    if (triggered(Fault::stalled_write)) return 0;
    if (triggered(Fault::short_write)) count = 1;
    return __real_write(fd, buffer, count);
}

} // extern "C"

void test_binding_io(const pyloros::detail::BindingDirectory& store)
{
    using pyloros::detail::enroll_binding;
    using pyloros::detail::matches_binding;

    constexpr std::array<std::uint8_t, 4> uid{0x00, 0x11, 0xA5, 0xFF};
    const auto enroll = [&] { enroll_binding(store, "fault", uid); };
    const auto matches = [&] { return matches_binding(store, "fault", uid); };
    const auto check_clean = [&] {
        require(!matches(), "Incomplete enrollment was published");
        for (const auto& entry : std::filesystem::directory_iterator(store.path)) {
            require(!entry.path().filename().string().starts_with(".enroll-"),
                    "Incomplete enrollment left a temporary file");
        }
    };

    for (const auto& [fault, expected] : {
             std::pair{Fault::inspect, EIO}, std::pair{Fault::create, ENOSPC},
             std::pair{Fault::permissions, EPERM}, std::pair{Fault::write_error, ENOSPC},
             std::pair{Fault::sync, EIO}}) {
        inject(fault);
        expect_errno(enroll, expected);
        check_clean();
    }

    inject(Fault::stalled_write);
    bool failed = false;
    try {
        enroll();
    } catch (const std::runtime_error&) {
        failed = true;
    }
    require(failed && next == Fault::none, "Enrollment accepted a zero-byte write");
    check_clean();

    // A directory sync failure follows publication. The caller receives the
    // durability error, and retrying cannot overwrite the complete binding.
    inject(Fault::sync, 1);
    expect_errno(enroll, EIO);
    require(matches(), "Directory sync failure corrupted the published record");
    expect_errno(enroll, EEXIST);

    inject(Fault::read_error);
    expect_errno(matches, EIO);
    inject(Fault::eof);
    require(!matches(), "Truncated file was accepted after its size check");
    for (const auto fault : {Fault::short_read, Fault::read_interrupt}) {
        inject(fault);
        require(matches() && next == Fault::none, "Binding read did not resume correctly");
    }
    for (const auto& [name, fault] : {std::pair{"partial-write", Fault::short_write},
                                      std::pair{"interrupted-write", Fault::write_interrupt}}) {
        inject(fault);
        enroll_binding(store, name, uid);
        require(matches_binding(store, name, uid) && next == Fault::none,
                "Binding write did not resume correctly");
    }

    // Project the temporary directory as the root-owned system store so this
    // test exercises the public CLI and PAM storage API even when run as a user.
    mapped_system_directory = store.path;
    pyloros::enroll_binding("public-test", uid);
    require(pyloros::matches_binding("public-test", uid), "Public APIs disagreed on the system store");
    mapped_system_directory = nullptr;
    require(matches_binding(store, "public-test", uid), "Enrollment missed the mapped store");
}
