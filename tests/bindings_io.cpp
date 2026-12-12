#include "bindings.hpp"

#include <array>
#include <cerrno>
#include <cstdarg>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace {

enum class Fault {
    none, inspect, wrong_pending_group, create, sync, permissions,
    read_error, read_interrupt, short_read, eof,
    write_error, write_interrupt, short_write, stalled_write,
};

thread_local Fault next = Fault::none;
thread_local unsigned int skip_calls = 0;
thread_local size_t short_read_limit = 1;
thread_local std::vector<size_t>* recorded_read_sizes = nullptr;
thread_local const char* mapped_system_directory = nullptr;
thread_local bool override_stat_ids = false;
thread_local uid_t fake_stat_uid = 0;
thread_local gid_t fake_stat_gid = 0;
thread_local unsigned int linkat_calls = 0;
thread_local int last_linkat_flags = -1;
thread_local const char* require_nonblock_open_name = nullptr;
thread_local bool saw_guarded_openat = false;
thread_local bool guarded_openat_had_nonblock = false;

void inject(Fault fault, unsigned int skip = 0, size_t limit = 1)
{
    next = fault;
    skip_calls = skip;
    short_read_limit = limit;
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
    if (recorded_read_sizes) recorded_read_sizes->push_back(count);
    if (triggered(Fault::read_error)) return fail_with(EIO);
    if (triggered(Fault::read_interrupt)) return fail_with(EINTR);
    if (triggered(Fault::eof)) return 0;
    if (triggered(Fault::short_read) && count > short_read_limit) count = short_read_limit;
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

template<typename Operation>
void expect_unsafe_storage_error(Operation operation, const char* message)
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

} // namespace

extern "C" {

int __real_fstat(int fd, struct stat* status);
int __real_open(const char* name, int flags, ...);
int __real_openat(int dir, const char* name, int flags, ...);
int __real_fsync(int fd);
int __real_fchmod(int fd, mode_t mode);
int __real_linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags);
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
    } else if (result == 0 && override_stat_ids) {
        status->st_uid = fake_stat_uid;
        status->st_gid = fake_stat_gid;
    }
    if (result == 0 && S_ISREG(status->st_mode) && triggered(Fault::wrong_pending_group)) {
        status->st_gid ^= 1U;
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
    if (require_nonblock_open_name && std::string_view{name} == require_nonblock_open_name) {
        saw_guarded_openat = true;
        guarded_openat_had_nonblock = (flags & O_NONBLOCK) != 0;
        if (!guarded_openat_had_nonblock) return fail_with(EINVAL);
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

int __wrap_linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags)
{
    ++linkat_calls;
    last_linkat_flags = flags;
    return __real_linkat(olddirfd, oldpath, newdirfd, newpath, flags);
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

    // Undersized binding must be rejected on st_size before attempting read().
    const auto undersized = std::filesystem::path(store.path) / "undersized-read";
    std::ofstream(undersized).put('\x01');
    std::filesystem::permissions(
        undersized, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    inject(Fault::read_error);
    const bool undersized_matched = matches_binding(store, "undersized-read", uid);
    const bool read_not_reached = (next == Fault::read_error);
    inject(Fault::none);
    require(!undersized_matched, "Undersized binding matched");
    require(read_not_reached, "Undersized binding reached read() after fstat");

    struct ReadRecorder {
        std::vector<size_t> sizes;
        ReadRecorder() { recorded_read_sizes = &sizes; }
        ~ReadRecorder() { recorded_read_sizes = nullptr; }
    };

    // After a 1-byte partial read of a 10-byte UID, the next read must request 9 bytes.
    constexpr std::array<std::uint8_t, 10> uid10{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A};
    enroll_binding(store, "ten-byte-read", uid10);
    {
        ReadRecorder recorder;
        inject(Fault::short_read, 0, 1);
        require(matches_binding(store, "ten-byte-read", uid10) && next == Fault::none,
                "Ten-byte binding did not match after 1-byte short read");
        require(recorder.sizes.size() >= 2 && recorder.sizes[0] == 10 && recorder.sizes[1] == 9,
                "Subsequent read did not request remaining byte count");
    }

    // After reading 3 of 4 bytes (with nonzero final byte), the loop must read the final byte.
    constexpr std::array<std::uint8_t, 4> uid4{0x01, 0x02, 0x03, 0x04};
    enroll_binding(store, "four-byte-tail", uid4);
    {
        ReadRecorder recorder;
        inject(Fault::short_read, 0, 3);
        require(matches_binding(store, "four-byte-tail", uid4) && next == Fault::none,
                "Four-byte binding did not read its final nonzero byte after partial read");
        require(recorder.sizes.size() >= 2 && recorder.sizes[0] == 4 && recorder.sizes[1] == 1,
                "Final partial read did not request the single remaining byte");
    }

    // Distinct owner and group IDs must not be swapped during verification.
    {
        struct StatIdGuard {
            StatIdGuard(uid_t uid_value, gid_t gid_value)
            {
                fake_stat_uid = uid_value;
                fake_stat_gid = gid_value;
                override_stat_ids = true;
            }
            ~StatIdGuard() { override_stat_ids = false; }
        };
        StatIdGuard guard{100, 200};
        const pyloros::detail::BindingDirectory distinct{store.path, 100, 200};
        require(matches_binding(distinct, "four-byte-tail", uid4),
                "Valid binding with distinct owner and group IDs was rejected");
        const pyloros::detail::BindingDirectory swapped{store.path, 200, 100};
        expect_unsafe_storage_error([&] { matches_binding(swapped, "four-byte-tail", uid4); },
                                    "Binding with swapped owner and group IDs was accepted");
    }

    // Pending file must be verified before writing/publishing.
    inject(Fault::wrong_pending_group);
    expect_unsafe_storage_error([&] { enroll_binding(store, "unverified-pending", uid4); },
                                "Enrollment published a pending binding with an unexpected group");
    require(next == Fault::none, "Pending binding verification fstat was never reached");
    require(!matches_binding(store, "unverified-pending", uid4),
            "Failed pending verification published a binding");
    for (const auto& entry : std::filesystem::directory_iterator(store.path)) {
        require(!entry.path().filename().string().starts_with(".enroll-"),
                "Failed pending verification left a temporary file");
    }

    // Publication linkat must pass flags == 0 (never AT_SYMLINK_FOLLOW).
    linkat_calls = 0;
    last_linkat_flags = -1;
    enroll_binding(store, "linkat-flags", uid4);
    require(linkat_calls == 1 && last_linkat_flags == 0,
            "Binding publication passed nonzero flags to linkat");
    require(matches_binding(store, "linkat-flags", uid4),
            "Binding published with linkat flags check did not match");

    // Match openat must pass O_NONBLOCK and verify must reject nonregular (FIFO) mode-0600 files.
    const auto fifo_path = std::filesystem::path(store.path) / "fifo-binding";
    require(::mkfifo(fifo_path.c_str(), 0600) == 0 && ::chmod(fifo_path.c_str(), 0600) == 0,
            "Failed to create mode-0600 FIFO fixture");
    {
        struct NonblockGuard {
            explicit NonblockGuard(const char* name)
            {
                saw_guarded_openat = false;
                guarded_openat_had_nonblock = false;
                require_nonblock_open_name = name;
            }
            ~NonblockGuard() { require_nonblock_open_name = nullptr; }
        };
        NonblockGuard guard{"fifo-binding"};
        expect_unsafe_storage_error([&] { matches_binding(store, "fifo-binding", uid4); },
                                    "FIFO binding was not rejected as unsafe storage");
        require(saw_guarded_openat, "FIFO match did not invoke openat");
        require(guarded_openat_had_nonblock, "Binding match openat omitted O_NONBLOCK");
    }
}
