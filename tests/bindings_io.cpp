#include "bindings.hpp"

#include <algorithm>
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
    none, open_store_denied, inspect, wrong_pending_group, create, sync, permissions,
    unlink_error, rename_error, fake_short_size,
    read_error, read_interrupt, short_read, eof,
    write_error, write_interrupt, short_write, stalled_write,
};

struct OpenRecord {
    int fd = -1;
    int fd_flags = -1;
    mode_t create_mode = 0;
    bool is_create = false;
};

thread_local Fault next = Fault::none;
thread_local unsigned int skip_calls = 0;
thread_local size_t short_io_limit = 1;
thread_local std::vector<size_t>* recorded_read_sizes = nullptr;
thread_local std::vector<size_t>* recorded_write_sizes = nullptr;
thread_local std::vector<int>* recorded_closes = nullptr;
thread_local std::vector<OpenRecord>* recorded_store_opens = nullptr;
thread_local std::vector<OpenRecord>* recorded_openats = nullptr;
thread_local std::vector<mode_t>* recorded_fsync_types = nullptr;
thread_local unsigned int fstat_calls = 0;
thread_local const char* mapped_system_directory = nullptr;
thread_local bool override_stat_ids = false;
thread_local uid_t fake_stat_uid = 0;
thread_local gid_t fake_stat_gid = 0;
thread_local unsigned int linkat_calls = 0;
thread_local int last_linkat_flags = -1;
thread_local const char* require_nonblock_open_name = nullptr;
thread_local bool saw_guarded_openat = false;
thread_local bool guarded_openat_had_nonblock = false;
thread_local bool guarded_openat_had_noctty = false;
thread_local unsigned int unlinkat_calls = 0;
thread_local bool fsync_dir_saw_pending = false;
thread_local const char* fsync_dir_check_path = nullptr;
thread_local bool release_fd0_on_lookup_openat = false;
thread_local bool release_fd0_on_create_openat = false;

void inject(Fault fault, unsigned int skip = 0, size_t limit = 1)
{
    next = fault;
    skip_calls = skip;
    short_io_limit = limit;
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
    if (triggered(Fault::short_read) && count > short_io_limit) count = short_io_limit;
    return real_read(count);
}

void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

bool has_pending_entry(const char* path)
{
    for (const auto& entry : std::filesystem::directory_iterator(path)) {
        if (entry.path().filename().string().starts_with(".enroll-")) {
            return true;
        }
    }
    return false;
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

void test_binding_hardening(const pyloros::detail::BindingDirectory& store)
{
    using pyloros::detail::enroll_binding;
    using pyloros::detail::matches_binding;
    constexpr std::array<std::uint8_t, 4> uid4{0x01, 0x02, 0x03, 0x04};

    // Pending file must be unlinked before directory fsync so power loss cannot leave a duplicate hard link.
    {
        struct FsyncPendingGuard {
            explicit FsyncPendingGuard(const char* path)
            {
                fsync_dir_saw_pending = false;
                fsync_dir_check_path = path;
            }
            ~FsyncPendingGuard() { fsync_dir_check_path = nullptr; }
            FsyncPendingGuard(const FsyncPendingGuard&) = delete;
            FsyncPendingGuard& operator=(const FsyncPendingGuard&) = delete;
        } const guard{store.path};
        unlinkat_calls = 0;
        enroll_binding(store, "unlink-before-sync", uid4);
        require(!fsync_dir_saw_pending, "Temporary .enroll file was still present during directory fsync");
        require(unlinkat_calls == 1, "Successful enrollment invoked unlinkat more than once");
        require(matches_binding(store, "unlink-before-sync", uid4), "Published binding did not match");
    }

    // Failure to unlink the pending file during publication must report EIO and clean up via destructor.
    unlinkat_calls = 0;
    inject(Fault::unlink_error);
    expect_errno([&] { enroll_binding(store, "unlink-fault", uid4); }, EIO);
    require(unlinkat_calls == 2, "Pending binding destructor did not retry unlink after publish failure");
    require(!has_pending_entry(store.path), "Unlink failure left a temporary file behind");

    // A binding file that grows after fstat must be rejected when EOF is not reached at uid.size().
    const auto grown = std::filesystem::path(store.path) / "grown-binding";
    {
        std::ofstream out(grown, std::ios::binary);
        for (const auto byte : uid4) {
            out.put(static_cast<char>(byte));
        }
        out.put(static_cast<char>(0x99));
    }
    std::filesystem::permissions(
        grown, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    inject(Fault::fake_short_size);
    require(!matches_binding(store, "grown-binding", uid4) && next == Fault::none,
            "Binding file with trailing bytes after fstat matched a shorter UID prefix");

    // Store directory flock fault injection: EINTR must retry; non-EINTR must fail cleanly.
    {
        static thread_local int flock_fault_errno = 0;
        const auto faulty_flock = [](int fd, int op) -> int {
            if (flock_fault_errno != 0) {
                errno = flock_fault_errno;
                flock_fault_errno = 0;
                return -1;
            }
            return ::flock(fd, op);
        };
        const pyloros::detail::BindingDirectory lock_store{store.path, store.owner, store.group, faulty_flock};
        flock_fault_errno = EINTR;
        enroll_binding(lock_store, "flock-eintr-retry", uid4);
        require(flock_fault_errno == 0 && matches_binding(store, "flock-eintr-retry", uid4),
                "Store flock did not retry after EINTR");

        flock_fault_errno = EIO;
        expect_errno([&] { enroll_binding(lock_store, "flock-eio-fail", uid4); }, EIO);
        require(!matches_binding(store, "flock-eio-fail", uid4) && !has_pending_entry(store.path),
                "Failed store flock still wrote a binding");
    }

    // Revoke durability: partial revoke fsyncs file then dir; final revoke & remove_binding fsync dir.
    {
        struct FsyncRecorder {
            std::vector<mode_t> types;
            FsyncRecorder()
            {
                types.reserve(8);
                recorded_fsync_types = &types;
            }
            ~FsyncRecorder() { recorded_fsync_types = nullptr; }
        };
        std::array<std::uint8_t, 65> key1{};
        key1[0] = 0x04;
        for (std::size_t i = 1; i < key1.size(); ++i) {
            key1[i] = static_cast<std::uint8_t>(0x33 ^ i);
        }
        auto key2 = key1;
        key2.back() ^= 0xff;
        const pyloros::token::EnrolledKey entry1{pyloros::token::Kind::piv_p256, key1};
        const pyloros::token::EnrolledKey entry2{pyloros::token::Kind::piv_p256, key2};
        pyloros::detail::enroll_key_binding(store, "revoke-durable", entry1, false);
        pyloros::detail::enroll_key_binding(store, "revoke-durable", entry2, true);

        // Failed renameat during partial revoke must preserve both keys and clean up temp file.
        inject(Fault::rename_error);
        expect_errno([&] {
            static_cast<void>(pyloros::detail::revoke_key_binding(
                store, "revoke-durable", [](std::span<const pyloros::token::EnrolledKey>) -> std::size_t { return 0; }));
        }, EIO);
        require(!has_pending_entry(store.path)
                    && pyloros::detail::load_binding(store, "revoke-durable").keys.size() == 2,
                "Failed partial revoke corrupted binding or left pending temp file");

        // Successful partial revoke must fsync pending file then store directory.
        {
            FsyncRecorder fsyncs;
            require(pyloros::detail::revoke_key_binding(
                        store, "revoke-durable",
                        [](std::span<const pyloros::token::EnrolledKey>) -> std::size_t { return 0; }) == 1,
                    "Partial revoke durability test returned unexpected remaining count");
            require(fsyncs.types.size() == 2 && fsyncs.types[0] == S_IFREG && fsyncs.types[1] == S_IFDIR,
                    "Partial revoke did not fsync file followed by store directory");
        }

        // Failed unlinkat during final revoke must report EIO and keep the final key intact.
        inject(Fault::unlink_error);
        expect_errno([&] {
            static_cast<void>(pyloros::detail::revoke_key_binding(
                store, "revoke-durable", [](std::span<const pyloros::token::EnrolledKey>) -> std::size_t { return 0; }));
        }, EIO);
        require(pyloros::detail::load_binding(store, "revoke-durable").keys.size() == 1,
                "Failed unlinkat during final revoke lost the key");

        // Successful final revoke must fsync store directory after unlinkat.
        {
            FsyncRecorder fsyncs;
            require(pyloros::detail::revoke_key_binding(
                        store, "revoke-durable",
                        [](std::span<const pyloros::token::EnrolledKey>) -> std::size_t { return 0; }) == 0,
                    "Final revoke durability test did not return 0");
            require(fsyncs.types.size() == 1 && fsyncs.types[0] == S_IFDIR,
                    "Final revoke did not fsync store directory after unlinkat");
        }

        // remove_binding durability and fault handling (unlink failure, dir fsync failure, owner mismatch).
        enroll_binding(store, "remove-durable", uid4);
        inject(Fault::unlink_error);
        expect_errno([&] { pyloros::detail::remove_binding(store, "remove-durable"); }, EIO);
        require(matches_binding(store, "remove-durable", uid4),
                "Failed unlinkat during remove_binding lost the binding");

        {
            FsyncRecorder fsyncs;
            pyloros::detail::remove_binding(store, "remove-durable");
            require(fsyncs.types.size() == 1 && fsyncs.types[0] == S_IFDIR,
                    "remove_binding did not fsync store directory");
        }

        enroll_binding(store, "remove-sync-fail", uid4);
        inject(Fault::sync);
        expect_errno([&] { pyloros::detail::remove_binding(store, "remove-sync-fail"); }, EIO);

        // Truncated header read (EOF) during remove_binding must fail closed without unlinking.
        pyloros::detail::enroll_key_binding(store, "remove-header-eof", entry1, false);
        inject(Fault::eof);
        bool remove_eof_rejected = false;
        try {
            pyloros::detail::remove_binding(store, "remove-header-eof");
        } catch (const std::runtime_error&) {
            remove_eof_rejected = true;
        }
        require(remove_eof_rejected && next == Fault::none
                    && pyloros::detail::load_binding(store, "remove-header-eof").keys.size() == 1,
                "Truncated header read during remove_binding was not rejected");
    }
}

} // namespace

extern "C" {

int __real_fstat(int fd, struct stat* status);
int __real_open(const char* name, int flags, ...);
int __real_openat(int dir, const char* name, int flags, ...);
int __real_fsync(int fd);
int __real_fchmod(int fd, mode_t mode);
int __real_linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags);
int __real_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath);
int __real_unlinkat(int dirfd, const char* pathname, int flags);
int __real_close(int fd);
ssize_t __real_read(int fd, void* buffer, size_t count);
#ifdef __GLIBC__
ssize_t __real___read_chk(int fd, void* buffer, size_t count, size_t capacity);
#endif
ssize_t __real_write(int fd, const void* buffer, size_t count);

int __wrap_fstat(int fd, struct stat* status)
{
    ++fstat_calls;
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
    if (result == 0 && S_ISREG(status->st_mode) && triggered(Fault::fake_short_size)) {
        status->st_size = 4;
    }
    return result;
}

int __wrap_open(const char* name, int flags, ...)
{
    if (triggered(Fault::open_store_denied)) return fail_with(EACCES);
    int fd = -1;
    if (mapped_system_directory) {
        // Never open a host path while exercising production entry points.
        if (std::string_view{name} != "/etc/security/pyloros") return fail_with(EACCES);
        if ((flags & (O_DIRECTORY | O_NOFOLLOW)) != (O_DIRECTORY | O_NOFOLLOW)) return fail_with(EINVAL);
        fd = __real_open(mapped_system_directory, flags);
    } else if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        fd = __real_open(name, flags, mode);
    } else {
        fd = __real_open(name, flags);
    }
    if (recorded_store_opens) {
        const int saved_errno = errno;
        const int fd_flags = fd >= 0 ? ::fcntl(fd, F_GETFD) : -1;
        recorded_store_opens->push_back(OpenRecord{fd, fd_flags, 0, false});
        errno = saved_errno;
    }
    return fd;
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
        if (release_fd0_on_create_openat) {
            release_fd0_on_create_openat = false;
            __real_close(STDIN_FILENO);
            errno = EIO;
        }
        const int fd = __real_openat(dir, name, flags, mode);
        if (recorded_openats) {
            const int saved_errno = errno;
            const int fd_flags = fd >= 0 ? ::fcntl(fd, F_GETFD) : -1;
            recorded_openats->push_back(OpenRecord{fd, fd_flags, mode, true});
            errno = saved_errno;
        }
        return fd;
    }
    if (require_nonblock_open_name && std::string_view{name} == require_nonblock_open_name) {
        saw_guarded_openat = true;
        guarded_openat_had_nonblock = (flags & O_NONBLOCK) != 0;
        guarded_openat_had_noctty = (flags & O_NOCTTY) != 0;
        if (!guarded_openat_had_nonblock) return fail_with(EINVAL);
    }
    if (release_fd0_on_lookup_openat) {
        release_fd0_on_lookup_openat = false;
        __real_close(STDIN_FILENO);
        errno = EIO;
    }
    const int fd = __real_openat(dir, name, flags);
    if (recorded_openats) {
        const int saved_errno = errno;
        const int fd_flags = fd >= 0 ? ::fcntl(fd, F_GETFD) : -1;
        recorded_openats->push_back(OpenRecord{fd, fd_flags, 0, false});
        errno = saved_errno;
    }
    return fd;
}

int __wrap_fsync(int fd)
{
    if (recorded_fsync_types || fsync_dir_check_path) {
        const int saved_errno = errno;
        struct stat status{};
        if (__real_fstat(fd, &status) == 0) {
            if (recorded_fsync_types) {
                recorded_fsync_types->push_back(status.st_mode & S_IFMT);
            }
            if (fsync_dir_check_path && S_ISDIR(status.st_mode) && has_pending_entry(fsync_dir_check_path)) {
                fsync_dir_saw_pending = true;
            }
        }
        errno = saved_errno;
    }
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

int __wrap_renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath)
{
    if (triggered(Fault::rename_error)) return fail_with(EIO);
    return __real_renameat(olddirfd, oldpath, newdirfd, newpath);
}

int __wrap_unlinkat(int dirfd, const char* pathname, int flags)
{
    ++unlinkat_calls;
    if (triggered(Fault::unlink_error)) return fail_with(EIO);
    return __real_unlinkat(dirfd, pathname, flags);
}

int __wrap_close(int fd)
{
    if (recorded_closes) recorded_closes->push_back(fd);
    return __real_close(fd);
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
    if (recorded_write_sizes) recorded_write_sizes->push_back(count);
    if (triggered(Fault::write_error)) return fail_with(ENOSPC);
    if (triggered(Fault::write_interrupt)) return fail_with(EINTR);
    if (triggered(Fault::stalled_write)) {
        errno = EIO;
        return 0;
    }
    if (triggered(Fault::short_write) && count > short_io_limit) count = short_io_limit;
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
    } catch (const std::system_error&) {
        throw std::runtime_error("Zero-byte write was handled as a failed syscall");
    } catch (const std::runtime_error& error) {
        require(std::string_view(error.what()) == "Incomplete UID binding write.",
                "Zero-byte write produced an unexpected error message");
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
    std::array<std::uint8_t, 65> piv_key{};
    piv_key[0] = 0x04;
    for (std::size_t i = 1; i < piv_key.size(); ++i) {
        piv_key[i] = static_cast<std::uint8_t>(0xa0 ^ i);
    }
    mapped_system_directory = store.path;
    pyloros::enroll_binding("public-test", uid);
    require(pyloros::matches_binding("public-test", uid), "Public APIs disagreed on the system store");
    pyloros::enroll_piv_binding("public-piv-test", piv_key);
    const auto public_piv = pyloros::load_binding("public-piv-test");
    require(public_piv.kind == pyloros::BindingKind::keys && public_piv.keys.size() == 1
                && public_piv.keys[0].kind == pyloros::token::Kind::piv_p256
                && std::ranges::equal(std::get<pyloros::piv::P256PublicKey>(public_piv.keys[0].public_key), piv_key),
            "Public PIV APIs disagreed on the system store");
    auto piv_key_2 = piv_key;
    piv_key_2.back() ^= 0xff;
    pyloros::enroll_key_binding("public-piv-test",
                                pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, piv_key_2}, true);
    const auto public_multi = pyloros::load_binding("public-piv-test");
    require(public_multi.kind == pyloros::BindingKind::keys && public_multi.keys.size() == 2,
            "Public multi-key add failed");
    pyloros::replace_key_binding(
        "public-piv-test",
        std::array{pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, piv_key},
                   pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, piv_key_2}});
    require(pyloros::load_binding("public-piv-test").keys.size() == 2,
            "Public replace_key_binding failed");
    pyloros::enroll_key_binding("public-revoke-test",
                                pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, piv_key}, false);
    require(pyloros::revoke_key_binding(
                "public-revoke-test",
                [](std::span<const pyloros::token::EnrolledKey>) -> std::size_t { return 0; }) == 0,
            "Public revoke_key_binding failed");
    require(pyloros::load_binding("public-revoke-test").kind == pyloros::BindingKind::none,
            "Public revoke_key_binding did not remove final binding");
    pyloros::enroll_binding("public-remove-test", uid);
    pyloros::remove_binding("public-remove-test");
    require(pyloros::load_binding("public-remove-test").kind == pyloros::BindingKind::none,
            "Public remove_binding failed");
    mapped_system_directory = nullptr;
    require(matches_binding(store, "public-test", uid), "Enrollment missed the mapped store");

    // Truncated 77-byte PIV read and truncated PYLOROSKEYS1 read must both fail closed.
    pyloros::detail::enroll_piv_binding(store, "trunc-piv", piv_key);
    inject(Fault::eof);
    bool piv_eof_rejected = false;
    try {
        static_cast<void>(pyloros::detail::load_binding(store, "trunc-piv"));
    } catch (const std::runtime_error&) {
        piv_eof_rejected = true;
    }
    require(piv_eof_rejected && next == Fault::none, "Truncated PIV binding read was accepted");

    inject(Fault::eof);
    bool multi_eof_rejected = false;
    try {
        static_cast<void>(pyloros::detail::load_binding(store, "public-piv-test"));
    } catch (const std::runtime_error&) {
        multi_eof_rejected = true;
    }
    require(multi_eof_rejected && next == Fault::none, "Truncated multi-key binding read was accepted");

    // Failed renameat during multi-key update must preserve original keys and clean up pending file.
    auto piv_key_3 = piv_key;
    piv_key_3[2] ^= 0xff;
    inject(Fault::rename_error);
    expect_errno([&] {
        pyloros::detail::enroll_key_binding(
            store, "public-piv-test",
            pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, piv_key_3}, true);
    }, EIO);
    require(!has_pending_entry(store.path), "Failed renameat left a pending temporary file");
    require(pyloros::detail::load_binding(store, "public-piv-test").keys.size() == 2,
            "Failed renameat corrupted the existing multi-key binding");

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
        require(guarded_openat_had_noctty, "Binding match openat omitted O_NOCTTY");
    }

    struct FdActivityRecorder {
        std::vector<OpenRecord> store_opens;
        std::vector<OpenRecord> openats;
        std::vector<int> closes;
        FdActivityRecorder()
        {
            store_opens.reserve(16);
            openats.reserve(16);
            closes.reserve(16);
            recorded_store_opens = &store_opens;
            recorded_openats = &openats;
            recorded_closes = &closes;
        }
        ~FdActivityRecorder()
        {
            recorded_store_opens = nullptr;
            recorded_openats = nullptr;
            recorded_closes = nullptr;
        }
    };

    const auto count_closes = [](const std::vector<int>& closes, int fd) {
        return std::count(closes.begin(), closes.end(), fd);
    };

    // Non-ENOENT store-open failure must throw EACCES immediately without calling fstat.
    fstat_calls = 0;
    inject(Fault::open_store_denied);
    expect_errno([&] { matches_binding(store, "four-byte-tail", uid4); }, EACCES);
    require(fstat_calls == 0, "Failed store open proceeded to fstat");

    // Failed binding lookup must close only the valid store descriptor, never fd -1.
    {
        FdActivityRecorder activity;
        require(!matches_binding(store, "absent-close-check", uid4),
                "Nonexistent account matched during close hygiene check");
        require(activity.store_opens.size() == 1 && activity.store_opens[0].fd >= 0,
                "Missing account lookup did not open store directory");
        require((activity.store_opens[0].fd_flags & FD_CLOEXEC) != 0,
                "Store directory was opened without O_CLOEXEC");
        require(activity.openats.size() == 1 && activity.openats[0].fd < 0,
                "Missing account lookup did not see failed openat");
        require(activity.closes.size() == 1 && activity.closes[0] == activity.store_opens[0].fd,
                "Missing account lookup closed unexpected descriptors");
        require(std::all_of(activity.closes.begin(), activity.closes.end(),
                            [](int fd) { return fd >= 0; }),
                "Binding lookup called close on a negative descriptor");
    }

    // Successful lookup must open store and binding with O_CLOEXEC and close both once.
    {
        FdActivityRecorder activity;
        require(matches_binding(store, "four-byte-tail", uid4),
                "Valid binding failed during descriptor hygiene check");
        require(activity.store_opens.size() == 1 && activity.store_opens[0].fd >= 0,
                "Match did not open store directory");
        require(activity.openats.size() == 1 && activity.openats[0].fd >= 0,
                "Match did not open binding file");
        require((activity.store_opens[0].fd_flags & FD_CLOEXEC) != 0,
                "Store directory was opened without O_CLOEXEC");
        require((activity.openats[0].fd_flags & FD_CLOEXEC) != 0,
                "Binding file was opened without O_CLOEXEC");
        require(activity.closes.size() == 2
                    && count_closes(activity.closes, activity.store_opens[0].fd) == 1
                    && count_closes(activity.closes, activity.openats[0].fd) == 1,
                "Match did not close both acquired descriptors exactly once");
    }

    // Enrollment must create the pending file with mode 0600 and O_CLOEXEC,
    // sync the regular file before syncing the directory, and close both fds.
    {
        struct FsyncRecorder {
            std::vector<mode_t> types;
            FsyncRecorder()
            {
                types.reserve(8);
                recorded_fsync_types = &types;
            }
            ~FsyncRecorder() { recorded_fsync_types = nullptr; }
        };
        FdActivityRecorder activity;
        FsyncRecorder fsyncs;
        enroll_binding(store, "durability-check", uid4);
        require(activity.store_opens.size() == 1 && activity.store_opens[0].fd >= 0,
                "Enrollment did not open store directory");
        require((activity.store_opens[0].fd_flags & FD_CLOEXEC) != 0,
                "Enrollment store directory was opened without O_CLOEXEC");
        require(activity.openats.size() == 1 && activity.openats[0].is_create
                    && activity.openats[0].fd >= 0,
                "Enrollment did not create pending binding file");
        require(activity.openats[0].create_mode == 0600,
                "Pending binding file was not created with mode 0600");
        require((activity.openats[0].fd_flags & FD_CLOEXEC) != 0,
                "Pending binding file was created without O_CLOEXEC");
        require(fsyncs.types.size() == 2 && fsyncs.types[0] == S_IFREG && fsyncs.types[1] == S_IFDIR,
                "Enrollment did not fsync the regular file followed by the store directory");
        require(activity.closes.size() == 2
                    && count_closes(activity.closes, activity.store_opens[0].fd) == 1
                    && count_closes(activity.closes, activity.openats[0].fd) == 1,
                "Enrollment did not close both acquired descriptors exactly once");
    }

    // After a 3-byte partial write of a 4-byte UID, enrollment must write the final byte.
    {
        struct WriteRecorder {
            std::vector<size_t> sizes;
            WriteRecorder()
            {
                sizes.reserve(8);
                recorded_write_sizes = &sizes;
            }
            ~WriteRecorder() { recorded_write_sizes = nullptr; }
        };
        WriteRecorder writes;
        inject(Fault::short_write, 0, 3);
        enroll_binding(store, "write-final-byte", uid4);
        require(next == Fault::none, "Three-byte short write fault was not reached");
        require(writes.sizes.size() >= 2 && writes.sizes[0] == 4 && writes.sizes[1] == 1,
                "Enrollment did not write the single remaining byte after a partial write");
        require(matches_binding(store, "write-final-byte", uid4),
                "Enrollment after partial write did not publish all four bytes");
    }

    // Descriptor 0 is a valid POSIX file descriptor across store open, lookup openat,
    // pending creation openat, and Fd destruction.
    {
        struct FdZeroGuard {
            int saved_stdin = -1;
            FdZeroGuard()
            {
                if (::fcntl(STDIN_FILENO, F_GETFD) >= 0) {
                    saved_stdin = ::fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
                    require(saved_stdin >= 0, "Failed to save standard input descriptor");
                }
            }
            void occupy() const
            {
                if (::fcntl(STDIN_FILENO, F_GETFD) < 0) {
                    const int devnull = __real_open("/dev/null", O_RDONLY | O_CLOEXEC);
                    require(devnull == STDIN_FILENO, "Failed to occupy descriptor 0");
                }
            }
            void release() const
            {
                if (::fcntl(STDIN_FILENO, F_GETFD) >= 0) {
                    __real_close(STDIN_FILENO);
                }
            }
            ~FdZeroGuard()
            {
                release_fd0_on_lookup_openat = false;
                release_fd0_on_create_openat = false;
                release();
                if (saved_stdin >= 0) {
                    ::dup2(saved_stdin, STDIN_FILENO);
                    __real_close(saved_stdin);
                }
            }
        };

        FdZeroGuard fd0;

        // Match with store directory opened as fd 0 (and verify fd 0 is closed afterwards).
        {
            fd0.release();
            FdActivityRecorder activity;
            errno = EIO;
            require(matches_binding(store, "four-byte-tail", uid4),
                    "Match failed when store directory opened as descriptor 0");
            require(activity.store_opens.size() == 1 && activity.store_opens[0].fd == 0,
                    "Store directory did not open on descriptor 0 during match");
            require(count_closes(activity.closes, 0) == 1,
                    "Match did not close store descriptor 0");
            require(::fcntl(STDIN_FILENO, F_GETFD) < 0 && errno == EBADF,
                    "Store descriptor 0 leaked after match");
        }

        // Match with binding file opened as fd 0.
        {
            fd0.occupy();
            FdActivityRecorder activity;
            release_fd0_on_lookup_openat = true;
            require(matches_binding(store, "four-byte-tail", uid4),
                    "Match failed when binding file opened as descriptor 0");
            require(!release_fd0_on_lookup_openat, "Lookup openat fd 0 release did not trigger");
            require(activity.openats.size() == 1 && activity.openats[0].fd == 0,
                    "Binding file did not open on descriptor 0");
            require(count_closes(activity.closes, 0) == 1,
                    "Match did not close binding descriptor 0");
            require(::fcntl(STDIN_FILENO, F_GETFD) < 0 && errno == EBADF,
                    "Binding descriptor 0 leaked after match");
        }

        // Enrollment with store directory opened as fd 0.
        {
            fd0.release();
            FdActivityRecorder activity;
            errno = EIO;
            enroll_binding(store, "enroll-dir-fd0", uid4);
            require(activity.store_opens.size() == 1 && activity.store_opens[0].fd == 0,
                    "Enrollment store directory did not open on descriptor 0");
            require(count_closes(activity.closes, 0) == 1,
                    "Enrollment did not close store descriptor 0");
            require(::fcntl(STDIN_FILENO, F_GETFD) < 0 && errno == EBADF,
                    "Enrollment store descriptor 0 leaked");
            fd0.occupy();
            require(matches_binding(store, "enroll-dir-fd0", uid4),
                    "Enrollment with store descriptor 0 did not install the binding");
        }

        // Enrollment with pending binding file created as fd 0.
        {
            fd0.occupy();
            FdActivityRecorder activity;
            release_fd0_on_create_openat = true;
            enroll_binding(store, "enroll-pending-fd0", uid4);
            require(!release_fd0_on_create_openat, "Pending openat fd 0 release did not trigger");
            require(activity.openats.size() == 1 && activity.openats[0].is_create
                        && activity.openats[0].fd == 0,
                    "Pending binding file did not open on descriptor 0");
            require(count_closes(activity.closes, 0) == 1,
                    "Enrollment did not close pending descriptor 0");
            require(::fcntl(STDIN_FILENO, F_GETFD) < 0 && errno == EBADF,
                    "Pending descriptor 0 leaked after enrollment");
            fd0.occupy();
            require(matches_binding(store, "enroll-pending-fd0", uid4),
                    "Enrollment with pending descriptor 0 did not install the binding");
        }
    }

    test_binding_hardening(store);
}
