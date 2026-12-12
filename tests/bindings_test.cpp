#include "bindings.hpp"

#include <array>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <unistd.h>

void test_binding_io(const pyloros::detail::BindingDirectory& store);

namespace {

namespace fs = std::filesystem;
using pyloros::detail::BindingDirectory;
using pyloros::detail::enroll_binding;
using pyloros::detail::matches_binding;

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
