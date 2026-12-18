#include "../src/remote_socket_internal.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_reader.hpp"

#include <openssl/ec.h>
#include <openssl/evp.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using namespace std::chrono_literals;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throws(Fn&& fn, std::string_view expected_substr, const char* label)
{
    try {
        fn();
    } catch (const std::exception& error) {
        if (std::string_view(error.what()).find(expected_substr) != std::string_view::npos) {
            return;
        }
        throw std::runtime_error(std::string(label) + " (unexpected error: " + error.what() + ")");
    }
    throw std::runtime_error(std::string(label) + " (expected exception)");
}

pyloros::piv::P256PublicKey make_test_p256_public_key()
{
    using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    const KeyPtr key(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
    require(key != nullptr, "Could not generate test P-256 key");

    pyloros::piv::P256PublicKey pub{};
    std::size_t pub_len = 0;
    require(EVP_PKEY_get_octet_string_param(key.get(), "pub", nullptr, 0, &pub_len) == 1
                && pub_len == pub.size(),
            "Could not measure test P-256 public key");
    require(EVP_PKEY_get_octet_string_param(key.get(), "pub", pub.data(), pub.size(), &pub_len) == 1
                && pub_len == pub.size(),
            "Could not export test P-256 public key");
    return pub;
}

#ifdef _WIN32
// Registered with atexit before the socket runtime is first used, so by [basic.start.term] it runs
// after the destructor of any static that runtime might create. If that destructor called
// WSACleanup, Winsock would be uninitialised here and socket() would fail with WSANOTINITIALISED.
void check_winsock_alive_at_exit() noexcept
{
    const SOCKET probe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET) {
        std::fprintf(stderr, "Winsock was cleaned up before process exit (error %d)\n", ::WSAGetLastError());
        std::fflush(stderr);
        std::_Exit(3);
    }
    static_cast<void>(::closesocket(probe));
}

void test_winsock_runtime_is_immortal()
{
    require(std::atexit(check_winsock_alive_at_exit) == 0, "Could not register exit check");
    for (int i = 0; i < 3; ++i) {
        pyloros::remote_transport::detail::ensure_socket_runtime();
    }
    const SOCKET probe = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(probe != INVALID_SOCKET, "Winsock not usable after ensure_socket_runtime");
    static_cast<void>(::closesocket(probe));
}
#endif

} // namespace

int main()
{
    try {
#ifdef _WIN32
        test_winsock_runtime_is_immortal();
#endif
        const auto pub = make_test_p256_public_key();
        const pyloros::piv::Challenge challenge{
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
            0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
            0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
            0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
        };

        pyloros::remote_transport::ClientEndpoint bad_host;
        bad_host.connect_host = "bad host\r\n";
        bad_host.port = 8443;
        bad_host.server_dns_name = "reader.example.internal";
        {
            pyloros::remote_reader::PendingAttempt attempt("reader.example.internal", "alice", pub, challenge, 1s);
            expect_throws(
                [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(bad_host, attempt)); },
                "Invalid remote reader connect host",
                "Expected bad connect_host rejection");
        }

        pyloros::remote_transport::ClientEndpoint zero_port;
        zero_port.connect_host = "127.0.0.1";
        zero_port.port = 0;
        zero_port.server_dns_name = "reader.example.internal";
        {
            pyloros::remote_reader::PendingAttempt attempt("reader.example.internal", "alice", pub, challenge, 1s);
            expect_throws(
                [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(zero_port, attempt)); },
                "Remote reader port must be non-zero",
                "Expected zero port rejection");
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
