#include "../src/remote_socket_internal.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_reader.hpp"

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#endif

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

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

#ifdef PYLOROS_ENABLE_TEST_HOOKS
struct SlowDnsGate {
    std::mutex mutex;
    std::condition_variable cv;
    bool entered{false};
    bool release{false};
};

SlowDnsGate& slow_dns_gate()
{
    static SlowDnsGate gate;
    return gate;
}

int fake_stalled_resolver(const char*, const char* service, const addrinfo*, addrinfo** result)
{
    auto& gate = slow_dns_gate();
    {
        std::unique_lock<std::mutex> lock(gate.mutex);
        gate.entered = true;
        gate.cv.notify_all();
        static_cast<void>(gate.cv.wait_for(lock, 10s, [&gate] { return gate.release; }));
    }
    addrinfo numeric_hints{};
    numeric_hints.ai_family = AF_UNSPEC;
    numeric_hints.ai_socktype = SOCK_STREAM;
    numeric_hints.ai_flags = AI_NUMERICHOST;
    return ::getaddrinfo("127.0.0.1", service, &numeric_hints, result);
}

int fake_delayed_loopback_resolver(const char*, const char* service, const addrinfo*, addrinfo** result)
{
    std::this_thread::sleep_for(15ms);
    addrinfo numeric_hints{};
    numeric_hints.ai_family = AF_UNSPEC;
    numeric_hints.ai_socktype = SOCK_STREAM;
    numeric_hints.ai_flags = AI_NUMERICHOST;
    return ::getaddrinfo("127.0.0.1", service, &numeric_hints, result);
}

std::atomic<int> g_tls_exit_finished{0};

struct SlowThreadLocalExit {
    bool armed{false};
    ~SlowThreadLocalExit()
    {
        if (armed) {
            std::this_thread::sleep_for(350ms);
            g_tls_exit_finished.fetch_add(1);
        }
    }
};

int fake_slow_thread_exit_resolver(const char*, const char* service, const addrinfo*, addrinfo** result)
{
    thread_local SlowThreadLocalExit slow_exit;
    slow_exit.armed = true;
    addrinfo numeric_hints{};
    numeric_hints.ai_family = AF_UNSPEC;
    numeric_hints.ai_socktype = SOCK_STREAM;
    numeric_hints.ai_flags = AI_NUMERICHOST;
    return ::getaddrinfo("127.0.0.1", service, &numeric_hints, result);
}

int fake_near_expiry_resolver(const char*, const char* service, const addrinfo*, addrinfo** result)
{
    std::this_thread::sleep_for(70ms);
    addrinfo numeric_hints{};
    numeric_hints.ai_family = AF_UNSPEC;
    numeric_hints.ai_socktype = SOCK_STREAM;
    numeric_hints.ai_flags = AI_NUMERICHOST;
    return ::getaddrinfo("127.0.0.1", service, &numeric_hints, result);
}

int fake_failing_resolver(const char*, const char*, const addrinfo*, addrinfo** result)
{
    *result = nullptr;
    return EAI_FAIL;
}

int fake_empty_resolver(const char*, const char*, const addrinfo* hints, addrinfo** result)
{
    require(hints != nullptr, "Expected non-null addrinfo hints");
    *result = nullptr;
    return 0;
}

class ScopedTcpResolver {
public:
    explicit ScopedTcpResolver(pyloros::remote_transport::detail::TcpResolveFn fn) noexcept
    {
        pyloros::remote_transport::detail::set_tcp_resolver_for_tests(fn);
    }

    ~ScopedTcpResolver() noexcept
    {
        pyloros::remote_transport::detail::set_tcp_resolver_for_tests(nullptr);
    }

    ScopedTcpResolver(const ScopedTcpResolver&) = delete;
    ScopedTcpResolver& operator=(const ScopedTcpResolver&) = delete;
};

class ScopedMaxDnsWorkers {
public:
    explicit ScopedMaxDnsWorkers(std::size_t max_workers) noexcept
    {
        pyloros::remote_transport::detail::set_max_dns_workers_for_tests(max_workers);
    }

    ~ScopedMaxDnsWorkers() noexcept
    {
        pyloros::remote_transport::detail::set_max_dns_workers_for_tests(0U);
    }

    ScopedMaxDnsWorkers(const ScopedMaxDnsWorkers&) = delete;
    ScopedMaxDnsWorkers& operator=(const ScopedMaxDnsWorkers&) = delete;
};

void wait_dns_workers_zero()
{
    const auto limit = std::chrono::steady_clock::now() + 5s;
    while (pyloros::remote_transport::detail::active_dns_workers_for_tests() != 0U) {
        require(std::chrono::steady_clock::now() < limit, "Timed out waiting for detached DNS worker to exit");
        std::this_thread::sleep_for(2ms);
    }
    std::this_thread::sleep_for(10ms);
}

class SlowDnsGateGuard {
public:
    SlowDnsGateGuard() noexcept
    {
        auto& gate = slow_dns_gate();
        std::lock_guard<std::mutex> lock(gate.mutex);
        gate.entered = false;
        gate.release = false;
    }

    ~SlowDnsGateGuard() noexcept
    {
        try {
            {
                auto& gate = slow_dns_gate();
                std::lock_guard<std::mutex> lock(gate.mutex);
                gate.release = true;
            }
            slow_dns_gate().cv.notify_all();
            wait_dns_workers_zero();
        } catch (...) {
        }
    }

    SlowDnsGateGuard(const SlowDnsGateGuard&) = delete;
    SlowDnsGateGuard& operator=(const SlowDnsGateGuard&) = delete;
};

pyloros::remote_reader::TlsCredentials make_test_tls_credentials()
{
    using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using CertPtr = std::unique_ptr<X509, decltype(&X509_free)>;
    using NamePtr = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;
    using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

    const KeyPtr key(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
    require(key != nullptr, "Could not generate test TLS EC key");
    const CertPtr cert(X509_new(), &X509_free);
    require(cert != nullptr, "Could not allocate test X509 certificate");
    require(X509_set_version(cert.get(), 2) == 1, "Could not set X509 version");
    require(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1, "Could not set X509 serial");
    require(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "Could not set notBefore");
    require(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "Could not set notAfter");
    require(X509_set_pubkey(cert.get(), key.get()) == 1, "Could not set X509 pubkey");
    const NamePtr name(X509_NAME_new(), &X509_NAME_free);
    require(name != nullptr, "Could not allocate X509 subject name");
    require(X509_NAME_add_entry_by_txt(
                name.get(), "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>("test-client"), -1, -1, 0)
                == 1,
            "Could not set X509 CN");
    require(X509_set_subject_name(cert.get(), name.get()) == 1, "Could not set X509 subject");
    require(X509_set_issuer_name(cert.get(), name.get()) == 1, "Could not set X509 issuer");
    require(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0, "Could not sign test X509 certificate");

    const BioPtr cert_bio(BIO_new(BIO_s_mem()), &BIO_free);
    const BioPtr key_bio(BIO_new(BIO_s_mem()), &BIO_free);
    require(cert_bio != nullptr && key_bio != nullptr, "Could not allocate PEM BIOs");
    require(PEM_write_bio_X509(cert_bio.get(), cert.get()) == 1, "Could not write test cert PEM");
    require(PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "Could not write test key PEM");

    char* cert_data = nullptr;
    const long cert_len = BIO_get_mem_data(cert_bio.get(), &cert_data);
    char* key_data = nullptr;
    const long key_len = BIO_get_mem_data(key_bio.get(), &key_data);
    require(cert_len > 0 && key_len > 0, "Empty test PEM output");

    const std::string cert_pem(cert_data, static_cast<std::size_t>(cert_len));
    std::string key_pem(key_data, static_cast<std::size_t>(key_len));
    return pyloros::remote_reader::TlsCredentials{cert_pem, cert_pem, std::move(key_pem)};
}

void test_bounded_dns_resolution(const pyloros::piv::P256PublicKey& pub,
                                 const pyloros::piv::Challenge& challenge)
{
    using pyloros::remote_transport::detail::active_dns_workers_for_tests;
    using pyloros::remote_transport::detail::resolve_tcp_addresses;

    // 1. Artificially slow DNS lookup in request_remote_proof returns at attempt deadline without waiting.
    {
        const SlowDnsGateGuard gate_guard;
        auto& gate = slow_dns_gate();
        const ScopedTcpResolver hook(&fake_stalled_resolver);

        pyloros::remote_transport::ClientEndpoint slow_endpoint;
        slow_endpoint.connect_host = "stalled-reader.example.internal";
        slow_endpoint.port = 8443;
        slow_endpoint.server_dns_name = "reader.example.internal";
        slow_endpoint.credentials = make_test_tls_credentials();

        pyloros::remote_reader::PendingAttempt attempt(
            "reader.example.internal", "alice", pub, challenge, 80ms);
        const auto start = std::chrono::steady_clock::now();
        expect_throws(
            [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(slow_endpoint, attempt)); },
            "Remote reader operation timed out",
            "Expected stalled DNS lookup in request_remote_proof to honor attempt deadline");
        const auto elapsed = std::chrono::steady_clock::now() - start;
        require(elapsed < 1500ms, "Stalled DNS lookup exceeded deadline budget");
        {
            std::unique_lock<std::mutex> lock(gate.mutex);
            require(gate.cv.wait_for(lock, 2s, [&gate] { return gate.entered; }),
                    "DNS worker did not enter fake stalled resolver");
            require(!gate.release, "Slow DNS gate released prematurely");
        }
        require(active_dns_workers_for_tests() == 1U, "Detached DNS worker slot was dropped before exit");

        // While the detached lookup holds the single permitted slot, a new lookup fails closed immediately.
        {
            const ScopedMaxDnsWorkers cap(1U);
            expect_throws(
                [&] {
                    static_cast<void>(resolve_tcp_addresses(
                        "second-stalled.example.internal", 8443, std::chrono::steady_clock::now() + 5s));
                },
                "Too many remote reader DNS lookups in progress",
                "Expected in-flight DNS worker cap to reject excess lookup");
            require(active_dns_workers_for_tests() == 1U, "Rejected excess DNS lookup leaked a worker slot");
        }
    }

    // 2. Non-numeric hostname completing asynchronously within deadline does not wait for slow TLS exit.
    {
        const ScopedTcpResolver hook(&fake_delayed_loopback_resolver);
        const auto resolved = resolve_tcp_addresses(
            "delayed-reader.example.internal", 8443, std::chrono::steady_clock::now() + 5s);
        require(resolved != nullptr, "Expected non-null resolved addrinfo from delayed resolver");
        wait_dns_workers_zero();
    }
    {
        g_tls_exit_finished.store(0);
        const ScopedMaxDnsWorkers cap(1U);
        const ScopedTcpResolver hook(&fake_slow_thread_exit_resolver);
        const auto start = std::chrono::steady_clock::now();
        const auto resolved = resolve_tcp_addresses(
            "slow-tls-exit.example.internal", 8443, start + 2s);
        const auto elapsed = std::chrono::steady_clock::now() - start;
        require(resolved != nullptr, "Expected non-null resolved addrinfo before worker TLS exit");
        require(elapsed < 250ms && g_tls_exit_finished.load() == 0,
                "resolve_tcp_addresses blocked on worker thread-local exit");
        require(active_dns_workers_for_tests() == 1U,
                "DNS worker slot was released before thread-local destruction finished");
        expect_throws(
            [&] {
                static_cast<void>(resolve_tcp_addresses(
                    "during-tls-exit.example.internal", 8443, std::chrono::steady_clock::now() + 2s));
            },
            "Too many remote reader DNS lookups in progress",
            "Expected one-worker cap to reject lookup while thread-local cleanup is still running");
        const auto exit_limit = std::chrono::steady_clock::now() + 5s;
        while (g_tls_exit_finished.load() == 0) {
            require(std::chrono::steady_clock::now() < exit_limit, "Slow TLS exit worker did not finish");
            std::this_thread::sleep_for(5ms);
        }
        wait_dns_workers_zero();
        std::this_thread::sleep_for(15ms);
    }

    // 2b. Late resolution or post-setup deadline expiry must never initiate a TCP connection.
    {
        pyloros::remote_transport::detail::ensure_socket_runtime();
        const pyloros::remote_transport::detail::SocketHandle listener(
            pyloros::remote_transport::detail::create_stream_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        require(listener.get() != pyloros::remote_transport::detail::invalid_socket,
                "Could not create boundary test listener");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        require(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1, "inet_pton failed");
        require(::bind(listener.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0
                    && ::listen(listener.get(), 1) == 0,
                "Could not bind/listen boundary test socket");
        sockaddr_in bound{};
        pyloros::remote_transport::detail::SockLen bound_len = sizeof(bound);
        require(::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0,
                "getsockname failed");
        const std::uint16_t bound_port = ntohs(bound.sin_port);

        const ScopedTcpResolver hook(&fake_near_expiry_resolver);
        for (const char* target_host : {"127.0.0.1", "late-dns.example.internal"}) {
            pyloros::remote_transport::ClientEndpoint ep;
            ep.connect_host = target_host;
            ep.port = bound_port;
            ep.server_dns_name = "reader.example.internal";
            ep.credentials = make_test_tls_credentials();

            pyloros::remote_reader::PendingAttempt attempt(
                "reader.example.internal", "alice", pub, challenge, 40ms);
            expect_throws(
                [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(ep, attempt)); },
                "Remote reader operation timed out",
                "Expected expired attempt after resolution/socket setup to abort before connect");
            wait_dns_workers_zero();

            pyloros::remote_transport::detail::PollFd pfd{};
            pfd.fd = listener.get();
            pfd.events = POLLIN;
            require(pyloros::remote_transport::detail::poll_native_socket(&pfd, 1, 20) == 0,
                    "Expired attempt initiated a TCP connection");
        }
    }

    // 3. Non-numeric hostname failure (EAI_FAIL) and empty result (rc == 0, raw == nullptr).
    {
        const ScopedTcpResolver hook(&fake_failing_resolver);
        expect_throws(
            [&] {
                static_cast<void>(resolve_tcp_addresses(
                    "broken-reader.example.internal", 8443, std::chrono::steady_clock::now() + 5s));
            },
            "Could not resolve remote reader network address",
            "Expected non-numeric DNS error");
        wait_dns_workers_zero();
    }
    {
        const ScopedTcpResolver hook(&fake_empty_resolver);
        expect_throws(
            [&] {
                static_cast<void>(resolve_tcp_addresses(
                    "empty-reader.example.internal", 8443, std::chrono::steady_clock::now() + 5s));
            },
            "No network address available for remote reader",
            "Expected non-numeric empty DNS error");
        wait_dns_workers_zero();
    }

    // 4. Numeric IPv4 and IPv6 fast-paths (unhooked + hooked failure/empty) and expired deadline.
    require(resolve_tcp_addresses("127.0.0.1", 8443, std::chrono::steady_clock::now() + 5s) != nullptr,
            "Expected numeric IPv4 resolution");
    require(resolve_tcp_addresses("::1", 8443, std::chrono::steady_clock::now() + 5s) != nullptr,
            "Expected numeric IPv6 resolution");
    require(resolve_tcp_addresses("127.0.0.1", 8443, false) != nullptr,
            "Expected synchronous client resolution");
    require(resolve_tcp_addresses("127.0.0.1", 8443, true) != nullptr,
            "Expected synchronous passive resolution");
    expect_throws(
        [&] {
            static_cast<void>(resolve_tcp_addresses(
                "127.0.0.1", 8443, std::chrono::steady_clock::now() - 1ms));
        },
        "Remote reader operation timed out",
        "Expected expired deadline pre-check rejection");
    {
        const ScopedTcpResolver hook(&fake_failing_resolver);
        expect_throws(
            [&] {
                static_cast<void>(resolve_tcp_addresses(
                    "127.0.0.1", 8443, std::chrono::steady_clock::now() + 5s));
            },
            "Could not resolve remote reader network address",
            "Expected numeric failure propagation");
    }
    {
        const ScopedTcpResolver hook(&fake_empty_resolver);
        expect_throws(
            [&] {
                static_cast<void>(resolve_tcp_addresses(
                    "127.0.0.1", 8443, std::chrono::steady_clock::now() + 5s));
            },
            "No network address available for remote reader",
            "Expected numeric empty propagation");
    }
}
#endif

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

// A child process must not get the sockets, or the connection stays open after a cancel.
void test_sockets_stay_in_this_process()
{
    using namespace pyloros::remote_transport::detail;
    const auto is_private = [](NativeSocket fd) {
#ifdef _WIN32
        DWORD flags = HANDLE_FLAG_INHERIT;
        return ::GetHandleInformation(reinterpret_cast<HANDLE>(fd), &flags) != 0
            && (flags & HANDLE_FLAG_INHERIT) == 0;
#else
        const int flags = ::fcntl(fd, F_GETFD);
        return flags >= 0 && (flags & FD_CLOEXEC) != 0;
#endif
    };

    ensure_socket_runtime();
    const SocketHandle listener(create_stream_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    require(listener.get() != invalid_socket, "Could not create a listener");
    configure_socket_cloexec(listener.get());
    require(is_private(listener.get()), "A child process can inherit a socket");

#ifdef _WIN32
    // On other systems the server sets the flag for each connection.
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SockLen length = sizeof(address);
    auto* const raw = reinterpret_cast<sockaddr*>(&address);
    require(::bind(listener.get(), raw, length) == 0 && ::listen(listener.get(), 1) == 0
                && ::getsockname(listener.get(), raw, &length) == 0,
            "Could not start the listener");
    const SocketHandle client(create_stream_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    require(is_private(client.get()), "A child process can inherit an outgoing socket");
    require(::connect(client.get(), raw, length) == 0, "Could not connect to the listener");
    const SocketHandle accepted(::accept(listener.get(), nullptr, nullptr));
    require(accepted.get() != invalid_socket, "Could not accept the connection");
    require(is_private(accepted.get()), "A child process can inherit an accepted socket");
#endif
}

} // namespace

int main()
{
    try {
#ifdef _WIN32
        test_winsock_runtime_is_immortal();
#endif
        test_sockets_stay_in_this_process();
        const auto pub = make_test_p256_public_key();
        const pyloros::piv::Challenge challenge{
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
            0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
            0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
            0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
        };

#ifdef PYLOROS_ENABLE_TEST_HOOKS
        test_bounded_dns_resolution(pub, challenge);
#endif

        // A description cannot implicitly select an older protocol or a
        // different account. Neither failure needs credentials or a socket.
        pyloros::remote_transport::ClientEndpoint bound;
        bound.connect_host = "127.0.0.1";
        bound.port = 8443;
        bound.server_dns_name = "reader.example.internal";
        bound.operation = pyloros::operation::PamOperation{"sudo", "alice"};
        const auto invalid_operation = [&](std::string_view expected) {
            pyloros::remote_reader::PendingAttempt attempt(bound.server_dns_name, "alice", pub, challenge, 1s);
            expect_throws(
                [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(bound, attempt)); },
                expected, "Invalid operation reached the network");
        };
        invalid_operation("Operation requires token profiles");
        bound.allowed_token_kinds = pyloros::remote_reader::token_kind_mask_piv_p256;
        bound.operation->account = "bob";
        invalid_operation("Operation account mismatch");
        bound.operation->account = "alice";
        bound.operation->service.clear();
        invalid_operation("no service");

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

        pyloros::remote_transport::ClientEndpoint bad_host_header;
        bad_host_header.connect_host = "127.0.0.1";
        bad_host_header.port = 8443;
        bad_host_header.server_dns_name = "reader.example.internal";
        bad_host_header.host_header = "reader.example.internal:8443\r\n";
        {
            pyloros::remote_reader::PendingAttempt attempt("reader.example.internal", "alice", pub, challenge, 1s);
            expect_throws(
                [&] { static_cast<void>(pyloros::remote_transport::request_remote_proof(bad_host_header, attempt)); },
                "Invalid remote reader Host header",
                "Expected bad host_header rejection");
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
