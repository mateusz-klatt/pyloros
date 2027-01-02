#pragma once

#include "pyloros/remote_reader.hpp"
#include "remote_tls_internal.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif

#include <openssl/bio.h>
#include <openssl/ssl.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace pyloros::remote_transport::detail {

using TimePoint = std::chrono::steady_clock::time_point;
using View = std::span<const std::uint8_t>;

inline constexpr std::int64_t io_poll_slice_ms = 50;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

#ifdef _WIN32
using NativeSocket = SOCKET;
inline constexpr NativeSocket invalid_socket = INVALID_SOCKET;
using SockLen = int;
using PollFd = WSAPOLLFD;
#else
using NativeSocket = int;
inline constexpr NativeSocket invalid_socket = -1;
using SockLen = socklen_t;
using PollFd = struct pollfd;
#endif

using AddrInfoPtr = std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)>;

class SocketHandle {
public:
    explicit SocketHandle(NativeSocket fd = invalid_socket) noexcept;
    ~SocketHandle();
    SocketHandle(const SocketHandle&) = delete;
    SocketHandle& operator=(const SocketHandle&) = delete;
    SocketHandle(SocketHandle&& other) noexcept;
    SocketHandle& operator=(SocketHandle&&) = delete;

    void reset() noexcept;
    [[nodiscard]] NativeSocket get() const noexcept;

private:
    NativeSocket fd_{invalid_socket};
};

struct BioContext {
    NativeSocket fd{invalid_socket};
    TimePoint deadline{};
    const std::atomic<bool>* running_flag{nullptr};
    bool timed_out{false};
};

class TlsHttpStream {
public:
    explicit TlsHttpStream(SSL* ssl,
                           std::size_t max_message_size = remote_reader::max_http_message_size) noexcept;

    void set_max_message_size(std::size_t max_message_size) noexcept;
    [[nodiscard]] piv::Bytes read_message();
    [[nodiscard]] bool empty() const noexcept;

private:
    [[nodiscard]] piv::Bytes take_prefix(std::size_t count);
    void discard_prefix(std::size_t count) noexcept;

    SSL* ssl_;
    std::size_t max_message_size_;
    std::vector<std::uint8_t> buffer_;
};

void require_condition(bool condition, const char* message);
void ensure_socket_runtime();
int poll_native_socket(PollFd* fds, std::size_t count, int timeout_ms) noexcept;
void set_socket_nonblocking(NativeSocket fd);
void configure_socket_cloexec(NativeSocket fd);
void disable_socket_sigpipe(NativeSocket fd);
NativeSocket create_stream_socket(int family, int socktype, int protocol) noexcept;
AddrInfoPtr resolve_tcp_addresses(const std::string& host, std::uint16_t port, bool passive);
AddrInfoPtr resolve_tcp_addresses(const std::string& host, std::uint16_t port, TimePoint deadline);
bool wait_socket_ready(BioContext& ctx, short events) noexcept;
void init_socket_bio_method(OpenSslPtr<BIO_METHOD, BIO_meth_free>& target);
void attach_socket_bio(SSL* ssl, const BIO_METHOD* method, BioContext& bio_ctx);
void write_tls_message(SSL* ssl,
                       View outbound,
                       std::size_t max_message_size = remote_reader::max_http_message_size);
std::string derive_comparison_code(SSL* ssl, const token::Challenge& challenge);
std::chrono::milliseconds remaining_until(TimePoint deadline) noexcept;

int extract_http_status_code(View raw);
piv::Bytes read_http_response_message(TlsHttpStream& stream, const BioContext& bio_ctx);
std::string checked_endpoint_host_header(std::string_view connect_host,
                                         std::uint16_t port,
                                         std::string_view server_dns_name,
                                         std::string_view host_header);

// One mTLS 1.3 connection to the proxy.
class ProxyConnection {
public:
    ProxyConnection(const remote_reader::TlsCredentials& credentials,
                    const std::string& connect_host,
                    std::uint16_t port,
                    TimePoint deadline);
    // The session keeps a pointer to bio_context_, so a connection cannot move.
    ProxyConnection(const ProxyConnection&) = delete;
    ProxyConnection& operator=(const ProxyConnection&) = delete;
    ProxyConnection(ProxyConnection&&) = delete;
    ProxyConnection& operator=(ProxyConnection&&) = delete;

    void handshake(const std::string& server_dns_name);
    [[nodiscard]] SSL* session() const noexcept;
    [[nodiscard]] const BioContext& bio_context() const noexcept;

private:
    // The session uses all other members, so it is the last one here and the first one to go.
    remote_reader::detail::SslCtxPtr context_;
    OpenSslPtr<BIO_METHOD, BIO_meth_free> bio_method_{nullptr, BIO_meth_free};
    SocketHandle socket_;
    BioContext bio_context_;
    OpenSslPtr<SSL, SSL_free> ssl_{nullptr, SSL_free};
};

#ifdef PYLOROS_ENABLE_TEST_HOOKS
using TcpResolveFn = int (*)(const char* host, const char* service, const addrinfo* hints, addrinfo** result);
void set_tcp_resolver_for_tests(TcpResolveFn resolver) noexcept;
void set_max_dns_workers_for_tests(std::size_t max_workers) noexcept;
[[nodiscard]] std::size_t active_dns_workers_for_tests() noexcept;
#endif

} // namespace pyloros::remote_transport::detail
