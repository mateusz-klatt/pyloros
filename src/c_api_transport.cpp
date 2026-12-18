#include "c_api_internal.hpp"

#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#endif

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace pyloros::c_api::detail {
namespace {

using remote_transport::detail::AddrInfoPtr;
using remote_transport::detail::NativeSocket;
using remote_transport::detail::OpenSslPtr;
using remote_transport::detail::PollFd;
using remote_transport::detail::SockLen;
using remote_transport::detail::SocketHandle;
using remote_transport::detail::configure_socket_cloexec;
using remote_transport::detail::create_stream_socket;
using remote_transport::detail::derive_comparison_code;
using remote_transport::detail::disable_socket_sigpipe;
using remote_transport::detail::ensure_socket_runtime;
using remote_transport::detail::invalid_socket;
using remote_transport::detail::poll_native_socket;
using remote_transport::detail::require_condition;
using remote_transport::detail::set_socket_nonblocking;
using remote_transport::detail::write_tls_message;

constexpr std::string_view dns_label_chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";
constexpr std::string_view crockford_base32_upper = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr std::int64_t max_poll_wait_ms = 60000;

#ifdef _WIN32
using IoLen = int;
constexpr int kSendFlags = 0;
#else
using IoLen = std::size_t;
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif
#endif

std::atomic<bool> g_library_pinned{false};
std::atomic<bool> g_private_openssl_initialized{false};

std::mutex& private_openssl_mutex() noexcept
{
    alignas(std::mutex) static std::array<std::byte, sizeof(std::mutex)> storage{};
    static std::mutex* const mu =
        std::construct_at(static_cast<std::mutex*>(static_cast<void*>(storage.data())));
    return *mu;
}

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
std::atomic<bool> g_fail_socket_creation{false};
std::atomic<PollFault> g_poll_fault{PollFault::none};
std::atomic<ResolveFn> g_resolver{nullptr};
std::atomic<bool> g_fail_pin_library{false};
std::atomic<const void*> g_pin_probe_address{nullptr};
std::atomic<bool> g_fail_private_openssl_init{false};
#endif

int invoke_poll_with_cancel(PollFd* pfds, std::size_t count, int timeout_ms) noexcept
{
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    const auto fault = g_poll_fault.load();
    if (fault == PollFault::eintr_once) {
        g_poll_fault.store(PollFault::none);
#ifdef _WIN32
        ::WSASetLastError(WSAEINTR);
#else
        errno = EINTR;
#endif
        return -1;
    }
    if (fault == PollFault::permanent_error) {
#ifdef _WIN32
        ::WSASetLastError(WSAENOBUFS);
#else
        errno = ENOMEM;
#endif
        return -1;
    }
#endif
    return poll_native_socket(pfds, count, timeout_ms);
}

bool is_poll_interrupted() noexcept
{
#ifdef _WIN32
    return ::WSAGetLastError() == WSAEINTR;
#else
    return errno == EINTR;
#endif
}

void maybe_throw_socket_fault()
{
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    if (g_fail_socket_creation.load()) {
        throw std::runtime_error("Injected client TCP socket creation failure");
    }
#endif
}

struct CancelBioContext {
    NativeSocket fd{invalid_socket};
    AttemptSink* sink{nullptr};
};

struct SendArgs {
    const char* data;
    int len;
};

struct RecvArgs {
    char* data;
    int len;
};

struct Utf8Sequence {
    std::uint32_t length{0};
    std::uint8_t min_second{0x80};
    std::uint8_t max_second{0xBF};
};

Utf8Sequence classify_utf8_lead(std::uint8_t lead) noexcept
{
    if (lead >= 0x01U && lead <= 0x7FU) {
        return Utf8Sequence{1U, 0x00U, 0x00U};
    }
    if (lead >= 0xC2U && lead <= 0xDFU) {
        return Utf8Sequence{2U, 0x80U, 0xBFU};
    }
    if (lead == 0xE0U) {
        return Utf8Sequence{3U, 0xA0U, 0xBFU};
    }
    if ((lead >= 0xE1U && lead <= 0xECU) || lead == 0xEEU || lead == 0xEFU) {
        return Utf8Sequence{3U, 0x80U, 0xBFU};
    }
    if (lead == 0xEDU) {
        return Utf8Sequence{3U, 0x80U, 0x9FU};
    }
    if (lead == 0xF0U) {
        return Utf8Sequence{4U, 0x90U, 0xBFU};
    }
    if (lead >= 0xF1U && lead <= 0xF3U) {
        return Utf8Sequence{4U, 0x80U, 0xBFU};
    }
    if (lead == 0xF4U) {
        return Utf8Sequence{4U, 0x80U, 0x8FU};
    }
    return Utf8Sequence{0U, 0x00U, 0x00U};
}

bool is_utf8_continuation(std::uint8_t byte) noexcept
{
    return (byte & 0xC0U) == 0x80U;
}

bool wait_socket_or_cancel(NativeSocket fd, short events, const AttemptSink& sink, TimePoint limit) noexcept
{
    while (sink.now() < limit && !sink.is_cancelled_or_resolved()) {
        const auto remaining = (std::max<std::int64_t>)(
            1, std::chrono::ceil<std::chrono::milliseconds>(limit - sink.now()).count());
        const int timeout_ms = static_cast<int>((std::min<std::int64_t>)(remaining, max_poll_wait_ms));
        PollFd pfds[2]{
            {fd, events, 0},
            {sink.cancel_read_fd(), POLLIN, 0},
        };
        const int rc = invoke_poll_with_cancel(pfds, 2, timeout_ms);
        if (rc > 0) {
            return pfds[1].revents == 0;
        }
        if (rc < 0 && !is_poll_interrupted()) {
            return false;
        }
    }
    return false;
}

bool is_retryable_io_error() noexcept
{
#ifdef _WIN32
    const int err = ::WSAGetLastError();
    return static_cast<bool>((err == WSAEWOULDBLOCK) | (err == WSAEINTR));
#else
    const int err = errno;
    return static_cast<bool>((err == EAGAIN) | (err == EINTR));
#endif
}

int invoke_send(NativeSocket fd, const void* raw_args) noexcept
{
    const auto* args = static_cast<const SendArgs*>(raw_args);
    return static_cast<int>(::send(fd, args->data, static_cast<IoLen>(args->len), kSendFlags));
}

int invoke_recv(NativeSocket fd, const void* raw_args) noexcept
{
    const auto* args = static_cast<const RecvArgs*>(raw_args);
    return static_cast<int>(::recv(fd, args->data, static_cast<IoLen>(args->len), 0));
}

int cancel_bio_io(BIO* bio, short events, int (*op)(NativeSocket, const void*) noexcept, const void* args) noexcept
{
    const auto* ctx = static_cast<const CancelBioContext*>(BIO_get_data(bio));
    for (;;) {
        if (ctx->sink->is_cancelled_or_resolved()) {
            return -1;
        }
        const int rc = op(ctx->fd, args);
        if (rc >= 0) {
            return rc;
        }
        if (!is_retryable_io_error() || !wait_socket_or_cancel(ctx->fd, events, *ctx->sink, ctx->sink->deadline())) {
            return -1;
        }
    }
}

int cancel_bio_write(BIO* bio, const char* data, int len) noexcept
{
    const SendArgs args{data, len};
    return cancel_bio_io(bio, POLLOUT, &invoke_send, &args);
}

int cancel_bio_read(BIO* bio, char* data, int len) noexcept
{
    const RecvArgs args{data, len};
    return cancel_bio_io(bio, POLLIN, &invoke_recv, &args);
}

long cancel_bio_ctrl(BIO*, int cmd, long, void*) noexcept
{
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

void init_cancel_bio_method(OpenSslPtr<BIO_METHOD, BIO_meth_free>& target)
{
    target.reset(BIO_meth_new(BIO_TYPE_SOURCE_SINK, "pyloros_c_api_socket"));
    require_condition(target != nullptr, "Could not allocate cancel-aware BIO method");
    require_condition(BIO_meth_set_write(target.get(), &cancel_bio_write) == 1,
                      "Could not configure cancel-aware BIO write");
    require_condition(BIO_meth_set_read(target.get(), &cancel_bio_read) == 1,
                      "Could not configure cancel-aware BIO read");
    require_condition(BIO_meth_set_ctrl(target.get(), &cancel_bio_ctrl) == 1,
                      "Could not configure cancel-aware BIO ctrl");
}

int lookup_addresses(const char* host, const char* service, const addrinfo* hints, addrinfo** result) noexcept
{
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    if (const ResolveFn resolver = g_resolver.load(); resolver != nullptr) {
        return resolver(host, service, hints, result);
    }
#endif
    return ::getaddrinfo(host, service, hints, result);
}

AddrInfoPtr resolve_target_addresses(const std::string& host, std::uint16_t port) noexcept
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (is_numeric_ip_literal(host)) {
        hints.ai_flags = AI_NUMERICHOST;
    }
    const std::string service = std::to_string(port);
    addrinfo* raw = nullptr;
    if (lookup_addresses(host.c_str(), service.c_str(), &hints, &raw) != 0) {
        return AddrInfoPtr(nullptr, &::freeaddrinfo);
    }
    return AddrInfoPtr(raw, &::freeaddrinfo);
}

std::size_t count_addrinfo(const addrinfo* head) noexcept
{
    std::size_t count = 0;
    for (const addrinfo* p = head; p != nullptr; p = p->ai_next) {
        ++count;
    }
    return count;
}

SocketHandle connect_with_cancel(const addrinfo* addresses, AttemptSink& sink)
{
    std::size_t remaining_addrs = count_addrinfo(addresses);
    for (const addrinfo* p = addresses; p != nullptr; p = p->ai_next, --remaining_addrs) {
        if (sink.is_cancelled_or_resolved()) {
            return SocketHandle{};
        }
        const auto now = sink.now();
        const auto overall_deadline = sink.deadline();
        const auto remaining = (std::max)(TimePoint::duration::zero(), overall_deadline - now);
        const auto addr_deadline = now + (remaining / static_cast<TimePoint::duration::rep>(remaining_addrs));

        maybe_throw_socket_fault();
        SocketHandle sock(create_stream_socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        require_condition(sock.get() != invalid_socket, "Could not create client TCP socket");
        configure_socket_cloexec(sock.get());
        disable_socket_sigpipe(sock.get());
        set_socket_nonblocking(sock.get());

        static_cast<void>(::connect(sock.get(), p->ai_addr, static_cast<SockLen>(p->ai_addrlen)));
        const bool ready = wait_socket_or_cancel(sock.get(), POLLOUT, sink, addr_deadline);
        int so_error = 0;
        SockLen so_len = static_cast<SockLen>(sizeof(so_error));
        sockaddr_storage peer{};
        SockLen peer_len = static_cast<SockLen>(sizeof(peer));
        const int opt = ::getsockopt(
            sock.get(), SOL_SOCKET, SO_ERROR, static_cast<char*>(static_cast<void*>(&so_error)), &so_len);
        const int got_peer = ::getpeername(
            sock.get(), static_cast<sockaddr*>(static_cast<void*>(&peer)), &peer_len);
        if ((static_cast<int>(!ready) | opt | so_error | got_peer) == 0) {
            return sock;
        }
    }
    return SocketHandle{};
}

std::optional<std::size_t> buffered_http_message_length(const piv::Bytes& raw)
{
    const std::string_view view(
        static_cast<const char*>(static_cast<const void*>(raw.data())), raw.size());
    const auto header_end = view.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        return std::nullopt;
    }

    const std::size_t body_offset = header_end + 4U;
    const auto head = view.substr(0, header_end);
    std::size_t pos = head.find("\r\n");
    while (pos != std::string_view::npos) {
        pos += 2U;
        const auto next = head.find("\r\n", pos);
        const auto line = next == std::string_view::npos ? head.substr(pos) : head.substr(pos, next - pos);
        const auto colon = line.find(':');
        if (colon != std::string_view::npos
            && remote_reader::detail::to_lower_ascii(line.substr(0, colon)) == "content-length") {
            const auto value = remote_reader::detail::trim_ows(line.substr(colon + 1U));
            std::size_t len = 0;
            const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), len);
            const bool valid = static_cast<bool>(
                static_cast<int>(ec == std::errc{}) & static_cast<int>(ptr == value.data() + value.size())
                & static_cast<int>(len <= remote_reader::max_http_message_size));
            if (valid) {
                return body_offset + len;
            }
            return body_offset;
        }
        pos = next;
    }
    return body_offset;
}

class BufferedTlsHttpStream {
public:
    explicit BufferedTlsHttpStream(SSL* ssl) noexcept
        : ssl_(ssl)
    {
    }

    [[nodiscard]] std::optional<piv::Bytes> try_take_buffered_message()
    {
        const auto expected = buffered_http_message_length(buffer_);
        if (!expected.has_value()) {
            return std::nullopt;
        }
        require_condition(*expected <= remote_reader::max_http_message_size,
                          "Oversized HTTP payload over mTLS");
        if (buffer_.size() < *expected) {
            return std::nullopt;
        }
        return take_prefix(*expected);
    }

    [[nodiscard]] piv::Bytes read_message()
    {
        std::array<std::uint8_t, 1024> chunk{};
        for (;;) {
            if (auto complete = try_take_buffered_message(); complete.has_value()) {
                return *complete;
            }
            require_condition(buffer_.size() < remote_reader::max_http_message_size,
                              "Oversized HTTP payload over mTLS");
            const std::size_t max_read = (std::min)(
                chunk.size(), remote_reader::max_http_message_size - buffer_.size());
            const int rd = SSL_read(ssl_, chunk.data(), static_cast<int>(max_read));
            require_condition(rd > 0, "mTLS read failed or timed out");
            buffer_.insert(buffer_.end(), chunk.begin(), chunk.begin() + rd);
        }
    }

    [[nodiscard]] bool empty() const noexcept
    {
        return buffer_.empty();
    }

private:
    [[nodiscard]] piv::Bytes take_prefix(std::size_t count)
    {
        piv::Bytes message(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
        discard_prefix(count);
        return message;
    }

    void discard_prefix(std::size_t count) noexcept
    {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
    }

    SSL* ssl_;
    piv::Bytes buffer_;
};

int parse_status_line_code(const piv::Bytes& raw_message)
{
    const std::string_view text(
        static_cast<const char*>(static_cast<const void*>(raw_message.data())), raw_message.size());
    const auto line_end = text.find("\r\n");
    require_condition(line_end != std::string_view::npos, "Malformed HTTP status line");
    return remote_reader::detail::parse_http_status_code(text.substr(0, line_end));
}

void exchange_http_v3(SSL* ssl, const AttemptTransportRequest& request, AttemptSink& sink)
{
    const auto request_bytes = remote_reader::format_challenge_request_v3(
        request.host_header, request.challenge, request.requested_token_kinds);
    write_tls_message(ssl, request_bytes);

    BufferedTlsHttpStream stream(ssl);
    for (;;) {
        auto message = stream.read_message();
        const int status = parse_status_line_code(message);
        if (status >= 100 && status <= 199) {
            require_condition(status == 102, "Unexpected HTTP 1xx informational response");
            const auto proxy_remaining = remote_reader::parse_processing_response_v3(message);
            const auto comparison_code = derive_comparison_code(ssl, request.challenge);
            if (auto early_message = stream.try_take_buffered_message(); early_message.has_value()) {
                const bool has_trailing = !stream.empty();
                sink.on_reservation_and_response(
                    request.server_dns_name, comparison_code, proxy_remaining,
                    std::move(*early_message), has_trailing);
                static_cast<void>(SSL_shutdown(ssl));
                return;
            }
            if (!sink.on_reservation(request.server_dns_name, comparison_code, proxy_remaining)) {
                return;
            }
            continue;
        }
        const bool has_trailing = !stream.empty();
        sink.on_http_response(std::move(message), has_trailing);
        static_cast<void>(SSL_shutdown(ssl));
        return;
    }
}

void run_mtls_v3_transport_impl(const AttemptTransportRequest& request, AttemptSink& sink)
{
    ensure_socket_runtime();
    const auto addresses = resolve_target_addresses(request.connect_host, request.port);
    if (sink.is_cancelled_or_resolved()) {
        return;
    }
    if (!addresses) {
        sink.on_transport_error(PYLOROS_UNREACHABLE);
        return;
    }

    SocketHandle sock = connect_with_cancel(addresses.get(), sink);
    if (sink.is_cancelled_or_resolved()) {
        return;
    }
    if (sock.get() == invalid_socket) {
        sink.on_transport_error(PYLOROS_UNREACHABLE);
        return;
    }

    OpenSslPtr<BIO_METHOD, BIO_meth_free> bio_method(nullptr, BIO_meth_free);
    init_cancel_bio_method(bio_method);
    CancelBioContext bio_ctx{sock.get(), &sink};
    OpenSslPtr<SSL, SSL_free> ssl(SSL_new(request.ssl_ctx), SSL_free);
    require_condition(ssl != nullptr, "Could not allocate OpenSSL client SSL session");
    BIO* bio = BIO_new(bio_method.get());
    require_condition(bio != nullptr, "Could not allocate cancel-aware BIO");
    BIO_set_data(bio, &bio_ctx);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl.get(), bio, bio);
    remote_reader::detail::configure_client_hostname_check(ssl.get(), request.server_dns_name);

    if (SSL_connect(ssl.get()) != 1) {
        if (!sink.is_cancelled_or_resolved()) {
            sink.on_transport_error(PYLOROS_TLS_ERROR);
        }
        return;
    }
    require_condition(SSL_version(ssl.get()) == TLS1_3_VERSION, "Client did not negotiate TLS 1.3");

    try {
        exchange_http_v3(ssl.get(), request, sink);
    } catch (const std::exception&) {
        if (!sink.is_cancelled_or_resolved()) {
            sink.on_transport_error(PYLOROS_PROTOCOL_ERROR);
        }
    }
}

} // namespace

#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
void set_transport_faults_for_tests(bool fail_socket, PollFault poll_fault) noexcept
{
    g_fail_socket_creation.store(fail_socket);
    g_poll_fault.store(poll_fault);
}

void set_resolver_for_tests(ResolveFn resolver) noexcept
{
    g_resolver.store(resolver);
}

void configure_pin_for_tests(bool fail_pin, const void* probe_address, bool reset_pinned) noexcept
{
    g_fail_pin_library.store(fail_pin);
    g_pin_probe_address.store(probe_address);
    if (reset_pinned) {
        g_library_pinned.store(false);
    }
}

void configure_openssl_init_for_tests(bool fail_init, bool reset_initialized) noexcept
{
    std::lock_guard<std::mutex> lock(private_openssl_mutex());
    g_fail_private_openssl_init.store(fail_init);
    if (reset_initialized) {
        g_private_openssl_initialized.store(false);
    }
}
#endif

bool is_valid_utf8_no_nul(const std::uint8_t* data, std::uint32_t size) noexcept
{
    std::uint32_t i = 0;
    while (i < size) {
        const auto seq = classify_utf8_lead(data[i]);
        if (seq.length == 0U || seq.length > size - i) {
            return false;
        }
        if (seq.length >= 2U) {
            const std::uint8_t second = data[i + 1U];
            if (second < seq.min_second || second > seq.max_second) {
                return false;
            }
            for (std::uint32_t k = 2U; k < seq.length; ++k) {
                if (!is_utf8_continuation(data[i + k])) {
                    return false;
                }
            }
        }
        i += seq.length;
    }
    return true;
}

bool is_valid_prompt_dns(std::string_view dns) noexcept
{
    if (dns.empty() || dns.size() > 253U) {
        return false;
    }
    for (;;) {
        const auto dot = dns.find('.');
        const auto label = dns.substr(0, dot);
        if (label.empty() || label.size() > 63U || label.front() == '-' || label.back() == '-'
            || label.find_first_not_of(dns_label_chars) != std::string_view::npos) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return true;
        }
        dns.remove_prefix(dot + 1U);
    }
}

bool is_valid_comparison_code(std::string_view code) noexcept
{
    if (code.size() != 9U || code[4] != '-') {
        return false;
    }
    for (std::size_t i = 0; i < code.size(); ++i) {
        if (i != 4U && crockford_base32_upper.find(code[i]) == std::string_view::npos) {
            return false;
        }
    }
    return true;
}

bool is_numeric_ip_literal(const std::string& host) noexcept
{
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return true;
    }
    in6_addr v6{};
    return ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

#ifdef _WIN32
bool pin_library_image(const void* address) noexcept
{
    HMODULE pinned = nullptr;
    return ::GetModuleHandleExW(
               GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
               static_cast<LPCWSTR>(address),
               &pinned)
        != 0;
}
#else
bool pin_dlopen_path(const char* path) noexcept
{
    if (path == nullptr) {
        return false;
    }
    void* self = ::dlopen(path, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE);
    if (self == nullptr) {
        return false;
    }
    // Retain one open dlopen handle without dlclose so both Linux ELF and macOS dyld4 keep the image mapped.
    static std::atomic<void*> pinned_handle{nullptr};
    void* expected = nullptr;
    if (!pinned_handle.compare_exchange_strong(expected, self)) {
        static_cast<void>(::dlclose(self));
    }
    return true;
}

bool pin_library_image(const void* address) noexcept
{
    Dl_info info{};
    if (::dladdr(address, &info) == 0) {
        return false;
    }
    return pin_dlopen_path(info.dli_fname);
}
#endif

bool pin_library_once() noexcept
{
    if (g_library_pinned.load()) {
        return true;
    }
    static const int library_anchor = 0;
    const void* target = &library_anchor;
    bool ok = false;
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    if (!g_fail_pin_library.load()) {
        if (const void* probe = g_pin_probe_address.load(); probe != nullptr) {
            target = probe;
        }
        ok = pin_library_image(target);
    }
#else
    ok = pin_library_image(target);
#endif
    bool expected = false;
    static_cast<void>(g_library_pinned.compare_exchange_strong(expected, ok));
    return ok;
}

bool init_private_openssl_once() noexcept
{
    std::lock_guard<std::mutex> lock(private_openssl_mutex());
    if (g_private_openssl_initialized.load()) {
        return true;
    }
#ifdef PYLOROS_ENABLE_C_API_TEST_HOOKS
    if (g_fail_private_openssl_init.load()) {
        return false;
    }
#endif
#ifdef PYLOROS_PRIVATE_OPENSSL
    // Packaged SDK builds embed a private static copy of OpenSSL: isolate it from host
    // OPENSSL_CONF / OPENSSL_MODULES and keep it alive through process exit (never OPENSSL_cleanup).
    const bool ok =
        OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, nullptr) == 1;
#else
    // Development builds link shared OpenSSL and preserve the host's initialization policy.
    const bool ok = true;
#endif
    g_private_openssl_initialized.store(ok);
    return ok;
}

bool is_private_openssl_initialized() noexcept
{
    return g_private_openssl_initialized.load();
}

void stop_private_openssl_thread() noexcept
{
#if defined(_WIN32) && defined(PYLOROS_PRIVATE_OPENSSL)
    if (is_private_openssl_initialized()) {
        OPENSSL_thread_stop();
    }
#endif
}

void run_mtls_v3_transport(const AttemptTransportRequest& request, AttemptSink& sink) noexcept
{
    try {
        run_mtls_v3_transport_impl(request, sink);
    } catch (...) {
        if (!sink.is_cancelled_or_resolved()) {
            sink.on_transport_error(PYLOROS_INTERNAL_ERROR);
        }
    }
}

} // namespace pyloros::c_api::detail
