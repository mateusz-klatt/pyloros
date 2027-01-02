#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>

namespace pyloros::remote_transport::detail {
namespace {

constexpr std::string_view approval_exporter_label{"EXPORTER-pyloros-approval-v1"};
constexpr std::string_view crockford_base32{"0123456789ABCDEFGHJKMNPQRSTVWXYZ"};

#ifdef _WIN32
using IoLen = int;
constexpr int kSendFlags = 0;

int close_native_socket(NativeSocket fd) noexcept
{
    return ::closesocket(fd);
}

bool is_retryable_socket_error() noexcept
{
    return ::WSAGetLastError() == WSAEWOULDBLOCK;
}
#else
using IoLen = std::size_t;
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

int close_native_socket(NativeSocket fd) noexcept
{
    return ::close(fd);
}

bool is_retryable_socket_error() noexcept
{
    const int err = errno;
    return static_cast<bool>((err == EAGAIN) | (err == EINTR));
}
#endif

bool bio_still_active(BioContext& ctx) noexcept
{
    if (ctx.running_flag != nullptr && !ctx.running_flag->load()) {
        return false;
    }
    if (std::chrono::steady_clock::now() >= ctx.deadline) {
        ctx.timed_out = true;
        return false;
    }
    return true;
}

struct SendArgs {
    const char* data;
    int len;
};

struct RecvArgs {
    char* data;
    int len;
};

int invoke_socket_send(NativeSocket fd, const void* raw_args) noexcept
{
    const auto* args = static_cast<const SendArgs*>(raw_args);
    return static_cast<int>(::send(fd, args->data, static_cast<IoLen>(args->len), kSendFlags));
}

int invoke_socket_recv(NativeSocket fd, const void* raw_args) noexcept
{
    const auto* args = static_cast<const RecvArgs*>(raw_args);
    return static_cast<int>(::recv(fd, args->data, static_cast<IoLen>(args->len), 0));
}

int socket_bio_io(BIO* bio, short events, int (*op)(NativeSocket, const void*) noexcept,
                  const void* args) noexcept
{
    auto* ctx = static_cast<BioContext*>(BIO_get_data(bio));
    for (;;) {
        if (!bio_still_active(*ctx)) {
            return -1;
        }
        const int rc = op(ctx->fd, args);
        if (rc >= 0) {
            return rc;
        }
        if (!is_retryable_socket_error() || !wait_socket_ready(*ctx, events)) {
            return -1;
        }
    }
}

int socket_bio_write(BIO* bio, const char* data, int len) noexcept
{
    const SendArgs args{data, len};
    return socket_bio_io(bio, POLLOUT, &invoke_socket_send, &args);
}

int socket_bio_read(BIO* bio, char* data, int len) noexcept
{
    const RecvArgs args{data, len};
    return socket_bio_io(bio, POLLIN, &invoke_socket_recv, &args);
}

long socket_bio_ctrl(BIO*, int cmd, long, void*) noexcept
{
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

std::optional<std::size_t> expected_http_length(View raw, std::size_t max_message_size)
{
    std::string text(raw.size(), '\0');
    for (std::size_t i = 0; i < raw.size(); ++i) {
        text[i] = static_cast<char>(raw[i]);
    }
    const std::string_view view(text);
    const auto header_end = view.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        return std::nullopt;
    }

    const std::size_t body_offset = header_end + 4;
    const auto head = view.substr(0, header_end);
    std::size_t pos = head.find("\r\n");
    while (pos != std::string_view::npos) {
        pos += 2;
        const auto next = head.find("\r\n", pos);
        const auto line = next == std::string_view::npos ? head.substr(pos) : head.substr(pos, next - pos);
        const auto colon = line.find(':');
        if (colon != std::string_view::npos
            && remote_reader::detail::to_lower_ascii(line.substr(0, colon)) == "content-length") {
            const auto value = remote_reader::detail::trim_ows(line.substr(colon + 1));
            std::size_t len = 0;
            const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), len);
            if (ec == std::errc{} && ptr == value.data() + value.size()
                && len <= max_message_size) {
                return body_offset + len;
            }
            return body_offset;
        }
        pos = next;
    }
    return body_offset;
}

std::string format_comparison_code(std::span<const std::uint8_t, 5> raw)
{
    std::uint64_t bits = 0;
    for (const std::uint8_t byte : raw) {
        bits = (bits << 8U) | byte;
    }
    std::array<char, 9> chars{};
    chars[4] = '-';
    for (std::size_t i = 0; i < 8; ++i) {
        const auto shift = static_cast<unsigned int>((7 - i) * 5);
        const auto idx = static_cast<std::size_t>((bits >> shift) & 0x1fU);
        chars[i < 4 ? i : i + 1] = crockford_base32[idx];
    }
    return std::string(chars.data(), chars.size());
}

constexpr std::size_t default_max_dns_workers = 16;
std::atomic<std::size_t> g_active_dns_workers{0};

#ifdef PYLOROS_ENABLE_TEST_HOOKS
std::atomic<TcpResolveFn> g_tcp_resolver{nullptr};
std::atomic<std::size_t> g_max_dns_workers{default_max_dns_workers};
#endif

std::size_t max_dns_workers() noexcept
{
#ifdef PYLOROS_ENABLE_TEST_HOOKS
    return g_max_dns_workers.load();
#else
    return default_max_dns_workers;
#endif
}

class DnsWorkerSlotGuard {
public:
    DnsWorkerSlotGuard()
    {
        if (g_active_dns_workers.fetch_add(1U) >= max_dns_workers()) {
            g_active_dns_workers.fetch_sub(1U);
            throw std::runtime_error("Too many remote reader DNS lookups in progress");
        }
    }

    ~DnsWorkerSlotGuard() noexcept
    {
        g_active_dns_workers.fetch_sub(count_);
    }

    void disarm() noexcept
    {
        count_ = 0U;
    }

    DnsWorkerSlotGuard(const DnsWorkerSlotGuard&) = delete;
    DnsWorkerSlotGuard& operator=(const DnsWorkerSlotGuard&) = delete;
    DnsWorkerSlotGuard(DnsWorkerSlotGuard&&) = delete;
    DnsWorkerSlotGuard& operator=(DnsWorkerSlotGuard&&) = delete;

private:
    std::size_t count_{1U};
};

struct DnsThreadExitRelease {
    int marker{0};
    ~DnsThreadExitRelease() noexcept
    {
        g_active_dns_workers.fetch_sub(1U);
    }
};

int lookup_tcp_addresses(const char* host, const char* service, const addrinfo* hints, addrinfo** result) noexcept
{
#ifdef PYLOROS_ENABLE_TEST_HOOKS
    if (const TcpResolveFn resolver = g_tcp_resolver.load(); resolver != nullptr) {
        return resolver(host, service, hints, result);
    }
#endif
    return ::getaddrinfo(host, service, hints, result);
}

bool is_numeric_tcp_host(const std::string& host) noexcept
{
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return true;
    }
    in6_addr v6{};
    return ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

struct DnsLookupState {
    std::string host;
    std::string service;
    addrinfo hints{};
    std::mutex mutex;
    std::condition_variable cv;
    addrinfo* raw{nullptr};
    int rc{EAI_FAIL};
    bool done{false};

    DnsLookupState(std::string target_host, std::string target_service, const addrinfo& addr_hints)
        : host(std::move(target_host)), service(std::move(target_service)), hints(addr_hints)
    {
    }

    ~DnsLookupState() noexcept
    {
        if (raw != nullptr) {
            ::freeaddrinfo(raw);
        }
    }

    DnsLookupState(const DnsLookupState&) = delete;
    DnsLookupState& operator=(const DnsLookupState&) = delete;
    DnsLookupState(DnsLookupState&&) = delete;
    DnsLookupState& operator=(DnsLookupState&&) = delete;
};

void run_dns_lookup_worker(std::shared_ptr<DnsLookupState> state) noexcept
{
    thread_local DnsThreadExitRelease release_on_thread_exit{};
    release_on_thread_exit.marker = 1;
    addrinfo* resolved = nullptr;
    const int rc = lookup_tcp_addresses(
        state->host.c_str(), state->service.c_str(), &state->hints, &resolved);
    {
        std::lock_guard<std::mutex> lock(state->mutex);
        state->raw = resolved;
        state->rc = rc;
        state->done = true;
    }
    state->cv.notify_one();
    state.reset();
}

AddrInfoPtr finish_resolved_addresses(int rc, addrinfo* raw)
{
    AddrInfoPtr addresses(raw, &::freeaddrinfo);
    require_condition(rc == 0, "Could not resolve remote reader network address");
    require_condition(addresses != nullptr, "No network address available for remote reader");
    return addresses;
}

} // namespace

void require_condition(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

SocketHandle::SocketHandle(NativeSocket fd) noexcept : fd_(fd) {}

SocketHandle::~SocketHandle()
{
    reset();
}

SocketHandle::SocketHandle(SocketHandle&& other) noexcept
    : fd_(std::exchange(other.fd_, invalid_socket))
{
}

void SocketHandle::reset() noexcept
{
    if (fd_ != invalid_socket) {
        static_cast<void>(close_native_socket(fd_));
        fd_ = invalid_socket;
    }
}

NativeSocket SocketHandle::get() const noexcept
{
    return fd_;
}

#ifdef _WIN32
void ensure_socket_runtime()
{
    // Winsock is started once and never cleaned up. The library can live in a DLL that is pinned
    // and never unloaded, where a static destructor would call WSACleanup from DllMain during
    // process exit, under the loader lock and while a detached worker may still own a socket.
    // A plain int has no destructor, so nothing runs at exit; Windows releases the process's
    // Winsock state when the process ends. The pattern matches the immortal RuntimeState.
    static const int status = [] {
        WSADATA data{};
        return ::WSAStartup(MAKEWORD(2, 2), &data);
    }();
    require_condition(status == 0, "Could not initialize Winsock");
}

int poll_native_socket(PollFd* fds, std::size_t count, int timeout_ms) noexcept
{
    return ::WSAPoll(fds, static_cast<unsigned long>(count), timeout_ms);
}

void set_socket_nonblocking(NativeSocket fd)
{
    u_long mode = 1;
    require_condition(::ioctlsocket(fd, FIONBIO, &mode) == 0, "Could not configure non-blocking socket");
}

void configure_socket_cloexec(NativeSocket)
{
}

NativeSocket create_stream_socket(int family, int socktype, int protocol) noexcept
{
    // A child process that inherits the socket keeps the connection open after we close it, and the
    // proxy then waits for a token that nobody needs. accept() copies this setting from the listener.
    return ::WSASocketW(family, socktype, protocol, nullptr, 0,
                        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}
#else
void ensure_socket_runtime()
{
    // POSIX sockets do not require global runtime initialization.
}

int poll_native_socket(PollFd* fds, std::size_t count, int timeout_ms) noexcept
{
    return ::poll(fds, static_cast<nfds_t>(count), timeout_ms);
}

void set_socket_nonblocking(NativeSocket fd)
{
    const int flags = ::fcntl(fd, F_GETFL, 0);
    require_condition(flags >= 0, "Could not read socket status flags");
    require_condition(::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
                      "Could not configure non-blocking socket");
}

void configure_socket_cloexec(NativeSocket fd)
{
#ifdef SOCK_CLOEXEC
    static_cast<void>(fd);
#else
    const int flags = ::fcntl(fd, F_GETFD, 0);
    require_condition(flags >= 0, "Could not read socket descriptor flags");
    require_condition(::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0,
                      "Could not configure close-on-exec socket flag");
#endif
}

NativeSocket create_stream_socket(int family, int socktype, int protocol) noexcept
{
#ifdef SOCK_CLOEXEC
    return ::socket(family, socktype | SOCK_CLOEXEC, protocol);
#else
    return ::socket(family, socktype, protocol);
#endif
}
#endif

void disable_socket_sigpipe(NativeSocket fd)
{
#ifdef SO_NOSIGPIPE
    const int one = 1;
    require_condition(::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) == 0,
                      "Could not disable SIGPIPE on socket");
#else
    static_cast<void>(fd);
#endif
}

AddrInfoPtr resolve_tcp_addresses(const std::string& host, std::uint16_t port, bool passive)
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = passive ? AI_PASSIVE : 0;
    addrinfo* raw = nullptr;
    const auto service = std::to_string(port);
    const int rc = lookup_tcp_addresses(host.c_str(), service.c_str(), &hints, &raw);
    return finish_resolved_addresses(rc, raw);
}

AddrInfoPtr resolve_tcp_addresses(const std::string& host, std::uint16_t port, TimePoint deadline)
{
    constexpr auto timeout_message = "Remote reader operation timed out";
    ensure_socket_runtime();
    require_condition(std::chrono::steady_clock::now() < deadline, timeout_message);

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    const auto service = std::to_string(port);

    if (is_numeric_tcp_host(host)) {
        hints.ai_flags = AI_NUMERICHOST;
        addrinfo* raw = nullptr;
        const int rc = lookup_tcp_addresses(host.c_str(), service.c_str(), &hints, &raw);
        return finish_resolved_addresses(rc, raw);
    }

    DnsWorkerSlotGuard slot_guard;
    auto state = std::make_shared<DnsLookupState>(host, service, hints);
    std::thread worker(&run_dns_lookup_worker, state);
    slot_guard.disarm();
    worker.detach();

    int rc = EAI_FAIL;
    AddrInfoPtr addresses(nullptr, &::freeaddrinfo);
    bool completed = false;
    {
        std::unique_lock<std::mutex> lock(state->mutex);
        completed = state->cv.wait_until(lock, deadline, [&state]() noexcept { return state->done; });
        if (completed) {
            rc = state->rc;
            addresses.reset(std::exchange(state->raw, nullptr));
        }
    }
    require_condition(completed, timeout_message);
    require_condition(std::chrono::steady_clock::now() < deadline, timeout_message);
    return finish_resolved_addresses(rc, addresses.release());
}

bool wait_socket_ready(BioContext& ctx, short events) noexcept
{
    for (;;) {
        if (!bio_still_active(ctx)) {
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        const auto remaining = (std::max<std::int64_t>)(
            1, std::chrono::ceil<std::chrono::milliseconds>(ctx.deadline - now).count());
        const int slice_ms = static_cast<int>((std::min<std::int64_t>)(remaining, io_poll_slice_ms));
        PollFd pfd{};
        pfd.fd = ctx.fd;
        pfd.events = events;
        if (poll_native_socket(&pfd, 1, slice_ms) > 0) {
            return true;
        }
    }
}

void init_socket_bio_method(OpenSslPtr<BIO_METHOD, BIO_meth_free>& target)
{
    target.reset(BIO_meth_new(BIO_TYPE_SOURCE_SINK, "pyloros_socket_bio"));
    require_condition(target != nullptr, "Could not allocate socket BIO method");
    require_condition(BIO_meth_set_write(target.get(), &socket_bio_write) == 1,
                      "Could not configure socket BIO write");
    require_condition(BIO_meth_set_read(target.get(), &socket_bio_read) == 1,
                      "Could not configure socket BIO read");
    require_condition(BIO_meth_set_ctrl(target.get(), &socket_bio_ctrl) == 1,
                      "Could not configure socket BIO ctrl");
}

void attach_socket_bio(SSL* ssl, const BIO_METHOD* method, BioContext& bio_ctx)
{
    BIO* bio = BIO_new(method);
    require_condition(bio != nullptr, "Could not allocate socket BIO");
    BIO_set_data(bio, &bio_ctx);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl, bio, bio);
}

void write_tls_message(SSL* ssl, View outbound, std::size_t max_message_size)
{
    require_condition(outbound.size() <= max_message_size,
                      "Oversized outbound HTTP payload over mTLS");
    std::size_t written = 0;
    while (written < outbound.size()) {
        const int rc = SSL_write(ssl, outbound.data() + written,
                                 static_cast<int>(outbound.size() - written));
        require_condition(rc > 0, "mTLS write failed");
        written += static_cast<std::size_t>(rc);
    }
}

TlsHttpStream::TlsHttpStream(SSL* ssl, std::size_t max_message_size) noexcept
    : ssl_(ssl), max_message_size_(max_message_size)
{
}

void TlsHttpStream::set_max_message_size(std::size_t max_message_size) noexcept
{
    max_message_size_ = max_message_size;
}

piv::Bytes TlsHttpStream::read_message()
{
    std::array<std::uint8_t, 1024> chunk{};
    for (;;) {
        if (const auto expected = expected_http_length(buffer_, max_message_size_); expected.has_value()) {
            require_condition(*expected <= max_message_size_,
                              "Oversized HTTP payload over mTLS");
            if (buffer_.size() >= *expected) {
                return take_prefix(*expected);
            }
        }
        require_condition(buffer_.size() < max_message_size_,
                          "Oversized HTTP payload over mTLS");
        const std::size_t max_read = (std::min)(
            chunk.size(), max_message_size_ - buffer_.size());
        const int rd = SSL_read(ssl_, chunk.data(), static_cast<int>(max_read));
        require_condition(rd > 0, "mTLS read failed or timed out");
        buffer_.insert(buffer_.end(), chunk.begin(), chunk.begin() + rd);
    }
}

bool TlsHttpStream::empty() const noexcept
{
    return buffer_.empty();
}

piv::Bytes TlsHttpStream::take_prefix(std::size_t count)
{
    piv::Bytes message(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
    discard_prefix(count);
    return message;
}

void TlsHttpStream::discard_prefix(std::size_t count) noexcept
{
    buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count));
}

std::string derive_comparison_code(SSL* ssl, const token::Challenge& challenge)
{
    std::array<std::uint8_t, 5> exported{};
    const int ok = SSL_export_keying_material(ssl, exported.data(), exported.size(),
                                              approval_exporter_label.data(),
                                              approval_exporter_label.size(),
                                              challenge.data(), challenge.size(), 1);
    require_condition(ok == 1, "Could not derive TLS approval comparison code");
    return format_comparison_code(exported);
}

std::chrono::milliseconds remaining_until(TimePoint deadline) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    return (std::max)(std::chrono::milliseconds::zero(),
                      std::chrono::ceil<std::chrono::milliseconds>(deadline - now));
}

#ifdef PYLOROS_ENABLE_TEST_HOOKS
void set_tcp_resolver_for_tests(TcpResolveFn resolver) noexcept
{
    g_tcp_resolver.store(resolver);
}

void set_max_dns_workers_for_tests(std::size_t max_workers) noexcept
{
    g_max_dns_workers.store(max_workers > 0U ? max_workers : default_max_dns_workers);
}

std::size_t active_dns_workers_for_tests() noexcept
{
    return g_active_dns_workers.load();
}
#endif

} // namespace pyloros::remote_transport::detail
