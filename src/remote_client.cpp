#include "pyloros/remote_client.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace pyloros::remote_transport {
namespace {

using detail::BioContext;
using detail::OpenSslPtr;
using detail::SockLen;
using detail::SocketHandle;
using detail::TimePoint;
using detail::TlsHttpStream;
using detail::View;
using detail::attach_socket_bio;
using detail::configure_socket_cloexec;
using detail::create_stream_socket;
using detail::derive_comparison_code;
using detail::disable_socket_sigpipe;
using detail::ensure_socket_runtime;
using detail::init_socket_bio_method;
using detail::invalid_socket;
using detail::remaining_until;
using detail::require_condition;
using detail::resolve_tcp_addresses;
using detail::set_socket_nonblocking;
using detail::wait_socket_ready;
using detail::write_tls_message;

class AttemptAbortGuard {
public:
    explicit AttemptAbortGuard(remote_reader::PendingAttempt& attempt) noexcept : attempt_(attempt) {}
    ~AttemptAbortGuard()
    {
        if (!released_) {
            attempt_.abort();
        }
    }
    AttemptAbortGuard(const AttemptAbortGuard&) = delete;
    AttemptAbortGuard& operator=(const AttemptAbortGuard&) = delete;
    AttemptAbortGuard(AttemptAbortGuard&&) = delete;
    AttemptAbortGuard& operator=(AttemptAbortGuard&&) = delete;

    void release() noexcept { released_ = true; }

private:
    remote_reader::PendingAttempt& attempt_;
    bool released_{false};
};

int extract_http_status_code(View raw)
{
    std::string text(raw.size(), '\0');
    for (std::size_t i = 0; i < raw.size(); ++i) {
        text[i] = static_cast<char>(raw[i]);
    }
    const std::string_view view(text);
    const auto line_end = view.find("\r\n");
    require_condition(line_end != std::string_view::npos, "Malformed HTTP response status line");
    return remote_reader::detail::parse_http_status_code(view.substr(0, line_end));
}

std::size_t count_addresses(const addrinfo* head) noexcept
{
    std::size_t count = 0;
    for (const addrinfo* p = head; p != nullptr; p = p->ai_next) {
        ++count;
    }
    return count;
}

SocketHandle connect_tcp(const std::string& host, std::uint16_t port, TimePoint deadline)
{
    const auto addresses = resolve_tcp_addresses(host, port, deadline);
    std::size_t remaining_addrs = count_addresses(addresses.get());
    for (const addrinfo* p = addresses.get(); p != nullptr; p = p->ai_next, --remaining_addrs) {
        SocketHandle sock(create_stream_socket(p->ai_family, p->ai_socktype, p->ai_protocol));
        require_condition(sock.get() != invalid_socket, "Could not create TCP client socket");
        configure_socket_cloexec(sock.get());
        disable_socket_sigpipe(sock.get());
        set_socket_nonblocking(sock.get());

        const auto now = std::chrono::steady_clock::now();
        require_condition(now < deadline, "Remote reader operation timed out");
        const auto remaining = deadline - now;
        const auto addr_deadline =
            now + (remaining / static_cast<TimePoint::duration::rep>(remaining_addrs));

        static_cast<void>(::connect(sock.get(), p->ai_addr, static_cast<SockLen>(p->ai_addrlen)));
        BioContext connect_ctx{sock.get(), addr_deadline, nullptr};
        const bool ready = wait_socket_ready(connect_ctx, POLLOUT);
        int so_error = 0;
        SockLen so_len = static_cast<SockLen>(sizeof(so_error));
        sockaddr_storage peer{};
        SockLen peer_len = static_cast<SockLen>(sizeof(peer));
        const int opt = ::getsockopt(sock.get(), SOL_SOCKET, SO_ERROR,
                                     static_cast<char*>(static_cast<void*>(&so_error)), &so_len);
        const int got_peer = ::getpeername(
            sock.get(), static_cast<sockaddr*>(static_cast<void*>(&peer)), &peer_len);
        if ((static_cast<int>(!ready) | opt | so_error | got_peer) == 0) {
            return sock;
        }
    }
    throw std::runtime_error("Could not connect to remote reader");
}

piv::Bytes read_response_message(TlsHttpStream& stream, const BioContext& bio_ctx)
{
    try {
        return stream.read_message();
    } catch (...) {
        if (bio_ctx.timed_out) {
            throw RemoteTimeoutError("Remote reader operation timed out");
        }
        throw;
    }
}

// Check the endpoint and return the Host header for its requests.
std::string checked_host_header(const ClientEndpoint& endpoint)
{
    require_condition(remote_reader::detail::is_clean_header_token(endpoint.connect_host),
                      "Invalid remote reader connect host");
    require_condition(endpoint.port != 0, "Remote reader port must be non-zero");
    require_condition(remote_reader::detail::is_clean_header_token(endpoint.server_dns_name),
                      "Invalid remote reader DNS name");
    const std::string host_header = endpoint.host_header.empty()
        ? (endpoint.server_dns_name + ":" + std::to_string(endpoint.port))
        : endpoint.host_header;
    require_condition(remote_reader::detail::is_clean_header_token(host_header),
                      "Invalid remote reader Host header");
    return host_header;
}

std::string handshake_error(const SSL* ssl, bool timed_out)
{
    if (timed_out) {
        return "mTLS client handshake timed out";
    }
    const std::string message = "mTLS client handshake failed";
    const long verified = SSL_get_verify_result(ssl);
    // X509_V_OK here means that the certificate of the proxy was not the reason.
    return verified == X509_V_OK ? message : message + ": " + X509_verify_cert_error_string(verified);
}

// One mTLS 1.3 connection to the proxy.
class ProxyConnection {
public:
    ProxyConnection(const ClientEndpoint& endpoint, TimePoint deadline)
        : context_(remote_reader::detail::create_mtls_context(endpoint.credentials, false)),
          socket_(connect_tcp(endpoint.connect_host, endpoint.port, deadline)),
          bio_context_{socket_.get(), deadline, nullptr}
    {
    }
    // The session keeps a pointer to bio_context_, so a connection cannot move.
    ProxyConnection(const ProxyConnection&) = delete;
    ProxyConnection& operator=(const ProxyConnection&) = delete;
    ProxyConnection(ProxyConnection&&) = delete;
    ProxyConnection& operator=(ProxyConnection&&) = delete;

    void handshake(const std::string& server_dns_name)
    {
        init_socket_bio_method(bio_method_);
        ssl_.reset(SSL_new(context_.get()));
        require_condition(ssl_ != nullptr, "Could not allocate OpenSSL client SSL session");
        attach_socket_bio(ssl_.get(), bio_method_.get(), bio_context_);
        remote_reader::detail::configure_client_hostname_check(ssl_.get(), server_dns_name);
        if (SSL_connect(ssl_.get()) != 1) {
            throw std::runtime_error(handshake_error(ssl_.get(), bio_context_.timed_out));
        }
        require_condition(SSL_version(ssl_.get()) == TLS1_3_VERSION, "Client did not negotiate TLS 1.3");
    }

    [[nodiscard]] SSL* session() const noexcept { return ssl_.get(); }
    [[nodiscard]] const BioContext& bio_context() const noexcept { return bio_context_; }

private:
    // The session uses all other members, so it is the last one here and the first one to go.
    remote_reader::detail::SslCtxPtr context_;
    OpenSslPtr<BIO_METHOD, BIO_meth_free> bio_method_{nullptr, BIO_meth_free};
    SocketHandle socket_;
    BioContext bio_context_;
    OpenSslPtr<SSL, SSL_free> ssl_{nullptr, SSL_free};
};

} // namespace

int probe_remote_reader(const ClientEndpoint& endpoint, std::chrono::milliseconds timeout, ProbeStep& step)
{
    step = ProbeStep::connect;
    const auto request_bytes = remote_reader::format_probe_request(checked_host_header(endpoint));
    ProxyConnection connection(endpoint, std::chrono::steady_clock::now() + timeout);
    step = ProbeStep::handshake;
    connection.handshake(endpoint.server_dns_name);
    step = ProbeStep::answer;
    write_tls_message(connection.session(), request_bytes);
    TlsHttpStream stream(connection.session());
    const int status = extract_http_status_code(read_response_message(stream, connection.bio_context()));
    static_cast<void>(SSL_shutdown(connection.session()));
    return status;
}

remote_reader::ExchangeResult request_remote_proof(const ClientEndpoint& endpoint,
                                                   remote_reader::PendingAttempt& attempt)
{
    AttemptAbortGuard abort_guard(attempt);
    const std::string host_header = checked_host_header(endpoint);
    const auto allowed_token_kinds = endpoint.allowed_token_kinds;
    const bool use_v3 = allowed_token_kinds.has_value();
    const auto request_bytes = use_v3
        ? remote_reader::format_challenge_request_v3(host_header, attempt.challenge(), *allowed_token_kinds)
        : remote_reader::format_challenge_request(host_header, attempt.challenge());

    const auto deadline = attempt.deadline();
    ProxyConnection connection(endpoint, deadline);
    connection.handshake(endpoint.server_dns_name);
    SSL* const ssl = connection.session();
    write_tls_message(ssl, request_bytes);

    TlsHttpStream stream(ssl);
    bool saw_reserved_102 = false;
    piv::Bytes response_bytes;
    for (;;) {
        auto message = read_response_message(stream, connection.bio_context());
        const int status = extract_http_status_code(message);
        if (status >= 100 && status <= 199) {
            require_condition(status == 102, "Unexpected HTTP 1xx informational response");
            require_condition(!saw_reserved_102, "Duplicate HTTP 102 Processing response");
            const auto proxy_remaining = use_v3
                ? remote_reader::parse_processing_response_v3(message)
                : remote_reader::parse_processing_response(message);
            saw_reserved_102 = true;
            if (endpoint.on_approval_prompt) {
                const auto prompt_remaining = (std::min)(remaining_until(deadline), proxy_remaining);
                endpoint.on_approval_prompt(ApprovalPrompt{
                    endpoint.server_dns_name,
                    derive_comparison_code(ssl, attempt.challenge()),
                    prompt_remaining,
                    0,
                });
            }
            continue;
        }
        response_bytes = std::move(message);
        break;
    }
    static_cast<void>(SSL_shutdown(ssl));

    const int status_code = extract_http_status_code(response_bytes);
    if (status_code != 200) {
        return remote_reader::ExchangeResult{false, status_code, {}, std::nullopt, saw_reserved_102};
    }

    require_condition(saw_reserved_102, "Remote reader returned HTTP 200 without reservation confirmation");
    const auto proof = use_v3
        ? remote_reader::parse_proof_response_v3(response_bytes)
        : remote_reader::parse_proof_response(response_bytes);
    require_condition(
        !use_v3 || (*allowed_token_kinds & remote_reader::token_kind_bit(proof.kind)) != 0U,
        "Remote reader returned a token kind not permitted by the request");
    abort_guard.release();
    return remote_reader::ExchangeResult{
        attempt.verify(proof, endpoint.server_dns_name),
        200,
        {},
        proof.kind,
        true,
    };
}

} // namespace pyloros::remote_transport
