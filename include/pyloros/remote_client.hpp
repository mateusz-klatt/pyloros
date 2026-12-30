#pragma once

#include "pyloros/operation.hpp"
#include "pyloros/remote_reader.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>

namespace pyloros::remote_transport {

// Short out-of-band comparison context derived from the negotiated TLS 1.3
// session exporter secret and the full 32-byte authentication challenge.
struct ApprovalPrompt {
    std::string peer_host;
    std::string comparison_code;
    std::chrono::milliseconds remaining{0};
    std::uint64_t request_id{0};
};

using ApprovalPromptObserver = std::function<void(const ApprovalPrompt&)>;

struct ClientEndpoint {
    std::string connect_host;
    std::uint16_t port{0};
    std::string server_dns_name;
    std::string host_header;
    remote_reader::TlsCredentials credentials;
    ApprovalPromptObserver on_approval_prompt{};
    // A profile mask selects protocol 3 unless an operation is supplied.
    std::optional<remote_reader::TokenKindMask> allowed_token_kinds{};
    // A PAM operation requires a profile mask and protocol 4. No fallback.
    std::optional<operation::PamOperation> operation{};
};

// Thrown when the client deadline expires while waiting for a response over mTLS.
class RemoteTimeoutError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Execute one mTLS 1.3 /v1/pyloros/challenge exchange over a TCP socket within
// attempt.deadline(), enforcing RFC 9525 exact DNS SAN verification, strict
// HTTP/1.1 multi-token proof framing, and single-use local verification against
// the account's enrolled keys in attempt.
[[nodiscard]] remote_reader::ExchangeResult request_remote_proof(const ClientEndpoint& endpoint,
                                                                 remote_reader::PendingAttempt& attempt);

// The part of a connection check that runs at the moment.
enum class ProbeStep {
    connect,
    handshake,
    // TLS 1.3 tells the client only here that the proxy refused its certificate.
    answer,
};

// Check everything that request_remote_proof needs except the token: connect, make the same mTLS 1.3
// handshake and send format_probe_request. Returns the HTTP status of the answer; 426 means that the
// proxy accepts this client. On an exception, step tells where the check stopped.
[[nodiscard]] int probe_remote_reader(const ClientEndpoint& endpoint,
                                      std::chrono::milliseconds timeout,
                                      ProbeStep& step);

} // namespace pyloros::remote_transport
