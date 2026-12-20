#pragma once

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
    // Optional Protocol v3 allowed token profile mask (bitmask of remote_reader::token_kind_bit).
    // When set, request_remote_proof negotiates Protocol v3 and rejects proofs outside this mask.
    std::optional<remote_reader::TokenKindMask> allowed_token_kinds{};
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

} // namespace pyloros::remote_transport
