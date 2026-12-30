// HTTP messages between a Linux host and the reader proxy, in both directions.
#include "fuzz.hpp"
#include "pyloros/remote_reader.hpp"

#include <algorithm>
#include <cctype>

namespace {

namespace remote = pyloros::remote_reader;
using pyloros::fuzz::Input;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

constexpr std::string_view host{"reader.example:8443"};

// Whether the message names exactly this protocol version in a header line.
bool names_version(Input message, std::uint8_t version)
{
    const auto header = std::ranges::search(message, std::string_view{"\r\nx-pyloros-protocol:"},
                                            [](std::uint8_t ch, char lower) { return std::tolower(ch) == lower; });
    const auto skip_blanks = [message](auto from) {
        return std::ranges::find_if(from, message.end(), [](std::uint8_t ch) { return ch != ' ' && ch != '\t'; });
    };
    const auto value = skip_blanks(header.end());
    if (value == message.end() || *value != version) {
        return false;
    }
    const auto line_end = skip_blanks(value + 1);
    return line_end != message.end() && *line_end == '\r';
}

void fuzz_request(Input input)
{
    const auto parsed = remote::parse_versioned_challenge_request(input, host);
    if (parsed.status != remote::RequestParseStatus::ok) {
        check(parsed.challenge == pyloros::piv::Challenge{} && !parsed.requested_token_kinds.has_value()
                  && !parsed.operation.has_value(),
              "a refused request must carry no data");
        return;
    }
    if (parsed.version == remote::ProtocolVersion::v4) {
        check(names_version(input, '4') && parsed.requested_token_kinds && parsed.operation,
              "a v4 request must name its version, token kinds and operation");
        // There is no protocol 4 client writer yet. Round-trip the description itself.
        const auto description = pyloros::operation::encode(*parsed.operation);
        check(pyloros::operation::decode(description) == *parsed.operation, "the operation must round-trip");
        return;
    }
    check(!parsed.operation, "an older request cannot carry an operation");
    const bool v3 = parsed.version == remote::ProtocolVersion::v3;
    check(names_version(input, v3 ? '3' : '2'), "a request must name its protocol version");
    check(parsed.requested_token_kinds.has_value() == v3, "v3 names token kinds and v2 omits them");
    const auto written = v3
        ? remote::format_challenge_request_v3(host, parsed.challenge, parsed.requested_token_kinds.value())
        : remote::format_challenge_request(host, parsed.challenge);
    const auto again = remote::parse_versioned_challenge_request(written, host);
    check(again.status == remote::RequestParseStatus::ok && again.version == parsed.version
              && again.challenge == parsed.challenge && again.requested_token_kinds == parsed.requested_token_kinds,
          "a request must stay the same when it is written and read again");
}

bool same_proof(const pyloros::token::Proof& left, const pyloros::token::Proof& right)
{
    return left.kind == right.kind && left.signature == right.signature
        && left.card_authentication_data == right.card_authentication_data;
}

void fuzz_proof(Input input)
{
    const auto v2 = accepted([input] { return remote::parse_proof_response(input); });
    const auto v3 = accepted([input] { return remote::parse_proof_response_v3(input); });
    if (v2.has_value()) {
        check(same_proof(*v2, remote::parse_proof_response(remote::format_proof_response(*v2))),
              "a v2 proof must stay the same when it is written and read again");
    }
    if (v3.has_value()) {
        check(names_version(input, '3'), "a v3 proof must name its protocol version");
        check(v2.has_value() && same_proof(*v2, *v3), "both protocol versions must read the same proof");
        check(same_proof(*v3, remote::parse_proof_response_v3(remote::format_proof_response_v3(*v3))),
              "a v3 proof must stay the same when it is written and read again");
    }
}

void fuzz_processing(Input input)
{
    const auto v2 = accepted([input] { return remote::parse_processing_response(input); });
    const auto v3 = accepted([input] { return remote::parse_processing_response_v3(input); });
    if (v2.has_value()) {
        check(v2->count() >= 0 && *v2 <= remote::max_processing_remaining, "the remaining time must stay in its range");
        check(*v2 == remote::parse_processing_response(remote::format_processing_response(*v2)),
              "the remaining time must stay the same when it is written and read again");
    }
    check(!v3.has_value() || (v3 == v2 && names_version(input, '3')),
          "both protocol versions must read the same remaining time, and v3 must name its version");
}

void fuzz_error(Input input)
{
    const auto error = accepted([input] { return remote::parse_error_response(input); });
    if (error.has_value()) {
        check(error->status_code >= 400 && error->status_code <= 599, "an error must have an error status");
        check(!accepted([input] { return remote::parse_proof_response(input); }).has_value(),
              "an error must not be read as a proof");
    }
}

// Single values that also stand in a configuration file.
void fuzz_values(const std::string& text)
{
    const auto kinds = accepted([&text] { return remote::parse_token_kinds_header(text); });
    check(!kinds.has_value() || remote::format_token_kinds_header(*kinds) == text,
          "a list of token kinds must have one spelling");
    const auto fingerprint = accepted([&text] { return remote::parse_fingerprint_hex(text); });
    check(!fingerprint.has_value() || remote::parse_fingerprint_hex(remote::fingerprint_hex(*fingerprint)) == *fingerprint,
          "a fingerprint must stay the same when it is written and read again");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const Input input{data, size};
    fuzz_request(input);
    fuzz_proof(input);
    fuzz_processing(input);
    fuzz_error(input);
    fuzz_values(pyloros::fuzz::to_text(input));
    static_cast<void>(accepted([input] { return remote::parse_challenge_response(input); }));
    return 0;
}
