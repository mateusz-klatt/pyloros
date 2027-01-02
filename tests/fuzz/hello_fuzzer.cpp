// Incoming Windows Hello messages: enrollment descriptions, registration authenticatorData,
// wire assertion/enrollment proofs, and local pipe frames (F1 of docs/hello-acceptance.md).
#include "account_name.hpp"
#include "fuzz.hpp"
#include "pyloros/hello.hpp"

#include <algorithm>

namespace {

namespace hello = pyloros::hello;
using pyloros::fuzz::Input;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const Input input{data, size};

    const auto account = accepted([input] { return hello::decode_enrollment_operation(input); });
    if (account.has_value()) {
        check(pyloros::detail::valid_account_name(*account), "decoded enrollment account must be valid");
        check(std::ranges::equal(hello::encode_enrollment_operation(*account), input),
              "enrollment operation must have a single canonical form");
    }

    const auto reg = accepted([input] {
        return hello::parse_registration_authenticator_data(input, hello::default_rp_id);
    });
    if (reg.has_value()) {
        check(reg->credential_id.size() >= hello::min_credential_id_size
                  && reg->credential_id.size() <= hello::max_credential_id_size,
              "registration credential_id must stay within 1..1023 bytes");
        check(pyloros::piv::read_public_key_bytes(reg->public_key) == reg->public_key,
              "registration public key must be a valid uncompressed P-256 point");
    }

    const auto wire_assertion = accepted([input] { return hello::decode_wire_assertion_proof(input); });
    if (wire_assertion.has_value()) {
        check(std::ranges::equal(hello::encode_wire_assertion_proof(*wire_assertion), input),
              "wire assertion proof must round-trip canonically");
    }

    const auto wire_enrollment = accepted([input] { return hello::decode_wire_enrollment_proof(input); });
    if (wire_enrollment.has_value()) {
        check(std::ranges::equal(hello::encode_wire_enrollment_proof(*wire_enrollment), input),
              "wire enrollment proof must round-trip canonically");
    }

    const auto wire_tpm_assertion = accepted([input] { return hello::decode_wire_tpm_assertion_proof(input); });
    if (wire_tpm_assertion.has_value()) {
        check(std::ranges::equal(hello::encode_wire_tpm_assertion_proof(*wire_tpm_assertion), input),
              "wire TPM assertion proof must round-trip canonically");
    }

    const auto wire_tpm_offer = accepted([input] { return hello::decode_wire_tpm_attestation_offer(input); });
    if (wire_tpm_offer.has_value()) {
        check(std::ranges::equal(hello::encode_wire_tpm_attestation_offer(*wire_tpm_offer), input),
              "wire TPM attestation offer must round-trip canonically");
    }

    const auto wire_tpm_confirmed =
        accepted([input] { return hello::decode_wire_tpm_activation_confirmation(input); });
    if (wire_tpm_confirmed.has_value()) {
        check(std::ranges::equal(hello::encode_wire_tpm_activation_confirmation(*wire_tpm_confirmed), input),
              "wire TPM activation confirmation must round-trip canonically");
    }

    const auto pipe_body = accepted([input] { return hello::decode_pipe_frame_body(input); });
    if (pipe_body.has_value()) {
        check(pipe_body->request_id != 0, "pipe frame request_id must be non-zero");
        check(std::ranges::equal(hello::encode_pipe_frame_body(*pipe_body), input),
              "pipe frame body must round-trip canonically");
    }

    const auto pipe_framed = accepted([input] { return hello::decode_pipe_frame(input); });
    if (pipe_framed.has_value()) {
        check(pipe_framed->request_id != 0, "length-prefixed pipe frame request_id must be non-zero");
        check(std::ranges::equal(hello::encode_pipe_frame(*pipe_framed), input),
              "length-prefixed pipe frame must round-trip canonically");
    }

    return 0;
}
