// A valid proof about a login key in which one part comes from outside: a Windows client can send anything.
#include "../tpm_attestation_vectors.hpp"
#include "fuzz.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace {

namespace tpm = pyloros::tpm_attestation;
namespace vectors = tpm_attestation_vectors;
using pyloros::fuzz::Input;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

constexpr std::size_t key_parts = 4;
constexpr std::size_t certificate_parts = 3;

tpm::Bytes replace(tpm::Bytes& part, Input input)
{
    return std::exchange(part, tpm::Bytes(input.begin(), input.end()));
}

bool contains(Input data, Input part)
{
    return !std::ranges::search(data, part).empty();
}

// The bytes of a certificate that its issuer signed. They come after four bytes and start with their size.
Input signed_bytes(const tpm::Bytes& certificate)
{
    const std::size_t size = certificate[6] * 256U + certificate[7];
    return Input(certificate).subspan(4, 4 + size);
}

void replace_key_part(std::size_t index, Input input)
{
    static const auto valid = vectors::key_case();
    auto proof = valid;
    const std::array<tpm::Bytes*, key_parts> parts{&proof.attestation_area, &proof.evidence.public_area,
                                                   &proof.evidence.certify_info, &proof.evidence.signature};
    const auto original = replace(*parts[index], input);
    const auto name = accepted([&proof] {
        return tpm::verify_with_key(proof.evidence, proof.attestation_area, proof.login_key, proof.challenge);
    });
    if (index == 0) {
        check(!name.has_value() || contains(input, Input(original).last(256)),
              "only the key that signed can be the attestation key");
    } else {
        check(!name.has_value() || std::ranges::equal(input, original), "only the signed evidence can be valid");
    }
}

void replace_certificate_part(std::size_t index, Input input)
{
    static const auto valid = vectors::certificate_case();
    auto proof = valid;
    const std::array<tpm::Bytes*, certificate_parts> parts{
        &proof.authenticator_data, &proof.statement.certificates[0], &proof.statement.certificates[1]};
    const auto original = replace(*parts[index], input);
    const auto valid_proof = accepted([&proof] {
        tpm::verify_with_certificates(proof.statement, proof.authenticator_data, proof.client_data_hash,
                                      proof.trusted_roots, proof.time);
        return true;
    });
    if (index == 0) {
        check(!valid_proof.has_value() || std::ranges::equal(input, original),
              "only the attested authenticator data can be valid");
    } else {
        check(!valid_proof.has_value() || contains(input, signed_bytes(original)),
              "only a certificate that the authority signed can be valid");
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0) {
        return 0;
    }
    // The first byte chooses the part that the other bytes replace.
    constexpr std::size_t extra_parts = 2;
    const std::size_t part = data[0] % (key_parts + certificate_parts + extra_parts);
    const Input input{data + 1, size - 1};
    if (part < key_parts) {
        replace_key_part(part, input);
    } else if (part < key_parts + certificate_parts) {
        replace_certificate_part(part - key_parts, input);
    } else if (part == key_parts + certificate_parts) {
        static_cast<void>(accepted([input] { return tpm::endorsement_key_sha256(input); }));
    } else {
        static const auto valid = vectors::key_case();
        static_cast<void>(accepted([input] {
            return tpm::make_credential_challenge(input, valid.attestation_area);
        }));
    }
    return 0;
}
