#pragma once

#include "emv_vectors.hpp"
#include "pyloros/emv.hpp"

#include <algorithm>
#include <charconv>
#include <initializer_list>
#include <stdexcept>

namespace emv_fixture {

using pyloros::emv::Bytes;
using pyloros::emv::CertificateChain;
using pyloros::emv::Challenge;
using pyloros::emv::Profile;
using pyloros::emv::Proof;
using pyloros::emv::RsaPublicKey;

inline Bytes hex(std::string_view text)
{
    if (text.size() % 2 != 0) throw std::invalid_argument("Odd fixture hex length");
    Bytes result;
    for (std::size_t offset = 0; offset < text.size(); offset += 2) {
        const auto* start = text.data() + offset;
        unsigned value = 0;
        const auto [end, error] = std::from_chars(start, start + 2, value, 16);
        if (error != std::errc{} || end != start + 2) throw std::invalid_argument("Invalid fixture hex");
        result.push_back(static_cast<std::uint8_t>(value));
    }
    return result;
}

inline Bytes join(std::initializer_list<Bytes> parts)
{
    Bytes result;
    for (const auto& part : parts) result.insert(result.end(), part.begin(), part.end());
    return result;
}

inline Bytes tlv(std::string_view tag, const Bytes& value)
{
    auto result = hex(tag);
    const auto length = value.size();
    if (length > 65535) throw std::length_error("Fixture TLV is too large");
    if (length > 255) {
        result.push_back(0x82);
        result.push_back(static_cast<std::uint8_t>(length >> 8));
    } else if (length >= 128) {
        result.push_back(0x81);
    }
    result.push_back(static_cast<std::uint8_t>(length & 0xFF));
    result.insert(result.end(), value.begin(), value.end());
    return result;
}

inline Bytes ok(Bytes data)
{
    data.insert(data.end(), {0x90, 0x00});
    return data;
}

inline RsaPublicKey ca_key()
{
    return {hex(emv_vectors::ca_modulus), hex(emv_vectors::ca_exponent)};
}

inline RsaPublicKey icc_key()
{
    return {hex(emv_vectors::icc_modulus), hex(emv_vectors::icc_exponent)};
}

inline CertificateChain chain()
{
    using namespace emv_vectors;
    return {{hex(issuer_certificate), hex(issuer_remainder), hex(issuer_exponent)},
            {hex(icc_certificate), hex(icc_remainder), hex(icc_exponent)},
            hex(pan), hex(static_authentication_data)};
}

inline Challenge challenge()
{
    const auto bytes = hex(emv_vectors::nonce);
    Challenge value{};
    if (bytes.size() != value.size()) throw std::logic_error("Invalid fixture challenge length");
    std::ranges::copy(bytes, value.begin());
    return value;
}

inline Proof proof(Profile profile)
{
    if (profile == Profile::visa_fdda) {
        return {profile, hex(emv_vectors::fdda_signature), hex(emv_vectors::card_authentication_related_data)};
    }
    return {profile, hex(emv_vectors::cda_signature), {}};
}

// SFI 1, record 1 is the only signed record. The test CA index 7F selects
// the independently generated test key through the injected authority lookup.
inline std::vector<Bytes> replies(Profile profile, std::uint8_t ca_index = 0x7F)
{
    const bool visa = profile == Profile::visa_fdda;
    const auto aid = hex(visa ? "A0000000031010" : "A0000000041010");
    const auto directory = tlv("6F", tlv("A5", tlv("BF0C", tlv("61", tlv("4F", aid)))));
    const auto pdol = visa ? tlv("9F38", hex("9F66049F02065F2A029F3704")) : Bytes{};
    const auto application = tlv("6F", join({tlv("84", aid), tlv("A5", pdol)}));
    const auto gpo = visa
        ? tlv("77", join({tlv("82", hex("2000")), tlv("94", hex("08010401")), tlv("9F27", hex("80"))}))
        : tlv("80", hex("010008010301"));

    const auto certificates = chain();
    const auto issuer_record = tlv("70", join({tlv("8F", {ca_index}), tlv("90", certificates.issuer.signature),
        tlv("9F32", certificates.issuer.exponent), tlv("9F47", certificates.card.exponent)}));
    const auto cdol = visa ? Bytes{} : tlv("8C", hex("9F02065F2A029F3704"));
    const auto card_record = tlv("70", join({tlv("9F46", certificates.card.signature),
        tlv("9F48", certificates.card.remainder), cdol}));
    const auto signed_data = proof(profile);
    const auto last = visa
        ? tlv("70", join({tlv("9F4B", signed_data.signature), tlv("9F69", signed_data.card_authentication_data)}))
        : tlv("77", join({hex(emv_vectors::cda_response_without_sdad), tlv("9F4B", signed_data.signature)}));
    return {ok(directory), ok(application), ok(gpo), ok(tlv("70", certificates.static_data)),
            ok(issuer_record), ok(card_record), ok(last)};
}

} // namespace emv_fixture
