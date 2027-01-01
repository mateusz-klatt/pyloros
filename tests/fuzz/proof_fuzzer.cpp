// The signature of a card, which a Linux host gets from the reader proxy.
#include "../emv_fixture.hpp"
#include "fuzz.hpp"
#include "pyloros/piv.hpp"

#include <algorithm>
#include <array>
#include <numeric>

namespace {

namespace emv = pyloros::emv;
namespace piv = pyloros::piv;
using emv_fixture::hex;
using pyloros::fuzz::Input;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

// Nobody has the private keys.
constexpr std::string_view rule = "only a signature that is already known may pass";

piv::Challenge piv_challenge()
{
    piv::Challenge challenge{};
    std::iota(challenge.begin(), challenge.end(), std::uint8_t{0});
    return challenge;
}

// The key and the two signatures are those of test_signature_limits in tests/piv_test.cpp.
void check_piv(Input signature)
{
    static const auto key = piv::read_public_key_bytes(hex(
        "04334164f92f7a648efef2c7922ba586ba2f7ca622794e4e6f6483f082c65fecbb"
        "a4ddb82c22e7bcf2708a2cb7707c30f4da4319abc433cb27b188c3acc3d22bd2"));
    static const auto challenge = piv_challenge();
    static const std::array known{
        hex("3006020105020101"),
        hex("3026020105022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550")};
    const auto passed = accepted([signature] {
        piv::verify_signature(key, challenge, signature);
        return true;
    });
    check(!passed.has_value()
              || std::ranges::any_of(known, [signature](const auto& one) { return std::ranges::equal(one, signature); }),
          rule);
}

// One length byte, the card data of this length, and then the signature.
void check_emv(emv::Profile profile, Input input)
{
    static const auto key = emv_fixture::icc_key();
    static const auto challenge = emv_fixture::challenge();
    if (input.empty()) {
        return;
    }
    const auto length = std::min<std::size_t>(input.front(), input.size() - 1);
    const auto card_data = input.subspan(1, length);
    const auto signature = input.subspan(1 + length);
    const emv::Proof proof{profile, {signature.begin(), signature.end()}, {card_data.begin(), card_data.end()}};
    const auto passed = accepted([&proof] {
        emv::verify_challenge(key, challenge, proof);
        return true;
    });
    if (passed.has_value()) {
        const auto known = emv_fixture::proof(profile);
        check(proof.signature == known.signature
                  && proof.card_authentication_data == known.card_authentication_data,
              rule);
    }
}

} // namespace

// The first byte selects the card.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const Input input{data, size};
    if (input.empty()) {
        return 0;
    }
    if (input.front() == 0) {
        check_piv(input.subspan(1));
    } else if (input.front() == 1) {
        check_emv(emv::Profile::mastercard_cda, input.subspan(1));
    } else if (input.front() == 2) {
        check_emv(emv::Profile::visa_fdda, input.subspan(1));
    }
    return 0;
}
