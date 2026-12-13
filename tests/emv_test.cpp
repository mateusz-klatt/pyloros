#include "emv_fixture.hpp"

#include <iostream>

namespace {

using namespace pyloros::emv;
using namespace emv_fixture;

void check(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

template<typename Work>
void rejected(Work work, std::string_view expected)
{
    try {
        work();
    } catch (const std::exception& error) {
        check(std::string_view(error.what()).find(expected) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("Expected failure: " + std::string(expected));
}

void test_certificates()
{
    const auto root = ca_key();
    const auto certs = chain();
    const auto key = recover_card_key(root, certs);
    check(key == icc_key(), "Recovered the wrong public key");
    const auto pem = write_public_key(key);
    check(pem.starts_with("-----BEGIN PUBLIC KEY-----"), "Expected SubjectPublicKeyInfo PEM");
    check(read_public_key(pem) == key, "Public key PEM did not round-trip");
    rejected([] { read_public_key("invalid PEM"); }, "Invalid public key PEM");

    auto bad = certs;
    bad.issuer.signature[0] ^= 1;
    rejected([&] { recover_card_key(root, bad); }, "signature");
    bad = certs;
    bad.card.signature.pop_back();
    rejected([&] { recover_card_key(root, bad); }, "signature length");
    bad = certs;
    bad.card.remainder.pop_back();
    rejected([&] { recover_card_key(root, bad); }, "remainder length");
    bad = certs;
    bad.static_data.back() ^= 1;
    rejected([&] { recover_card_key(root, bad); }, "certificate signature mismatch");
    bad = certs;
    bad.account_number.back() ^= 1;
    rejected([&] { recover_card_key(root, bad); }, "card certificate identifier mismatch");
    bad = certs;
    bad.account_number.front() ^= 1;
    rejected([&] { recover_card_key(root, bad); }, "issuer certificate identifier mismatch");
    bad = certs;
    bad.account_number = {0xff};
    rejected([&] { recover_card_key(root, bad); }, "account identifier");
    bad.account_number = {0x0a};
    rejected([&] { recover_card_key(root, bad); }, "account identifier");
    bad.account_number = {0xa0};
    rejected([&] { recover_card_key(root, bad); }, "account identifier");
}

void test_proofs()
{
    const auto key = icc_key();
    const auto expected = challenge();
    auto wrong = expected;
    wrong.front() ^= 1;
    for (const auto profile : {Profile::mastercard_cda, Profile::visa_fdda}) {
        const auto baseline = proof(profile);
        verify_challenge(key, expected, baseline);
        rejected([&] { verify_challenge(key, wrong, baseline); }, "challenge signature mismatch");
        auto bad = baseline;
        bad.signature.pop_back();
        rejected([&] { verify_challenge(key, expected, bad); }, "signature length");
        const auto wrong_key = ca_key();
        rejected([&] { verify_challenge(wrong_key, expected, baseline); }, "signature");
    }

    auto visa = proof(Profile::visa_fdda);
    visa.card_authentication_data.back() ^= 1;
    rejected([&] { verify_challenge(key, expected, visa); }, "challenge signature mismatch");
    visa.card_authentication_data.front() = 0;
    rejected([&] { verify_challenge(key, expected, visa); }, "Visa fDDA version");
    visa.card_authentication_data.clear();
    rejected([&] { verify_challenge(key, expected, visa); }, "context is too short");
    const auto cda = proof(Profile::mastercard_cda);
    const auto transaction = join({hex(emv_vectors::cdol1), hex(emv_vectors::cda_response_without_sdad)});
    verify_cda(key, expected, cda, transaction, 0x80);
    rejected([&] { verify_cda(key, expected, cda, transaction, 0x81); }, "cryptogram type mismatch");
    auto modified = transaction;
    modified.back() ^= 1;
    rejected([&] { verify_cda(key, expected, cda, modified, 0x80); }, "transaction digest mismatch");
    rejected([&] { verify_cda(key, expected, visa, transaction, 0x80); }, "not Mastercard");
}

struct Chip {
    std::vector<Bytes> returns;
    std::vector<Bytes> commands;

    Bytes operator()(std::span<const std::uint8_t> cmd)
    {
        const auto index = commands.size();
        commands.emplace_back(cmd.begin(), cmd.end());
        return returns.at(index);
    }
};

RsaPublicKey synthetic_ca(Profile, std::span<const std::uint8_t> index)
{
    check(std::ranges::equal(index, std::array{std::uint8_t{0x7f}}), "Unexpected CA index");
    return ca_key();
}

void test_card_protocol()
{
    const auto nonce = challenge();
    for (const auto profile : {Profile::mastercard_cda, Profile::visa_fdda}) {
        Chip chip{replies(profile), {}};
        check(extract_public_key(std::ref(chip), nonce, synthetic_ca) == icc_key(),
              "Public key extraction failed");
        check(chip.commands.front() == hex("00A404000E325041592E5359532E444446303100"),
              "The first APDU must select the contactless directory");
        check(chip.commands.size() == (profile == Profile::visa_fdda ? 7 : 6),
              "Public key extraction used an unexpected number of APDUs");
        chip.commands.clear();
        const auto evidence = request_proof(std::ref(chip), nonce, synthetic_ca);
        check(evidence.profile == profile && evidence.signature == proof(profile).signature,
              "Proof from simulated card did not match the fixed vector");
        verify_challenge(icc_key(), nonce, evidence);
        if (profile == Profile::mastercard_cda) {
            check(chip.commands[2] == hex("80A8000002830000"), "Unexpected Mastercard GPO");
            check(chip.commands.back() == join({hex("80AE90000C"), hex(emv_vectors::cdol1), {0}}),
                  "Mastercard challenge was not the supplied value");
        } else {
            check(chip.commands[2] == hex("80A80000128310210000000000000000000985A1B2C3D400"),
                  "Unexpected Visa GPO or challenge");
        }
    }

    Chip error{{Bytes{0}}, {}};
    rejected([&] { request_proof(std::ref(error), nonce, synthetic_ca); }, "Truncated APDU response");
    error = {{Bytes{0x6a, 0x82}}, {}};
    rejected([&] { request_proof(std::ref(error), nonce, synthetic_ca); }, "SELECT failed");
    error = {{ok({})}, {}};
    rejected([&] { request_proof(std::ref(error), nonce, synthetic_ca); }, "No supported EMV");
    error = {replies(Profile::mastercard_cda), {}};
    error.returns[2] = ok(hex("8006018008010301"));
    check(extract_public_key(std::ref(error), nonce, synthetic_ca) == icc_key(), "Primitive GPO");
    error.commands.clear();
    error.returns[0] = ok(tlv("6F", join({tlv("DF8101", {0}),
                                         tlv("4F", hex("A0")),
                                         tlv("4F", hex("A0000000071010")),
                                         tlv("4F", hex("A0000000041010")),
                                         tlv("4F", hex("A0000000031010"))})));
    check(extract_public_key(std::ref(error), nonce, synthetic_ca) == icc_key(),
          "Directory must select the first supported application");
    error.commands.clear();
    error.returns[0] = ok(hex("DF81810100"));
    rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, "tag is too long");

    error = {replies(Profile::mastercard_cda), {}};
    error.returns[1] = ok(tlv("6F", tlv("9F38", hex("DF0180"))));
    check(extract_public_key(std::ref(error), nonce, synthetic_ca) == icc_key(), "Long PDOL");
    check(error.commands[2][4] == 131 && error.commands[2][6] == 0x81,
          "Long PDOL must use a BER length");
    error.commands.clear();
    error.returns[1] = ok(tlv("6F", tlv("9F38", hex("DF01019F37"))));
    rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, "Missing EMV data object size");

    error = {replies(Profile::mastercard_cda), {}};
    error.returns[2] = ok(hex("8006018058010301"));
    rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, "certificate signature mismatch");
    check(error.commands[3][3] == 0x5c, "SFI 11 record read");
    error.commands.clear();
    error.returns[4] = {0x6a, 0x83};
    rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, "READ RECORD failed");

    for (const auto& track : {hex("0000000000000042D000"), hex("000000000000042D00"), Bytes{}}) {
        error = {replies(Profile::mastercard_cda), {}};
        error.returns[3] = ok(tlv("70", tlv("57", track)));
        const auto expected = track.empty() ? "account identifier" : "certificate";
        rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, expected);
    }

    error = {replies(Profile::mastercard_cda), {}};
    error.returns[3] = ok(tlv("70", join({hex(emv_vectors::static_authentication_data),
                                         tlv("9F4A", {0x82})})));
    rejected([&] { extract_public_key(std::ref(error), nonce, synthetic_ca); }, "certificate signature mismatch");

    check(demo_authority(Profile::mastercard_cda, hex("06")).modulus.size() == 248, "Mastercard CAPK");
    check(demo_authority(Profile::visa_fdda, hex("08")).modulus.size() == 176, "Archived Visa CAPK");
    check(demo_authority(Profile::visa_fdda, hex("09")).modulus.size() == 248, "Visa CAPK");
    rejected([] { demo_authority(Profile::visa_fdda, {}); }, "key identifier");
    rejected([] { demo_authority(Profile::visa_fdda, hex("10")); }, "Unsupported Visa");
    rejected([] { demo_authority(Profile::mastercard_cda, hex("05")); }, "Unsupported Mastercard");
}

} // namespace

int main()
{
    try {
        test_certificates();
        test_proofs();
        test_card_protocol();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
