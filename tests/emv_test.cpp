#include "emv_fixture.hpp"

#include <openssl/evp.h>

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

void test_modulus_size()
{
    // Independent synthetic RSA vectors: a 1024-bit signature and a valid
    // certificate chain with a 1024-bit issuer and a 768-bit ICC subject.
    const RsaPublicKey minimum_key{hex(
        "CE4EC23B49349E654D6E36467A8BB9B9F49494F7A58B8462B5786826A57ECAF9"
        "A9FA363E5EBC41E62300BCD1012C068AB8B7EEF9F14ECC71E29316D76C30EFCC"
        "06421D3FD3398B8642E06CC93B06C7F87A1D500B8EBF7EAA020CAF0AFA71BD60"
        "5520C85CB970AD22B25BABC712D88C0E8BFB227763C99D214C25B3BB354D86FD"), {1, 0, 1}};
    auto signed_proof = proof(Profile::visa_fdda);
    signed_proof.signature = hex(
        "5A5A00671AAF3D5FEA9080CCD6F640987AD105E0742CD844713DBD539BEB9AEE"
        "DBF0529D967B2DA9DFB8D214F2F4219ACBBD7A27FDA872A5D16E7434CC4A86C9"
        "F69B6A35E0385A7019A39E7CC5431D49FC80C3F6913FFC053B75A3711BF58003"
        "1AB6DB908269D279B670596611C75BDA07348C774CA2B876EDEBE0D2141E687A");
    auto padded_key = minimum_key;
    padded_key.modulus.insert(padded_key.modulus.begin(), 0);
    check(rsa_key_bits(padded_key) == 1024, "Leading zero increased the RSA key size");
    verify_challenge(padded_key, challenge(), signed_proof);
    check(read_public_key(write_public_key(padded_key)) == minimum_key, "1024-bit PEM round trip failed");

    constexpr auto too_small = "at least 1024 bits";
    for (const int bits : {512, 768, 1023}) {
        RsaPublicKey key{Bytes(128, 0), {1, 0, 1}};
        const auto top_bit = static_cast<unsigned>(bits - 1);
        key.modulus[127 - top_bit / 8] = static_cast<std::uint8_t>(1U << (top_bit % 8));
        key.modulus.back() = 1;
        check(rsa_key_bits(key) == bits, "Incorrect significant RSA bit count");
        rejected([&] { verify_challenge(key, challenge(), signed_proof); }, too_small);
        rejected([&] { write_public_key(key); }, too_small);
    }

    auto certificates = chain();
    certificates.issuer = {hex(
        "50A2316AC0C97B27FA25AF6CECE26256105E10838842E42E26DD72BF02110483"
        "8B47E98BBAE080502D9418FC8A2C64A4CD1B733BD8B34AD52B165E984FE81979"
        "7FCC6AA2C77B9F8A4FF85FB5DF3262CD4EEEDAD42899FA9D61AB8478D6224292"
        "22D7FD34092B2BC8EF0DB658262BBDE339B15467E5BBFF4E5AC0C192E09C2A31"),
        hex("2CD1821C8A78A5197639AC3A9C9871D9476B776595B9E23D0973201694EE41DD"
            "1E307487"), minimum_key.exponent};
    certificates.card = {hex(
        "1CF3DE0E781470229163F27959AB70D444DDF6F624047D70A450DF4CE02A24AA"
        "3B62954C5F45BC147A6BB297C83FD180F19E5B60414872B7E2E2E3F4104FFD3B"
        "78C46CBD6A646C17B5BC1B1BD8F3755FF60071DFAFA0E0F6AECBCB6D2815BB38"
        "435A15798FF7C7C88C5213353E15A139A62464E3D450C54CC66EFBD0DF6036CA"),
        hex("928B1F474C3C8B284BCF"), minimum_key.exponent};
    rejected([&] { recover_card_key(minimum_key, certificates); }, too_small);
    constexpr std::string_view weak_pem = R"(-----BEGIN PUBLIC KEY-----
MHwwDQYJKoZIhvcNAQEBBQADawAwaAJhANS5GWLy2P4DHVhKTsg5zExrgOwMg3ds
gq21h5JCtqJZxndTMEpelBJDBCzubIHajb8pg5Lue05xZxf9+jz3cot8OrkwpwDo
Q2h5141Pp/hKIWk4S5OgkosfR0w8iyhLzwIDAQAB
-----END PUBLIC KEY-----
)";
    rejected([&] { read_public_key(weak_pem); }, too_small);
}

void test_certificates()
{
    test_modulus_size();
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
        auto bad_key = key;
        bad_key.exponent = {5};
        rejected([&] { verify_challenge(bad_key, expected, baseline); }, "RSA exponent");
        bad_key = key;
        bad_key.modulus.back() ^= 1;
        rejected([&] { verify_challenge(bad_key, expected, baseline); }, "RSA modulus");
    }

    // For RSA the signature plus the modulus gives the same block. A card never sends such a number.
    auto too_large = proof(Profile::mastercard_cda);
    unsigned carry = 0;
    for (std::size_t at = too_large.signature.size(); at-- > 0;) {
        carry += unsigned{too_large.signature[at]} + key.modulus[at];
        too_large.signature[at] = static_cast<std::uint8_t>(carry & 0xff);
        carry >>= 8;
    }
    check(carry == 0, "The signature plus the modulus must fit into the signature field");
    rejected([&] { verify_challenge(key, expected, too_large); }, "Invalid EMV RSA signature");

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

void test_tlv_padding()
{
    const auto profile = Profile::mastercard_cda;
    Chip chip{replies(profile), {}};
    chip.returns[0] = ok(join({{0}, tlv("6F", join({{0}, tlv("4F", hex("A0000000041010")), {0}})), {0}}));
    chip.returns[2] = ok(join({{0}, tlv("80", hex("010008010301")), {0, 0}}));
    chip.returns.back() = ok(join({{0}, tlv("77", join({{0}, tlv("9F27", {0x80}), {0},
            tlv("9F4B", proof(profile).signature), {0}, tlv("9F36", hex("0017")), {0}})), {0}}));
    check(request_proof(std::ref(chip), challenge(), synthetic_ca).signature == proof(profile).signature,
          "Padding between response TLVs changed the CDA digest");

    // Each added zero must change the certificate digest, even outside the 70 template.
    const auto record = hex(emv_vectors::static_authentication_data);
    for (const auto& padded : {tlv("70", join({record, {0}})), join({{0}, tlv("70", record)}),
                               join({tlv("70", record), {0}})}) {
        chip.returns[3] = ok(padded);
        chip.commands.clear();
        rejected([&] { extract_public_key(std::ref(chip), challenge(), synthetic_ca); },
                 "certificate signature mismatch");
    }

    chip.returns[2] = ok(Bytes{0, 0});
    chip.commands.clear();
    rejected([&] { extract_public_key(std::ref(chip), challenge(), synthetic_ca); }, "Missing EMV data");
    chip.returns[2] = ok(join({tlv("80", hex("010008010301")), {0}, tlv("82", hex("0100"))}));
    chip.commands.clear();
    rejected([&] { extract_public_key(std::ref(chip), challenge(), synthetic_ca); }, "Extra data");
}

void test_dol_limits_and_rrp()
{
    const auto profile = Profile::mastercard_cda;
    Chip chip{replies(profile), {}};
    chip.returns[2] = ok(tlv("80", hex("018108010301")));
    chip.returns[1] = ok(tlv("6F", tlv("9F38", hex("DF01FC"))));
    check(extract_public_key(std::ref(chip), challenge(), synthetic_ca) == icc_key(),
          "Key extraction with an RRP-capable card and a 252-byte PDOL failed");
    const auto expected = join({hex("80A80000FF8381FC"), Bytes(252), {0}});
    check(chip.commands.size() == 6 && chip.commands[2] == expected, "Incorrect maximum-length GPO");
    chip.returns[1] = ok(tlv("6F", tlv("9F38", hex("DF01FD"))));
    chip.commands.clear();
    rejected([&] { extract_public_key(std::ref(chip), challenge(), synthetic_ca); }, "list is too large");
    check(chip.commands.size() == 2, "Oversized PDOL reached the card");

    chip = {replies(profile), {}};
    chip.returns[2] = ok(tlv("80", hex("018108010301")));
    check(request_proof(std::ref(chip), challenge(), synthetic_ca).signature == proof(profile).signature,
          "A card advertising RRP could not return a regular CDA signature");
    const auto card_record = [](std::uint8_t filler_length) {
        const auto cert = chain().card;
        const auto cdol = join({hex("9F37049505DF01"), {filler_length}});
        return ok(tlv("70", join({tlv("9F46", cert.signature), tlv("9F48", cert.remainder), tlv("8C", cdol)})));
    };
    chip.returns[5] = card_record(246);
    chip.returns.back() = {0x69, 0x85};
    chip.commands.clear();
    rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "GENERATE AC failed");
    check(chip.commands.back() == join({hex("80AE9000FF"), hex(emv_vectors::nonce),
                                       hex("0000000001"), Bytes(246), {0}}),
          "Incorrect 255-byte CDOL1 or RRP status in the TVR");
    chip.returns[5] = card_record(247);
    chip.commands.clear();
    rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "list is too large");
    check(chip.commands.size() == 6, "Oversized CDOL1 reached the card");
}

void test_visa_cryptogram_type()
{
    const auto profile = Profile::visa_fdda;
    Chip chip{replies(profile), {}};
    const auto gpo = [](const Bytes& cid, const Bytes& iad) {
        return ok(tlv("77", join({tlv("82", hex("2000")), tlv("94", hex("08010401")), cid, iad})));
    };
    const auto arqc_iad = tlv("9F10", hex("00000000EF"));
    chip.returns[2] = gpo({}, arqc_iad);
    check(request_proof(std::ref(chip), challenge(), synthetic_ca).signature == proof(profile).signature,
          "Visa did not infer ARQC from IAD byte 5 bits 6–5");
    for (const auto& iad : {Bytes{}, tlv("9F10", Bytes(4)), tlv("9F10", Bytes(33))}) {
        chip.returns[2] = gpo({}, iad);
        chip.commands.clear();
        rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "issuer application data");
    }
    for (const auto byte : {0x00, 0x10, 0x30}) {
        chip.returns[2] = gpo({}, tlv("9F10", {0, 0, 0, 0, static_cast<std::uint8_t>(byte)}));
        chip.commands.clear();
        rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "expects an ARQC");
    }
    chip.returns[2] = gpo(tlv("9F27", {}), arqc_iad);
    chip.commands.clear();
    rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "cryptogram type");
    chip.returns[2] = gpo(tlv("9F27", {0x40}), arqc_iad);
    chip.commands.clear();
    rejected([&] { request_proof(std::ref(chip), challenge(), synthetic_ca); }, "expects an ARQC");
}

void test_published_capk_checksums()
{
    const auto check_checksum = [](Profile profile, std::string_view rid, std::uint8_t index,
                                   std::string_view published) {
        const Bytes index_bytes{index};
        const auto key = demo_authority(profile, index_bytes);
        const auto input = join({hex(rid), index_bytes, key.modulus, key.exponent});
        std::array<std::uint8_t, 20> digest{};
        check(EVP_Q_digest(nullptr, "SHA1", nullptr, input.data(), input.size(), digest.data(), nullptr) == 1,
              "CAPK checksum computation failed");
        check(std::ranges::equal(digest, hex(published)), "CAPK differs from its published checksum");
    };
    check_checksum(Profile::mastercard_cda, "A000000004", 0x05, "EBFA0D5D06D8CE702DA3EAE890701D45E274C845");
    check_checksum(Profile::mastercard_cda, "A000000004", 0x06, "F910A1504D5FFB793D94F3B500765E1ABCAD72D9");
    check_checksum(Profile::visa_fdda, "A000000003", 0x08, "20D213126955DE205ADC2FD2822BD22DE21CF9A8");
    check_checksum(Profile::visa_fdda, "A000000003", 0x09, "1FF80A40173F52D7D27E0F26A146A1C8CCB29046");
}

void test_get_response_and_collect_proof()
{
    const auto nonce = challenge();

    // CA-free proof collection works for both Mastercard CDA and Visa fDDA without any CA key.
    for (const auto profile : {Profile::mastercard_cda, Profile::visa_fdda}) {
        Chip chip{replies(profile), {}};
        const auto evidence = collect_proof(std::ref(chip), nonce);
        check(evidence.profile == profile && evidence.signature == proof(profile).signature
                  && evidence.card_authentication_data == proof(profile).card_authentication_data,
              "CA-free EMV proof collection returned unexpected data");
        verify_challenge(icc_key(), nonce, evidence);

        Chip gated{replies(profile), {}};
        unsigned int checks = 0;
        const auto permitted = collect_proof(std::ref(gated), nonce, [&](Profile detected) {
            ++checks;
            check(detected == profile && gated.commands.size() == 1,
                  "EMV policy must run after PPSE and before application selection");
        });
        check(checks == 1 && gated.commands == chip.commands && permitted.signature == evidence.signature,
              "An allowed profile must preserve the original EMV command sequence and proof");
    }

    // Multi-chunk 61 xx GET RESPONSE reassembly succeeds and issues 00 C0 00 00 sw2.
    {
        auto parts = replies(Profile::mastercard_cda);
        auto full_cda = parts.back();
        full_cda.resize(full_cda.size() - 2);
        const std::size_t split = full_cda.size() / 2;
        Bytes first_chunk(full_cda.begin(), full_cda.begin() + static_cast<std::ptrdiff_t>(split));
        const auto remaining = static_cast<std::uint8_t>(full_cda.size() - split);
        first_chunk.push_back(0x61);
        first_chunk.push_back(remaining);
        Bytes second_chunk(full_cda.begin() + static_cast<std::ptrdiff_t>(split), full_cda.end());
        second_chunk.push_back(0x90);
        second_chunk.push_back(0x00);
        parts.back() = std::move(first_chunk);
        parts.push_back(std::move(second_chunk));

        Chip chip{std::move(parts), {}};
        const auto evidence = collect_proof(std::ref(chip), nonce);
        check(evidence.signature == proof(Profile::mastercard_cda).signature,
              "61 xx GET RESPONSE reassembly altered CDA signature");
        const Bytes expected_get_resp{0x00, 0xc0, 0x00, 0x00, remaining};
        check(chip.commands.back() == expected_get_resp, "Unexpected GET RESPONSE APDU");
    }

    // Excessive 61 xx chaining (>4 chunks) and non-00 SW2 with SW1=90 must fail closed.
    {
        Chip loop{{{0x61, 0x01}, {0x61, 0x01}, {0x61, 0x01}, {0x61, 0x01}, {0x90, 0x00}}, {}};
        rejected([&] { static_cast<void>(collect_proof(std::ref(loop), nonce)); }, "Too many EMV GET RESPONSE");
        Chip bad_sw2{{{0x90, 0x01}}, {}};
        rejected([&] { static_cast<void>(collect_proof(std::ref(bad_sw2), nonce)); }, "SELECT failed");
    }

    // Missing Mastercard 9F4B and missing Visa 9F4B / 9F69 must be rejected by collect_proof.
    {
        Chip mc_no_sig{replies(Profile::mastercard_cda), {}};
        mc_no_sig.returns.back() = ok(tlv("77", hex(emv_vectors::cda_response_without_sdad)));
        rejected([&] { static_cast<void>(collect_proof(std::ref(mc_no_sig), nonce)); }, "no CDA signature");

        Chip visa_no_sig{replies(Profile::visa_fdda), {}};
        visa_no_sig.returns.back() = ok(tlv("70", tlv("9F69", proof(Profile::visa_fdda).card_authentication_data)));
        rejected([&] { static_cast<void>(collect_proof(std::ref(visa_no_sig), nonce)); }, "no fDDA signature");

        Chip visa_no_data{replies(Profile::visa_fdda), {}};
        visa_no_data.returns.back() = ok(tlv("70", tlv("9F4B", proof(Profile::visa_fdda).signature)));
        rejected([&] { static_cast<void>(collect_proof(std::ref(visa_no_data), nonce)); },
                 "no fDDA card authentication data");
    }
}

void test_card_protocol()
{
    test_tlv_padding();
    test_dol_limits_and_rrp();
    test_visa_cryptogram_type();
    test_published_capk_checksums();
    test_get_response_and_collect_proof();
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

    check(demo_authority(Profile::mastercard_cda, hex("05")).modulus.size() == 176, "Mastercard 05 CAPK");
    check(demo_authority(Profile::mastercard_cda, hex("06")).modulus.size() == 248, "Mastercard 06 CAPK");
    check(demo_authority(Profile::visa_fdda, hex("08")).modulus.size() == 176, "Archived Visa CAPK");
    check(demo_authority(Profile::visa_fdda, hex("09")).modulus.size() == 248, "Visa CAPK");
    rejected([] { demo_authority(Profile::visa_fdda, {}); }, "key identifier");
    rejected([] { demo_authority(Profile::visa_fdda, hex("1099")); }, "key identifier");
    rejected([] { demo_authority(Profile::visa_fdda, hex("10")); },
             "Unsupported Visa CA key index 0x10 (restricted to transit fare gates)");
    rejected([] { demo_authority(Profile::visa_fdda, hex("AF")); }, "Unsupported Visa CA key index 0xAF");
    rejected([] { demo_authority(Profile::mastercard_cda, hex("07")); },
             "Unsupported Mastercard CA key index 0x07");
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
