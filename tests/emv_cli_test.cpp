#include "emv_cli.hpp"
#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "pyloros/pcsc.hpp"

#include <openssl/evp.h>

#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <vector>

namespace {

using pyloros::emv::Profile;

const std::string kReader = "ACS ACR1252 1S CL Reader PICC 0";
Profile current_profile = Profile::mastercard_cda;
std::uint8_t current_index = 0x7F;
unsigned int reader_enumerations = 0;
unsigned int card_sessions = 0;

struct TestDir {
    std::filesystem::path path = std::filesystem::temp_directory_path()
        / ("pyloros-emv-cli-test-" + std::to_string(std::random_device{}()));

    TestDir()
    {
        if (!std::filesystem::create_directory(path)) {
            throw std::runtime_error("Cannot create test directory");
        }
    }
    TestDir(const TestDir&) = delete;
    TestDir& operator=(const TestDir&) = delete;
    ~TestDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }

    std::string write(std::string_view name, std::string_view contents) const
    {
        const auto file_path = path / name;
        std::ofstream out(file_path, std::ios::binary);
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << contents;
        out.close();
        return file_path.string();
    }
};

struct RunResult {
    int status;
    std::string out;
    std::string err;
};

RunResult run(std::initializer_list<std::string_view> args)
{
    reader_enumerations = 0;
    card_sessions = 0;
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_emv_cli(std::span(args.begin(), args.size()), out, err);
    return {status, out.str(), err.str()};
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void expect_usage(std::initializer_list<std::string_view> args)
{
    const auto result = run(args);
    require(result.status == 2 && result.out.empty() && result.err.starts_with("Usage:\n")
                && reader_enumerations == 0 && card_sessions == 0,
            "Invalid emv CLI options must report usage without opening a reader");
}

void expect_card_error(std::initializer_list<std::string_view> args, std::string_view expected)
{
    try {
        static_cast<void>(run(args));
    } catch (const std::runtime_error& error) {
        require(error.what() == expected && card_sessions == 1, error.what());
        return;
    }
    throw std::runtime_error("Expected card verification to fail");
}

void test_transit_ca()
{
    using namespace emv_fixture;
    const auto key = pyloros::emv_cli_authority(Profile::visa_fdda, hex("10"));
    const auto input = join({hex("A00000000310"), key.modulus, key.exponent});
    std::array<std::uint8_t, 20> digest{};
    require(EVP_Q_digest(nullptr, "SHA1", nullptr, input.data(), input.size(), digest.data(), nullptr) == 1,
            "CAPK checksum computation failed");
    require(key.modulus.size() == 192 && key.exponent == Bytes{3}
                && std::ranges::equal(digest, hex("BABB22F092C269235FFBFD5233853AFD769CB6FA")),
            "Visa 10 CAPK differs from its published checksum");

    for (const auto& invalid : {Bytes{}, hex("1099")}) {
        try {
            static_cast<void>(pyloros::emv_cli_authority(Profile::visa_fdda, invalid));
            throw std::logic_error("Accepted malformed CA index");
        } catch (const std::runtime_error& error) {
            require(std::string_view(error.what()).find("key identifier") != std::string_view::npos, error.what());
        }
    }

    require(pyloros::emv_cli_authority(Profile::visa_fdda, hex("09"))
                == pyloros::emv::demo_authority(Profile::visa_fdda, hex("09")),
            "Legacy CLI authority selection changed");
    current_profile = Profile::mastercard_cda;
    current_index = 0x10;
    expect_card_error({"prove", emv_vectors::nonce}, "Unsupported Mastercard CA key index 0x10");

    // The test issuer certificate uses a different root. Matching the index
    // alone must never allow an export or a proof.
    current_profile = Profile::visa_fdda;
    expect_card_error({"export-key"}, "Unexpected RSA signature length");
    expect_card_error({"prove", emv_vectors::nonce}, "Unexpected RSA signature length");
    current_index = 0x7F;
}

} // namespace

namespace pyloros {

std::vector<std::string> list_readers()
{
    ++reader_enumerations;
    return {kReader};
}

void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use)
{
    require(reader == kReader, "Unexpected reader selected");
    ++card_sessions;
    const auto responses = emv_fixture::replies(current_profile, current_index);
    std::size_t index = 0;
    use([&](std::span<const std::uint8_t>) { return responses.at(index++); });
}

} // namespace pyloros

int main()
{
    try {
        const TestDir dir;
        const auto ca_pem = dir.write("ca.pem", pyloros::emv::write_public_key(emv_fixture::ca_key()));
        const auto bad_pem = dir.write("bad.pem", "not a valid pem\n");
        const auto missing_pem = (dir.path / "missing.pem").string();
        const auto expected_icc_pem = pyloros::emv::write_public_key(emv_fixture::icc_key());

        // Validation of --reader, --ca-key, --print-kind and duplicates before reader access.
        expect_usage({"export-key", "--ca-key"});
        expect_usage({"export-key", "--ca-key", ""});
        expect_usage({"export-key", "--ca-key", ca_pem, "--ca-key", ca_pem});
        expect_usage({"export-key", "--reader", kReader, "--reader", kReader});
        expect_usage({"export-key", "--print-kind", "--print-kind"});
        expect_usage({"export-key", "--unknown"});
        expect_usage({"prove", emv_vectors::nonce, "--print-kind"});
        expect_usage({"prove", emv_vectors::nonce, "--ca-key"});

        // Missing or malformed --ca-key PEM throws before touching a reader.
        for (const auto& invalid_ca : {missing_pem, bad_pem}) {
            bool threw = false;
            try {
                static_cast<void>(run({"export-key", "--ca-key", invalid_ca}));
            } catch (const std::runtime_error& error) {
                threw = invalid_ca == bad_pem
                        || error.what() == "Could not open EMV CA public key file: "
                                               + std::generic_category().message(ENOENT);
            }
            require(threw && reader_enumerations == 0 && card_sessions == 0,
                    "Invalid --ca-key file must fail before touching PC/SC");
        }

        test_transit_ca();

        // Custom --ca-key overrides emv_cli_authority for synthetic CA index 0x7F on both profiles,
        // and --print-kind reports the exact canonical credential kind on stderr.
        for (const auto& [profile, expected_kind, expected_tag] :
             {std::tuple{Profile::mastercard_cda, "emv-mastercard-cda", "pyloros-emv1-cda "},
              std::tuple{Profile::visa_fdda, "emv-visa-fdda", "pyloros-emv1-fdda "}}) {
            current_profile = profile;
            const auto exported = run({"export-key", "--ca-key", ca_pem, "--print-kind", "--reader", kReader});
            const std::string expected_err =
                "EMV card key: 1536 bits RSA.\nEMV credential kind: " + std::string(expected_kind) + "\n";
            require(exported.status == 0 && exported.out == expected_icc_pem && exported.err == expected_err
                        && card_sessions == 1,
                    "export-key with --ca-key and --print-kind returned unexpected output");

            const auto proved = run({"prove", emv_vectors::nonce, "--ca-key", ca_pem, "--reader", kReader});
            require(proved.status == 0 && proved.out.starts_with(expected_tag) && proved.err.empty()
                        && card_sessions == 1,
                    "prove with --ca-key failed");
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
