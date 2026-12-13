#include "piv_cli.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using pyloros::piv::Bytes;

const std::string kReader = "ACS ACR1252 1S CL Reader PICC 0";
unsigned int reader_enumerations = 0;
unsigned int card_sessions = 0;
Bytes mock_metadata_response;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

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
    const int status = pyloros::run_piv_cli(std::span(args.begin(), args.size()), out, err);
    return {status, out.str(), err.str()};
}

void expect_usage(std::initializer_list<std::string_view> args)
{
    const auto res = run(args);
    require(res.status == 2 && res.out.empty() && res.err.starts_with("Usage:\n")
                && reader_enumerations == 0 && card_sessions == 0,
            "Invalid piv CLI arguments must print usage without opening PC/SC");
}

std::string to_pem(EVP_PKEY* key)
{
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
    require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to encode PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    require(size > 0, "Empty PEM");
    return {data, static_cast<std::size_t>(size)};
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
    const auto select_cmd = piv::build_select_command();
    const auto get_cert_cmd = piv::build_get_card_auth_cert_command();
    const auto get_meta_cmd = piv::build_get_slot_metadata_command();
    use([&](std::span<const std::uint8_t> cmd) -> Bytes {
        if (std::ranges::equal(cmd, select_cmd)) {
            return {0x90, 0x00};
        }
        if (std::ranges::equal(cmd, get_cert_cmd)) {
            return {0x6a, 0x82};
        }
        require(std::ranges::equal(cmd, get_meta_cmd), "Unexpected PIV APDU");
        return mock_metadata_response;
    });
}

} // namespace pyloros

int main()
{
    try {
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
        require(key != nullptr, "Failed to generate P-256 test key");
        const auto expected_pem = to_pem(key.get());
        const auto pub = pyloros::piv::read_public_key_pem(expected_pem);

        // Build Yubico GET METADATA response: 01 01 11 04 43 86 41 <65-byte point> 90 00.
        mock_metadata_response = {0x01, 0x01, 0x11, 0x04, 0x43, 0x86, 0x41};
        mock_metadata_response.insert(mock_metadata_response.end(), pub.begin(), pub.end());
        mock_metadata_response.push_back(0x90);
        mock_metadata_response.push_back(0x00);

        // Usage and option validation before opening PC/SC.
        expect_usage({});
        expect_usage({"unknown"});
        expect_usage({"export-key", "--reader"});
        expect_usage({"export-key", "--reader", ""});
        expect_usage({"export-key", "--reader", kReader, "--reader", kReader});
        expect_usage({"export-key", "--print-kind", "--print-kind"});
        expect_usage({"export-key", "--unknown"});

        // Default export-key without --print-kind.
        const auto plain = run({"export-key"});
        require(plain.status == 0 && plain.out == expected_pem
                    && plain.err == "PIV card key: P-256 (slot 9E).\n" && card_sessions == 1,
                "piv export-key output mismatch");

        // Export-key with --reader and --print-kind.
        const auto with_kind = run({"export-key", "--reader", kReader, "--print-kind"});
        require(with_kind.status == 0 && with_kind.out == expected_pem
                    && with_kind.err == "PIV card key: P-256 (slot 9E).\nPIV credential kind: piv-p256\n"
                    && card_sessions == 1,
                "piv export-key --print-kind output mismatch");

        // Output stream write error throws cleanly.
        {
            std::ostringstream bad_out;
            bad_out.setstate(std::ios::badbit);
            std::ostringstream err;
            const std::array<std::string_view, 1> args{"export-key"};
            bool threw = false;
            try {
                static_cast<void>(pyloros::run_piv_cli(args, bad_out, err));
            } catch (const std::runtime_error&) {
                threw = true;
            }
            require(threw, "Failed stdout write did not throw");
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
