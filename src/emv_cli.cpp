#include "emv_cli.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/emv.hpp"
#include "pyloros/pcsc.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>

namespace pyloros {
namespace {

using emv::Bytes;
using emv::Challenge;
using emv::Profile;
using emv::Proof;

void require(bool condition, std::string_view message)
{
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

std::string hex(std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result(bytes.size() * 2, '0');
    auto* const output = result.data();
    const auto* const input = bytes.data();
    const auto* const alphabet = digits.data();
    for (std::size_t pos = 0; pos < bytes.size(); ++pos) {
        output[pos * 2] = alphabet[input[pos] >> 4];
        output[pos * 2 + 1] = alphabet[input[pos] & 15];
    }
    return result;
}

Bytes unhex(std::string_view value)
{
    require(value.size() % 2 == 0, "Invalid hexadecimal length");
    Bytes result;
    for (std::size_t pos = 0; pos < value.size(); pos += 2) {
        unsigned number = 0;
        const auto* start = value.data() + pos;
        const auto [end, error] = std::from_chars(start, start + 2, number, 16);
        require(error == std::errc{}, "Invalid hexadecimal value");
        require(end == start + 2, "Invalid hexadecimal value");
        result.push_back(static_cast<std::uint8_t>(number));
    }
    return result;
}

Challenge parse_challenge(std::string_view input)
{
    require(input.size() == 8, "An EMV challenge is eight hexadecimal digits");
    const auto bytes = unhex(input);
    Challenge challenge{};
    std::ranges::copy(bytes, challenge.begin());
    return challenge;
}

Challenge random_challenge()
{
    Challenge challenge{};
    require(RAND_bytes(challenge.data(), static_cast<int>(challenge.size())) == 1,
            "Could not generate an EMV challenge");
    return challenge;
}

std::string read_input(std::string_view filename)
{
    constexpr std::size_t limit = 4096;
    std::ifstream input(std::filesystem::path(filename), std::ios::binary);
    require(input.is_open(), "Could not open the EMV input file");
    std::array<char, limit + 1> buffer{};
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    require(input.eof(), "Could not read the EMV input file or it exceeds 4096 bytes");
    return {buffer.data(), static_cast<std::size_t>(input.gcount())};
}

std::string format_proof(const Proof& proof)
{
    if (proof.profile == Profile::visa_fdda) {
        return "pyloros-emv1-fdda " + hex(proof.card_authentication_data) + " " + hex(proof.signature);
    }
    return "pyloros-emv1-cda " + hex(proof.signature);
}

Proof parse_proof(std::string_view text)
{
    std::istringstream input{std::string(text)};
    std::string tag, auth, signature, trailing;
    input >> tag;
    auto profile = Profile::mastercard_cda;
    if (tag == "pyloros-emv1-fdda") {
        profile = Profile::visa_fdda;
        require(static_cast<bool>(input >> auth), "Missing Visa fDDA context");
    } else {
        require(tag == "pyloros-emv1-cda", "Unknown EMV proof format");
    }
    require(static_cast<bool>(input >> signature), "Missing EMV signature");
    require(!(input >> trailing), "Extra data in the EMV proof");
    return {profile, unhex(signature), unhex(auth)};
}

int emv_help(std::ostream& err)
{
    err << "Usage:\n" << emv_usage;
    return 2;
}

} // namespace

int run_emv_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err,
                const emv::AuthorityLookup& lookup)
{
    if (args.empty()) {
        return emv_help(err);
    }

    const auto command = args.front();
    args = args.subspan(1);
    if (command == "challenge") {
        if (!args.empty()) {
            return emv_help(err);
        }
        out << hex(random_challenge()) << '\n';
        return 0;
    }
    if (command == "verify") {
        if (args.size() != 3) {
            return emv_help(err);
        }
        const auto key = emv::read_public_key(read_input(args[0]));
        const auto challenge = parse_challenge(args[1]);
        emv::verify_challenge(key, challenge, parse_proof(read_input(args[2])));
        out << "EMV challenge signature verified.\n";
        return 0;
    }

    Challenge challenge{};
    const auto prove = command == "prove";
    if (prove) {
        if (args.empty()) {
            return emv_help(err);
        }
        challenge = parse_challenge(args.front());
        args = args.subspan(1);
    } else if (command != "export-key") {
        return emv_help(err);
    } else {
        challenge = random_challenge();
    }

    std::optional<std::string> requested;
    if (args.size() == 2 && args[0] == "--reader" && !args[1].empty()) {
        requested = args[1];
    } else if (!args.empty()) {
        return emv_help(err);
    }
    const auto reader = select_reader(list_readers(), requested);
    with_card(reader, [&](const ApduExchange& exchange) {
        if (prove) {
            out << format_proof(emv::request_proof(exchange, challenge, lookup)) << '\n';
        } else {
            const auto key = emv::extract_public_key(exchange, challenge, lookup);
            out << emv::write_public_key(key);
            err << "EMV card key: " << emv::rsa_key_bits(key) << " bits RSA.\n";
        }
    });
    require(static_cast<bool>(out), "Could not write the EMV result");
    return 0;
}

} // namespace pyloros
