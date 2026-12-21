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

struct CardOptions {
    std::optional<std::string> reader;
    std::optional<std::string> ca_key_path;
    bool print_kind{false};
};

bool parse_card_options(std::span<const std::string_view> args, bool allow_print_kind,
                        CardOptions& options)
{
    while (!args.empty()) {
        const auto flag = args.front();
        if (flag == "--reader") {
            if (options.reader.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.reader = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--ca-key") {
            if (options.ca_key_path.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.ca_key_path = std::string(args[1]);
            args = args.subspan(2);
        } else if (allow_print_kind && flag == "--print-kind") {
            if (options.print_kind) {
                return false;
            }
            options.print_kind = true;
            args = args.subspan(1);
        } else {
            return false;
        }
    }
    return true;
}

std::string_view emv_credential_kind(Profile profile)
{
    return profile == Profile::visa_fdda ? "emv-visa-fdda" : "emv-mastercard-cda";
}

void write_extracted_key(const emv::ExtractedKey& extracted, bool print_kind,
                         std::ostream& out, std::ostream& err)
{
    out << emv::write_public_key(extracted.public_key);
    err << "EMV card key: " << emv::rsa_key_bits(extracted.public_key) << " bits RSA.\n";
    if (print_kind) {
        err << "EMV credential kind: " << emv_credential_kind(extracted.profile) << '\n';
    }
}

int run_emv_card_command(bool prove, std::span<const std::string_view> args, std::ostream& out,
                         std::ostream& err, const emv::AuthorityLookup& lookup)
{
    Challenge challenge{};
    if (prove) {
        if (args.empty()) {
            return emv_help(err);
        }
        challenge = parse_challenge(args.front());
        args = args.subspan(1);
    } else {
        challenge = random_challenge();
    }

    CardOptions options;
    if (!parse_card_options(args, !prove, options)) {
        return emv_help(err);
    }
    emv::AuthorityLookup active_lookup = lookup;
    if (options.ca_key_path.has_value()) {
        const auto ca_key = emv::read_public_key(read_input(*options.ca_key_path));
        active_lookup = [ca_key](Profile, std::span<const std::uint8_t>) { return ca_key; };
    }
    const auto reader = select_reader(list_readers(), options.reader);
    with_card(reader, [&](const ApduExchange& exchange) {
        if (prove) {
            out << format_proof(emv::request_proof(exchange, challenge, active_lookup)) << '\n';
            return;
        }
        write_extracted_key(emv::extract_key(exchange, challenge, active_lookup),
                            options.print_kind, out, err);
    });
    require(static_cast<bool>(out), "Could not write the EMV result");
    return 0;
}

} // namespace

emv::RsaPublicKey emv_cli_authority(Profile profile, std::span<const std::uint8_t> index)
{
    if (profile != Profile::visa_fdda || index.size() != 1 || index.front() != 0x10) {
        return emv::demo_authority(profile, index);
    }
    // Visa VSDC CA Public Keys, October 2026, Table 3. Payment terminal use
    // is restricted to transit fare gates. Keep this key out of default trust.
    constexpr std::string_view modulus =
        "E9E77CD1BAB4885B6609D792DF96C600653DDF0A728983F7B4E46CBA5332BC02"
        "6BA4FB1C1A6DC562EAADCF2A8AE987788B3680F176A21EE087327DB745DD902E"
        "4A27339BBF22A678B53CCEE23B36DCA238DB8EA3A6C3082CC4D1144CDE2793A2"
        "292E923D0C941068C5C67A8CE72D94AA96D0CFDB181E99609E0CD0731466CF2D"
        "20B65ADBAB676A6997A3EF10A5B6C8870DE21AE97803B6F71B9F1F25DF53D62B"
        "055176CF32B2ACC3644F2350F73816F3D14C1FB6D8D30695E36F377AB0F4456D";
    emv::RsaPublicKey key;
    key.modulus = unhex(modulus);
    key.exponent = {3};
    return key;
}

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
    if (command == "prove" || command == "export-key") {
        return run_emv_card_command(command == "prove", args, out, err, lookup);
    }
    return emv_help(err);
}

} // namespace pyloros
