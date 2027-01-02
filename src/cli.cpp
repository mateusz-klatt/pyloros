#include "cli.hpp"
#include "doctor_cli.hpp"
#include "emv_cli.hpp"
#include "piv_cli.hpp"
#include "pki_cli.hpp"
#include "proxy_cli.hpp"
#include "remote_cli.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#include "bindings_cli.hpp"
#include "deadline_cli.hpp"
#include "hello_cli.hpp"
#include "input_file.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"
#endif

#include <algorithm>
#include <array>
#include <exception>
#include <optional>
#include <ostream>
#include <string>

namespace pyloros {
namespace {

#ifndef PYLOROS_VERSION
#define PYLOROS_VERSION "0.0.0"
#endif

constexpr std::string_view general_usage =
    "Usage: pylorosctl [<command>] --help\n"
    "       pylorosctl --version\n";
constexpr std::string_view readers_usage =
    "       pylorosctl readers\n";
constexpr std::string_view uid_usage =
    "       pylorosctl uid [--reader <exact PC/SC name>]\n";
#ifdef __linux__
constexpr std::string_view enroll_usage =
    "       pylorosctl enroll <user> [--reader <exact PC/SC name>]\n";
constexpr std::string_view enroll_piv_usage =
    "       pylorosctl enroll-piv <user> <public-key.pem> [--reader <exact PC/SC name>]\n";
constexpr std::string_view enroll_key_usage =
    "       pylorosctl enroll-key <user> <piv-p256|emv-mastercard-cda|emv-visa-fdda> <public-key.pem> [--add] [--offline | --reader <exact PC/SC name>]\n";
#endif

struct CommandUsage {
    std::string_view command;
    std::string_view usage;
};

// Every command, in the order of --help.
constexpr auto command_usages = std::to_array<CommandUsage>({
    {"readers", readers_usage},
    {"uid", uid_usage},
#ifdef __linux__
    {"enroll", enroll_usage},
    {"enroll-piv", enroll_piv_usage},
    {"enroll-key", enroll_key_usage},
    {"list-keys", list_keys_usage},
    {"revoke-key", revoke_key_usage},
    {"hello", hello_usage},
#endif
    {"doctor", doctor_usage},
    {"serve-proxy", proxy_usage},
    {"remote", remote_usage},
    {"pki", pki_usage},
#ifdef __linux__
    {"serve-deadline", deadline_usage},
#endif
    {"piv", piv_usage},
    {"emv", emv_usage},
});

void show_all_usages(std::ostream& stream)
{
    stream << general_usage;
    for (const auto& entry : command_usages) {
        stream << entry.usage;
    }
}

int usage_error(std::ostream& err, std::string_view usage)
{
    err << "Usage:\n" << usage;
    return 2;
}

bool is_help(std::string_view argument)
{
    return argument == "--help" || argument == "-h";
}

#ifdef __linux__
constexpr std::string_view account_name_error =
    "pylorosctl: Invalid account name. Use 1 to 32 ASCII letters, digits, "
    "underscores, dots or hyphens. Start with a letter, digit or underscore.\n";

void reject_random_uid(std::span<const std::uint8_t> response, const ApduExchange& exchange)
{
    const auto uid = response.first(uid_length(response));
    if (uid.size() != 4 || uid.front() != 0x08) {
        return;
    }

    // ACR1252U firmware 110.0+ returns ATQA, UID and SAK for Type A.
    // Type B returns a 12-byte ATQB instead. Older readers may reject the command.
    constexpr std::array<std::uint8_t, 5> get_picc_data{0xff, 0xca, 0x00, 0x02, 0x00};
    const auto data = exchange(get_picc_data);
    if (data.size() == 9 && data[7] == 0x90 && data[8] == 0x00
        && std::equal(uid.begin(), uid.end(), data.begin() + 2)) {
        throw std::runtime_error("This Type A card uses a random UID. Enroll a card with a stable UID.");
    }
}

int enroll_piv_command(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.size() < 2 || args[0].starts_with('-') || args[1].empty() || args[1].starts_with('-')) {
        return usage_error(err, enroll_piv_usage);
    }
    if (!detail::valid_account_name(args[0])) {
        err << account_name_error;
        return 2;
    }
    const auto user = args[0];
    const auto key_file = args[1];
    args = args.subspan(2);

    std::optional<std::string> requested;
    if (args.size() == 2 && args[0] == "--reader" && !args[1].empty()) {
        requested = args[1];
    } else if (!args.empty()) {
        return usage_error(err, enroll_piv_usage);
    }

    const auto public_key = piv::read_public_key_pem(detail::read_input_file(key_file, "public key file"));
    const auto reader = select_reader(list_readers(), requested);
    const auto challenge = piv::generate_challenge();
    with_card(reader, [&](const ApduExchange& exchange) {
        piv::authenticate(exchange, public_key, challenge);
    });
    enroll_piv_binding(user, public_key);
    out << "PIV key enrolled.\n";
    return 0;
}

int enroll_key_command(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.size() < 3 || args[0].starts_with('-') || args[1].starts_with('-')
        || args[2].empty() || args[2].starts_with('-')) {
        return usage_error(err, enroll_key_usage);
    }
    if (!detail::valid_account_name(args[0])) {
        err << account_name_error;
        return 2;
    }
    const auto user = args[0];
    const auto kind_text = args[1];
    const auto key_file = args[2];
    args = args.subspan(3);

    bool add_to_existing = false;
    bool offline = false;
    std::optional<std::string> requested;
    if (!args.empty() && args[0] == "--add") {
        add_to_existing = true;
        args = args.subspan(1);
    }
    if (args.size() == 1 && args[0] == "--offline") {
        offline = true;
    } else if (args.size() == 2 && args[0] == "--reader" && !args[1].empty()) {
        requested = args[1];
    } else if (!args.empty()) {
        return usage_error(err, enroll_key_usage);
    }

    const auto kind = token::parse_kind(kind_text);
    const auto enrolled = token::parse_public_key_pem(kind, detail::read_input_file(key_file, "public key file"));
    if (!offline) {
        const auto reader = select_reader(list_readers(), requested);
        const auto challenge = piv::generate_challenge();
        token::Proof proof;
        with_card(reader, [&](const ApduExchange& exchange) {
            proof = token::sign_challenge(exchange, challenge);
        });
        token::verify_proof(enrolled, challenge, proof);
    }
    enroll_key_binding(user, enrolled, add_to_existing);
    out << "Key enrolled (" << token::kind_name(kind) << ").\n";
    return 0;
}
#endif

// Only the word directly after the command or its subcommand asks for help. This also holds
// where a value belongs there: accounts and challenges never start with '-', and a file named
// -h can be written as ./-h. Further on, the word can be the value of an option. A command
// that verifies something must not report success then without doing it.
bool asks_for_help(std::span<const std::string_view> args)
{
    constexpr std::array<std::string_view, 5> with_subcommands{"emv", "hello", "piv", "pki", "remote"};
    const std::size_t position = std::ranges::find(with_subcommands, args.front()) == with_subcommands.end() ? 1 : 2;
    return args.size() > 1 && args.size() <= position + 1 && is_help(args.back());
}

std::optional<int> dispatch_subcommand(std::span<const std::string_view> args,
                                       std::ostream& out,
                                       std::ostream& err)
{
    const auto cmd = args.front();
    const auto rest = args.subspan(1);
    if (cmd == "emv") {
        return run_emv_cli(rest, out, err);
    }
    if (cmd == "doctor") {
        return run_doctor_cli(rest, out, err);
    }
    if (cmd == "piv") {
        return run_piv_cli(rest, out, err);
    }
    if (cmd == "pki") {
        return run_pki_cli(rest, out, err);
    }
    if (cmd == "serve-proxy") {
        return run_proxy_cli(rest, out, err);
    }
    if (cmd == "remote") {
        return run_remote_cli(rest, out, err);
    }
#ifdef __linux__
    if (cmd == "hello") {
        return run_hello_cli(rest, out, err);
    }
    if (cmd == "serve-deadline") {
        return run_deadline_cli(rest, out, err);
    }
    if (cmd == "list-keys") {
        return run_list_keys_cli(rest, out, err);
    }
    if (cmd == "revoke-key") {
        return run_revoke_key_cli(rest, out, err);
    }
    if (cmd == "enroll-piv") {
        return enroll_piv_command(rest, out, err);
    }
    if (cmd == "enroll-key") {
        return enroll_key_command(rest, out, err);
    }
#endif
    return std::nullopt;
}

} // namespace

int run_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.size() == 1 && is_help(args.front())) {
        show_all_usages(out);
        return 0;
    }
    if (args.size() == 1 && (args.front() == "--version" || args.front() == "-V")) {
        out << "pylorosctl " << PYLOROS_VERSION << '\n';
        return 0;
    }

    const auto command = std::ranges::find(
        command_usages, args.empty() ? std::string_view{} : args.front(), &CommandUsage::command);
    if (command == command_usages.end()) {
        show_all_usages(err);
        return 2;
    }
    if (asks_for_help(args)) {
        out << "Usage:\n" << command->usage;
        return 0;
    }

    try {
        if (const auto status = dispatch_subcommand(args, out, err)) {
            return *status;
        }
        if (args.size() == 1 && args.front() == "readers") {
            const auto readers = list_readers();
            if (readers.empty()) {
                out << "No PC/SC readers found.\n";
            }
            for (const auto& reader : readers) {
                out << reader << '\n';
            }
            return 0;
        }

#ifdef __linux__
        std::optional<std::string_view> user;
#endif
        if (args[0] == "uid") {
            args = args.subspan(1);
#ifdef __linux__
        } else if (args.size() >= 2 && args[0] == "enroll" && !args[1].starts_with('-')) {
            if (!detail::valid_account_name(args[1])) {
                err << account_name_error;
                return 2;
            }
            user = args[1];
            args = args.subspan(2);
#endif
        } else {
            return usage_error(err, command->usage);
        }

        std::optional<std::string> requested;
        if (args.size() == 2 && args[0] == "--reader" && !args[1].empty()) {
            requested = args[1];
        } else if (!args.empty()) {
            return usage_error(err, command->usage);
        }

        const auto reader = select_reader(list_readers(), requested);
#ifdef __linux__
        if (user) {
            const auto response = is_acr1252_reader(reader) ? read_uid_response(reader, reject_random_uid)
                                                           : read_uid_response(reader);
            enroll_binding(*user, std::span(response).first(uid_length(response)));
            out << "Card enrolled.\n";
            return 0;
        }
#endif
        const auto response = read_uid_response(reader);
        const auto length = uid_length(response);
        out << "UID read successfully (" << length << " bytes).\n";
        return 0;
    } catch (const std::exception& e) {
        err << "pylorosctl: " << e.what() << '\n';
        return 1;
    }
}

} // namespace pyloros
