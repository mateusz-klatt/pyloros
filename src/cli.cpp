#include "cli.hpp"
#include "emv_cli.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#endif

#include <algorithm>
#include <array>
#include <exception>
#include <optional>
#include <ostream>
#include <string>

namespace pyloros {
namespace {

constexpr std::string_view usage =
    "Usage: pylorosctl readers\n"
    "       pylorosctl uid [--reader <exact PC/SC name>]\n"
#ifdef __linux__
    "       pylorosctl enroll <user> [--reader <exact PC/SC name>]\n"
#endif
    "       pylorosctl --help\n";

#ifdef __linux__
std::vector<std::uint8_t> read_enrollment_uid(const std::string& reader)
{
    if (!is_acr1252_reader(reader)) {
        auto response = read_uid_response(reader);
        response.resize(uid_length(response));
        return response;
    }

    std::vector<std::uint8_t> uid;
    with_card(reader, [&](const ApduExchange& exchange) {
        constexpr std::array<std::uint8_t, 5> get_uid{0xff, 0xca, 0x00, 0x00, 0x00};
        uid = exchange(get_uid);
        uid.resize(uid_length(uid));
        if (uid.size() != 4 || uid.front() != 0x08) {
            return;
        }

        // ACR1252U firmware 110.0+ returns ATQA, UID and SAK for Type A.
        // Type B returns a 12-byte ATQB instead. Older readers may reject the command.
        constexpr std::array<std::uint8_t, 5> get_picc_data{0xff, 0xca, 0x00, 0x02, 0x00};
        const auto data = exchange(get_picc_data);
        if (data.size() == 9 && data[7] == 0x90 && data[8] == 0x00
            && std::equal(uid.begin(), uid.end(), data.begin() + 2)) {
            throw std::runtime_error(
                "This Type A card uses a random UID. Enroll a card with a stable UID.");
        }
    });
    return uid;
}
#endif

} // namespace

int run_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.size() == 1 && args.front() == "--help") {
        out << usage << emv_usage;
        return 0;
    }

    try {
        if (!args.empty() && args.front() == "emv") {
            return run_emv_cli(args.subspan(1), out, err);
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
        if (!args.empty() && args[0] == "uid") {
            args = args.subspan(1);
#ifdef __linux__
        } else if (args.size() >= 2 && args[0] == "enroll") {
            if (!detail::valid_account_name(args[1])) {
                err << "pylorosctl: Invalid account name. Use 1 to 32 ASCII letters, digits, "
                       "underscores, dots or hyphens. Start with a letter, digit or underscore.\n";
                return 2;
            }
            user = args[1];
            args = args.subspan(2);
#endif
        } else {
            err << usage;
            return 2;
        }

        std::optional<std::string> requested;
        if (args.size() == 2 && args[0] == "--reader" && !args[1].empty()) {
            requested = args[1];
        } else if (!args.empty()) {
            err << usage;
            return 2;
        }

        const auto reader = select_reader(list_readers(), requested);
#ifdef __linux__
        if (user) {
            enroll_binding(*user, read_enrollment_uid(reader));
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
