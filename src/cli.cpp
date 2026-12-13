#include "cli.hpp"
#include "emv_cli.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#endif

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
        } else if (args.size() >= 2 && args[0] == "enroll" && !args[1].starts_with('-')) {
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
        const auto response = read_uid_response(reader);
        const auto length = uid_length(response);
#ifdef __linux__
        if (user) {
            enroll_binding(*user, std::span(response).first(length));
            out << "Card enrolled.\n";
            return 0;
        }
#endif
        out << "UID read successfully (" << length << " bytes).\n";
        return 0;
    } catch (const std::exception& e) {
        err << "pylorosctl: " << e.what() << '\n';
        return 1;
    }
}

} // namespace pyloros
