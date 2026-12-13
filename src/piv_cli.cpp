#include "piv_cli.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"

#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>

namespace pyloros {
namespace {

struct PivOptions {
    std::optional<std::string> reader;
    bool print_kind{false};
};

int piv_help(std::ostream& err)
{
    err << "Usage:\n" << piv_usage;
    return 2;
}

bool parse_export_options(std::span<const std::string_view> args, PivOptions& options)
{
    while (!args.empty()) {
        const auto flag = args.front();
        if (flag == "--reader") {
            if (options.reader.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.reader = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--print-kind") {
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

} // namespace

int run_piv_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.empty() || args.front() != "export-key") {
        return piv_help(err);
    }

    PivOptions options;
    if (!parse_export_options(args.subspan(1), options)) {
        return piv_help(err);
    }

    const auto reader = select_reader(list_readers(), options.reader);
    piv::P256PublicKey exported{};
    with_card(reader, [&](const ApduExchange& exchange) {
        exported = piv::export_public_key(exchange);
    });
    out << piv::write_public_key_pem(exported);
    err << "PIV card key: P-256 (slot 9E).\n";
    if (options.print_kind) {
        err << "PIV credential kind: piv-p256\n";
    }
    if (!static_cast<bool>(out)) {
        throw std::runtime_error("Could not write the PIV result");
    }
    return 0;
}

} // namespace pyloros
