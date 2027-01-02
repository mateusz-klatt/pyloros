#include "hello_cli.hpp"
#include "tls_credentials_guard.hpp"

#include "pyloros/hello.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_reader.hpp"

#include <algorithm>
#include <chrono>
#include <ostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace pyloros {
namespace {

constexpr std::chrono::milliseconds recommended_hello_client_timeout{40000};
constexpr std::string_view account_name_error =
    "Account names must be 1 to 32 ASCII letters, digits, underscores, dots or hyphens, "
    "starting with a letter, digit or underscore.\n";

int hello_help(std::ostream& err)
{
    err << "Usage:\n" << hello_usage;
    return 2;
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

const char* enroll_failure_message(int http_status, bool reserved, bool use_tpm) noexcept
{
    switch (http_status) {
    case 403:
        return reserved ? "Windows Hello registration was rejected at the reader."
                        : "Remote reader refused this host's client certificate.";
    case 409:
        return "Remote reader is busy with another approval request.";
    case 422:
        return "Remote reader policy does not allow Windows Hello for this host.";
    case 426:
        return use_tpm
            ? "Remote reader does not support Windows Hello + TPM approval (requires 1.7.0 with Pyloros.Tray TPM support)."
            : "Remote reader does not support Windows Hello approval (requires 1.6.0 with Pyloros.Tray).";
    case 503:
        return "Windows Hello is unavailable on the reader host.";
    case 504:
        return "Timed out waiting for Windows Hello registration approval.";
    default:
        return "Windows Hello registration exchange failed.";
    }
}

int run_hello_enroll(std::span<const std::string_view> args,
                     std::ostream& out,
                     std::ostream& err,
                     const HelloCliRuntime& runtime)
{
    std::string config_path;
    std::string user;
    bool tpm_flag = false;
    while (!args.empty()) {
        if (args.front() == "--config") {
            if (!config_path.empty() || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            config_path = std::string(args[1]);
            args = args.subspan(2);
        } else if (args.front() == "--user") {
            if (!user.empty() || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            user = std::string(args[1]);
            args = args.subspan(2);
        } else if (args.front() == "--tpm") {
            if (tpm_flag) {
                return hello_help(err);
            }
            tpm_flag = true;
            args = args.subspan(1);
        } else {
            return hello_help(err);
        }
    }
    if (config_path.empty() || user.empty()) {
        return hello_help(err);
    }
    if (!detail::valid_account_name(user)) {
        err << account_name_error;
        return 2;
    }

    require(runtime.effective_uid() == 0, "Windows Hello enrollment requires root privileges.");

    const auto config = remote_config::load_client_config(config_path);
    require(config.windows_hello != remote_config::WindowsHelloPolicy::off,
            "Windows Hello is disabled in this remote configuration (set windows_hello = optional or required).");
    const bool use_tpm = tpm_flag || config.windows_hello_tpm_required;
    const auto normalized_dns = hello::normalize_server_dns_name(config.server_dns_name);
    require(!runtime.find_record(user, normalized_dns).has_value(),
            "A Windows Hello key is already enrolled for this account and reader host; revoke it first.");

    if (config.timeout < recommended_hello_client_timeout) {
        err << "Warning: timeout_ms (" << config.timeout.count()
            << ") is below 40000 ms recommended for Windows Hello registration.\n";
    }

    const auto user_handle_seed = piv::generate_challenge();
    hello::Bytes user_handle(user_handle_seed.begin(), user_handle_seed.end());
    const auto prompt_cb = [&out, &user](const remote_transport::ApprovalPrompt& prompt) {
        const auto seconds = std::max<long long>(1, (prompt.remaining.count() + 999) / 1000);
        out << "Windows Hello registration code " << prompt.comparison_code
            << " via reader " << prompt.peer_host << " (" << seconds << "s) for account '" << user
            << "'. Approve in Pyloros.Tray only if the code and account match.\n";
        out.flush();
    };

    HelloKeyRecord record;
    record.account = user;
    record.server_dns_name = normalized_dns;
    record.rp_id = std::string(hello::default_rp_id);
    record.origin = std::string(hello::default_origin);

    if (use_tpm) {
        hello_protocol::HelloTpmEnrollEndpoint endpoint;
        endpoint.connect_host = config.connect_host;
        endpoint.port = config.port;
        endpoint.server_dns_name = normalized_dns;
        endpoint.host_header = config.host_header;
        endpoint.credentials = remote_config::load_tls_credentials(
            config.ca_cert_path, config.client_cert_path, config.client_key_path,
            remote_config::KeyFilePolicy::owner_only);
        const detail::TlsCredentialsGuard wipe_key{endpoint.credentials};
        if (!config.tpm_ek_ca_cert_path.empty()) {
            endpoint.trusted_ek_root_certs_der =
                remote_config::load_tpm_ek_root_certificates(config.tpm_ek_ca_cert_path);
        }
        endpoint.confirmed_ek_spki_sha256 = runtime.find_trusted_ek(normalized_dns);
        endpoint.account = user;
        endpoint.user_handle = user_handle;
        endpoint.registration_nonce = piv::generate_challenge();
        endpoint.confirmation_nonce = piv::generate_challenge();
        endpoint.timeout = config.timeout;
        endpoint.on_approval_prompt = prompt_cb;

        hello_protocol::HelloTpmEnrollExchangeResult exchange;
        try {
            exchange = runtime.request_tpm_enrollment(endpoint);
        } catch (const hello_protocol::UntrustedEndorsementKeyError& untrusted) {
            const auto ek_hex = remote_reader::fingerprint_hex(untrusted.ek_spki_sha256());
            throw std::runtime_error(
                "Reader TPM endorsement key is not confirmed (ek_spki_sha256=" + ek_hex
                + "). Compare this SHA-256 fingerprint with the value shown on the Windows reader computer, "
                + "then run: pylorosctl hello trust-ek --server " + normalized_dns + " --ek-sha256 " + ek_hex);
        }
        if (exchange.http_status != 200 || !exchange.completed) {
            throw std::runtime_error(enroll_failure_message(exchange.http_status, exchange.reserved, true));
        }

        record.server_spki_sha256 = exchange.server_spki_sha256;
        record.user_handle = std::move(user_handle);
        record.credential_id = std::move(exchange.credential_id);
        record.public_key = exchange.public_key;
        record.policy = HelloKeyPolicy::hello_tpm_1_7;
        record.tpm_public_key = exchange.tpm_public_key;
        record.tpm_ek_spki_sha256 = exchange.ek_spki_sha256;

        const auto generation = runtime.enroll_record(record);
        out << "Windows Hello and TPM approval keys enrolled for '" << user << "' on reader '"
            << normalized_dns << "' (generation " << generation << ").\n";
        return 0;
    }

    hello_protocol::HelloEnrollEndpoint endpoint;
    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = normalized_dns;
    endpoint.host_header = config.host_header;
    endpoint.credentials = remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path,
        remote_config::KeyFilePolicy::owner_only);
    const detail::TlsCredentialsGuard wipe_key{endpoint.credentials};
    endpoint.account = user;
    endpoint.user_handle = user_handle;
    endpoint.registration_nonce = piv::generate_challenge();
    endpoint.confirmation_nonce = piv::generate_challenge();
    endpoint.timeout = config.timeout;
    endpoint.on_approval_prompt = prompt_cb;

    const auto exchange = runtime.request_enrollment(endpoint);
    if (exchange.http_status != 200 || !exchange.completed) {
        throw std::runtime_error(enroll_failure_message(exchange.http_status, exchange.reserved, false));
    }

    record.server_spki_sha256 = exchange.server_spki_sha256;
    record.user_handle = std::move(user_handle);
    record.credential_id = exchange.credential_id;
    record.public_key = exchange.public_key;
    record.policy = HelloKeyPolicy::hello_1_6;

    const auto generation = runtime.enroll_record(record);
    out << "Windows Hello key enrolled for '" << user << "' on reader '"
        << normalized_dns << "' (generation " << generation << ").\n";
    return 0;
}

int run_hello_list(std::span<const std::string_view> args,
                   std::ostream& out,
                   std::ostream& err,
                   const HelloCliRuntime& runtime)
{
    if (args.size() != 2 || args[0] != "--user" || args[1].empty()) {
        return hello_help(err);
    }
    const auto user = args[1];
    if (!detail::valid_account_name(user)) {
        err << account_name_error;
        return 2;
    }

    const auto records = runtime.load_records(user);
    if (records.empty()) {
        out << "No Windows Hello keys enrolled for '" << user << "'.\n";
        return 0;
    }
    for (std::size_t i = 0; i < records.size(); ++i) {
        const auto& rec = records[i];
        const bool is_tpm = (rec.policy == HelloKeyPolicy::hello_tpm_1_7);
        out << '[' << (i + 1) << "] " << rec.server_dns_name
            << " policy=" << (is_tpm ? "hello-tpm-1.7" : "hello-1.6")
            << " generation=" << rec.generation
            << " server_spki_sha256=" << remote_reader::fingerprint_hex(rec.server_spki_sha256);
        if (is_tpm) {
            out << " ek_spki_sha256=" << remote_reader::fingerprint_hex(*rec.tpm_ek_spki_sha256);
        }
        out << '\n';
    }
    return 0;
}

int run_hello_trust_ek(std::span<const std::string_view> args,
                       std::ostream& out,
                       std::ostream& err,
                       const HelloCliRuntime& runtime)
{
    std::string server;
    std::string ek_hex;
    while (!args.empty()) {
        if (args.front() == "--server") {
            if (!server.empty() || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            server = std::string(args[1]);
            args = args.subspan(2);
        } else if (args.front() == "--ek-sha256") {
            if (!ek_hex.empty() || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            ek_hex = std::string(args[1]);
            args = args.subspan(2);
        } else {
            return hello_help(err);
        }
    }
    if (server.empty() || ek_hex.empty()) {
        return hello_help(err);
    }
    const auto normalized = hello::normalize_server_dns_name(server);
    const auto digest = remote_reader::parse_fingerprint_hex(ek_hex);
    require(runtime.effective_uid() == 0, "Confirming a TPM endorsement key requires root privileges.");
    runtime.trust_ek(normalized, digest);
    out << "Trusted TPM endorsement key for reader '" << normalized
        << "' (ek_spki_sha256=" << remote_reader::fingerprint_hex(digest) << ").\n";
    return 0;
}

int run_hello_untrust_ek(std::span<const std::string_view> args,
                         std::ostream& out,
                         std::ostream& err,
                         const HelloCliRuntime& runtime)
{
    if (args.size() != 2 || args[0] != "--server" || args[1].empty()) {
        return hello_help(err);
    }
    const auto normalized = hello::normalize_server_dns_name(args[1]);
    require(runtime.effective_uid() == 0, "Removing a trusted TPM endorsement key requires root privileges.");
    const bool removed = runtime.untrust_ek(normalized);
    require(removed, "No trusted TPM endorsement key configured for this reader host.");
    out << "Removed trusted TPM endorsement key for reader '" << normalized << "'.\n";
    return 0;
}

int run_hello_list_eks(std::span<const std::string_view> args,
                       std::ostream& out,
                       std::ostream& err,
                       const HelloCliRuntime& runtime)
{
    if (!args.empty()) {
        return hello_help(err);
    }
    const auto entries = runtime.load_trusted_eks();
    if (entries.empty()) {
        out << "No trusted TPM endorsement keys configured.\n";
        return 0;
    }
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& item = entries[i];
        out << '[' << (i + 1) << "] " << item.server_dns_name
            << " ek_spki_sha256=" << remote_reader::fingerprint_hex(item.ek_spki_sha256) << '\n';
    }
    return 0;
}

int run_hello_revoke(std::span<const std::string_view> args,
                     std::ostream& out,
                     std::ostream& err,
                     const HelloCliRuntime& runtime)
{
    std::string user;
    std::optional<std::string> server;
    bool revoke_all = false;
    while (!args.empty()) {
        if (args.front() == "--user") {
            if (!user.empty() || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            user = std::string(args[1]);
            args = args.subspan(2);
        } else if (args.front() == "--server") {
            if (server.has_value() || revoke_all || args.size() < 2 || args[1].empty()) {
                return hello_help(err);
            }
            server = std::string(args[1]);
            args = args.subspan(2);
        } else if (args.front() == "--all") {
            if (revoke_all || server.has_value()) {
                return hello_help(err);
            }
            revoke_all = true;
            args = args.subspan(1);
        } else {
            return hello_help(err);
        }
    }
    if (user.empty() || (!revoke_all && !server.has_value())) {
        return hello_help(err);
    }
    if (!detail::valid_account_name(user)) {
        err << account_name_error;
        return 2;
    }

    std::string normalized_server;
    if (server.has_value()) {
        normalized_server = hello::normalize_server_dns_name(*server);
    }

    require(runtime.effective_uid() == 0, "Windows Hello revocation requires root privileges.");

    if (revoke_all) {
        const auto removed = runtime.revoke_all_records(user);
        require(removed > 0, "No Windows Hello keys enrolled for this account.");
        out << "Revoked all Windows Hello keys (" << removed << ") for '" << user << "'.\n";
        return 0;
    }

    const bool removed = runtime.revoke_record(user, normalized_server);
    require(removed, "No Windows Hello key enrolled for this account and reader host.");
    out << "Revoked Windows Hello key for '" << user << "' on reader '" << normalized_server << "'.\n";
    return 0;
}

} // namespace

std::uint64_t default_enroll_hello_record(const HelloKeyRecord& record)
{
    return enroll_hello_record(record, true);
}

void default_trust_endorsement_key(std::string_view server_dns_name, const hello::Digest& ek_spki_sha256)
{
    return trust_endorsement_key(server_dns_name, ek_spki_sha256, true);
}

int run_hello_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  const HelloCliRuntime& runtime)
{
    if (args.empty()) {
        return hello_help(err);
    }
    const auto subcommand = args.front();
    const auto rest = args.subspan(1);
    if (subcommand == "enroll") {
        return run_hello_enroll(rest, out, err, runtime);
    }
    if (subcommand == "list") {
        return run_hello_list(rest, out, err, runtime);
    }
    if (subcommand == "revoke") {
        return run_hello_revoke(rest, out, err, runtime);
    }
    if (subcommand == "trust-ek") {
        return run_hello_trust_ek(rest, out, err, runtime);
    }
    if (subcommand == "untrust-ek") {
        return run_hello_untrust_ek(rest, out, err, runtime);
    }
    if (subcommand == "list-eks") {
        return run_hello_list_eks(rest, out, err, runtime);
    }
    return hello_help(err);
}

int run_hello_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err)
{
    return run_hello_cli(args, out, err, HelloCliRuntime{});
}

} // namespace pyloros
