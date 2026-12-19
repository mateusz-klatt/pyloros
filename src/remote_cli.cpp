#include "remote_cli.hpp"
#include "tls_credentials_guard.hpp"

#include "pyloros/piv.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/token.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <ostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace pyloros {
namespace {

constexpr std::size_t max_public_key_file_bytes = 4096;

struct KeySpec {
    std::string kind_text;
    std::string path;
};

struct RemoteVerifyOptions {
    std::string config_path;
    std::string user{"pyloros-cli"};
    bool has_user{false};
    std::vector<KeySpec> keys;
};

int remote_help(std::ostream& err)
{
    err << "Usage:\n" << remote_usage;
    return 2;
}

bool parse_check_config_options(std::span<const std::string_view> args, std::string& config_path)
{
    if (args.size() != 2 || args[0] != "--config" || args[1].empty()) {
        return false;
    }
    config_path = std::string(args[1]);
    return true;
}

bool append_key_spec(std::string_view spec, std::vector<KeySpec>& keys)
{
    if (keys.size() >= remote_reader::max_enrolled_keys) {
        return false;
    }
    const auto colon = spec.find(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= spec.size()) {
        return false;
    }
    keys.push_back(KeySpec{std::string(spec.substr(0, colon)), std::string(spec.substr(colon + 1))});
    return true;
}

bool consume_verify_option(std::span<const std::string_view>& args, RemoteVerifyOptions& options)
{
    if (args.size() < 2 || args[1].empty()) {
        return false;
    }
    const auto flag = args[0];
    const auto value = args[1];
    args = args.subspan(2);
    if (flag == "--config") {
        if (!options.config_path.empty()) {
            return false;
        }
        options.config_path = std::string(value);
        return true;
    }
    if (flag == "--key") {
        return append_key_spec(value, options.keys);
    }
    if (flag == "--user") {
        if (options.has_user) {
            return false;
        }
        options.user = std::string(value);
        options.has_user = true;
        return true;
    }
    return false;
}

bool parse_verify_options(std::span<const std::string_view> args, RemoteVerifyOptions& options)
{
    while (!args.empty()) {
        if (!consume_verify_option(args, options)) {
            return false;
        }
    }
    return !options.config_path.empty() && !options.keys.empty();
}

void read_key_pem_file(std::string_view filename, std::string& pem_out)
{
    std::ifstream stream(std::filesystem::path(filename), std::ios::binary);
    if (!stream.is_open()) {
        throw std::runtime_error("Could not open public key file");
    }
    pem_out.assign(max_public_key_file_bytes + 1, '\0');
    stream.read(pem_out.data(), static_cast<std::streamsize>(pem_out.size()));
    if (!stream.eof()) {
        throw std::runtime_error("Public key file exceeds 4096 bytes");
    }
    pem_out.resize(static_cast<std::size_t>(stream.gcount()));
}

void load_enrolled_keys(std::span<const KeySpec> specs, std::vector<token::EnrolledKey>& keys_out)
{
    keys_out.clear();
    keys_out.reserve(specs.size());
    std::string pem;
    for (const auto& spec : specs) {
        const auto kind = token::parse_kind(spec.kind_text);
        read_key_pem_file(spec.path, pem);
        keys_out.push_back(token::parse_public_key_pem(kind, pem));
    }
}

remote_reader::TlsCredentials load_client_credentials(const remote_config::ClientConfig& config)
{
    remote_config::require_absolute_client_paths(config);
    return remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path,
        remote_config::KeyFilePolicy::owner_only);
}

int run_remote_check_config(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    std::string config_path;
    if (!parse_check_config_options(args, config_path)) {
        return remote_help(err);
    }
    const auto config = remote_config::load_client_config(config_path);
    auto credentials = load_client_credentials(config);
    const detail::TlsCredentialsGuard wipe_key{credentials};
    out << "Remote client configuration OK (connect " << config.connect_host << ':' << config.port
        << ", server " << config.server_dns_name << ", timeout " << config.timeout.count() << " ms).\n";
    return 0;
}

int run_remote_verify(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    RemoteVerifyOptions options;
    if (!parse_verify_options(args, options)) {
        return remote_help(err);
    }
    std::vector<token::EnrolledKey> keys;
    load_enrolled_keys(options.keys, keys);
    remote_reader::TokenKindMask allowed_token_kinds = 0;
    for (const auto& key : keys) {
        allowed_token_kinds |= remote_reader::token_kind_bit(key.kind);
    }

    const auto config = remote_config::load_client_config(options.config_path);
    remote_transport::ClientEndpoint endpoint;
    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = config.server_dns_name;
    endpoint.host_header = config.host_header;
    endpoint.credentials = load_client_credentials(config);
    endpoint.allowed_token_kinds = allowed_token_kinds;
    const detail::TlsCredentialsGuard wipe_key{endpoint.credentials};
    endpoint.on_approval_prompt = [&out](const remote_transport::ApprovalPrompt& prompt) {
        const auto seconds = std::max<long long>(1, (prompt.remaining.count() + 999) / 1000);
        out << "Approval code " << prompt.comparison_code
            << " for " << prompt.peer_host
            << " (" << seconds << "s). Compare your host alias and this code at the proxy.\n";
        out.flush();
    };

    const auto challenge = piv::generate_challenge();
    remote_reader::PendingAttempt attempt(config.server_dns_name, options.user, keys, challenge, config.timeout);
    const auto result = remote_transport::request_remote_proof(endpoint, attempt);
    if (result.http_status == 422) {
        err << "pylorosctl: Remote reader refused the requested token profile (HTTP 422).\n";
        return 1;
    }
    if (result.http_status != 200) {
        err << "pylorosctl: Remote reader returned HTTP " << result.http_status << ".\n";
        return 1;
    }
    if (!result.verified) {
        err << "pylorosctl: Remote token signature verification failed.\n";
        return 1;
    }
    out << "Remote proof verified (" << token::kind_name(*result.token_kind) << ").\n";
    return 0;
}

} // namespace

int run_remote_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    if (args.empty()) {
        return remote_help(err);
    }
    const auto subcommand = args.front();
    const auto rest = args.subspan(1);
    if (subcommand == "check-config") {
        return run_remote_check_config(rest, out, err);
    }
    if (subcommand == "verify") {
        return run_remote_verify(rest, out, err);
    }
    return remote_help(err);
}

} // namespace pyloros
