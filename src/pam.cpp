#include "bindings.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"
#include "pyloros/token.hpp"

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <syslog.h>

#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

struct ModuleOptions {
    std::optional<std::string> reader;
    std::optional<std::string> remote_config_path;
};

ModuleOptions parse_module_options(int argc, const char** argv)
{
    if (argc == 0) {
        return {};
    }
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) {
        throw std::invalid_argument("Invalid PAM module arguments");
    }
    const std::string_view argument(argv[0]);
    constexpr std::string_view reader_prefix = "reader=";
    if (argument.starts_with(reader_prefix)) {
        const auto value = argument.substr(reader_prefix.size());
        if (value.empty()) {
            throw std::invalid_argument("Expected a nonempty reader option");
        }
        return {std::string(value), std::nullopt};
    }
    constexpr std::string_view remote_prefix = "remote=";
    if (argument.starts_with(remote_prefix)) {
        const auto value = argument.substr(remote_prefix.size());
        if (value.empty() || value.front() != '/') {
            throw std::invalid_argument("Expected an absolute remote configuration path");
        }
        return {std::nullopt, std::string(value)};
    }
    throw std::invalid_argument("Expected a reader or remote PAM option");
}

void validate_enrolled_keys(std::span<const pyloros::token::EnrolledKey> keys)
{
    if (keys.empty()) {
        throw std::runtime_error("Account binding contains no enrolled keys");
    }
    for (const auto& entry : keys) {
        static_cast<void>(pyloros::token::write_public_key_pem(entry));
    }
}

int authenticate_remote_keys(std::string_view user,
                             std::span<const pyloros::token::EnrolledKey> keys,
                             const std::string& config_path,
                             const char*& failure_message)
{
    failure_message = "Cannot load the Pyloros remote reader configuration";
    const auto config = pyloros::remote_config::load_client_config(config_path);
    const auto credentials = pyloros::remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path);

    pyloros::remote_transport::ClientEndpoint endpoint;
    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = config.server_dns_name;
    endpoint.host_header = config.host_header;
    endpoint.credentials = credentials;

    const auto challenge = pyloros::piv::generate_challenge();
    const std::string target_user(user);
    const std::vector<pyloros::token::EnrolledKey> enrolled_keys(keys.begin(), keys.end());
    pyloros::remote_reader::PendingAttempt attempt(
        config.server_dns_name, target_user, enrolled_keys, challenge, config.timeout);

    failure_message = "Cannot contact the Pyloros remote reader";
    const auto result = pyloros::remote_transport::request_remote_proof(endpoint, attempt);
    if (result.http_status != 200) {
        throw std::runtime_error("Remote reader returned non-200 status");
    }
    failure_message = "Cannot verify the Pyloros token signature";
    if (!result.verified) {
        throw std::runtime_error("Remote token signature verification failed");
    }
    return PAM_SUCCESS;
}

int authenticate_local_keys(std::span<const pyloros::token::EnrolledKey> keys,
                            const std::optional<std::string>& requested_reader,
                            const char*& failure_message)
{
    failure_message = "Cannot read a card using the configured PC/SC readers";
    const auto reader = pyloros::select_reader(pyloros::list_readers(), requested_reader);
    const auto challenge = pyloros::piv::generate_challenge();
    pyloros::token::Proof proof;
    pyloros::with_card(reader, [&](const pyloros::ApduExchange& exchange) {
        proof = pyloros::token::sign_challenge(exchange, challenge);
    });
    failure_message = "Cannot verify the Pyloros token signature";
    if (!pyloros::token::verify_any_key(keys, challenge, proof)) {
        throw std::runtime_error("Token signature verification failed");
    }
    return PAM_SUCCESS;
}

} // namespace

extern "C" int pam_sm_authenticate(pam_handle_t* pamh, int, int argc, const char** argv)
{
    if (pamh == nullptr) {
        return PAM_AUTH_ERR;
    }
    const char* failure_message = "Invalid Pyloros PAM module options";
    try {
        const auto options = parse_module_options(argc, argv);
        const char* user = nullptr;
        if (pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || user == nullptr
            || !pyloros::detail::valid_account_name(user)) {
            return PAM_AUTH_ERR;
        }
        failure_message = "Cannot verify the Pyloros account binding";
        const auto binding = pyloros::load_binding(user);
        if (binding.kind == pyloros::BindingKind::none) {
            return PAM_AUTH_ERR;
        }
        if (options.remote_config_path.has_value()) {
            if (binding.kind != pyloros::BindingKind::keys) {
                failure_message = "Remote Pyloros mode requires a cryptographic key binding";
                throw std::runtime_error("Legacy UID binding is not allowed in remote mode");
            }
            validate_enrolled_keys(binding.keys);
            return authenticate_remote_keys(user, binding.keys, *options.remote_config_path, failure_message);
        }
        if (binding.kind == pyloros::BindingKind::keys) {
            validate_enrolled_keys(binding.keys);
            return authenticate_local_keys(binding.keys, options.reader, failure_message);
        }
        failure_message = "Cannot read a card using the configured PC/SC readers";
        const auto reader = pyloros::select_reader(pyloros::list_readers(), options.reader);
        const auto response = pyloros::read_uid_response(reader);
        const auto uid = std::span(response).first(pyloros::uid_length(response));
        failure_message = "Cannot verify the Pyloros account binding";
        return pyloros::matches_binding(user, uid) ? PAM_SUCCESS : PAM_AUTH_ERR;
    } catch (...) {
        pam_syslog(pamh, LOG_WARNING, "%s", failure_message);
        return PAM_AUTH_ERR;
    }
}

extern "C" int pam_sm_setcred(pam_handle_t* pamh, int, int argc, const char** argv)
{
    // This mechanism creates no process or session credentials.
    try {
        static_cast<void>(parse_module_options(argc, argv));
        return pamh != nullptr ? PAM_SUCCESS : PAM_CRED_ERR;
    } catch (...) {
        return PAM_CRED_ERR;
    }
}
