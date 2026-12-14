#include "bindings.hpp"
#include "deadline_supervisor.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"
#include "pyloros/token.hpp"

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <syslog.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::chrono::milliseconds min_local_timeout{100};
constexpr std::chrono::milliseconds max_local_timeout{60000};
constexpr std::chrono::milliseconds default_local_timeout{15000};

struct ModuleOptions {
    std::optional<std::string> reader;
    std::optional<std::string> remote_config_path;
    std::optional<std::string> supervisor_socket_path;
    std::chrono::milliseconds local_timeout{default_local_timeout};
};

void require_option(bool condition, const char* message)
{
    if (!condition) {
        throw std::invalid_argument(message);
    }
}

std::chrono::milliseconds parse_local_timeout(std::string_view value)
{
    std::int64_t ms = 0;
    const auto* const begin = value.data();
    const auto* const end = begin + value.size();
    const auto [ptr, ec] = std::from_chars(begin, end, ms);
    require_option(ec == std::errc{}, "Invalid timeout_ms PAM option");
    require_option(ptr == end, "Invalid timeout_ms PAM option");
    require_option(ms >= min_local_timeout.count(), "PAM timeout_ms below minimum");
    require_option(ms <= max_local_timeout.count(), "PAM timeout_ms exceeds maximum");
    return std::chrono::milliseconds(ms);
}

ModuleOptions parse_module_options(int argc, const char** argv)
{
    if (argc == 0) {
        return {};
    }
    require_option(argc > 0, "Invalid PAM module argument count");
    require_option(argc <= 2, "Too many PAM module arguments");
    require_option(argv != nullptr, "Missing PAM module argument vector");

    ModuleOptions options;
    bool has_timeout = false;
    for (int i = 0; i < argc; ++i) {
        require_option(argv[i] != nullptr, "Null PAM module argument");
        const std::string_view argument(argv[i]);
        constexpr std::string_view reader_prefix = "reader=";
        constexpr std::string_view remote_prefix = "remote=";
        constexpr std::string_view supervisor_prefix = "supervisor=";
        constexpr std::string_view timeout_prefix = "timeout_ms=";
        if (argument.starts_with(reader_prefix)) {
            const auto value = argument.substr(reader_prefix.size());
            require_option(!value.empty(), "Expected a nonempty reader option");
            require_option(!options.reader.has_value(), "Duplicate reader PAM option");
            options.reader = std::string(value);
        } else if (argument.starts_with(remote_prefix)) {
            const auto value = argument.substr(remote_prefix.size());
            require_option(!value.empty(), "Expected an absolute remote configuration path");
            require_option(value.front() == '/', "Expected an absolute remote configuration path");
            require_option(!options.remote_config_path.has_value(), "Duplicate remote PAM option");
            options.remote_config_path = std::string(value);
        } else if (argument.starts_with(supervisor_prefix)) {
            const auto value = argument.substr(supervisor_prefix.size());
            require_option(!value.empty(), "Expected an absolute supervisor socket path");
            require_option(value.front() == '/', "Expected an absolute supervisor socket path");
            require_option(!options.supervisor_socket_path.has_value(), "Duplicate supervisor PAM option");
            options.supervisor_socket_path = std::string(value);
        } else if (argument.starts_with(timeout_prefix)) {
            require_option(!has_timeout, "Duplicate timeout_ms PAM option");
            options.local_timeout = parse_local_timeout(argument.substr(timeout_prefix.size()));
            has_timeout = true;
        } else {
            throw std::invalid_argument("Unknown PAM module option");
        }
    }
    if (options.remote_config_path.has_value()) {
        require_option(!options.reader.has_value(), "Cannot combine remote and reader PAM options");
        require_option(!options.supervisor_socket_path.has_value(),
                       "Cannot combine remote and supervisor PAM options");
        require_option(!has_timeout, "Cannot combine remote and timeout_ms PAM options");
    }
    if (options.supervisor_socket_path.has_value()) {
        require_option(!options.reader.has_value(), "Cannot combine supervisor and reader PAM options");
    }
    return options;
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

class CredentialsGuard {
public:
    explicit CredentialsGuard(pyloros::remote_reader::TlsCredentials& credentials) noexcept
        : credentials_(credentials)
    {
    }
    CredentialsGuard(const CredentialsGuard&) = delete;
    CredentialsGuard& operator=(const CredentialsGuard&) = delete;
    CredentialsGuard(CredentialsGuard&&) = delete;
    CredentialsGuard& operator=(CredentialsGuard&&) = delete;
    ~CredentialsGuard() noexcept
    {
        pyloros::remote_reader::cleanse_credentials(credentials_);
    }

private:
    pyloros::remote_reader::TlsCredentials& credentials_;
};

int authenticate_remote_keys(pam_handle_t* pamh,
                             int flags,
                             std::string_view user,
                             std::span<const pyloros::token::EnrolledKey> keys,
                             const std::string& config_path,
                             const char*& failure_message)
{
    failure_message = "Cannot load the Pyloros remote reader configuration";
    const auto config = pyloros::remote_config::load_client_config(config_path);
    pyloros::remote_config::require_absolute_client_paths(config);
    auto credentials = pyloros::remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path,
        pyloros::remote_config::KeyFilePolicy::owner_only);

    pyloros::remote_transport::ClientEndpoint endpoint;
    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = config.server_dns_name;
    endpoint.host_header = config.host_header;
    endpoint.credentials = std::move(credentials);
    const CredentialsGuard cleanse_credentials(endpoint.credentials);
    if ((flags & PAM_SILENT) == 0) {
        endpoint.on_approval_prompt = [pamh](const pyloros::remote_transport::ApprovalPrompt& prompt) {
            const auto seconds = std::max<long long>(1, (prompt.remaining.count() + 999) / 1000);
            static_cast<void>(pam_info(
                pamh,
                "Pyloros: approval code %s for %s (%llds) - tap token to approve.",
                prompt.comparison_code.c_str(),
                prompt.peer_host.c_str(),
                seconds));
        };
    }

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

void populate_attempt_id(std::string& out)
{
    constexpr std::string_view hex = "0123456789abcdef";
    const auto bytes = pyloros::piv::generate_challenge();
    out.resize(32);
    for (std::size_t i = 0; i < 16; ++i) {
        out[i * 2] = hex[bytes[i] >> 4];
        out[i * 2 + 1] = hex[bytes[i] & 0x0f];
    }
}

const char* supervisor_failure_message(pyloros::deadline::Outcome outcome) noexcept
{
    using pyloros::deadline::Outcome;
    if (outcome == Outcome::deadline) {
        return "Pyloros reader supervisor deadline expired";
    }
    if (outcome == Outcome::busy) {
        return "Pyloros reader supervisor is busy";
    }
    if (outcome == Outcome::unavailable) {
        return "Pyloros reader supervisor reported reader unavailable";
    }
    if (outcome == Outcome::unauthorized) {
        return "Pyloros reader supervisor rejected caller authorization";
    }
    return "Cannot complete authentication with the Pyloros reader supervisor";
}

int authenticate_supervised(std::string_view user,
                            const std::string& socket_path,
                            std::chrono::milliseconds timeout,
                            const char*& failure_message)
{
    failure_message = "Cannot complete authentication with the Pyloros reader supervisor";
    pyloros::deadline::Request request;
    populate_attempt_id(request.attempt_id);
    request.account = std::string(user);
    request.deadline_ms = timeout.count();

    const auto outcome = pyloros::deadline::request_operation(
        socket_path, request, timeout, {}, pyloros::supervisor_owner_uid());
    if (outcome == pyloros::deadline::Outcome::ok) {
        return PAM_SUCCESS;
    }
    failure_message = supervisor_failure_message(outcome);
    throw std::runtime_error("Supervised authentication did not succeed");
}

int authenticate_local_keys(std::span<const pyloros::token::EnrolledKey> keys,
                            const std::optional<std::string>& requested_reader,
                            std::chrono::milliseconds timeout,
                            const char*& failure_message)
{
    failure_message = "Cannot read a card using the configured PC/SC readers";
    const auto reader_name = pyloros::select_reader(pyloros::list_readers(), requested_reader);
    const auto challenge = pyloros::piv::generate_challenge();

    pyloros::pilot_reader::Dependencies deps;
    deps.poll_slice = std::min(timeout, pyloros::pilot_reader::default_poll_slice);
    pyloros::pilot_reader::PilotReader pilot(reader_name, std::move(deps));

    pyloros::pilot_reader::SignRequest request;
    request.request_id = "pam-local";
    request.challenge = challenge;
    request.deadline = std::chrono::steady_clock::now() + timeout;

    const auto result = pilot.sign_fresh_presentation(request);
    if (result.outcome != pyloros::presentation::Outcome::signed_ok) {
        throw std::runtime_error("Local token presentation or signing failed");
    }
    failure_message = "Cannot verify the Pyloros token signature";
    if (!pyloros::token::verify_any_key(keys, challenge, *result.proof)) {
        throw std::runtime_error("Token signature verification failed");
    }
    return PAM_SUCCESS;
}

} // namespace

extern "C" int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, const char** argv)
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
        if (options.supervisor_socket_path.has_value()) {
            return authenticate_supervised(user, *options.supervisor_socket_path,
                                           options.local_timeout, failure_message);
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
            return authenticate_remote_keys(
                pamh, flags, user, binding.keys, *options.remote_config_path, failure_message);
        }
        if (binding.kind == pyloros::BindingKind::keys) {
            validate_enrolled_keys(binding.keys);
            return authenticate_local_keys(binding.keys, options.reader, options.local_timeout, failure_message);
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
