#include "bindings.hpp"
#include "deadline_supervisor.hpp"
#include "hello_bindings.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/remote_client.hpp"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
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
// Base delay requested after a failed authentication, in microseconds; libpam
// randomizes the actual delay to between 1 and 3 seconds.
constexpr unsigned int failure_delay_usec = 2000000;
constexpr int max_module_arguments = 3;

struct ModuleOptions {
    std::optional<std::string> reader;
    std::optional<std::string> remote_config_path;
    std::optional<std::string> supervisor_socket_path;
    std::chrono::milliseconds local_timeout{default_local_timeout};
    bool allow_legacy_uid = false;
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
    require_option(argc <= max_module_arguments, "Too many PAM module arguments");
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
        constexpr std::string_view legacy_uid_flag = "allow_legacy_uid";
        if (argument == legacy_uid_flag) {
            require_option(!options.allow_legacy_uid, "Duplicate allow_legacy_uid PAM option");
            options.allow_legacy_uid = true;
        } else if (argument.starts_with(reader_prefix)) {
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
        require_option(!options.allow_legacy_uid, "Cannot combine remote and allow_legacy_uid PAM options");
    }
    if (options.supervisor_socket_path.has_value()) {
        require_option(!options.reader.has_value(), "Cannot combine supervisor and reader PAM options");
        require_option(!options.allow_legacy_uid, "Cannot combine supervisor and allow_legacy_uid PAM options");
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

long long whole_seconds(std::chrono::milliseconds duration) noexcept
{
    return std::max<long long>(1, (duration.count() + 999) / 1000);
}

// Tap prompts and result messages are part of the token protocol, so they are
// sent even under PAM_SILENT, which sudo sets by default (pam_u2f does the
// same). The conversation belongs to the application: it can fail or throw,
// and neither changes the local result.
void show_tap_prompt(pam_handle_t* pamh, std::chrono::milliseconds timeout) noexcept
{
    try {
        static_cast<void>(pam_info(
            pamh, "Pyloros: tap your token on the reader within %llds and hold it there until the result appears.",
            whole_seconds(timeout)));
    } catch (...) {
        // The reader waits for a tap with or without the prompt.
    }
}

void show_tap_again_prompt(pam_handle_t* pamh) noexcept
{
    try {
        static_cast<void>(pam_info(pamh, "%s", "Pyloros: the token could not be read. Lift it, tap it again and hold "
                                               "it there until the result appears."));
    } catch (...) {
        // As above, the reader waits for another tap anyway.
    }
}

// A throwing application conversation must reach pam_sm_authenticate's
// exception handler. Every caller already selected the failure to log.
void show_result(pam_handle_t* pamh, const char* text)
{
    static_cast<void>(pam_error(pamh, "%s", text));
}

constexpr auto wrong_token_text = "Pyloros: this token is not enrolled for this account.";

// In whole seconds, like the end of a certificate. That end can be in the year 9999, and the
// nanoseconds of the system clock do not reach beyond 2262.
std::chrono::sys_seconds current_time()
{
    return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
}

// Once the certificate has expired, the reader refuses every request of this host.
// The warning comes after the decision, and nothing here can change it.
void warn_before_expiry(pam_handle_t* pamh, std::chrono::sys_seconds not_after) noexcept
{
    if (not_after - current_time() >= pyloros::remote_reader::certificate_expiry_notice) {
        return;
    }
    const std::chrono::year_month_day date{std::chrono::floor<std::chrono::days>(not_after)};
    try {
        static_cast<void>(pam_info(
            pamh, "Pyloros: this host's certificate expires on %04d-%02u-%02u. "
                  "Renew it before then, or the reader will refuse this host.",
            static_cast<int>(date.year()), static_cast<unsigned>(date.month()), static_cast<unsigned>(date.day())));
    } catch (...) {
        // The conversation belongs to the application and can throw. The login has succeeded anyway.
    }
}

struct RemoteStatusText {
    const char* log;
    const char* user;
};

// Static texts only: neither may contain account names or card data.
// reserved tells whether the proxy confirmed the reservation (HTTP 102) before
// the final status. It only selects the text; every non-200 result fails.
RemoteStatusText remote_status_text(int http_status, bool reserved) noexcept
{
    switch (http_status) {
    case 403:
        if (reserved) {
            // The operator rejected it, or the proxy could not show the approval code.
            return {"Pyloros remote reader rejected the request after reserving the reader",
                    "Pyloros: the request was rejected at the reader."};
        }
        return {"Pyloros remote reader refused this host's certificate",
                "Pyloros: this host is not allowed to use the reader."};
    case 426:
        return {"Pyloros remote reader requires a different protocol version",
                "Pyloros: this host and the reader run different Pyloros versions. Upgrade both."};
    case 409:
        return {"Pyloros remote reader is busy with another request",
                "Pyloros: the reader is busy with another request. Try again."};
    case pyloros::remote_reader::http_status_profile_denied:
        return {"Pyloros remote reader refused the token profile",
                "Pyloros: the reader does not allow this token profile."};
    case 502:
        return {"Pyloros remote reader could not get a signature from the token",
                "Pyloros: the reader could not get a signature from the token. "
                "Try again and hold the token on the reader until the result appears."};
    case 503:
        return {"Pyloros remote reader is unavailable", "Pyloros: the reader is unavailable."};
    case 504:
        return {"Pyloros remote reader timed out waiting for the token",
                "Pyloros: no token was presented in time."};
    default:
        return {"Cannot contact the Pyloros remote reader", "Pyloros: the reader returned an error."};
    }
}

RemoteStatusText remote_hello_status_text(int http_status, bool reserved, bool use_tpm) noexcept
{
    switch (http_status) {
    case 403:
        if (reserved) {
            return {"Pyloros remote reader rejected the Windows Hello request",
                    "Pyloros: Windows Hello approval was rejected or cancelled at the reader."};
        }
        return {"Pyloros remote reader refused this host's certificate",
                "Pyloros: this host is not allowed to use the reader."};
    case 426:
        return use_tpm
            ? RemoteStatusText{"Pyloros remote reader does not support Windows Hello TPM approval",
                               "Pyloros: the reader does not support Windows Hello with TPM approval. Upgrade the reader host."}
            : RemoteStatusText{"Pyloros remote reader does not support Windows Hello approval",
                               "Pyloros: the reader does not support Windows Hello approval. Upgrade the reader host."};
    case 409:
        return {"Pyloros remote reader is busy with another request",
                "Pyloros: the reader is busy with another request. Try again."};
    case pyloros::remote_reader::http_status_profile_denied:
        return {"Pyloros remote reader does not allow Windows Hello for this host",
                "Pyloros: the reader policy does not allow Windows Hello for this host."};
    case 502:
        return {"Pyloros remote reader could not complete Windows Hello verification",
                "Pyloros: Windows Hello verification failed at the reader."};
    case 503:
        return {"Pyloros remote reader reported Windows Hello unavailable",
                "Pyloros: Windows Hello is unavailable on the reader host."};
    case 504:
        return {"Pyloros remote reader timed out waiting for Windows Hello approval",
                "Pyloros: Windows Hello approval timed out."};
    default:
        return {"Cannot contact the Pyloros remote reader", "Pyloros: the reader returned an error."};
    }
}

[[noreturn]] void reject_undescribed_login(pam_handle_t* pamh, const char*& failure_message)
{
    failure_message = "Cannot describe the PAM operation for the Pyloros reader";
    show_result(pamh, "Pyloros: this login cannot be described to the reader.");
    throw std::runtime_error("Invalid PAM operation");
}

std::string operation_item(pam_handle_t* pamh, int type)
{
    const void* value = nullptr;
    if (pam_get_item(pamh, type, &value) != PAM_SUCCESS) {
        throw std::runtime_error("Cannot retrieve a PAM item");
    }
    return value == nullptr ? std::string{} : std::string(static_cast<const char*>(value));
}

pyloros::operation::PamOperation extract_pam_operation(pam_handle_t* pamh,
                                                       std::string_view user,
                                                       const char*& failure_message)
{
    try {
        // Use exactly the account whose enrollment was looked up. Validate all
        // fields before loading credentials or connecting to the reader.
        pyloros::operation::PamOperation operation;
        operation.account = user;
        operation.service = operation_item(pamh, PAM_SERVICE);
        operation.requester = operation_item(pamh, PAM_RUSER);
        operation.tty = operation_item(pamh, PAM_TTY);
        static_cast<void>(pyloros::operation::encode(operation));
        return operation;
    } catch (const std::runtime_error&) {
        reject_undescribed_login(pamh, failure_message);
    }
}

void show_remote_unreachable(pam_handle_t* pamh,
                             bool prompt_shown,
                             std::chrono::sys_seconds not_after,
                             const char*& failure_message)
{
    // The proxy only sends the code to a host whose certificate it has accepted.
    if (prompt_shown || not_after > current_time()) {
        show_result(pamh, "Pyloros: cannot reach the reader. Check that the reader service is running.");
        return;
    }
    failure_message = "The Pyloros client certificate of this host has expired";
    show_result(pamh, "Pyloros: this host's certificate has expired. Renew it.");
}

int authenticate_remote_keys_with_config(pam_handle_t* pamh,
                                         const pyloros::operation::PamOperation& operation,
                                         std::span<const pyloros::token::EnrolledKey> keys,
                                         const pyloros::remote_config::ClientConfig& config,
                                         const char*& failure_message)
{
    pyloros::remote_transport::ClientEndpoint endpoint;
    endpoint.operation = operation;
    pyloros::remote_reader::TokenKindMask profiles = 0;
    for (const auto& key : keys) {
        profiles |= pyloros::remote_reader::token_kind_bit(key.kind);
    }
    endpoint.allowed_token_kinds = profiles;

    failure_message = "Cannot load the Pyloros remote reader configuration";
    auto credentials = pyloros::remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path,
        pyloros::remote_config::KeyFilePolicy::owner_only);

    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = config.server_dns_name;
    endpoint.host_header = config.host_header;
    endpoint.credentials = std::move(credentials);
    const CredentialsGuard cleanse_credentials(endpoint.credentials);
    const auto not_after = pyloros::remote_reader::certificate_not_after(endpoint.credentials.cert_pem);
    // The user must see the code before tapping, so a request whose code cannot be shown is abandoned.
    struct PromptState {
        pam_handle_t* pamh;
        const char** failure_message;
        bool prompt_shown;
    };
    PromptState prompt_state{pamh, &failure_message, false};
    endpoint.on_approval_prompt = [&prompt_state](const pyloros::remote_transport::ApprovalPrompt& prompt) {
        const int shown = pam_info(
            prompt_state.pamh,
            "Pyloros: request code %s via reader %s (%llds). "
            "Tap your token only if the reader shows the same code, and hold it there until the result appears.",
            prompt.comparison_code.c_str(),
            prompt.peer_host.c_str(),
            whole_seconds(prompt.remaining));
        if (shown != PAM_SUCCESS) {
            // Abandon the request: closing the connection releases the reader at the proxy.
            *prompt_state.failure_message = "Cannot show the Pyloros approval code to the user";
            throw std::runtime_error("PAM conversation failed while showing the approval code");
        }
        prompt_state.prompt_shown = true;
    };

    const auto nonce = pyloros::piv::generate_challenge();
    const std::vector<pyloros::token::EnrolledKey> enrolled_keys(keys.begin(), keys.end());
    pyloros::remote_reader::PendingAttempt attempt(
        config.server_dns_name, endpoint.operation->account, enrolled_keys, nonce, config.timeout);

    constexpr auto contact_failure = "Cannot contact the Pyloros remote reader";
    failure_message = contact_failure;
    const auto result = [&] {
        try {
            return pyloros::remote_transport::request_remote_proof(endpoint, attempt);
        } catch (const pyloros::remote_transport::RemoteTimeoutError&) {
            if (prompt_state.prompt_shown) {
                failure_message = "Pyloros remote reader timed out waiting for the token";
                show_result(pamh, "Pyloros: no token was presented in time.");
            } else {
                show_remote_unreachable(pamh, prompt_state.prompt_shown, not_after, failure_message);
            }
            throw;
        } catch (...) {
            // A failed prompt already set its own message; anything else means the
            // reader could not be reached (proxy down, TLS or certificate failure,
            // or a lost connection after reservation).
            if (failure_message == contact_failure) {
                show_remote_unreachable(pamh, prompt_state.prompt_shown, not_after, failure_message);
            }
            throw;
        }
    }();
    if (result.http_status != 200) {
        const auto text = remote_status_text(result.http_status, result.reserved);
        failure_message = text.log;
        show_result(pamh, text.user);
        throw std::runtime_error("Remote reader returned non-200 status");
    }
    failure_message = "Cannot verify the Pyloros token signature";
    if (!result.verified) {
        show_result(pamh, wrong_token_text);
        throw std::runtime_error("Remote token signature verification failed");
    }
    warn_before_expiry(pamh, not_after);
    return PAM_SUCCESS;
}

int authenticate_remote_hello(pam_handle_t* pamh,
                              const pyloros::operation::PamOperation& operation,
                              const pyloros::remote_config::ClientConfig& config,
                              const pyloros::HelloKeyRecord& record,
                              const char*& failure_message)
{
    failure_message = "Cannot load the Pyloros remote reader configuration";
    auto credentials = pyloros::remote_config::load_tls_credentials(
        config.ca_cert_path, config.client_cert_path, config.client_key_path,
        pyloros::remote_config::KeyFilePolicy::owner_only);

    pyloros::hello_protocol::HelloClientEndpoint endpoint;
    endpoint.connect_host = config.connect_host;
    endpoint.port = config.port;
    endpoint.server_dns_name = config.server_dns_name;
    endpoint.host_header = config.host_header;
    endpoint.credentials = std::move(credentials);
    endpoint.operation = operation;
    const CredentialsGuard cleanse_credentials(endpoint.credentials);
    const auto not_after = pyloros::remote_reader::certificate_not_after(endpoint.credentials.cert_pem);
    // The user must see the code before tapping, so a request whose code cannot be shown is abandoned.
    struct PromptState {
        pam_handle_t* pamh;
        const char** failure_message;
        bool prompt_shown;
    };
    PromptState prompt_state{pamh, &failure_message, false};
    endpoint.on_approval_prompt = [&prompt_state](const pyloros::remote_transport::ApprovalPrompt& prompt) {
        const int shown = pam_info(
            prompt_state.pamh,
            "Pyloros: Windows Hello request code %s via reader %s (%llds). "
            "Approve with Windows Hello only if the reader shows the same code.",
            prompt.comparison_code.c_str(),
            prompt.peer_host.c_str(),
            whole_seconds(prompt.remaining));
        if (shown != PAM_SUCCESS) {
            *prompt_state.failure_message = "Cannot show the Pyloros Windows Hello approval code to the user";
            throw std::runtime_error("PAM conversation failed while showing the Windows Hello approval code");
        }
        prompt_state.prompt_shown = true;
    };

    const bool use_tpm = (record.policy == pyloros::HelloKeyPolicy::hello_tpm_1_7);
    const auto nonce = pyloros::piv::generate_challenge();
    const auto recheck_record = [account = operation.account,
                                 dns = config.server_dns_name,
                                 policy = record.policy,
                                 gen = record.generation,
                                 cred = record.credential_id,
                                 tpm_key = record.tpm_public_key]() -> bool {
        const auto latest = pyloros::find_hello_record(account, dns);
        return latest.has_value()
            && latest->policy == policy
            && latest->generation == gen
            && latest->credential_id == cred
            && latest->tpm_public_key == tpm_key;
    };
    std::optional<pyloros::hello_protocol::HelloPendingAttempt> attempt;
    if (use_tpm) {
        attempt.emplace(
            config.server_dns_name,
            operation.account,
            record.generation,
            record.server_spki_sha256,
            record.rp_id,
            record.origin,
            record.credential_id,
            record.user_handle,
            record.public_key,
            *record.tpm_public_key,
            nonce,
            config.timeout,
            pyloros::remote_reader::Clock{},
            recheck_record,
            true);
    } else {
        attempt.emplace(
            config.server_dns_name,
            operation.account,
            record.generation,
            record.server_spki_sha256,
            record.rp_id,
            record.origin,
            record.credential_id,
            record.user_handle,
            record.public_key,
            nonce,
            config.timeout,
            pyloros::remote_reader::Clock{},
            recheck_record,
            true);
    }

    constexpr auto contact_failure = "Cannot contact the Pyloros remote reader";
    failure_message = contact_failure;
    const auto result = [&] {
        try {
            return use_tpm
                ? pyloros::hello_protocol::request_remote_hello_tpm_auth(endpoint, *attempt)
                : pyloros::hello_protocol::request_remote_hello_auth(endpoint, *attempt);
        } catch (const pyloros::hello_protocol::ServerKeyChangedError&) {
            failure_message = "Pyloros remote reader public key does not match the Windows Hello enrollment";
            show_result(pamh, "Pyloros: the reader's public key changed since Windows Hello enrollment. "
                              "An administrator must revoke and re-enroll this key.");
            throw;
        } catch (const pyloros::remote_transport::RemoteTimeoutError&) {
            if (prompt_state.prompt_shown) {
                failure_message = "Pyloros remote reader timed out waiting for Windows Hello approval";
                show_result(pamh, "Pyloros: Windows Hello approval timed out.");
            } else {
                show_remote_unreachable(pamh, prompt_state.prompt_shown, not_after, failure_message);
            }
            throw;
        } catch (...) {
            if (failure_message == contact_failure) {
                show_remote_unreachable(pamh, prompt_state.prompt_shown, not_after, failure_message);
            }
            throw;
        }
    }();
    if (result.http_status != 200) {
        const auto text = remote_hello_status_text(result.http_status, result.reserved, use_tpm);
        failure_message = text.log;
        show_result(pamh, text.user);
        throw std::runtime_error("Remote reader returned non-200 Windows Hello status");
    }
    failure_message = use_tpm
        ? "Cannot verify the Pyloros Windows Hello and TPM approval"
        : "Cannot verify the Pyloros Windows Hello assertion";
    if (!result.verified) {
        show_result(pamh, use_tpm
                              ? "Pyloros: Windows Hello and TPM approval could not be verified for this account."
                              : "Pyloros: Windows Hello assertion was not accepted for this account.");
        throw std::runtime_error("Remote Windows Hello assertion verification failed");
    }
    warn_before_expiry(pamh, not_after);
    return PAM_SUCCESS;
}

int authenticate_remote(pam_handle_t* pamh,
                        std::string_view user,
                        const std::string& config_path,
                        const char*& failure_message)
{
    const auto operation = extract_pam_operation(pamh, user, failure_message);

    failure_message = "Cannot load the Pyloros remote reader configuration";
    const auto config = pyloros::remote_config::load_client_config(config_path);
    pyloros::remote_config::require_absolute_client_paths(config);

    if (config.windows_hello != pyloros::remote_config::WindowsHelloPolicy::off) {
        failure_message = "Cannot verify the Pyloros Windows Hello account binding";
        std::optional<pyloros::HelloKeyRecord> hello_record;
        try {
            hello_record = pyloros::find_hello_record(user, config.server_dns_name);
        } catch (...) {
            show_result(pamh, "Pyloros: the Windows Hello enrollment record for this account cannot be read.");
            throw;
        }
        if (hello_record.has_value()) {
            if (config.windows_hello_tpm_required
                && hello_record->policy != pyloros::HelloKeyPolicy::hello_tpm_1_7) {
                failure_message = "Pyloros Windows Hello enrollment lacks required TPM approval key";
                show_result(pamh, "Pyloros: this Windows Hello enrollment has no TPM approval key. "
                                  "An administrator must revoke and re-enroll it with TPM support.");
                throw std::runtime_error("Windows Hello record lacks required TPM key");
            }
            return authenticate_remote_hello(pamh, operation, config, *hello_record, failure_message);
        }
        if (config.windows_hello == pyloros::remote_config::WindowsHelloPolicy::required) {
            failure_message = "No Pyloros Windows Hello enrollment for this account and reader";
            show_result(pamh, "Pyloros: this account has no Windows Hello enrollment for this reader.");
            throw std::runtime_error("No required Windows Hello enrollment");
        }
    }

    failure_message = "Cannot verify the Pyloros account binding";
    const auto binding = pyloros::load_binding(user);
    if (binding.kind == pyloros::BindingKind::none) {
        failure_message = "No Pyloros account binding for the user";
        throw std::runtime_error("No account binding");
    }
    if (binding.kind != pyloros::BindingKind::keys) {
        failure_message = "Remote Pyloros mode requires a cryptographic key binding";
        throw std::runtime_error("Legacy UID binding is not allowed in remote mode");
    }
    validate_enrolled_keys(binding.keys);
    return authenticate_remote_keys_with_config(pamh, operation, binding.keys, config, failure_message);
}

void populate_attempt_id(std::string& out)
{
    constexpr std::string_view hex = "0123456789abcdef";
    const auto bytes = pyloros::piv::generate_challenge();
    out.resize(32);
    for (std::size_t i = 0; i < 16; ++i) {
        out.data()[i * 2] = hex[bytes[i] >> 4];
        out.data()[i * 2 + 1] = hex[bytes[i] & 0x0f];
    }
}

struct SupervisorFailureText {
    const char* log;
    const char* user;
};

SupervisorFailureText supervisor_failure_text(pyloros::deadline::Outcome outcome) noexcept
{
    using pyloros::deadline::Outcome;
    if (outcome == Outcome::deadline) {
        return {"Pyloros reader supervisor deadline expired", "Pyloros: no token was presented in time."};
    }
    if (outcome == Outcome::busy) {
        return {"Pyloros reader supervisor is busy", "Pyloros: the reader is busy with another request. Try again."};
    }
    if (outcome == Outcome::unavailable) {
        return {"Pyloros reader supervisor reported reader unavailable", "Pyloros: the reader is unavailable."};
    }
    if (outcome == Outcome::unauthorized) {
        return {"Pyloros reader supervisor rejected caller authorization",
                "Pyloros: this account may not use the reader service."};
    }
    if (outcome == Outcome::not_enrolled) {
        // Covers no binding, a legacy UID binding, and an unreadable or invalid binding.
        return {"Pyloros reader supervisor found no usable key binding for the user",
                "Pyloros: this account has no usable token enrollment."};
    }
    return {"Cannot complete authentication with the Pyloros reader supervisor",
            "Pyloros: the reader service is not working."};
}

int authenticate_supervised(pam_handle_t* pamh,
                            std::string_view user,
                            const std::string& socket_path,
                            std::chrono::milliseconds timeout,
                            const char*& failure_message)
{
    failure_message = "Cannot complete authentication with the Pyloros reader supervisor";
    pyloros::deadline::Request request;
    populate_attempt_id(request.attempt_id);
    request.account = std::string(user);
    request.deadline_ms = timeout.count();
    const auto deadline = std::chrono::steady_clock::now() + timeout;

    // The tap prompt waits for the supervisor's "accepted" packet, so a refused
    // request (busy, not enrolled, unauthorized) never invites a tap. As in local
    // mode the prompt is informational: there is no code to compare, so a failing
    // conversation does not end the attempt.
    bool accepted = false;
    const auto on_accepted = [pamh, deadline, &accepted]() noexcept {
        accepted = true;
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        // The supervisor applies the smaller of its own and this timeout, so this is an upper bound.
        show_tap_prompt(pamh, remaining);
    };
    const auto outcome = pyloros::deadline::request_operation(
        socket_path, request, timeout, {}, pyloros::supervisor_owner_uid(), on_accepted);
    if (outcome == pyloros::deadline::Outcome::ok) {
        return PAM_SUCCESS;
    }
    auto text = supervisor_failure_text(outcome);
    if (outcome == pyloros::deadline::Outcome::service_error && accepted) {
        // After acceptance the worker failed: most often a token not enrolled for the
        // account, removed too early, or unsupported. This only selects the text.
        text = {"Pyloros reader supervisor did not accept the token", "Pyloros: the token was not accepted."};
    }
    failure_message = text.log;
    show_result(pamh, text.user);
    throw std::runtime_error("Supervised authentication did not succeed");
}

int authenticate_local_keys(pam_handle_t* pamh,
                            std::span<const pyloros::token::EnrolledKey> keys,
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
    request.on_tap_again = [pamh](const pyloros::pilot_reader::SignResult&) { show_tap_again_prompt(pamh); };
    show_tap_prompt(pamh, timeout);
    request.deadline = std::chrono::steady_clock::now() + timeout;

    const auto result = pilot.sign_fresh_presentation(request);
    if (result.outcome != pyloros::presentation::Outcome::signed_ok) {
        show_result(pamh, result.outcome == pyloros::presentation::Outcome::deadline
                              ? "Pyloros: no token was presented in time."
                              : "Pyloros: the token could not be read.");
        throw std::runtime_error("Local token presentation or signing failed");
    }
    failure_message = "Cannot verify the Pyloros token signature";
    if (!pyloros::token::verify_any_key(keys, challenge, *result.proof)) {
        show_result(pamh, wrong_token_text);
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
    static_cast<void>(pam_fail_delay(pamh, failure_delay_usec));
    const char* failure_message = "Invalid Pyloros PAM module options";
    try {
        const auto options = parse_module_options(argc, argv);
        const char* user = nullptr;
        if (pam_get_user(pamh, &user, nullptr) != PAM_SUCCESS || user == nullptr
            || !pyloros::detail::valid_account_name(user)) {
            if (options.remote_config_path.has_value()) {
                reject_undescribed_login(pamh, failure_message);
            }
            return PAM_AUTH_ERR;
        }
        if (options.supervisor_socket_path.has_value()) {
            return authenticate_supervised(pamh, user, *options.supervisor_socket_path,
                                           options.local_timeout, failure_message);
        }
        if (options.remote_config_path.has_value()) {
            return authenticate_remote(pamh, user, *options.remote_config_path, failure_message);
        }
        failure_message = "Cannot verify the Pyloros account binding";
        const auto binding = pyloros::load_binding(user);
        if (binding.kind == pyloros::BindingKind::none) {
            failure_message = "No Pyloros account binding for the user";
            throw std::runtime_error("No account binding");
        }
        if (binding.kind == pyloros::BindingKind::keys) {
            validate_enrolled_keys(binding.keys);
            return authenticate_local_keys(pamh, binding.keys, options.reader, options.local_timeout,
                                           failure_message);
        }
        if (!options.allow_legacy_uid) {
            failure_message = "Legacy Pyloros card UID binding requires the allow_legacy_uid option";
            throw std::runtime_error("Legacy UID binding is disabled");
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
