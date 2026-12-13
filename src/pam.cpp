#include "bindings.hpp"
#include "pyloros/diagnostics.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <syslog.h>

#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

std::optional<std::string> reader_argument(int argc, const char** argv)
{
    if (argc == 0) {
        return std::nullopt;
    }
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) {
        throw std::invalid_argument("Invalid PAM module arguments");
    }
    constexpr std::string_view prefix = "reader=";
    const std::string_view argument(argv[0]);
    if (!argument.starts_with(prefix) || argument.size() == prefix.size()) {
        throw std::invalid_argument("Expected a nonempty reader option");
    }
    return std::string(argument.substr(prefix.size()));
}

} // namespace

extern "C" int pam_sm_authenticate(pam_handle_t* pamh, int, int argc, const char** argv)
{
    if (pamh == nullptr) {
        return PAM_AUTH_ERR;
    }
    const char* failure_message = "Invalid Pyloros PAM module options";
    try {
        const auto requested = reader_argument(argc, argv);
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
        if (binding.kind == pyloros::BindingKind::piv_p256) {
            const auto public_key = pyloros::piv::read_public_key_bytes(binding.piv_public_key);
            failure_message = "Cannot read a card using the configured PC/SC readers";
            const auto reader = pyloros::select_reader(pyloros::list_readers(), requested);
            const auto challenge = pyloros::piv::generate_challenge();
            pyloros::piv::Bytes signature;
            pyloros::with_card(reader, [&](const pyloros::ApduExchange& exchange) {
                signature = pyloros::piv::sign_challenge(exchange, challenge);
            });
            failure_message = "Cannot verify the Pyloros PIV signature";
            pyloros::piv::verify_signature(public_key, challenge, signature);
            return PAM_SUCCESS;
        }
        failure_message = "Cannot read a card using the configured PC/SC readers";
        const auto reader = pyloros::select_reader(pyloros::list_readers(), requested);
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
        reader_argument(argc, argv);
        return pamh != nullptr ? PAM_SUCCESS : PAM_CRED_ERR;
    } catch (...) {
        return PAM_CRED_ERR;
    }
}
