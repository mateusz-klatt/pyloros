#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fs = std::filesystem;

std::string take_pam_test_log();
unsigned take_pam_test_list_calls();
unsigned take_pam_test_uid_calls();
std::array<std::uint8_t, 32> take_pam_test_piv_digest();

namespace {

class PrivateConfiguration {
public:
    PrivateConfiguration()
    {
        char pattern[] = "/tmp/pyloros-pam-test.XXXXXX";
        const char* name = mkdtemp(pattern);
        if (!name) {
            throw std::runtime_error("Cannot create private PAM configuration directory");
        }
        directory = name;
    }

    ~PrivateConfiguration()
    {
        std::error_code ignored;
        fs::remove_all(directory, ignored);
    }

    PrivateConfiguration(const PrivateConfiguration&) = delete;
    PrivateConfiguration& operator=(const PrivateConfiguration&) = delete;

    fs::path directory;
};

int reject_prompt(int, const pam_message**, pam_response**, void* context)
{
    *static_cast<bool*>(context) = true;
    return PAM_CONV_ERR;
}

int authenticate(const fs::path& directory, const char* user, int flags)
{
    bool prompted = false;
    const pam_conv conversation{reject_prompt, &prompted};
    pam_handle_t* handle = nullptr;
    const int start = pam_start_confdir("pyloros-test", user, &conversation, directory.c_str(), &handle);
    if (start != PAM_SUCCESS) {
        throw std::runtime_error("pam_start_confdir failed with code " + std::to_string(start));
    }
    int status = pam_authenticate(handle, flags);
    if (status == PAM_SUCCESS) {
        status = pam_setcred(handle, PAM_ESTABLISH_CRED);
    }
    if (pam_end(handle, status) != PAM_SUCCESS) {
        throw std::runtime_error("pam_end failed");
    }
    if (user != nullptr && prompted) {
        throw std::runtime_error("Unexpected PAM conversation for a known username");
    }
    return status;
}

void check(const fs::path& directory, const char* label, const char* scenario, const char* user,
           const std::string& stack, int expected, std::string_view expected_log = {}, int flags = 0,
           int expected_list_calls = -1)
{
    {
        std::ofstream policy;
        policy.exceptions(std::ios::badbit | std::ios::failbit);
        policy.open(directory / "pyloros-test");
        policy << stack;
        policy.close();
    }
    if (setenv("PYLOROS_PAM_TEST_CASE", scenario, 1) != 0) {
        throw std::runtime_error("Cannot set fake reader state");
    }
    const int actual = authenticate(directory, user, flags);
    if (actual != expected) {
        throw std::runtime_error(std::string(label) + " got PAM code " + std::to_string(actual)
                                 + ", expected " + std::to_string(expected));
    }
    if (take_pam_test_log() != expected_log) {
        throw std::runtime_error(std::string(label) + " produced an unexpected PAM log");
    }
    const unsigned list_calls = take_pam_test_list_calls();
    if (expected_list_calls >= 0 && list_calls != static_cast<unsigned>(expected_list_calls)) {
        throw std::runtime_error(std::string(label) + " invoked list_readers "
                                 + std::to_string(list_calls) + " times, expected "
                                 + std::to_string(expected_list_calls));
    }
}

void test_piv_stack(const fs::path& directory, const std::string& auth, const std::string& required,
                    std::string_view reader_failure, std::string_view binding_failure)
{
    constexpr auto piv_user = "piv-user";
    constexpr auto multi_user = "multi-user";
    constexpr auto token_verify_failure = "Cannot verify the Pyloros token signature";

    const auto check_token = [&](const char* label, const char* scenario, const char* user,
                                 const std::string& stack, int expected, std::string_view expected_log = {},
                                 int flags = 0, int expected_list_calls = -1) {
        take_pam_test_uid_calls();
        check(directory, label, scenario, user, stack, expected, expected_log, flags, expected_list_calls);
        if (take_pam_test_uid_calls() != 0) {
            throw std::runtime_error(std::string(label) + " fell back to UID lookup for a cryptographic account");
        }
    };

    check_token("PIV valid signature (attempt 1)", "piv-valid", piv_user, required, PAM_SUCCESS);
    const auto first_digest = take_pam_test_piv_digest();
    check_token("PIV valid signature (attempt 2)", "piv-valid", piv_user, required, PAM_SUCCESS);
    const auto second_digest = take_pam_test_piv_digest();
    if (first_digest == second_digest) {
        throw std::runtime_error("Consecutive PIV PAM authentications reused the same challenge digest");
    }

    const std::string both_accepted = required + "auth required pam_permit.so\n";
    check_token("PIV + second factor accepted", "piv-valid", piv_user, both_accepted, PAM_SUCCESS);
    check_token("PIV + second factor denied", "piv-valid", piv_user,
                required + "auth required pam_deny.so\n", PAM_AUTH_ERR);
    check_token("PIV explicit escaped reader", "multiple-readers", piv_user,
                auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n", PAM_SUCCESS);

    // Multi-key account: Walletmor Mastercard CDA, YubiKey PIV, and backup Visa fDDA all work interchangeably!
    check_token("Multi-key account with Mastercard CDA (Walletmor)", "emv-mc-valid", multi_user,
                both_accepted, PAM_SUCCESS);
    check_token("Multi-key account with YubiKey PIV", "piv-valid", multi_user, both_accepted, PAM_SUCCESS);
    check_token("Multi-key account with Visa fDDA", "emv-visa-valid", multi_user, both_accepted, PAM_SUCCESS);
    check_token("Multi-key account rejects wrong Mastercard", "emv-mc-wrong-key", multi_user,
                both_accepted, PAM_AUTH_ERR, token_verify_failure);
    check_token("Multi-key account rejects tampered Mastercard", "emv-mc-tampered", multi_user,
                both_accepted, PAM_AUTH_ERR, token_verify_failure);
    check_token("Multi-key account rejects wrong Visa", "emv-visa-wrong-key", multi_user,
                both_accepted, PAM_AUTH_ERR, token_verify_failure);
    check_token("PIV-only account rejects Mastercard CDA", "emv-mc-valid", piv_user,
                both_accepted, PAM_AUTH_ERR, token_verify_failure);

    for (const char* scenario : {"piv-altered-sig", "piv-wrong-key", "piv-different-challenge",
                                 "piv-missing-context"}) {
        check_token(scenario, scenario, piv_user, both_accepted, PAM_AUTH_ERR, token_verify_failure);
    }
    for (const char* scenario : {"piv-uid-only", "piv-empty-slot", "piv-pin-required",
                                 "piv-malformed", "piv-removed", "no-card", "no-reader"}) {
        check_token(scenario, scenario, piv_user, both_accepted, PAM_AUTH_ERR, reader_failure);
    }
    check_token("PIV silent service verification failure", "piv-altered-sig", piv_user, required,
                PAM_AUTH_ERR, token_verify_failure, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    check_token("Empty cryptographic key list", "piv-valid", "piv-empty-keys", required,
                PAM_AUTH_ERR, binding_failure, 0, 0);
    check_token("PIV corrupt stored key", "piv-valid", "piv-corrupt-key", required,
                PAM_AUTH_ERR, binding_failure, 0, 0);
    check_token("PIV binding store error", "binding-error", piv_user, required,
                PAM_AUTH_ERR, binding_failure, 0, 0);
}

void test_direct_entry_points_with_handle(const fs::path& directory, const char* enrolled,
                                          std::string_view options_failure)
{
    if (setenv("PYLOROS_PAM_TEST_CASE", "present", 1) != 0) {
        throw std::runtime_error("Cannot set fake reader state");
    }
    bool prompted = false;
    const pam_conv conversation{reject_prompt, &prompted};
    pam_handle_t* handle = nullptr;
    const int start = pam_start_confdir("pyloros-test", enrolled, &conversation, directory.c_str(), &handle);
    if (start != PAM_SUCCESS) {
        throw std::runtime_error("pam_start_confdir failed with code " + std::to_string(start));
    }
    struct HandleGuard {
        pam_handle_t* handle;
        ~HandleGuard() { pam_end(handle, PAM_SUCCESS); }
    } guard{handle};

    take_pam_test_log();
    take_pam_test_list_calls();
    if (pam_sm_authenticate(handle, 0, -1, nullptr) != PAM_AUTH_ERR) {
        throw std::runtime_error("Negative argc was accepted by pam_sm_authenticate");
    }
    if (take_pam_test_log() != options_failure || take_pam_test_list_calls() != 0) {
        throw std::runtime_error("Negative argc did not stop before touching PC/SC");
    }

    const char* invalid_arg[] = {"invalid"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, invalid_arg) != PAM_CRED_ERR) {
        throw std::runtime_error("Invalid option was accepted by pam_sm_setcred");
    }
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, -1, nullptr) != PAM_CRED_ERR) {
        throw std::runtime_error("Negative argc was accepted by pam_sm_setcred");
    }
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 0, nullptr) != PAM_SUCCESS) {
        throw std::runtime_error("Valid pam_sm_setcred call with handle failed");
    }
    if (!take_pam_test_log().empty() || take_pam_test_list_calls() != 0 || prompted) {
        throw std::runtime_error("Unexpected side effects during direct PAM entry-point checks");
    }
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc != 2) {
            throw std::runtime_error("Expected path to the PAM test module");
        }
        // The module must reject malformed C ABI inputs without throwing.
        const char* null_argument[] = {nullptr};
        if (pam_sm_authenticate(nullptr, 0, 1, nullptr) != PAM_AUTH_ERR
            || pam_sm_setcred(nullptr, 0, 0, nullptr) != PAM_CRED_ERR
            || pam_sm_setcred(nullptr, 0, 1, nullptr) != PAM_CRED_ERR
            || pam_sm_setcred(nullptr, 0, 1, null_argument) != PAM_CRED_ERR) {
            throw std::runtime_error("Invalid PAM entry point arguments accepted");
        }
        PrivateConfiguration config;
        const auto& directory = config.directory;
        const auto module = directory / "pam_pyloros_test.so";
        fs::create_symlink(fs::canonical(argv[1]), module);
        const std::string auth = "auth required " + module.string();
        const std::string required = auth + "\n";
        constexpr auto enrolled = "enrolled-user";
        constexpr auto reader_failure = "Cannot read a card using the configured PC/SC readers";
        constexpr auto options_failure = "Invalid Pyloros PAM module options";
        constexpr auto binding_failure = "Cannot verify the Pyloros account binding";
        check(directory, "enrolled card", "present", enrolled, required, PAM_SUCCESS);
        check(directory, "different user", "present", "another-user", required, PAM_AUTH_ERR);
        check(directory, "username prompt rejected", "present", nullptr, required, PAM_AUTH_ERR, {}, 0, 0);
        check(directory, "empty username", "present", "", required, PAM_AUTH_ERR, {}, 0, 0);
        const std::string oversized_user(33, 'a');
        for (const char* invalid_user : {"../root", ".hidden", "-opt", "two words", oversized_user.c_str()}) {
            check(directory, "invalid username syntax", "service-stopped", invalid_user, required, PAM_AUTH_ERR,
                  {}, 0, 0);
        }
        check(directory, "PAM returned success without a username", "missing-user-on-success",
              enrolled, required, PAM_AUTH_ERR, {}, 0, 0);
        check(directory, "PAM returned error with a username", "user-error-with-name",
              enrolled, required, PAM_AUTH_ERR, {}, 0, 0);
        check(directory, "wrong UID", "wrong-uid", enrolled, required, PAM_AUTH_ERR);
        for (const char* scenario : {"no-reader", "no-card", "bad-status", "service-stopped"}) {
            check(directory, scenario, scenario, enrolled, required, PAM_AUTH_ERR, reader_failure);
        }
        check(directory, "reader failure in a silent service", "service-stopped", enrolled, required, PAM_AUTH_ERR,
              reader_failure, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
        check(directory, "binding failure", "binding-error", enrolled, required, PAM_AUTH_ERR, binding_failure);
        check(directory, "unexpected exception", "unexpected-exception", enrolled, required, PAM_AUTH_ERR,
              binding_failure);
        check(directory, "ambiguous readers", "multiple-readers", enrolled, required, PAM_AUTH_ERR, reader_failure);
        check(directory, "unescaped slot bracket", "multiple-readers", enrolled,
              auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00]\n", PAM_AUTH_ERR,
              options_failure);
        check(directory, "escaped slot bracket", "multiple-readers", enrolled,
              auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n", PAM_SUCCESS);
        check(directory, "unknown option prefix", "multiple-readers", enrolled,
              auth + " [bogusx=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        check(directory, "different reader", "present", enrolled, auth + " reader=missing\n", PAM_AUTH_ERR, reader_failure);
        check(directory, "empty reader option", "present", enrolled, auth + " reader=\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        check(directory, "unknown argument", "present", enrolled, auth + " invalid\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        test_direct_entry_points_with_handle(directory, enrolled, options_failure);
        const std::string both_accepted = required + "auth required pam_permit.so\n";
        check(directory, "both factors accepted", "present", enrolled, both_accepted, PAM_SUCCESS);
        check(directory, "card required", "wrong-uid", enrolled, both_accepted, PAM_AUTH_ERR);
        check(directory, "second factor required", "present", enrolled,
              required + "auth required pam_deny.so\n", PAM_AUTH_ERR);
        test_piv_stack(directory, auth, required, reader_failure, binding_failure);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
