#include "deadline_supervisor.hpp"
#include "hello_bindings.hpp"
#include "remote_tls_internal.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/pilot_reader.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <algorithm>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

std::string take_pam_test_log();
unsigned take_pam_test_list_calls();
unsigned take_pam_test_uid_calls();
unsigned take_pam_test_with_card_calls();
std::array<std::uint8_t, 32> take_pam_test_piv_digest();
pyloros::ApduExchange make_pam_test_remote_exchange(std::string_view mode);
void set_pam_test_hello_record(std::optional<pyloros::HelloKeyRecord> record);
void set_pam_test_hello_throw(bool should_throw) noexcept;
void bump_pam_test_hello_generation() noexcept;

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

struct RejectedConversation {
    bool prompted = false;   // asked for input (username or secret)
    unsigned messages = 0;   // informational or error text
};

// Shows text messages but refuses any request for input.
int reject_prompt(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    auto* state = static_cast<RejectedConversation*>(context);
    for (int i = 0; i < num_msg; ++i) {
        const int style = msg[i]->msg_style;
        if (style == PAM_TEXT_INFO || style == PAM_ERROR_MSG) {
            ++state->messages;
        } else {
            state->prompted = true;
        }
    }
    if (state->prompted || num_msg <= 0 || resp == nullptr) {
        return PAM_CONV_ERR;
    }
    auto* replies = static_cast<pam_response*>(std::calloc(static_cast<std::size_t>(num_msg), sizeof(pam_response)));
    if (replies == nullptr) {
        return PAM_BUF_ERR;
    }
    *resp = replies;
    return PAM_SUCCESS;
}

// A broken conversation: counts messages and fails every call.
int fail_conversation(int num_msg, const pam_message** msg, pam_response**, void* context)
{
    auto* state = static_cast<RejectedConversation*>(context);
    for (int i = 0; i < num_msg; ++i) {
        const int style = msg[i]->msg_style;
        if (style == PAM_TEXT_INFO || style == PAM_ERROR_MSG) {
            ++state->messages;
        } else {
            state->prompted = true;
        }
    }
    return PAM_CONV_ERR;
}

struct CapturedInfo {
    std::vector<std::string> messages;
    std::vector<std::string> errors;
    bool saw_unexpected_style = false;
};

// Records the delay libpam would apply after a failed authentication, without sleeping.
struct FailDelayRecord {
    unsigned calls = 0;
    unsigned int usec = 0;
};
FailDelayRecord fail_delay_record;

void record_fail_delay(int, unsigned int usec, void*)
{
    ++fail_delay_record.calls;
    fail_delay_record.usec = usec;
}

FailDelayRecord take_fail_delay()
{
    const auto record = fail_delay_record;
    fail_delay_record = {};
    return record;
}

int capture_info_prompt(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    if (num_msg <= 0 || msg == nullptr || resp == nullptr) {
        return PAM_CONV_ERR;
    }
    auto* state = static_cast<CapturedInfo*>(context);
    auto* replies = static_cast<pam_response*>(std::calloc(static_cast<std::size_t>(num_msg), sizeof(pam_response)));
    if (replies == nullptr) {
        return PAM_BUF_ERR;
    }
    for (int i = 0; i < num_msg; ++i) {
        if (msg[i] == nullptr || msg[i]->msg == nullptr) {
            state->saw_unexpected_style = true;
        } else if (msg[i]->msg_style == PAM_TEXT_INFO) {
            state->messages.emplace_back(msg[i]->msg);
        } else if (msg[i]->msg_style == PAM_ERROR_MSG) {
            state->errors.emplace_back(msg[i]->msg);
        } else {
            state->saw_unexpected_style = true;
        }
    }
    *resp = replies;
    return PAM_SUCCESS;
}

// Shows the first message and fails on every later one.
int fail_second_message(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    auto* state = static_cast<CapturedInfo*>(context);
    if (state->messages.empty()) {
        return capture_info_prompt(num_msg, msg, resp, context);
    }
    state->messages.emplace_back(msg[0]->msg);
    return PAM_CONV_ERR;
}

[[noreturn]] void throw_conversation_error(const pam_message** msg)
{
    // libpam is written in C. It cannot free its text when an exception passes through it.
    std::free(const_cast<char*>(msg[0]->msg));
    throw std::runtime_error("The conversation of the application failed");
}

// Counts messages and throws on every call.
int throw_conversation(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    static_cast<void>(fail_conversation(num_msg, msg, resp, context));
    throw_conversation_error(msg);
}

// Shows the first message and throws on every later one.
int throw_on_second_message(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    if (fail_second_message(num_msg, msg, resp, context) == PAM_SUCCESS) {
        return PAM_SUCCESS;
    }
    throw_conversation_error(msg);
}

int throw_on_error(int num_msg, const pam_message** msg, pam_response** resp, void* context)
{
    if (num_msg == 1 && msg[0]->msg_style == PAM_ERROR_MSG) {
        static_cast<CapturedInfo*>(context)->errors.emplace_back(msg[0]->msg);
        throw_conversation_error(msg);
    }
    return capture_info_prompt(num_msg, msg, resp, context);
}

struct PamItems {
    const char* service = "pyloros-test";
    const char* requester = nullptr;
    const char* tty = nullptr;
};

int run_pam_conversation(const fs::path& directory, const char* user, int flags, const pam_conv& conversation,
                         PamItems items = {})
{
    pam_handle_t* handle = nullptr;
    const int start = pam_start_confdir(items.service, user, &conversation, directory.c_str(), &handle);
    if (start != PAM_SUCCESS) {
        throw std::runtime_error("pam_start_confdir failed with code " + std::to_string(start));
    }
    void (*delay_function)(int, unsigned int, void*) = record_fail_delay;
    if (pam_set_item(handle, PAM_FAIL_DELAY, reinterpret_cast<const void*>(delay_function)) != PAM_SUCCESS) {
        throw std::runtime_error("Cannot install the test fail-delay function");
    }
    if ((items.requester && pam_set_item(handle, PAM_RUSER, items.requester) != PAM_SUCCESS)
        || (items.tty && pam_set_item(handle, PAM_TTY, items.tty) != PAM_SUCCESS)) {
        throw std::runtime_error("Cannot set PAM operation fields");
    }
    int status = pam_authenticate(handle, flags);
    if (status == PAM_SUCCESS) {
        status = pam_setcred(handle, PAM_ESTABLISH_CRED);
    }
    if (pam_end(handle, status) != PAM_SUCCESS) {
        throw std::runtime_error("pam_end failed");
    }
    return status;
}

int authenticate(const fs::path& directory, const char* user, int flags)
{
    RejectedConversation conversation_state;
    const pam_conv conversation{reject_prompt, &conversation_state};
    const int status = run_pam_conversation(directory, user, flags, conversation);
    if (user != nullptr && conversation_state.prompted) {
        throw std::runtime_error("Unexpected PAM input prompt for a known username");
    }
    return status;
}

void write_policy_and_case(const fs::path& directory, const char* scenario, const std::string& stack,
                           const char* service = "pyloros-test")
{
    std::ofstream policy;
    policy.exceptions(std::ios::badbit | std::ios::failbit);
    policy.open(directory / service);
    policy << stack;
    policy.close();
    if (setenv("PYLOROS_PAM_TEST_CASE", scenario, 1) != 0) {
        throw std::runtime_error("Cannot set fake reader state");
    }
}

void verify_pam_outcome(const char* label, int actual, int expected,
                        std::string_view expected_log, int expected_list_calls)
{
    if (actual != expected) {
        throw std::runtime_error(std::string(label) + " got PAM code " + std::to_string(actual)
                                 + ", expected " + std::to_string(expected));
    }
    if (const auto log = take_pam_test_log(); log != expected_log) {
        throw std::runtime_error(std::string(label) + " produced an unexpected PAM log: " + log);
    }
    const unsigned list_calls = take_pam_test_list_calls();
    if (expected_list_calls >= 0 && list_calls != static_cast<unsigned>(expected_list_calls)) {
        throw std::runtime_error(std::string(label) + " invoked list_readers "
                                 + std::to_string(list_calls) + " times, expected "
                                 + std::to_string(expected_list_calls));
    }
}

void check(const fs::path& directory, const char* label, const char* scenario, const char* user,
           const std::string& stack, int expected, std::string_view expected_log = {}, int flags = 0,
           int expected_list_calls = -1)
{
    write_policy_and_case(directory, scenario, stack);
    const int actual = authenticate(directory, user, flags);
    verify_pam_outcome(label, actual, expected, expected_log, expected_list_calls);
}

// Runs one authentication with a conversation that records every message, and
// requires exactly the given PAM_TEXT_INFO and PAM_ERROR_MSG messages. The
// messages are part of the token protocol, so PAM_SILENT must not change them.
void check_messages(const fs::path& directory, const char* label, const char* scenario, const char* user,
                    const std::string& stack, int expected, std::string_view expected_log,
                    const std::vector<std::string>& expected_info,
                    const std::vector<std::string>& expected_errors = {}, int flags = 0, PamItems items = {})
{
    write_policy_and_case(directory, scenario, stack, items.service);
    CapturedInfo captured;
    const pam_conv conversation{capture_info_prompt, &captured};
    const int actual = run_pam_conversation(directory, user, flags, conversation, items);
    verify_pam_outcome(label, actual, expected, expected_log, -1);
    if (captured.saw_unexpected_style || captured.errors != expected_errors || captured.messages != expected_info) {
        throw std::runtime_error(std::string(label) + " showed unexpected PAM conversation messages");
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
    check_token("PIV explicit reader and timeout_ms", "multiple-readers", piv_user,
                auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00] timeout_ms=5000\n",
                PAM_SUCCESS);
    check_token("PIV timeout_ms before explicit reader", "multiple-readers", piv_user,
                auth + " timeout_ms=100 [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n",
                PAM_SUCCESS);

    // Local fresh card presentation (#17) via PilotReader.
    const auto check_local_presentation = [&](const char* label, const char* scenario, const std::string& stack,
                                              int expected, std::string_view expected_log,
                                              unsigned expected_card_calls) {
        take_pam_test_with_card_calls();
        check_token(label, scenario, piv_user, stack, expected, expected_log);
        const unsigned card_calls = take_pam_test_with_card_calls();
        if (card_calls != expected_card_calls) {
            throw std::runtime_error(std::string(label) + " invoked with_card "
                                     + std::to_string(card_calls) + " times, expected "
                                     + std::to_string(expected_card_calls));
        }
    };
    const std::string short_timeout = auth + " timeout_ms=100\n";
    check_local_presentation("Local remove-and-retap succeeds", "local-remove-and-retap",
                             both_accepted, PAM_SUCCESS, {}, 1);
    check_local_presentation("Local mute-then-retap succeeds", "local-mute-then-retap",
                             both_accepted, PAM_SUCCESS, {}, 1);
    check_local_presentation("Local already-seated card times out without signing", "local-already-seated",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local empty reader times out without signing", "local-timeout-empty",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local mute card without empty gap times out without signing", "local-mute-stuck",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local unavailable reader fails without signing", "local-reader-unavailable",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local reader disappearance fails without signing", "local-disappear-while-waiting",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local watch error fails without signing", "local-watch-error",
                             short_timeout, PAM_AUTH_ERR, reader_failure, 0);
    check_local_presentation("Local lifted token can be tapped again", "piv-lifted-once",
                             both_accepted, PAM_SUCCESS, {}, 2);
    check_local_presentation("Local token that is always lifted fails", "piv-removed",
                             both_accepted, PAM_AUTH_ERR, reader_failure, 3);
    const std::string tap_prompt =
        "Pyloros: tap your token on the reader within 15s and hold it there until the result appears.";
    const std::string tap_again =
        "Pyloros: the token could not be read. Lift it, tap it again and hold it there until the result appears.";
    check_messages(directory, "Local mode asks for another tap", "piv-lifted-once", piv_user, required,
                   PAM_SUCCESS, {}, {tap_prompt, tap_again});
    check_messages(directory, "Local mode gives up after three taps", "piv-removed", piv_user, required,
                   PAM_AUTH_ERR, reader_failure, {tap_prompt, tap_again, tap_again},
                   {"Pyloros: the token could not be read."});
    take_pam_test_with_card_calls();
    check_messages(directory, "Local mode tells the user to tap", "local-timeout-empty", piv_user, short_timeout,
                   PAM_AUTH_ERR, reader_failure, {"Pyloros: tap your token on the reader within 1s and hold it there until the result appears."},
                   {"Pyloros: no token was presented in time."});
    check_messages(directory, "Local tap prompt shows the default timeout", "piv-valid", piv_user, required,
                   PAM_SUCCESS, {}, {"Pyloros: tap your token on the reader within 15s and hold it there until the result appears."});
    check_messages(directory, "Local wrong token tells the user", "piv-wrong-key", piv_user, required, PAM_AUTH_ERR,
                   token_verify_failure, {"Pyloros: tap your token on the reader within 15s and hold it there until the result appears."},
                   {"Pyloros: this token is not enrolled for this account."});
    // sudo passes PAM_SILENT by default; the tap prompt must still reach the user.
    check_messages(directory, "Local tap prompt under PAM_SILENT", "piv-valid", piv_user, required,
                   PAM_SUCCESS, {}, {"Pyloros: tap your token on the reader within 15s and hold it there until the result appears."}, {}, PAM_SILENT);
    // The local prompts are informational: a conversation that fails or throws does not change the result.
    for (const auto broken_conversation : {&fail_conversation, &throw_conversation}) {
        write_policy_and_case(directory, "piv-valid", required);
        RejectedConversation broken_state;
        const pam_conv conversation{broken_conversation, &broken_state};
        const int status = run_pam_conversation(directory, piv_user, 0, conversation);
        verify_pam_outcome("Local PAM ignores a broken conversation on the tap prompt", status, PAM_SUCCESS, {}, -1);
        if (broken_state.messages != 1 || broken_state.prompted) {
            throw std::runtime_error("Local PAM did not try exactly one tap prompt");
        }
    }
    for (const auto broken_conversation : {&fail_second_message, &throw_on_second_message}) {
        // The fake reader lifts the token only on its first call in each case.
        take_pam_test_with_card_calls();
        write_policy_and_case(directory, "piv-lifted-once", required);
        CapturedInfo shown;
        const pam_conv conversation{broken_conversation, &shown};
        const int status = run_pam_conversation(directory, piv_user, 0, conversation);
        verify_pam_outcome("Local PAM ignores a broken conversation on the second prompt", status, PAM_SUCCESS, {}, -1);
        if (take_pam_test_with_card_calls() != 2 || shown.messages != std::vector{tap_prompt, tap_again}) {
            throw std::runtime_error("Expected exactly two card exchanges and one request to tap again");
        }
    }
    // The prompt and then the result message throw: the login still fails with its own reason.
    {
        write_policy_and_case(directory, "local-timeout-empty", short_timeout);
        RejectedConversation broken_state;
        const pam_conv conversation{throw_conversation, &broken_state};
        const int status = run_pam_conversation(directory, piv_user, 0, conversation);
        verify_pam_outcome("Local PAM timeout with a throwing conversation", status, PAM_AUTH_ERR, reader_failure, -1);
        if (broken_state.messages != 2 || broken_state.prompted) {
            throw std::runtime_error("Local timeout did not try the prompt and the result message");
        }
    }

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
    RejectedConversation conversation_state;
    const pam_conv conversation{reject_prompt, &conversation_state};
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
    if (!take_pam_test_log().empty() || take_pam_test_list_calls() != 0 || conversation_state.prompted
        || conversation_state.messages != 0) {
        throw std::runtime_error("Unexpected side effects during direct PAM entry-point checks");
    }
    const char* bad_remote[] = {"remote=relative.conf"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, bad_remote) != PAM_CRED_ERR) {
        throw std::runtime_error("Relative remote= path was accepted by pam_sm_setcred");
    }
    const char* empty_remote[] = {"remote="};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, empty_remote) != PAM_CRED_ERR) {
        throw std::runtime_error("Empty remote= path was accepted by pam_sm_setcred");
    }
    const char* valid_remote[] = {"remote=/etc/security/pyloros/remote.conf"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, valid_remote) != PAM_SUCCESS) {
        throw std::runtime_error("Valid remote= path was rejected by pam_sm_setcred");
    }
    const char* valid_timeout[] = {"timeout_ms=5000"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, valid_timeout) != PAM_SUCCESS) {
        throw std::runtime_error("Valid timeout_ms= was rejected by pam_sm_setcred");
    }
    const char* remote_and_timeout[] = {"remote=/etc/security/pyloros/remote.conf", "timeout_ms=5000"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 2, remote_and_timeout) != PAM_CRED_ERR) {
        throw std::runtime_error("Combined remote= and timeout_ms= was accepted by pam_sm_setcred");
    }
    const char* unknown_third_arg[] = {"reader=a", "timeout_ms=5000", "invalid"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 3, unknown_third_arg) != PAM_CRED_ERR) {
        throw std::runtime_error("An unknown third argument was accepted by pam_sm_setcred");
    }
    const char* three_valid_args[] = {"reader=a", "timeout_ms=5000", "allow_legacy_uid"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 3, three_valid_args) != PAM_SUCCESS) {
        throw std::runtime_error("Three valid arguments were rejected by pam_sm_setcred");
    }
    const char* too_many_args[] = {"reader=a", "timeout_ms=5000", "allow_legacy_uid", "allow_legacy_uid"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 4, too_many_args) != PAM_CRED_ERR) {
        throw std::runtime_error("Four arguments were accepted by pam_sm_setcred");
    }
    const char* second_null_arg[] = {"timeout_ms=5000", nullptr};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 2, second_null_arg) != PAM_CRED_ERR) {
        throw std::runtime_error("Second null argument was accepted by pam_sm_setcred");
    }
    const char* valid_supervisor[] = {"supervisor=/run/pyloros/reader.sock", "timeout_ms=5000"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 2, valid_supervisor) != PAM_SUCCESS) {
        throw std::runtime_error("Valid supervisor= + timeout_ms= was rejected by pam_sm_setcred");
    }
    const char* bad_supervisor[] = {"supervisor=relative.sock"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 1, bad_supervisor) != PAM_CRED_ERR) {
        throw std::runtime_error("Relative supervisor= was accepted by pam_sm_setcred");
    }
    const char* supervisor_and_reader[] = {"supervisor=/run/pyloros/reader.sock", "reader=foo"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 2, supervisor_and_reader) != PAM_CRED_ERR) {
        throw std::runtime_error("Combined supervisor= and reader= was accepted by pam_sm_setcred");
    }
    const char* supervisor_and_remote[] = {"supervisor=/run/pyloros/reader.sock", "remote=/etc/security/pyloros/remote.conf"};
    if (pam_sm_setcred(handle, PAM_ESTABLISH_CRED, 2, supervisor_and_remote) != PAM_CRED_ERR) {
        throw std::runtime_error("Combined supervisor= and remote= was accepted by pam_sm_setcred");
    }
}

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

std::string bio_to_pem(BIO* bio)
{
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio, &data);
    if (size <= 0) {
        throw std::runtime_error("Empty test PEM");
    }
    return {data, static_cast<std::size_t>(size)};
}

void write_text_file(const fs::path& path, std::string_view content, mode_t mode = 0600)
{
    std::ofstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.open(path, std::ios::binary | std::ios::trunc);
    out << content;
    out.close();
    if (::chmod(path.c_str(), mode) != 0) {
        throw std::runtime_error("Failed to chmod PAM test fixture file");
    }
}

void add_test_ext(X509* issuer, X509* subject, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
    OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    if (!ext || X509_add_ext(subject, ext.get(), -1) != 1) {
        throw std::runtime_error("Failed to attach X.509 extension in PAM remote test");
    }
}

struct PamTestPki {
    std::string ca_pem;
    std::string server_cert_pem;
    std::string server_key_pem;
    std::string client_cert_pem;
    std::string client_key_pem;
    pyloros::remote_reader::Fingerprint client_fp{};
    std::string unenrolled_cert_pem;
    std::string unenrolled_key_pem;
    std::string later_cert_pem;
    std::string later_key_pem;
    std::string expiring_cert_pem;
    std::string expiring_key_pem;
    std::string expiring_date;
    std::string expired_cert_pem;
    std::string expired_key_pem;
};

constexpr long hour = 3600;
constexpr long notice_period = 30 * 24 * hour;

PamTestPki build_pam_test_pki()
{
    auto gen_key = [] {
        OpenSslPtr<EVP_PKEY, EVP_PKEY_free> k(EVP_EC_gen("prime256v1"), EVP_PKEY_free);
        if (!k) {
            throw std::runtime_error("Failed to generate PAM remote test key");
        }
        return k;
    };
    auto cert_pem = [](X509* c) {
        OpenSslPtr<BIO, BIO_free> b(BIO_new(BIO_s_mem()), BIO_free);
        if (!b || PEM_write_bio_X509(b.get(), c) != 1) {
            throw std::runtime_error("Failed to serialize cert PEM");
        }
        return bio_to_pem(b.get());
    };
    auto key_pem = [](EVP_PKEY* k) {
        OpenSslPtr<BIO, BIO_free> b(BIO_new(BIO_s_mem()), BIO_free);
        if (!b || PEM_write_bio_PrivateKey(b.get(), k, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
            throw std::runtime_error("Failed to serialize key PEM");
        }
        return bio_to_pem(b.get());
    };

    auto ca_key = gen_key();
    OpenSslPtr<X509, X509_free> ca_cert(X509_new(), X509_free);
    OpenSslPtr<X509_NAME, X509_NAME_free> ca_name(X509_NAME_new(), X509_NAME_free);
    if (!ca_cert || !ca_name || X509_set_version(ca_cert.get(), 2) != 1
        || ASN1_INTEGER_set(X509_get_serialNumber(ca_cert.get()), 1) != 1
        || X509_gmtime_adj(X509_getm_notBefore(ca_cert.get()), -3600) == nullptr
        || X509_gmtime_adj(X509_getm_notAfter(ca_cert.get()), 2 * notice_period) == nullptr
        || X509_set_pubkey(ca_cert.get(), ca_key.get()) != 1
        || X509_NAME_add_entry_by_txt(ca_name.get(), "CN", MBSTRING_ASC,
                                      reinterpret_cast<const unsigned char*>("Pyloros PAM Test CA"), -1, -1, 0) != 1
        || X509_set_subject_name(ca_cert.get(), ca_name.get()) != 1
        || X509_set_issuer_name(ca_cert.get(), ca_name.get()) != 1) {
        throw std::runtime_error("Failed to initialize PAM test CA");
    }
    add_test_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_test_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    add_test_ext(ca_cert.get(), ca_cert.get(), NID_subject_key_identifier, "hash");
    if (X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
        throw std::runtime_error("Failed to sign PAM test CA");
    }

    long serial = 2;
    std::string last_expiry_date;
    // Without a lifetime, the certificate has the date that RFC 5280 defines for "no end".
    auto issue = [&](const char* cn, const char* dns, const char* eku, std::optional<long> lifetime = {}) {
        auto leaf_key = gen_key();
        OpenSslPtr<X509, X509_free> leaf(X509_new(), X509_free);
        OpenSslPtr<X509_NAME, X509_NAME_free> sub(X509_NAME_new(), X509_NAME_free);
        if (!leaf || !sub || X509_set_version(leaf.get(), 2) != 1
            || ASN1_INTEGER_set(X509_get_serialNumber(leaf.get()), serial++) != 1
            || X509_gmtime_adj(X509_getm_notBefore(leaf.get()), -3600) == nullptr
            || (lifetime.has_value()
                    ? X509_gmtime_adj(X509_getm_notAfter(leaf.get()), *lifetime) == nullptr
                    : ASN1_TIME_set_string_X509(X509_getm_notAfter(leaf.get()), "99991231235959Z") != 1)
            || X509_set_pubkey(leaf.get(), leaf_key.get()) != 1
            || X509_NAME_add_entry_by_txt(sub.get(), "CN", MBSTRING_ASC,
                                          reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) != 1
            || X509_set_subject_name(leaf.get(), sub.get()) != 1
            || X509_set_issuer_name(leaf.get(), X509_get_subject_name(ca_cert.get())) != 1) {
            throw std::runtime_error("Failed to initialize leaf cert");
        }
        add_test_ext(ca_cert.get(), leaf.get(), NID_basic_constraints, "critical,CA:FALSE");
        add_test_ext(ca_cert.get(), leaf.get(), NID_key_usage, "critical,digitalSignature");
        add_test_ext(ca_cert.get(), leaf.get(), NID_ext_key_usage, eku);
        const std::string san = std::string("DNS:") + dns;
        add_test_ext(ca_cert.get(), leaf.get(), NID_subject_alt_name, san.c_str());
        add_test_ext(ca_cert.get(), leaf.get(), NID_authority_key_identifier, "keyid:always");
        if (X509_sign(leaf.get(), ca_key.get(), EVP_sha256()) <= 0) {
            throw std::runtime_error("Failed to sign leaf cert");
        }
        std::tm end{};
        std::array<char, 11> date{};
        if (ASN1_TIME_to_tm(X509_get0_notAfter(leaf.get()), &end) != 1
            || std::strftime(date.data(), date.size(), "%Y-%m-%d", &end) != 10) {
            throw std::runtime_error("Failed to read the end date of a leaf cert");
        }
        last_expiry_date = date.data();
        return std::pair{cert_pem(leaf.get()), key_pem(leaf_key.get())};
    };

    const auto srv = issue("reader", "reader.home.internal", "serverAuth");
    const auto cli = issue("sudo-host", "sudo-host.home.internal", "clientAuth");
    const auto rogue = issue("rogue-host", "rogue-host.home.internal", "clientAuth");

    PamTestPki pki;
    pki.ca_pem = cert_pem(ca_cert.get());
    pki.server_cert_pem = srv.first;
    pki.server_key_pem = srv.second;
    pki.client_cert_pem = cli.first;
    pki.client_key_pem = cli.second;
    pki.client_fp = pyloros::remote_reader::certificate_sha256_pem(cli.first);
    pki.unenrolled_cert_pem = rogue.first;
    pki.unenrolled_key_pem = rogue.second;
    std::tie(pki.expired_cert_pem, pki.expired_key_pem) =
        issue("sudo-host", "sudo-host.home.internal", "clientAuth", -60);
    std::tie(pki.later_cert_pem, pki.later_key_pem) =
        issue("sudo-host", "sudo-host.home.internal", "clientAuth", notice_period + hour);
    std::tie(pki.expiring_cert_pem, pki.expiring_key_pem) =
        issue("sudo-host", "sudo-host.home.internal", "clientAuth", notice_period - hour);
    pki.expiring_date = last_expiry_date;
    return pki;
}

void test_remote_proxy_stack(const fs::path& directory, const fs::path& module,
                             std::string_view options_failure, std::string_view binding_failure)
{
    using namespace std::chrono_literals;
    const std::string auth = "auth required " + module.string();
    constexpr auto multi_user = "multi-user";
    constexpr auto piv_user = "piv-user";
    constexpr auto remote_uid_failure = "Remote Pyloros mode requires a cryptographic key binding";
    constexpr auto remote_config_failure = "Cannot load the Pyloros remote reader configuration";
    constexpr auto remote_contact_failure = "Cannot contact the Pyloros remote reader";
    constexpr auto token_verify_failure = "Cannot verify the Pyloros token signature";
    constexpr auto wrong_token_text = "Pyloros: this token is not enrolled for this account.";
    constexpr auto remote_prompt_failure = "Cannot show the Pyloros approval code to the user";
    constexpr auto rejected_log = "Pyloros remote reader rejected the request after reserving the reader";
    constexpr auto rejected_text = "Pyloros: the request was rejected at the reader.";
    constexpr auto host_refused_log = "Pyloros remote reader refused this host's certificate";
    constexpr auto host_refused_text = "Pyloros: this host is not allowed to use the reader.";
    constexpr auto profile_denied_log = "Pyloros remote reader refused the token profile";
    constexpr auto profile_denied_text = "Pyloros: the reader does not allow this token profile.";
    constexpr auto unavailable_log = "Pyloros remote reader is unavailable";
    constexpr auto unavailable_text = "Pyloros: the reader is unavailable.";
    constexpr auto expired_log = "The Pyloros client certificate of this host has expired";
    constexpr auto expired_text = "Pyloros: this host's certificate has expired. Renew it.";

    // Option validation in remote mode.
    check(directory, "empty remote option", "present", multi_user, auth + " remote=\n",
          PAM_AUTH_ERR, options_failure, 0, 0);
    check(directory, "relative remote option", "present", multi_user, auth + " remote=relative.conf\n",
          PAM_AUTH_ERR, options_failure, 0, 0);

    const auto pki = build_pam_test_pki();
    const auto ca_path = directory / "ca.pem";
    const auto cli_cert_path = directory / "client.pem";
    const auto cli_key_path = directory / "client.key";
    const auto wide_key_path = directory / "client-wide.key";
    const auto rogue_cert_path = directory / "rogue.pem";
    const auto rogue_key_path = directory / "rogue.key";
    write_text_file(ca_path, pki.ca_pem);
    write_text_file(cli_cert_path, pki.client_cert_pem);
    write_text_file(cli_key_path, pki.client_key_pem, 0600);
    write_text_file(wide_key_path, pki.client_key_pem, 0640);
    write_text_file(rogue_cert_path, pki.unenrolled_cert_pem);
    write_text_file(rogue_key_path, pki.unenrolled_key_pem, 0600);
    const auto later_cert_path = directory / "client-later.pem";
    const auto later_key_path = directory / "client-later.key";
    const auto expiring_cert_path = directory / "client-expiring.pem";
    const auto expiring_key_path = directory / "client-expiring.key";
    const auto expired_cert_path = directory / "client-expired.pem";
    const auto expired_key_path = directory / "client-expired.key";
    write_text_file(later_cert_path, pki.later_cert_pem);
    write_text_file(later_key_path, pki.later_key_pem, 0600);
    write_text_file(expiring_cert_path, pki.expiring_cert_pem);
    write_text_file(expiring_key_path, pki.expiring_key_pem, 0600);
    write_text_file(expired_cert_path, pki.expired_cert_pem);
    write_text_file(expired_key_path, pki.expired_key_pem, 0600);

    std::mutex sim_mutex;
    std::deque<pyloros::ReaderObservation> events;
    std::string active_token_mode = "emv-mc-valid";
    unsigned remote_sign_calls = 0;

    pyloros::pilot_reader::Dependencies deps;
    deps.poll_slice = 20ms;
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
        observe([&](std::chrono::milliseconds) -> pyloros::ReaderObservation {
            std::scoped_lock lock(sim_mutex);
            if (events.empty()) {
                return {pyloros::ReaderCardState::unchanged, true};
            }
            const auto next = events.front();
            events.pop_front();
            return next;
        });
    };
    deps.with_card_session = [&](const std::string&,
                                 const std::function<void(const pyloros::ApduExchange&)>& use) {
        std::string mode_copy;
        {
            std::scoped_lock lock(sim_mutex);
            ++remote_sign_calls;
            mode_copy = active_token_mode;
        }
        use(make_pam_test_remote_exchange(mode_copy));
    };

    pyloros::pilot_reader::PilotReader pilot("ACS ACR1252 Dual Reader PICC 00 00", std::move(deps));
    pyloros::remote_reader::ClientAllowlist allowlist;
    allowlist.enroll(pki.client_fp, "sudo-host");
    allowlist.enroll(pyloros::remote_reader::certificate_sha256_pem(pki.later_cert_pem), "sudo-host");
    allowlist.enroll(pyloros::remote_reader::certificate_sha256_pem(pki.expiring_cert_pem), "sudo-host");
    allowlist.enroll(pyloros::remote_reader::certificate_sha256_pem(pki.expired_cert_pem), "sudo-host");

    std::mutex approval_mutex;
    std::vector<pyloros::remote_transport::ApprovalEvent> approval_events;
    bool reject_next_request = false;
    // Keep PAM scenarios independent of the cooldown covered by the transport tests.
    const pyloros::remote_transport::ApprovalControllerOptions approval_options{.post_cancel_cooldown = 0ms};
    std::unique_ptr<pyloros::remote_transport::ApprovalController> approval_controller;
    approval_controller = std::make_unique<pyloros::remote_transport::ApprovalController>(
        pilot, [&](const pyloros::remote_transport::ApprovalEvent& event) {
            bool do_reject = false;
            {
                std::scoped_lock lock(approval_mutex);
                approval_events.push_back(event);
                if (event.kind == pyloros::remote_transport::ApprovalEventKind::requested && reject_next_request) {
                    reject_next_request = false;
                    do_reject = true;
                }
            }
            if (do_reject) {
                static_cast<void>(approval_controller->reject_active());
            }
        }, approval_options);

    const auto remote_conf_path = directory / "remote.conf";
    const auto unenrolled_conf_path = directory / "remote-unenrolled.conf";
    const auto relative_key_conf_path = directory / "remote-relative.conf";
    const auto wide_key_conf_path = directory / "remote-wide-key.conf";
    const auto later_conf_path = directory / "remote-later.conf";
    const auto expiring_conf_path = directory / "remote-expiring.conf";
    const auto expired_conf_path = directory / "remote-expired.conf";
    const auto no_cert_conf_path = directory / "remote-no-cert.conf";
    const std::string remote_required = auth + " remote=" + remote_conf_path.string() + "\n";
    const std::string remote_both = remote_required + "auth required pam_permit.so\n";

    auto write_remote_conf = [&](const fs::path& dest, std::uint16_t port,
                                 const fs::path& cert, const fs::path& key,
                                 int timeout_ms = 5000) {
        write_text_file(dest,
                        "connect_host = 127.0.0.1\n"
                        "port = " + std::to_string(port) + "\n"
                        "server_dns_name = reader.home.internal\n"
                        "host_header = reader.home.internal:8443\n"
                        "ca_cert = " + ca_path.string() + "\n"
                        "client_cert = " + cert.string() + "\n"
                        "client_key = " + key.string() + "\n"
                        "timeout_ms = " + std::to_string(timeout_ms) + "\n");
    };

    std::uint16_t stopped_port = 0;
    {
        pyloros::remote_transport::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.listen_port = 0;
        srv_cfg.expected_host_header = "reader.home.internal:8443";
        srv_cfg.credentials = {pki.ca_pem, pki.server_cert_pem, pki.server_key_pem};
        srv_cfg.accept_poll_interval = 20ms;
        srv_cfg.supports_operation_binding = true;

        pyloros::remote_transport::RemoteReaderServer server(
            srv_cfg, allowlist, pyloros::remote_transport::with_approval,
            pyloros::remote_transport::make_approval_handler(*approval_controller));
        server.start();
        stopped_port = server.bound_port();
        write_remote_conf(remote_conf_path, server.bound_port(), cli_cert_path, cli_key_path);
        write_remote_conf(unenrolled_conf_path, server.bound_port(), rogue_cert_path, rogue_key_path);
        write_remote_conf(relative_key_conf_path, server.bound_port(), cli_cert_path, "client.key");
        write_remote_conf(wide_key_conf_path, server.bound_port(), cli_cert_path, wide_key_path);
        write_remote_conf(later_conf_path, server.bound_port(), later_cert_path, later_key_path);
        write_remote_conf(expiring_conf_path, server.bound_port(), expiring_cert_path, expiring_key_path);
        write_remote_conf(expired_conf_path, server.bound_port(), expired_cert_path, expired_key_path);
        write_remote_conf(no_cert_conf_path, server.bound_port(), cli_key_path, cli_key_path);

        auto arm_tap = [&](std::string mode, std::deque<pyloros::ReaderObservation> obs) {
            std::scoped_lock lock(sim_mutex);
            active_token_mode = std::move(mode);
            events = std::move(obs);
        };
        auto clear_approval_events = [&] {
            std::scoped_lock lock(approval_mutex);
            approval_events.clear();
        };
        auto require_operation = [&](const pyloros::operation::PamOperation& operation,
                                     pyloros::remote_reader::TokenKindMask profiles) {
            std::scoped_lock lock(approval_mutex);
            if (approval_events.size() != 2
                || approval_events.front().kind != pyloros::remote_transport::ApprovalEventKind::requested
                || approval_events.front().authorized_client_host != "sudo-host"
                || approval_events.front().protocol != pyloros::remote_reader::ProtocolVersion::v4
                || approval_events.front().allowed_token_kinds != profiles
                || approval_events.front().operation != operation
                || approval_events.back().operation.has_value()) {
                throw std::runtime_error("Proxy did not receive the exact PAM operation and enrolled profiles");
            }
        };
        auto check_remote_info = [&](const char* label, const char* user, const std::string& stack,
                                     int expected, std::string_view expected_log = {},
                                     bool expect_prompt = true,
                                     std::string_view expected_error = {},
                                     int flags = 0,
                                     std::string_view expected_notice = {},
                                     PamItems items = {}) -> std::vector<std::string> {
            take_pam_test_uid_calls();
            write_policy_and_case(directory, "present", stack, items.service);
            CapturedInfo captured;
            const pam_conv conversation{capture_info_prompt, &captured};
            const int actual = run_pam_conversation(directory, user, flags, conversation, items);
            verify_pam_outcome(label, actual, expected, expected_log, 0);
            if (take_pam_test_uid_calls() != 0) {
                throw std::runtime_error(std::string(label) + " fell back to UID lookup in remote mode");
            }
            if (captured.saw_unexpected_style) {
                throw std::runtime_error(std::string(label) + " sent a non-PAM_TEXT_INFO message");
            }
            const std::size_t expected_msgs = (expect_prompt ? 1U : 0U) + (expected_notice.empty() ? 0U : 1U);
            if (captured.messages.size() != expected_msgs) {
                throw std::runtime_error(std::string(label) + " produced "
                                         + std::to_string(captured.messages.size())
                                         + " PAM_TEXT_INFO message(s), expected "
                                         + std::to_string(expected_msgs));
            }
            if (!expected_notice.empty() && captured.messages.back() != expected_notice) {
                throw std::runtime_error(std::string(label) + " ended with: " + captured.messages.back());
            }
            const bool error_matches = expected_error.empty()
                ? captured.errors.empty()
                : captured.errors.size() == 1 && captured.errors.front() == expected_error;
            if (!error_matches) {
                throw std::runtime_error(std::string(label) + " showed an unexpected PAM_ERROR_MSG");
            }
            return captured.messages;
        };
        // Stand in for both outcomes of the next authentication module. A
        // sufficient Pyloros failure must neither grant nor veto that decision.
        auto sufficient_stack = [&](const fs::path& config) {
            return "auth sufficient " + module.string() + " remote=" + config.string() + "\n";
        };
        auto check_next_module = [&](const fs::path& config, std::string_view log,
                                     std::string_view error, PamItems items) {
            const auto stack = sufficient_stack(config);
            check_remote_info("Next PAM module accepts", multi_user, stack + "auth required pam_permit.so\n",
                              PAM_SUCCESS, log, false, error, 0, {}, items);
            check_remote_info("Next PAM module denies", multi_user, stack + "auth required pam_deny.so\n",
                              PAM_AUTH_ERR, log, false, error, 0, {}, items);
        };
        auto require_matching_server_code = [&](const char* label, const std::string& pam_prompt) {
            std::string server_code;
            {
                std::scoped_lock lock(approval_mutex);
                for (const auto& ev : approval_events) {
                    if (ev.kind == pyloros::remote_transport::ApprovalEventKind::requested) {
                        server_code = ev.comparison_code;
                        break;
                    }
                }
            }
            if (server_code.size() != 9 || server_code[4] != '-') {
                throw std::runtime_error(std::string(label) + " did not emit a server comparison code");
            }
            const std::string expected_prefix =
                "Pyloros: request code " + server_code + " via reader reader.home.internal (";
            if (pam_prompt.find(expected_prefix) == std::string::npos
                || !pam_prompt.ends_with("s). Tap your token only if the reader shows the same code, "
                                         "and hold it there until the result appears.")) {
                throw std::runtime_error(std::string(label) + " PAM_TEXT_INFO did not match server code: "
                                         + pam_prompt);
            }
        };

        // 1. Walletmor / Mastercard CDA over real mTLS 1.3 TCP through libpam + 1:1 approval code match.
        clear_approval_events();
        arm_tap("emv-mc-valid", {{pyloros::ReaderCardState::present_usable, false},
                                 {pyloros::ReaderCardState::empty, false},
                                 {pyloros::ReaderCardState::present_usable, false}});
        const auto mc_prompts = check_remote_info(
            "Remote PAM Walletmor Mastercard CDA", multi_user, remote_both, PAM_SUCCESS);
        require_matching_server_code("Remote PAM Walletmor Mastercard CDA", mc_prompts.front());
        require_operation({"pyloros-test", multi_user}, pyloros::remote_reader::token_kind_mask_all);

        // 2. YubiKey PIV P-256 over real mTLS 1.3 TCP through libpam.
        clear_approval_events();
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                              {pyloros::ReaderCardState::present_usable, false}});
        const auto piv_prompts = check_remote_info(
            "Remote PAM YubiKey PIV", multi_user, remote_both, PAM_SUCCESS, {}, true, {}, 0, {},
            {"pyloros-test", "", ""});
        require_matching_server_code("Remote PAM YubiKey PIV", piv_prompts.front());
        require_operation({"pyloros-test", multi_user}, pyloros::remote_reader::token_kind_mask_all);

        // 3. Old Visa fDDA (tag 9F69) over real mTLS 1.3 TCP through libpam.
        clear_approval_events();
        arm_tap("emv-visa-valid", {{pyloros::ReaderCardState::empty, false},
                                   {pyloros::ReaderCardState::present_usable, false}});
        const auto visa_prompts = check_remote_info(
            "Remote PAM Visa fDDA", multi_user, remote_both, PAM_SUCCESS, {}, true, {}, 0, {},
            {"su", "alice", nullptr});
        require_matching_server_code("Remote PAM Visa fDDA", visa_prompts.front());
        require_operation({"su", multi_user, "alice"}, pyloros::remote_reader::token_kind_mask_all);

        auto take_remote_sign_calls = [&] {
            std::scoped_lock lock(sim_mutex);
            const unsigned calls = remote_sign_calls;
            remote_sign_calls = 0;
            return calls;
        };

        // 3b. sudo passes PAM_SILENT by default, so the approval code is still shown.
        clear_approval_events();
        static_cast<void>(take_remote_sign_calls());
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                              {pyloros::ReaderCardState::present_usable, false}});
        const auto sudo_prompts = check_remote_info(
            "Remote sudo PAM_SILENT", piv_user, remote_both, PAM_SUCCESS, {}, true, {}, PAM_SILENT, {},
            {"sudo", piv_user, "/dev/pts/3"});
        require_matching_server_code("Remote sudo PAM_SILENT", sudo_prompts.front());
        require_operation({"sudo", piv_user, piv_user, "/dev/pts/3"}, pyloros::remote_reader::token_kind_mask_piv_p256);
        if (take_remote_sign_calls() != 1) {
            throw std::runtime_error("Remote PAM under PAM_SILENT did not sign exactly once");
        }

        // 3b2. In the last 30 days of the certificate, a successful login names its end, also under PAM_SILENT.
        // Before that it says nothing. All other tests use a certificate without an end.
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                              {pyloros::ReaderCardState::present_usable, false}});
        static_cast<void>(check_remote_info("Remote PAM stays silent more than 30 days before the end", multi_user,
                                            auth + " remote=" + later_conf_path.string()
                                                + "\nauth required pam_permit.so\n",
                                            PAM_SUCCESS));
        const std::string expiring_both = auth + " remote=" + expiring_conf_path.string()
                                          + "\nauth required pam_permit.so\n";
        const std::string expiry_notice = "Pyloros: this host's certificate expires on " + pki.expiring_date
                                          + ". Renew it before then, or the reader will refuse this host.";
        for (const int flags : {0, static_cast<int>(PAM_SILENT)}) {
            arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                                  {pyloros::ReaderCardState::present_usable, false}});
            static_cast<void>(check_remote_info("Remote PAM names the end of the certificate", multi_user,
                                                expiring_both, PAM_SUCCESS, {}, true, {}, flags, expiry_notice));
        }

        // 3b3. The notice comes after the decision: a conversation that cannot show it changes nothing.
        for (const auto broken_conversation : {&fail_second_message, &throw_on_second_message}) {
            arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                                  {pyloros::ReaderCardState::present_usable, false}});
            write_policy_and_case(directory, "present", expiring_both);
            CapturedInfo shown;
            const pam_conv conversation{broken_conversation, &shown};
            const int status = run_pam_conversation(directory, multi_user, 0, conversation);
            verify_pam_outcome("Remote PAM ignores a failed expiry notice", status, PAM_SUCCESS, {}, 0);
            if (shown.messages.size() != 2 || shown.messages.back() != expiry_notice) {
                throw std::runtime_error("Remote PAM did not try to show the expiry notice once");
            }
        }

        // 3b4. A refused login doesn't mention the certificate.
        arm_tap("piv-wrong-key", {{pyloros::ReaderCardState::empty, false},
                                  {pyloros::ReaderCardState::present_usable, false}});
        static_cast<void>(check_remote_info("Remote PAM keeps the expiry notice for successful logins", multi_user,
                                            expiring_both, PAM_AUTH_ERR, token_verify_failure, true,
                                            wrong_token_text));

        // 3b5. An expired certificate is named as the reason, and the login fails.
        static_cast<void>(check_remote_info("Remote PAM names an expired certificate", multi_user,
                                            auth + " remote=" + expired_conf_path.string() + "\n",
                                            PAM_AUTH_ERR, expired_log, false, expired_text));
        static_cast<void>(take_remote_sign_calls());

        // 3c. A failing conversation (PAM_CONV_ERR) abandons the request before any tap.
        clear_approval_events();
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false}});
        write_policy_and_case(directory, "present", remote_both);
        RejectedConversation failing_state;
        const pam_conv failing_conv{fail_conversation, &failing_state};
        const int conv_err_status = run_pam_conversation(directory, multi_user, 0, failing_conv);
        verify_pam_outcome("Remote PAM fails closed on PAM_CONV_ERR", conv_err_status, PAM_AUTH_ERR,
                           remote_prompt_failure, 0);
        if (failing_state.messages != 1 || failing_state.prompted) {
            throw std::runtime_error("Remote PAM did not try exactly one PAM_TEXT_INFO before failing");
        }
        // The proxy has already reserved the reader when the PAM prompt fails.
        // Wait until it releases the reader before the next scenario starts.
        const auto abandoned_deadline = std::chrono::steady_clock::now() + 20s;
        for (;;) {
            {
                std::scoped_lock lock(approval_mutex);
                const bool finished = std::any_of(approval_events.begin(), approval_events.end(), [](const auto& ev) {
                    return ev.kind != pyloros::remote_transport::ApprovalEventKind::requested;
                });
                if (finished) {
                    break;
                }
            }
            if (std::chrono::steady_clock::now() > abandoned_deadline) {
                throw std::runtime_error("Proxy did not finish the abandoned remote request");
            }
            std::this_thread::sleep_for(20ms);
        }
        if (take_remote_sign_calls() != 0) {
            throw std::runtime_error("Abandoned remote request still contacted the card");
        }

        // 3d. Operator reject on proxy cancels reservation with zero card signing calls and fails closed.
        clear_approval_events();
        {
            std::scoped_lock lock(sim_mutex);
            remote_sign_calls = 0;
        }
        {
            std::scoped_lock lock(approval_mutex);
            reject_next_request = true;
        }
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false}});
        const auto rejected_prompts = check_remote_info(
            "Remote PAM operator reject 403", multi_user, remote_both,
            PAM_AUTH_ERR, rejected_log, true, rejected_text);
        require_matching_server_code("Remote PAM operator reject 403", rejected_prompts.front());
        {
            std::scoped_lock lock(sim_mutex);
            if (remote_sign_calls != 0) {
                throw std::runtime_error("Rejected approval request still contacted the card");
            }
        }
        {
            std::scoped_lock lock(approval_mutex);
            bool saw_rejected = false;
            for (const auto& ev : approval_events) {
                if (ev.kind == pyloros::remote_transport::ApprovalEventKind::rejected) {
                    saw_rejected = true;
                }
            }
            if (!saw_rejected) {
                throw std::runtime_error("Proxy did not record ApprovalEventKind::rejected");
            }
        }

        // 4. Second factor still required.
        arm_tap("piv-valid", {{pyloros::ReaderCardState::empty, false},
                              {pyloros::ReaderCardState::present_usable, false}});
        static_cast<void>(check_remote_info("Remote PAM second factor denied", multi_user,
                                            remote_required + "auth required pam_deny.so\n", PAM_AUTH_ERR));

        // 5. Rogue tokens fail local verification on the PAM client even when proxy returns HTTP 200.
        for (const char* rogue_mode : {"emv-mc-wrong-key", "piv-wrong-key", "emv-visa-wrong-key"}) {
            arm_tap(rogue_mode, {{pyloros::ReaderCardState::empty, false},
                                 {pyloros::ReaderCardState::present_usable, false}});
            static_cast<void>(check_remote_info(rogue_mode, multi_user, remote_both,
                                                PAM_AUTH_ERR, token_verify_failure, true, wrong_token_text));
        }
        clear_approval_events();
        arm_tap("emv-mc-valid", {{pyloros::ReaderCardState::empty, false},
                                 {pyloros::ReaderCardState::present_usable, false}});
        static_cast<void>(check_remote_info("Remote PAM PIV-only account rejects Mastercard", piv_user,
                                            remote_both, PAM_AUTH_ERR, profile_denied_log, true,
                                            profile_denied_text));
        require_operation({"pyloros-test", piv_user}, pyloros::remote_reader::token_kind_mask_piv_p256);

        // 6. Proxy returns non-200: 403 Forbidden (unenrolled client cert) and 503 Unavailable.
        static_cast<void>(check_remote_info("Remote PAM unenrolled client cert 403", multi_user,
                                            auth + " remote=" + unenrolled_conf_path.string() + "\n",
                                            PAM_AUTH_ERR, host_refused_log, false, host_refused_text));
        arm_tap("piv-valid", {{pyloros::ReaderCardState::unavailable, false}});
        static_cast<void>(check_remote_info("Remote PAM reader unavailable 503", multi_user,
                                            remote_required, PAM_AUTH_ERR, unavailable_log, false,
                                            unavailable_text));

        // 7. Strict H-2 config & binding validation fails closed before contacting network or PC/SC.
        static_cast<void>(check_remote_info("Remote PAM rejects account without binding", "another-user",
                                            remote_required, PAM_AUTH_ERR, "No Pyloros account binding for the user",
                                            false));
        static_cast<void>(check_remote_info("Remote PAM rejects legacy UID account", "enrolled-user",
                                            remote_required, PAM_AUTH_ERR, remote_uid_failure, false));
        static_cast<void>(check_remote_info("Remote PAM rejects empty key binding", "piv-empty-keys",
                                            remote_required, PAM_AUTH_ERR, binding_failure, false));
        static_cast<void>(check_remote_info("Remote PAM rejects missing config file", multi_user,
                                            auth + " remote=" + (directory / "missing.conf").string() + "\n",
                                            PAM_AUTH_ERR, remote_config_failure, false));
        static_cast<void>(check_remote_info("Remote PAM rejects relative TLS path", multi_user,
                                            auth + " remote=" + relative_key_conf_path.string() + "\n",
                                            PAM_AUTH_ERR, remote_config_failure, false));
        static_cast<void>(check_remote_info("Remote PAM rejects non-owner-only client key (0640)", multi_user,
                                            auth + " remote=" + wide_key_conf_path.string() + "\n",
                                            PAM_AUTH_ERR, remote_config_failure, false));
        static_cast<void>(check_remote_info("Remote PAM rejects a client certificate file without a certificate",
                                            multi_user, auth + " remote=" + no_cert_conf_path.string() + "\n",
                                            PAM_AUTH_ERR, remote_config_failure, false));

        // 6b. Each remaining proxy status gets its own static log and user message.
        {
            std::atomic<int> scripted_status{409};
            std::atomic<bool> scripted_reserved{false};
            pyloros::remote_transport::ServerConfig status_cfg;
            status_cfg.listen_host = "127.0.0.1";
            status_cfg.listen_port = 0;
            status_cfg.expected_host_header = "reader.home.internal:8443";
            status_cfg.credentials = {pki.ca_pem, pki.server_cert_pem, pki.server_key_pem};
            status_cfg.accept_poll_interval = 20ms;
            status_cfg.supports_operation_binding = true;
            pyloros::remote_transport::RemoteReaderServer status_server(
                status_cfg, allowlist, pyloros::remote_transport::with_approval,
                [&](const pyloros::remote_transport::ApprovalRequest& request) {
                    const int status = scripted_status.load();
                    if (scripted_reserved.load() && !request.on_reserved(1s)) {
                        throw std::runtime_error("Could not confirm the scripted reader reservation");
                    }
                    return pyloros::remote_transport::ProxyResponse{status, "Scripted", std::nullopt};
                });
            status_server.start();
            const auto status_conf_path = directory / "remote-status.conf";
            write_remote_conf(status_conf_path, status_server.bound_port(), cli_cert_path, cli_key_path);
            const std::string status_stack = auth + " remote=" + status_conf_path.string() + "\n";
            // reserved: whether the scripted proxy confirms the reservation (HTTP 102) first,
            // which is also when PAM shows the approval code.
            struct StatusCase {
                int status;
                bool reserved;
                const char* log;
                const char* text;
            };
            for (const auto& c : {
                     StatusCase{409, false, "Pyloros remote reader is busy with another request",
                                "Pyloros: the reader is busy with another request. Try again."},
                     StatusCase{403, false, host_refused_log, host_refused_text},
                     StatusCase{403, true, rejected_log, rejected_text},
                     StatusCase{422, false, profile_denied_log, profile_denied_text},
                     StatusCase{426, false, "Pyloros remote reader requires a different protocol version",
                                "Pyloros: this host and the reader run different Pyloros versions. Upgrade both."},
                     StatusCase{502, true, "Pyloros remote reader could not get a signature from the token",
                                "Pyloros: the reader could not get a signature from the token. "
                                "Try again and hold the token on the reader until the result appears."},
                     StatusCase{504, true, "Pyloros remote reader timed out waiting for the token",
                                "Pyloros: no token was presented in time."},
                     StatusCase{400, false, remote_contact_failure, "Pyloros: the reader returned an error."},
                 }) {
                scripted_status.store(c.status);
                scripted_reserved.store(c.reserved);
                const std::string label = "Remote PAM proxy status " + std::to_string(c.status)
                                          + (c.reserved ? " after reservation" : " before reservation");
                static_cast<void>(check_remote_info(label.c_str(), multi_user, status_stack, PAM_AUTH_ERR,
                                                    c.log, c.reserved, c.text));
                if (c.status == 426) {
                    check_next_module(status_conf_path, c.log, c.text, {.service = "sudo"});
                }
            }
            status_server.stop();
        }

        // 6c. Client timeout_ms expiring after HTTP 102 reservation reports missing tap, not unreachable reader.
        {
            std::mutex hold_mutex;
            std::condition_variable hold_cv;
            bool release_hold = false;
            pyloros::remote_transport::ServerConfig hold_cfg;
            hold_cfg.listen_host = "127.0.0.1";
            hold_cfg.listen_port = 0;
            hold_cfg.expected_host_header = "reader.home.internal:8443";
            hold_cfg.credentials = {pki.ca_pem, pki.server_cert_pem, pki.server_key_pem};
            hold_cfg.request_timeout = 5000ms;
            hold_cfg.accept_poll_interval = 20ms;
            hold_cfg.supports_operation_binding = true;
            pyloros::remote_transport::RemoteReaderServer hold_server(
                hold_cfg, allowlist, pyloros::remote_transport::with_approval,
                [&](const pyloros::remote_transport::ApprovalRequest& request) {
                    if (!request.on_reserved(5s)) {
                        throw std::runtime_error("Could not confirm the held reader reservation");
                    }
                    std::unique_lock lock(hold_mutex);
                    hold_cv.wait_for(lock, 5s, [&] { return release_hold; });
                    return pyloros::remote_transport::ProxyResponse{504, "Gateway Timeout", std::nullopt};
                });
            hold_server.start();
            const auto short_timeout_conf = directory / "remote-short-timeout.conf";
            write_remote_conf(short_timeout_conf, hold_server.bound_port(), cli_cert_path, cli_key_path, 400);
            const std::string short_timeout_stack = auth + " remote=" + short_timeout_conf.string() + "\n";
            try {
                static_cast<void>(check_remote_info(
                    "Remote PAM local timeout after HTTP 102 reservation",
                    multi_user, short_timeout_stack, PAM_AUTH_ERR,
                    "Pyloros remote reader timed out waiting for the token",
                    true, "Pyloros: no token was presented in time."));
            } catch (...) {
                {
                    std::scoped_lock lock(hold_mutex);
                    release_hold = true;
                }
                hold_cv.notify_all();
                hold_server.stop();
                throw;
            }
            {
                std::scoped_lock lock(hold_mutex);
                release_hold = true;
            }
            hold_cv.notify_all();
            hold_server.stop();
        }

        // 6d & 6e. Raw TLS stub with RAII ownership:
        //   - 6d: connection drop after HTTP 102 (before timeout_ms) -> unreachable reader (not missing tap).
        //   - 6e: local timeout_ms expiring BEFORE HTTP 102 -> unreachable reader (no prompt, not missing tap).
        {
            class RawTlsStub {
            public:
                explicit RawTlsStub(SSL_CTX* ctx) : ctx_(ctx)
                {
                    listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
                    if (listener_ < 0) {
                        throw std::runtime_error("Cannot create raw TLS stub listener");
                    }
                    sockaddr_in addr{};
                    addr.sin_family = AF_INET;
                    addr.sin_port = 0;
                    if (::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1
                        || ::bind(listener_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0
                        || ::listen(listener_, 1) != 0) {
                        ::close(listener_);
                        listener_ = -1;
                        throw std::runtime_error("Cannot bind raw TLS stub listener");
                    }
                    sockaddr_in bound{};
                    socklen_t bound_len = sizeof(bound);
                    if (::getsockname(listener_, reinterpret_cast<sockaddr*>(&bound), &bound_len) != 0) {
                        ::close(listener_);
                        listener_ = -1;
                        throw std::runtime_error("Cannot read raw TLS stub listener port");
                    }
                    port_ = ntohs(bound.sin_port);
                }

                ~RawTlsStub()
                {
                    stop();
                }

                RawTlsStub(const RawTlsStub&) = delete;
                RawTlsStub& operator=(const RawTlsStub&) = delete;

                std::uint16_t port() const noexcept { return port_; }

                void require_no_connection() const
                {
                    pollfd incoming{listener_, POLLIN, 0};
                    if (::poll(&incoming, 1, 0) != 0) {
                        throw std::runtime_error("Invalid PAM operation reached the network");
                    }
                }

                void start(bool send_102, bool hold_until_stop)
                {
                    worker_ = std::thread([this, send_102, hold_until_stop] {
                        const int conn = ::accept(listener_, nullptr, nullptr);
                        if (conn < 0) {
                            return;
                        }
                        const timeval io_timeout{2, 0};
                        static_cast<void>(::setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout)));
                        static_cast<void>(::setsockopt(conn, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout)));
                        {
                            std::scoped_lock lock(mutex_);
                            if (stop_) {
                                ::close(conn);
                                return;
                            }
                            active_conn_ = conn;
                        }
                        using SslPtr = std::unique_ptr<SSL, decltype(&SSL_free)>;
                        const SslPtr ssl(SSL_new(ctx_), &SSL_free);
                        if (ssl != nullptr && SSL_set_fd(ssl.get(), conn) == 1 && SSL_accept(ssl.get()) == 1) {
                            std::vector<std::uint8_t> req_buf;
                            std::array<std::uint8_t, 512> tmp{};
                            for (;;) {
                                const int rd = SSL_read(ssl.get(), tmp.data(), static_cast<int>(tmp.size()));
                                if (rd <= 0) {
                                    break;
                                }
                                req_buf.insert(req_buf.end(), tmp.begin(), tmp.begin() + rd);
                                const std::string text(req_buf.begin(), req_buf.end());
                                const auto hdr_end = text.find("\r\n\r\n");
                                if (hdr_end != std::string::npos && req_buf.size() >= hdr_end + 4U + 32U) {
                                    break;
                                }
                            }
                            if (send_102) {
                                const auto processing = pyloros::remote_reader::format_processing_response(
                                    5s, pyloros::remote_reader::ProtocolVersion::v4);
                                static_cast<void>(SSL_write(
                                    ssl.get(), processing.data(), static_cast<int>(processing.size())));
                            }
                            if (hold_until_stop) {
                                std::unique_lock lock(mutex_);
                                cv_.wait_for(lock, 5s, [this] { return stop_; });
                            }
                        }
                        {
                            std::scoped_lock lock(mutex_);
                            active_conn_ = -1;
                        }
                        ::close(conn);
                    });
                }

                void stop() noexcept
                {
                    {
                        std::scoped_lock lock(mutex_);
                        stop_ = true;
                        if (active_conn_ >= 0) {
                            static_cast<void>(::shutdown(active_conn_, SHUT_RDWR));
                        }
                    }
                    cv_.notify_all();
                    if (listener_ >= 0) {
                        static_cast<void>(::shutdown(listener_, SHUT_RDWR));
                    }
                    if (worker_.joinable()) {
                        worker_.join();
                    }
                    if (listener_ >= 0) {
                        ::close(listener_);
                        listener_ = -1;
                    }
                }

            private:
                SSL_CTX* ctx_{nullptr};
                int listener_{-1};
                std::uint16_t port_{0};
                std::mutex mutex_;
                std::condition_variable cv_;
                bool stop_{false};
                int active_conn_{-1};
                std::thread worker_;
            };

            const pyloros::remote_reader::TlsCredentials stub_creds{
                pki.ca_pem, pki.server_cert_pem, pki.server_key_pem};
            const auto stub_ctx = pyloros::remote_reader::detail::create_mtls_context(stub_creds, true);

            // Leave the listener idle. A rejected operation must never queue a connection.
            {
                RawTlsStub idle(stub_ctx.get());
                const auto invalid_conf = directory / "remote-invalid-operation.conf";
                write_remote_conf(invalid_conf, idle.port(), cli_cert_path, cli_key_path, 250);
                const std::string invalid_stack = auth + " remote=" + invalid_conf.string() + "\n";
                auto reject_operation = [&](const char* label, const char* scenario, const char* user,
                                            PamItems items = {}) {
                    check_messages(directory, label, scenario, user, invalid_stack, PAM_AUTH_ERR,
                                   "Cannot describe the PAM operation for the Pyloros reader", {},
                                   {"Pyloros: this login cannot be described to the reader."}, PAM_SILENT, items);
                    idle.require_no_connection();
                };
                reject_operation("Missing PAM service", "missing-service", multi_user);
                reject_operation("Unreadable PAM requester", "item-read-error", multi_user);
                reject_operation("Missing PAM account", "missing-user-on-success", multi_user);
                reject_operation("Invalid PAM account", "present", "two words");
                reject_operation("Invalid PAM requester", "present", multi_user, {.requester = "DOMAIN\\alice"});
                reject_operation("Invalid PAM tty", "present", multi_user, {.tty = "pts 4"});
                const std::string oversized(65, 'm');
                reject_operation("Oversized PAM service", "present", multi_user, {.service = oversized.c_str()});
                reject_operation("Invalid PAM service", "present", multi_user, {.service = "two words"});
                reject_operation("Oversized PAM requester", "present", multi_user, {.requester = oversized.c_str()});
                constexpr auto invalid_log = "Cannot describe the PAM operation for the Pyloros reader";
                constexpr auto invalid_text = "Pyloros: this login cannot be described to the reader.";
                check_next_module(invalid_conf, invalid_log, invalid_text,
                                  {.service = "sudo", .requester = "DOMAIN\\alice"});
                auto check_broken_conversation = [&](const std::string& stack, int expected) {
                    write_policy_and_case(directory, "present", stack);
                    CapturedInfo shown;
                    const pam_conv conversation{throw_on_error, &shown};
                    const int status = run_pam_conversation(directory, "two words", 0, conversation);
                    verify_pam_outcome("Throwing PAM conversation on invalid account", status, expected,
                                       invalid_log, 0);
                    if (shown.errors.size() != 1 || shown.errors.front() != invalid_text) {
                        throw std::runtime_error("PAM did not report the invalid account once");
                    }
                };
                check_broken_conversation(invalid_stack, PAM_AUTH_ERR);
                check_broken_conversation(sufficient_stack(invalid_conf) + "auth required pam_permit.so\n",
                                          PAM_SUCCESS);
                idle.require_no_connection();
            }

            // The stub ignores the dates of the client certificate, as if the clock of this host were wrong.
            X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(stub_ctx.get()), X509_V_FLAG_NO_CHECK_TIME);
            struct StubCase {
                fs::path cert_path;
                fs::path key_path;
                const char* stall_log;
                const char* stall_text;
            };
            const std::array stub_cases{
                StubCase{cli_cert_path, cli_key_path, remote_contact_failure,
                         "Pyloros: cannot reach the reader. Check that the reader service is running."},
                StubCase{expired_cert_path, expired_key_path, expired_log, expired_text},
            };

            // Also with an expired certificate, the module asks the proxy. The proxy accepted it here, so it
            // is not the reason why the connection broke off.
            for (const auto& c : stub_cases) {
                RawTlsStub drop_stub(stub_ctx.get());
                const auto drop_conf = directory / "remote-drop-after-102.conf";
                write_remote_conf(drop_conf, drop_stub.port(), c.cert_path, c.key_path, 5000);
                const std::string drop_stack = auth + " remote=" + drop_conf.string() + "\n";
                drop_stub.start(true, false);
                static_cast<void>(check_remote_info(
                    "Remote PAM connection drop after HTTP 102 before timeout",
                    multi_user, drop_stack, PAM_AUTH_ERR,
                    remote_contact_failure, true,
                    "Pyloros: cannot reach the reader. Check that the reader service is running."));
            }

            for (const auto& c : stub_cases) {
                RawTlsStub stall_stub(stub_ctx.get());
                const auto stall_conf = directory / "remote-stall-before-102.conf";
                write_remote_conf(stall_conf, stall_stub.port(), c.cert_path, c.key_path, 250);
                const std::string stall_stack = auth + " remote=" + stall_conf.string() + "\n";
                stall_stub.start(false, true);
                static_cast<void>(check_remote_info(
                    "Remote PAM timeout before HTTP 102 reservation",
                    multi_user, stall_stack, PAM_AUTH_ERR, c.stall_log, false, c.stall_text));
            }
        }

        server.stop();
    }

    // 8. Stopped/unreachable proxy fails closed with static remote contact log.
    write_remote_conf(remote_conf_path, stopped_port, cli_cert_path, cli_key_path);
    check(directory, "Remote PAM unreachable proxy", "present", multi_user,
          remote_required, PAM_AUTH_ERR, remote_contact_failure, 0, 0);
    check_messages(directory, "Remote PAM unreachable proxy tells the user", "present", multi_user, remote_required,
                   PAM_AUTH_ERR, remote_contact_failure, {},
                   {"Pyloros: cannot reach the reader. Check that the reader service is running."});
}

void test_supervised_stack(const fs::path& directory, const std::string& auth,
                           std::string_view options_failure)
{
    using namespace std::chrono_literals;
    using pyloros::deadline::Outcome;
    using pyloros::deadline::WorkerStatus;

    constexpr auto deadline_log = "Pyloros reader supervisor deadline expired";
    constexpr auto busy_log = "Pyloros reader supervisor is busy";
    constexpr auto unavailable_log = "Pyloros reader supervisor reported reader unavailable";
    constexpr auto unauthorized_log = "Pyloros reader supervisor rejected caller authorization";
    constexpr auto service_error_log = "Cannot complete authentication with the Pyloros reader supervisor";
    constexpr auto not_enrolled_log = "Pyloros reader supervisor found no usable key binding for the user";

    for (const char* bad_opts : {
             " supervisor=",
             " supervisor=relative.sock",
             " supervisor=/run/a.sock supervisor=/run/b.sock",
             " supervisor=/run/a.sock reader=foo",
             " reader=foo supervisor=/run/a.sock",
             " supervisor=/run/a.sock remote=/etc/a.conf",
             " remote=/etc/a.conf supervisor=/run/a.sock",
         }) {
        check(directory, bad_opts, "binding-error", "self-user", auth + bad_opts + "\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
    }

    struct ScriptedWorker final : pyloros::deadline::Worker {
        WorkerStatus immediate;
        std::atomic<bool>* release_flag;
        std::atomic<bool> stopped{false};

        ScriptedWorker(WorkerStatus status, std::atomic<bool>* release)
            : immediate(status), release_flag(release) {}

        WorkerStatus poll() override
        {
            if (stopped.load()) {
                return WorkerStatus::service_error;
            }
            if (release_flag != nullptr) {
                return release_flag->load() ? WorkerStatus::ok : WorkerStatus::running;
            }
            return immediate;
        }

        void stop() override { stopped.store(true); }
    };

    std::mutex state_mutex;
    std::string worker_mode = "ok";
    pyloros::deadline::Request last_request{};
    std::atomic<bool> hold_started{false};
    std::atomic<bool> hold_release{false};
    std::atomic<std::int64_t> clock_offset_ms{0};

    const auto sock_path = (directory / "reader.sock").string();
    pyloros::deadline::SupervisorConfig cfg;
    cfg.socket_path = sock_path;
    cfg.operation_timeout = 20000ms;
    cfg.request_read_timeout = 200ms;
    cfg.clock = [&clock_offset_ms] {
        return std::chrono::steady_clock::now() + std::chrono::milliseconds(clock_offset_ms.load());
    };
    cfg.policy.resolve_uid = [](uid_t) -> std::optional<std::string> { return std::string("self-user"); };
    cfg.recovery_probe = [] { return true; };
    std::atomic<bool> account_enrolled{true};
    cfg.account_enrolled = [&account_enrolled](std::string_view) { return account_enrolled.load(); };
    cfg.start_worker = [&](const pyloros::deadline::Request& req) -> std::unique_ptr<pyloros::deadline::Worker> {
        std::string mode;
        {
            std::scoped_lock lock(state_mutex);
            last_request = req;
            mode = worker_mode;
        }
        if (mode == "ok") {
            return std::make_unique<ScriptedWorker>(WorkerStatus::ok, nullptr);
        }
        if (mode == "unavailable") {
            return std::make_unique<ScriptedWorker>(WorkerStatus::unavailable, nullptr);
        }
        if (mode == "service_error") {
            return std::make_unique<ScriptedWorker>(WorkerStatus::service_error, nullptr);
        }
        if (mode == "no-worker") {
            return nullptr;
        }
        if (mode == "hold") {
            hold_started.store(true);
            return std::make_unique<ScriptedWorker>(WorkerStatus::running, &hold_release);
        }
        return std::make_unique<ScriptedWorker>(WorkerStatus::running, nullptr);
    };

    pyloros::deadline::Supervisor supervisor(std::move(cfg));
    std::atomic<bool> running{true};
    std::thread server_thread([&] {
        while (running.load()) {
            supervisor.step(10ms);
        }
    });
    struct ThreadGuard {
        std::atomic<bool>& running;
        std::thread& thread;
        ~ThreadGuard()
        {
            running.store(false);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } guard{running, server_thread};

    const std::string sup_only = auth + " supervisor=" + sock_path + "\n";
    const std::string sup_both = sup_only + "auth required pam_permit.so\n";
    const std::string sup_short = auth + " supervisor=" + sock_path + " timeout_ms=100\n";
    const std::string sup_reversed = auth + " timeout_ms=500 supervisor=" + sock_path + "\n";

    // expect_prompt: whether the supervisor accepted the request, so a tap prompt was shown.
    // expected_errors, when set, is the exact list of result messages shown to the user.
    auto check_supervised = [&](const char* label, const char* user, const std::string& stack,
                                int expected, std::string_view expected_log = {}, bool expect_prompt = true,
                                const std::optional<std::vector<std::string>>& expected_errors = std::nullopt) {
        take_pam_test_uid_calls();
        take_pam_test_with_card_calls();
        // Use "binding-error" scenario to prove supervised mode never calls local load_binding().
        write_policy_and_case(directory, "binding-error", stack);
        CapturedInfo captured;
        const pam_conv conversation{capture_info_prompt, &captured};
        const int actual = run_pam_conversation(directory, user, 0, conversation);
        verify_pam_outcome(label, actual, expected, expected_log, 0);
        if (take_pam_test_uid_calls() != 0 || take_pam_test_with_card_calls() != 0) {
            throw std::runtime_error(std::string(label) + " touched local PC/SC or UID in supervised mode");
        }
        const bool prompted = std::any_of(captured.messages.begin(), captured.messages.end(), [](const std::string& m) {
            return m.starts_with("Pyloros: tap your token on the reader within ");
        });
        if (captured.saw_unexpected_style || prompted != expect_prompt) {
            throw std::runtime_error(std::string(label) + (expect_prompt ? " did not show" : " showed")
                                     + " the tap prompt");
        }
        if (expected_errors.has_value() && captured.errors != *expected_errors) {
            throw std::runtime_error(std::string(label) + " showed an unexpected result message");
        }
    };

    // 1. Default timeout + ok outcome (no local binding read or PC/SC calls).
    check_supervised("Supervised PAM ok (default timeout)", "self-user", sup_both, PAM_SUCCESS);
    {
        std::scoped_lock lock(state_mutex);
        if (last_request.attempt_id.size() != 32 || last_request.account != "self-user"
            || last_request.deadline_ms != 15000) {
            throw std::runtime_error("Supervised PAM sent unexpected request parameters");
        }
    }

    // 2. Explicit timeout_ms before supervisor= and 2FA requirement.
    check_supervised("Supervised PAM ok (reversed timeout_ms)", "self-user", sup_reversed, PAM_SUCCESS);
    {
        std::scoped_lock lock(state_mutex);
        if (last_request.deadline_ms != 500) {
            throw std::runtime_error("Supervised PAM did not forward timeout_ms");
        }
    }
    check_supervised("Supervised PAM second factor denied", "self-user",
                     sup_only + "auth required pam_deny.so\n", PAM_AUTH_ERR);
    check(directory, "Supervised PAM silent", "binding-error", "self-user", sup_both, PAM_SUCCESS, {},
          PAM_SILENT, 0);
    // The tap prompt follows the supervisor's "accepted" packet, also under PAM_SILENT.
    check_messages(directory, "Supervised mode prompts after accepted", "binding-error", "self-user", sup_reversed,
                   PAM_SUCCESS, {}, {"Pyloros: tap your token on the reader within 1s and hold it there until the result appears."});
    check_messages(directory, "Supervised prompt under PAM_SILENT", "binding-error", "self-user", sup_reversed,
                   PAM_SUCCESS, {}, {"Pyloros: tap your token on the reader within 1s and hold it there until the result appears."}, {}, PAM_SILENT);

    // A refused request (here: no usable binding) gets no prompt, starts no worker and arms no cooldown.
    account_enrolled.store(false);
    {
        std::scoped_lock lock(state_mutex);
        last_request = {};
    }
    check_messages(directory, "Supervised not_enrolled shows no prompt", "binding-error", "self-user",
                   sup_reversed, PAM_AUTH_ERR, not_enrolled_log, {},
                   {"Pyloros: this account has no usable token enrollment."});
    account_enrolled.store(true);
    {
        std::scoped_lock lock(state_mutex);
        if (!last_request.attempt_id.empty()) {
            throw std::runtime_error("Supervisor started a worker for an account without a usable binding");
        }
    }
    check_supervised("Supervised PAM ok right after not_enrolled", "self-user", sup_reversed, PAM_SUCCESS);

    // The supervised prompt is informational, as in local mode: a failing, throwing
    // or missing conversation does not end the attempt, which finishes with the
    // supervisor's own result and leaves no cooldown or quarantine behind.
    const auto run_with_conversation = [&](const char* label, const pam_conv& conversation, int expected,
                                           std::string_view expected_log) {
        write_policy_and_case(directory, "binding-error", sup_reversed);
        const int status = run_pam_conversation(directory, "self-user", 0, conversation);
        verify_pam_outcome(label, status, expected, expected_log, -1);
    };
    for (const auto broken_conversation : {&fail_conversation, &throw_conversation}) {
        RejectedConversation broken_state;
        run_with_conversation("Supervised PAM ignores a broken conversation on the prompt",
                              pam_conv{broken_conversation, &broken_state}, PAM_SUCCESS, {});
        if (broken_state.messages != 1 || broken_state.prompted) {
            throw std::runtime_error("Supervised PAM did not try exactly one tap prompt");
        }
    }
    run_with_conversation("Supervised PAM without a conversation function", pam_conv{nullptr, nullptr},
                          PAM_SUCCESS, {});
    check_supervised("Supervised PAM ok right after a failed prompt", "self-user", sup_reversed,
                     PAM_SUCCESS);

    // 3. Unavailable and service_error outcomes, verifying the default 2s post-cancel cooldown.
    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "unavailable";
    }
    check_supervised("Supervised PAM unavailable", "self-user", sup_short, PAM_AUTH_ERR, unavailable_log);
    check_supervised("Supervised PAM busy during post-unavailable cooldown", "self-user", sup_reversed,
                     PAM_AUTH_ERR, busy_log, false);
    clock_offset_ms.fetch_add(pyloros::deadline::default_post_cancel_cooldown.count());

    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "service_error";
    }
    // A worker failure after "accepted" (for example a token not enrolled for the account)
    // is reported as a rejected token, not as a broken service.
    check_supervised("Supervised PAM service_error after accepted", "self-user", sup_short, PAM_AUTH_ERR,
                     "Pyloros reader supervisor did not accept the token", true,
                     std::vector<std::string>{"Pyloros: the token was not accepted."});
    check_supervised("Supervised PAM busy during post-error cooldown", "self-user", sup_reversed,
                     PAM_AUTH_ERR, busy_log, false);
    clock_offset_ms.fetch_add(pyloros::deadline::default_post_cancel_cooldown.count());

    // A worker that fails to start gives service_error without "accepted": no prompt,
    // and the user still hears that the service is not working.
    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "no-worker";
    }
    check_supervised("Supervised PAM service_error before accepted", "self-user", sup_short, PAM_AUTH_ERR,
                     service_error_log, false, std::vector<std::string>{"Pyloros: the reader service is not working."});

    // 4. Deadline expiry kills hanging worker, returns static deadline log, and arms the default 2s cooldown.
    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "hang";
    }
    check_supervised("Supervised PAM deadline", "self-user", sup_short, PAM_AUTH_ERR, deadline_log);
    check_supervised("Supervised PAM busy during post-deadline cooldown", "self-user", sup_reversed,
                     PAM_AUTH_ERR, busy_log, false);
    clock_offset_ms.fetch_add(pyloros::deadline::default_post_cancel_cooldown.count());
    for (const auto broken_conversation : {&fail_conversation, &throw_conversation}) {
        write_policy_and_case(directory, "binding-error", sup_short);
        RejectedConversation broken_state;
        const pam_conv conversation{broken_conversation, &broken_state};
        const int status = run_pam_conversation(directory, "self-user", 0, conversation);
        verify_pam_outcome("Supervised PAM deadline with a broken prompt", status, PAM_AUTH_ERR, deadline_log, -1);
        if (broken_state.messages != 2 || broken_state.prompted) {
            throw std::runtime_error("Supervised deadline did not try the prompt and the result message");
        }
        check_supervised("Supervised PAM busy after a deadline with a broken prompt", "self-user", sup_reversed,
                         PAM_AUTH_ERR, busy_log, false);
        clock_offset_ms.fetch_add(pyloros::deadline::default_post_cancel_cooldown.count());
    }
    {
        write_policy_and_case(directory, "binding-error", sup_short);
        const int status = run_pam_conversation(directory, "self-user", 0, pam_conv{nullptr, nullptr});
        verify_pam_outcome("Supervised PAM deadline without a conversation function", status, PAM_AUTH_ERR,
                           deadline_log, -1);
    }
    check_supervised("Supervised PAM busy after a deadline without a conversation", "self-user", sup_reversed,
                     PAM_AUTH_ERR, busy_log, false);
    clock_offset_ms.fetch_add(pyloros::deadline::default_post_cancel_cooldown.count());

    // 5. Busy rejection while another operation holds the single worker slot.
    hold_started.store(false);
    hold_release.store(false);
    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "hold";
    }
    Outcome holder_outcome = Outcome::service_error;
    std::thread holder([&] {
        holder_outcome = pyloros::deadline::request_operation(
            sock_path, {"hold-slot-1", "self-user", 5000}, 5000ms);
    });
    const auto wait_busy_until = std::chrono::steady_clock::now() + 2s;
    while (!hold_started.load() && std::chrono::steady_clock::now() < wait_busy_until) {
        std::this_thread::sleep_for(5ms);
    }
    if (!hold_started.load()) {
        hold_release.store(true);
        holder.join();
        throw std::runtime_error("Supervisor did not enter busy state for overlap check");
    }
    check_supervised("Supervised PAM busy", "self-user", sup_short, PAM_AUTH_ERR, busy_log, false);
    hold_release.store(true);
    holder.join();
    if (holder_outcome != Outcome::ok) {
        throw std::runtime_error("Background slot holder did not finish cleanly");
    }

    // 6. Unauthorized caller rejected via SO_PEERCRED before starting worker.
    {
        std::scoped_lock lock(state_mutex);
        worker_mode = "ok";
    }
    check_supervised("Supervised PAM unauthorized", "other-user", sup_short, PAM_AUTH_ERR, unauthorized_log, false);

    // 7. Spoofed supervisor with wrong SO_PEERCRED server UID rejected before sending request (H-3).
    {
        std::scoped_lock lock(state_mutex);
        last_request = {};
    }
    check(directory, "Supervised PAM rejects spoofed server UID", "supervisor-wrong-uid", "self-user",
          sup_short, PAM_AUTH_ERR, unauthorized_log, 0, 0);
    {
        std::scoped_lock lock(state_mutex);
        if (!last_request.attempt_id.empty()) {
            throw std::runtime_error("PAM sent a request frame to an unverified supervisor UID");
        }
    }

    // 8. Missing/unreachable supervisor socket fails closed with service_error log.
    check_supervised("Supervised PAM missing socket", "self-user",
                     auth + " supervisor=" + (directory / "missing.sock").string() + " timeout_ms=100\n",
                     PAM_AUTH_ERR, service_error_log, false);
    check_supervised("Supervised PAM missing socket tells the user", "self-user",
                     auth + " supervisor=" + (directory / "missing.sock").string() + " timeout_ms=100\n",
                     PAM_AUTH_ERR, service_error_log, false,
                     std::vector<std::string>{"Pyloros: the reader service is not working."});
}

void test_remote_windows_hello_stack(const fs::path& directory, const std::string& auth)
{
    using namespace std::chrono_literals;
    namespace hello = pyloros::hello;
    namespace hp = pyloros::hello_protocol;
    namespace op = pyloros::operation;
    namespace pki = pyloros::pki;
    namespace rr = pyloros::remote_reader;
    namespace rt = pyloros::remote_transport;

    struct ResetHelloGuard {
        ~ResetHelloGuard() noexcept { set_pam_test_hello_record(std::nullopt); }
    } reset_guard;

    const auto ca = pki::generate_ca("Pyloros PAM Hello CA", 30);
    const auto srv = pki::issue_server_certificate(
        ca.cert_pem, ca.key_pem, "reader.home.internal", 30);
    const auto srv_rotated_key = pki::issue_server_certificate(
        ca.cert_pem, ca.key_pem, "reader.home.internal", 30);
    const auto cli = pki::issue_client_certificate(
        ca.cert_pem, ca.key_pem, "workstation-1", 30);
    const auto cli_expiring = pki::issue_client_certificate(
        ca.cert_pem, ca.key_pem, "workstation-expiring", 10);

    const auto ca_path = directory / "hello-ca.pem";
    const auto cli_cert_path = directory / "hello-cli.pem";
    const auto cli_key_path = directory / "hello-cli.key";
    const auto exp_cert_path = directory / "hello-cli-exp.pem";
    const auto exp_key_path = directory / "hello-cli-exp.key";
    {
        std::ofstream(ca_path) << ca.cert_pem;
        std::ofstream(cli_cert_path) << cli.cert_pem;
        std::ofstream(cli_key_path) << cli.key_pem;
        std::ofstream(exp_cert_path) << cli_expiring.cert_pem;
        std::ofstream(exp_key_path) << cli_expiring.key_pem;
        ::chmod(ca_path.c_str(), 0644);
        ::chmod(cli_cert_path.c_str(), 0644);
        ::chmod(cli_key_path.c_str(), 0600);
        ::chmod(exp_cert_path.c_str(), 0644);
        ::chmod(exp_key_path.c_str(), 0600);
    }

    using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
    PkeyPtr hello_ec(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
    PkeyPtr rogue_ec(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
    if (!hello_ec || !rogue_ec) {
        throw std::runtime_error("Failed to generate PAM Hello test EC keys");
    }
    const auto pub_from_evp = [](EVP_PKEY* k) {
        BioPtr b(BIO_new(BIO_s_mem()), &BIO_free);
        if (!b || PEM_write_bio_PUBKEY(b.get(), k) != 1) {
            throw std::runtime_error("PEM_write_bio_PUBKEY failed");
        }
        const char* d = nullptr;
        const long n = BIO_get_mem_data(b.get(), &d);
        return pyloros::piv::read_public_key_pem(std::string_view(d, static_cast<std::size_t>(n)));
    };
    const auto hello_pub = pub_from_evp(hello_ec.get());
    const hello::Bytes cred_id{0xaa, 0xbb, 0xcc, 0x11};
    const hello::Bytes user_handle{0x01, 0x02, 0x03, 0x04, 0x05};
    const auto srv_spki = hello::certificate_spki_sha256_pem(srv.cert_pem);

    const auto make_record = [&](std::string_view account, std::string_view dns = "reader.home.internal") {
        pyloros::HelloKeyRecord r;
        r.generation = 1;
        r.account = std::string(account);
        r.server_dns_name = std::string(dns);
        r.server_spki_sha256 = srv_spki;
        r.rp_id = std::string(hello::default_rp_id);
        r.origin = std::string(hello::default_origin);
        r.user_handle = user_handle;
        r.credential_id = cred_id;
        r.public_key = hello_pub;
        return r;
    };

    const auto sign_w = [](EVP_PKEY* signer, const hello::Digest& w) {
        hello::Digest rp_hash{};
        unsigned int md_len = 0;
        EVP_Digest(hello::default_rp_id.data(), hello::default_rp_id.size(),
                   rp_hash.data(), &md_len, EVP_sha256(), nullptr);
        hello::Bytes ad(37, 0);
        std::ranges::copy(rp_hash, ad.begin());
        ad[32] = hello::assertion_flags;
        const std::string cd = hello::build_client_data_json(hello::Ceremony::get, w, hello::default_origin);
        hello::Digest ch{};
        EVP_Digest(cd.data(), cd.size(), ch.data(), &md_len, EVP_sha256(), nullptr);
        std::array<std::uint8_t, 69> msg{};
        std::ranges::copy(ad, msg.begin());
        std::ranges::copy(ch, msg.begin() + 37);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, signer);
        std::size_t slen = 0;
        EVP_DigestSign(ctx.get(), nullptr, &slen, msg.data(), msg.size());
        hello::Bytes sig(slen);
        EVP_DigestSign(ctx.get(), sig.data(), &slen, msg.data(), msg.size());
        sig.resize(slen);
        return std::pair{std::move(ad), std::move(sig)};
    };

    rr::ClientAllowlist allow;
    allow.enroll(cli.fingerprint, "workstation-1", true);
    allow.enroll(cli_expiring.fingerprint, "workstation-expiring", true);

    std::atomic<int> hello_mode{0};
    // 0 = valid, 1 = rogue signature, 2 = bump generation mid-flight (A15),
    // 3 = hold for timeout, 100+status = HTTP error (reserved if >= 1000)
    std::atomic<int> card_handler_calls{0};
    std::atomic<int> hello_handler_calls{0};

    rt::ServerConfig srv_cfg;
    srv_cfg.listen_host = "127.0.0.1";
    srv_cfg.listen_port = 0;
    srv_cfg.expected_host_header = "reader.home.internal:8443";
    srv_cfg.credentials = {ca.cert_pem, srv.cert_pem, srv.key_pem};
    srv_cfg.supports_operation_binding = true;
    srv_cfg.supports_windows_hello = true;
    srv_cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
        ++hello_handler_calls;
        const int m = hello_mode.load();
        if (m >= 2000) {
            static_cast<void>(ctx.on_reserved(5s));
            return rt::HelloProxyResponse{m - 2000, "Scripted"};
        }
        if (m >= 1000) {
            return rt::HelloProxyResponse{m - 1000, "Scripted"};
        }
        if (m == 6) {
            std::this_thread::sleep_for(450ms);
            return rt::HelloProxyResponse{504, "Gateway Timeout"};
        }
        if (!ctx.on_reserved(5s)) {
            return rt::HelloProxyResponse{502, "Bad Gateway"};
        }
        if (m == 3) {
            std::this_thread::sleep_for(450ms);
            return rt::HelloProxyResponse{504, "Gateway Timeout"};
        }
        if (m == 2) {
            bump_pam_test_hello_generation();
        } else if (m == 4) {
            set_pam_test_hello_record(std::nullopt);
        } else if (m == 5) {
            auto changed_cred = make_record("multi-user");
            changed_cred.credential_id.back() ^= 0xff;
            set_pam_test_hello_record(std::move(changed_cred));
        }
        const auto bound_c = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
        const auto exp_e = ctx.derive_exporter(bound_c);
        const auto w = hello::derive_challenge(hello::Ceremony::get, bound_c, exp_e);
        auto* const signer = (m == 1) ? rogue_ec.get() : hello_ec.get();
        const auto [ad, sig] = sign_w(signer, w);
        auto wire = hello::encode_wire_assertion_proof(hello::WireAssertionProof{cred_id, {}, ad, sig});
        return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, std::move(wire)};
    };

    rt::RemoteReaderServer server(
        std::move(srv_cfg), allow, rt::with_approval,
        [&](const rt::ApprovalRequest& req) -> rt::ProxyResponse {
            ++card_handler_calls;
            static_cast<void>(req.on_reserved(5s));
            auto ex = make_pam_test_remote_exchange("emv-mc-valid");
            return rt::ProxyResponse{200, "OK", pyloros::token::sign_challenge(ex, req.challenge)};
        });
    server.start();

    const auto write_hello_conf = [&](const std::string& name, std::uint16_t port, std::string_view policy,
                                      int timeout_ms = 5000,
                                      const fs::path& cert_p = {}, const fs::path& key_p = {}) {
        const auto p = directory / name;
        std::ofstream(p)
            << "connect_host = 127.0.0.1\n"
            << "port = " << port << "\n"
            << "server_dns_name = reader.home.internal\n"
            << "host_header = reader.home.internal:8443\n"
            << "ca_cert = " << ca_path.string() << "\n"
            << "client_cert = " << (cert_p.empty() ? cli_cert_path : cert_p).string() << "\n"
            << "client_key = " << (key_p.empty() ? cli_key_path : key_p).string() << "\n"
            << "timeout_ms = " << timeout_ms << "\n"
            << "windows_hello = " << policy << "\n";
        ::chmod(p.c_str(), 0644);
        return p;
    };

    const auto conf_off = write_hello_conf("hello-off.conf", server.bound_port(), "off");
    const auto conf_opt = write_hello_conf("hello-opt.conf", server.bound_port(), "optional");
    const auto conf_req = write_hello_conf("hello-req.conf", server.bound_port(), "required");
    const auto conf_short = write_hello_conf("hello-short.conf", server.bound_port(), "required", 250);
    const auto conf_expiring = write_hello_conf(
        "hello-expiring.conf", server.bound_port(), "required", 5000, exp_cert_path, exp_key_path);

    // 1. V9: Hello-only account ("hello-only-user") fails local PC/SC PAM as an account without a key!
    set_pam_test_hello_record(make_record("hello-only-user"));
    check(directory, "V9: local PAM ignores Windows Hello enrollment", "present", "hello-only-user",
          auth + "\n", PAM_AUTH_ERR, "No Pyloros account binding for the user", 0, 0);

    // 2. V6 + U11: Hello-only account succeeds over Protocol 5 under optional and required,
    //    and shows the Windows Hello comparison code prompt (plus expiry notice when <30d)!
    hello_mode.store(0);
    for (const auto& cfg_p : {conf_opt, conf_req, conf_expiring}) {
        write_policy_and_case(directory, "present",
                              auth + " remote=" + cfg_p.string() + "\nauth required pam_permit.so\n");
        CapturedInfo shown;
        const pam_conv conv{capture_info_prompt, &shown};
        const int st = run_pam_conversation(directory, "hello-only-user", 0, conv);
        verify_pam_outcome("V6: Hello-only PAM login", st, PAM_SUCCESS, {}, 0);
        if (shown.messages.empty()
            || !shown.messages.front().starts_with("Pyloros: Windows Hello request code ")) {
            throw std::runtime_error("U11: PAM prompt did not name Windows Hello");
        }
        if (cfg_p == conf_expiring && shown.messages.size() != 2) {
            throw std::runtime_error("Hello PAM login omitted expiring client certificate warning");
        }
    }
    if (card_handler_calls.load() != 0) {
        throw std::runtime_error("Hello-only PAM login contacted the card handler");
    }

    // 3. V2 / V8 / V12: windows_hello = off ignores Hello store (even if corrupt!) and uses card (Protocol 4)!
    set_pam_test_hello_throw(true);
    check(directory, "V8/V12: windows_hello = off ignores Hello store and uses card", "present",
          "multi-user", auth + " remote=" + conf_off.string() + "\nauth required pam_permit.so\n",
          PAM_SUCCESS);
    if (card_handler_calls.exchange(0) != 1) {
        throw std::runtime_error("windows_hello = off did not authenticate via card");
    }

    // 4. V15: Damaged/unreadable Hello store under optional or required refuses immediately (even with card)!
    for (const auto& cfg_p : {conf_opt, conf_req}) {
        set_pam_test_hello_throw(true);
        check_messages(
            directory, "V15: damaged Hello store refuses even when account has card",
            "present", "multi-user", auth + " remote=" + cfg_p.string() + "\n",
            PAM_AUTH_ERR, "Cannot verify the Pyloros Windows Hello account binding", {},
            {"Pyloros: the Windows Hello enrollment record for this account cannot be read."});
    }
    if (card_handler_calls.load() != 0) {
        throw std::runtime_error("V15: damaged Hello store fell back to card");
    }

    // 5. V11 / V18: Account with card only (or Hello record for a DIFFERENT reader DNS) under optional uses card!
    set_pam_test_hello_record(make_record("multi-user", "other.reader.internal"));
    check(directory, "V11: card-only for this reader uses Protocol 4 under optional", "present",
          "multi-user", auth + " remote=" + conf_opt.string() + "\nauth required pam_permit.so\n",
          PAM_SUCCESS);
    if (card_handler_calls.exchange(0) != 1) {
        throw std::runtime_error("V11: optional did not use card when no Hello record existed for reader");
    }

    // 6. V13 / V18: Under windows_hello = required, missing record (or record for another reader) refuses even with card!
    check_messages(
        directory, "V13: required refuses account without Hello record for this reader even with card",
        "present", "multi-user", auth + " remote=" + conf_req.string() + "\n",
        PAM_AUTH_ERR, "No Pyloros Windows Hello enrollment for this account and reader", {},
        {"Pyloros: this account has no Windows Hello enrollment for this reader."});
    if (card_handler_calls.load() != 0) {
        throw std::runtime_error("V13: required fell back to card");
    }

    // 7. V5 + U11 + A15: Account with BOTH card and Hello ("multi-user") chooses Hello before connecting,
    //    and on ANY refusal (403, 409, 422, 426, 502, 503, 504, 400, bad sig, A15 mid-flight revocation,
    //    PAM_CONV_ERR, timeout) NEVER falls back to card!
    set_pam_test_hello_record(make_record("multi-user"));
    struct HelloErrCase {
        int mode;
        const char* log;
        const char* msg;
        bool expect_prompt;
    };
    for (const auto& c : {
             HelloErrCase{1403, "Pyloros remote reader refused this host's certificate",
                          "Pyloros: this host is not allowed to use the reader.", false},
             HelloErrCase{2403, "Pyloros remote reader rejected the Windows Hello request",
                          "Pyloros: Windows Hello approval was rejected or cancelled at the reader.", true},
             HelloErrCase{1409, "Pyloros remote reader is busy with another request",
                          "Pyloros: the reader is busy with another request. Try again.", false},
             HelloErrCase{1422, "Pyloros remote reader does not allow Windows Hello for this host",
                          "Pyloros: the reader policy does not allow Windows Hello for this host.", false},
             HelloErrCase{1426, "Pyloros remote reader does not support Windows Hello approval",
                          "Pyloros: the reader does not support Windows Hello approval. Upgrade the reader host.", false},
             HelloErrCase{2502, "Pyloros remote reader could not complete Windows Hello verification",
                          "Pyloros: Windows Hello verification failed at the reader.", true},
             HelloErrCase{2503, "Pyloros remote reader reported Windows Hello unavailable",
                          "Pyloros: Windows Hello is unavailable on the reader host.", true},
             HelloErrCase{2504, "Pyloros remote reader timed out waiting for Windows Hello approval",
                          "Pyloros: Windows Hello approval timed out.", true},
             HelloErrCase{1400, "Cannot contact the Pyloros remote reader",
                          "Pyloros: the reader returned an error.", false},
             HelloErrCase{1, "Cannot verify the Pyloros Windows Hello assertion",
                          "Pyloros: Windows Hello assertion was not accepted for this account.", true},
             HelloErrCase{2, "Cannot verify the Pyloros Windows Hello assertion",
                          "Pyloros: Windows Hello assertion was not accepted for this account.", true},
             HelloErrCase{4, "Cannot verify the Pyloros Windows Hello assertion",
                          "Pyloros: Windows Hello assertion was not accepted for this account.", true},
             HelloErrCase{5, "Cannot verify the Pyloros Windows Hello assertion",
                          "Pyloros: Windows Hello assertion was not accepted for this account.", true},
         }) {
        set_pam_test_hello_record(make_record("multi-user"));
        hello_mode.store(c.mode);
        write_policy_and_case(directory, "present", auth + " remote=" + conf_opt.string() + "\n");
        CapturedInfo shown;
        const pam_conv conv{capture_info_prompt, &shown};
        const int st = run_pam_conversation(directory, "multi-user", 0, conv);
        verify_pam_outcome("V5/U11 Hello refusal", st, PAM_AUTH_ERR, c.log, 0);
        if (shown.messages.empty() == c.expect_prompt
            || shown.errors != std::vector<std::string>{c.msg}
            || card_handler_calls.load() != 0) {
            throw std::runtime_error("V5/U11: unexpected prompt/error or card fallback on mode "
                                     + std::to_string(c.mode));
        }
    }

    // Failing PAM conversation on Hello prompt + local timeout after 102 + unreachable proxy before 102.
    set_pam_test_hello_record(make_record("multi-user"));
    hello_mode.store(0);
    {
        write_policy_and_case(directory, "present", auth + " remote=" + conf_opt.string() + "\n");
        RejectedConversation failing;
        const pam_conv conv{fail_conversation, &failing};
        const int st = run_pam_conversation(directory, "multi-user", 0, conv);
        verify_pam_outcome("Hello PAM_CONV_ERR", st, PAM_AUTH_ERR,
                           "Cannot show the Pyloros Windows Hello approval code to the user", 0);
    }
    hello_mode.store(3);
    {
        write_policy_and_case(directory, "present", auth + " remote=" + conf_short.string() + "\n");
        CapturedInfo shown;
        const pam_conv conv{capture_info_prompt, &shown};
        const int st = run_pam_conversation(directory, "multi-user", 0, conv);
        verify_pam_outcome("Hello local timeout after 102", st, PAM_AUTH_ERR,
                           "Pyloros remote reader timed out waiting for Windows Hello approval", 0);
        if (shown.messages.size() != 1
            || shown.errors != std::vector<std::string>{"Pyloros: Windows Hello approval timed out."}) {
            throw std::runtime_error("Hello local timeout after 102 showed unexpected PAM conversation messages");
        }
    }
    hello_mode.store(6);
    {
        write_policy_and_case(directory, "present", auth + " remote=" + conf_short.string() + "\n");
        CapturedInfo shown;
        const pam_conv conv{capture_info_prompt, &shown};
        const int st = run_pam_conversation(directory, "multi-user", 0, conv);
        verify_pam_outcome("Hello local timeout before 102", st, PAM_AUTH_ERR,
                           "Cannot contact the Pyloros remote reader", 0);
        if (!shown.messages.empty()
            || shown.errors != std::vector<std::string>{
                   "Pyloros: cannot reach the reader. Check that the reader service is running."}) {
            throw std::runtime_error("Hello local timeout before 102 showed unexpected PAM conversation messages");
        }
    }

    // 8. V16: Rotated server keypair (same DNS SAN + valid CA) refused BEFORE sending Protocol 5 request!
    {
        std::atomic<int> rotated_calls{0};
        rt::ServerConfig rot_cfg;
        rot_cfg.listen_host = "127.0.0.1";
        rot_cfg.listen_port = 0;
        rot_cfg.expected_host_header = "reader.home.internal:8443";
        rot_cfg.credentials = {
            ca.cert_pem, srv_rotated_key.cert_pem, srv_rotated_key.key_pem};
        rot_cfg.supports_windows_hello = true;
        rot_cfg.hello_handler = [&](const rt::HelloTransportContext&) -> rt::HelloProxyResponse {
            ++rotated_calls;
            return rt::HelloProxyResponse{503, "Unexpected"};
        };
        rt::RemoteReaderServer rot_srv(
            std::move(rot_cfg), allow, rt::with_approval,
            [&](const rt::ApprovalRequest&) -> rt::ProxyResponse {
                ++rotated_calls;
                return {503, "Unexpected", std::nullopt};
            });
        rot_srv.start();
        const auto conf_rot = write_hello_conf("hello-rotated.conf", rot_srv.bound_port(), "optional");
        check_messages(
            directory, "V16: changed server SPKI refused before sending Hello request",
            "present", "multi-user", auth + " remote=" + conf_rot.string() + "\n",
            PAM_AUTH_ERR, "Pyloros remote reader public key does not match the Windows Hello enrollment",
            {}, {"Pyloros: the reader's public key changed since Windows Hello enrollment. "
                 "An administrator must revoke and re-enroll this key."});
        const auto rot_port = rot_srv.bound_port();
        rot_srv.stop();
        if (rotated_calls.load() != 0 || card_handler_calls.load() != 0) {
            throw std::runtime_error("V16: request bytes or card fallback occurred after SPKI mismatch");
        }
        // Unreachable stopped port on Hello path:
        const auto conf_down = write_hello_conf("hello-down.conf", rot_port, "required", 250);
        check_messages(
            directory, "Hello unreachable reader", "present", "multi-user",
            auth + " remote=" + conf_down.string() + "\n",
            PAM_AUTH_ERR, "Cannot contact the Pyloros remote reader",
            {}, {"Pyloros: cannot reach the reader. Check that the reader service is running."});
    }

    // 9. 1.7.0 TPM policy enforcement in PAM (T5, T6, T7, K11-K14, V11):
    {
        PkeyPtr tpm_ec(EVP_EC_gen("prime256v1"), &EVP_PKEY_free);
        if (!tpm_ec) {
            throw std::runtime_error("Failed to generate PAM TPM test EC key");
        }
        const auto tpm_pub = pub_from_evp(tpm_ec.get());
        const auto sign_t = [](EVP_PKEY* signer, const hello::Digest& t) {
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
            EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, signer);
            std::size_t slen = 0;
            EVP_DigestSign(ctx.get(), nullptr, &slen, t.data(), t.size());
            hello::Bytes sig(slen);
            EVP_DigestSign(ctx.get(), sig.data(), &slen, t.data(), t.size());
            sig.resize(slen);
            return sig;
        };
        const auto make_tpm_record = [&](std::string_view account, std::string_view dns = "reader.home.internal") {
            auto r = make_record(account, dns);
            r.policy = pyloros::HelloKeyPolicy::hello_tpm_1_7;
            r.tpm_public_key = tpm_pub;
            r.tpm_ek_spki_sha256 = srv_spki;
            return r;
        };
        const auto write_tpm_conf = [&](const std::string& name, std::uint16_t port,
                                        std::string_view hello_pol, std::string_view tpm_pol) {
            const auto p = directory / name;
            std::ofstream(p)
                << "connect_host = 127.0.0.1\n"
                << "port = " << port << "\n"
                << "server_dns_name = reader.home.internal\n"
                << "host_header = reader.home.internal:8443\n"
                << "ca_cert = " << ca_path.string() << "\n"
                << "client_cert = " << cli_cert_path.string() << "\n"
                << "client_key = " << cli_key_path.string() << "\n"
                << "timeout_ms = 5000\n"
                << "windows_hello = " << hello_pol << "\n"
                << "windows_hello_tpm = " << tpm_pol << "\n";
            ::chmod(p.c_str(), 0644);
            return p;
        };

        const auto conf_opt_tpm_on_v5 = write_tpm_conf("opt-tpm-v5.conf", server.bound_port(), "optional", "required");
        const auto conf_req_tpm_on_v5 = write_tpm_conf("req-tpm-v5.conf", server.bound_port(), "required", "required");

        // T5 / T6: 1.6.0 hello_1_6 record is refused immediately under windows_hello_tpm = required (zero card fallback!).
        hello_handler_calls.store(0);
        card_handler_calls.store(0);
        for (const auto& cfg_p : {conf_opt_tpm_on_v5, conf_req_tpm_on_v5}) {
            set_pam_test_hello_record(make_record("multi-user"));
            check_messages(
                directory, "T5/T6: 1.6.0 Hello record refused under windows_hello_tpm = required",
                "present", "multi-user", auth + " remote=" + cfg_p.string() + "\n",
                PAM_AUTH_ERR, "Pyloros Windows Hello enrollment lacks required TPM approval key", {},
                {"Pyloros: this Windows Hello enrollment has no TPM approval key. "
                 "An administrator must revoke and re-enroll it with TPM support."});
        }
        if (hello_handler_calls.load() != 0 || card_handler_calls.load() != 0) {
            throw std::runtime_error("T5/T6: contacted proxy or fell back to card");
        }

        // V11 with windows_hello_tpm = required: account with NO Hello record for this reader still uses card under optional!
        set_pam_test_hello_record(make_tpm_record("multi-user", "other.reader.internal"));
        check(directory, "V11: card-only uses Protocol 4 under windows_hello = optional + windows_hello_tpm = required",
              "present", "multi-user",
              auth + " remote=" + conf_opt_tpm_on_v5.string() + "\nauth required pam_permit.so\n",
              PAM_SUCCESS);
        if (card_handler_calls.exchange(0) != 1) {
            throw std::runtime_error("V11 + windows_hello_tpm = required did not use card");
        }

        // K14: hello_tpm_1_7 record against 1.6.0 Hello-only server fails closed with 426 (even when windows_hello_tpm = off!).
        set_pam_test_hello_record(make_tpm_record("multi-user"));
        check_messages(
            directory, "K14: hello_tpm_1_7 record refused by Hello-only 1.6.0 proxy",
            "present", "multi-user", auth + " remote=" + conf_opt.string() + "\n",
            PAM_AUTH_ERR, "Pyloros remote reader does not support Windows Hello TPM approval", {},
            {"Pyloros: the reader does not support Windows Hello with TPM approval. Upgrade the reader host."});
        if (card_handler_calls.load() != 0) {
            throw std::runtime_error("K14: fell back to card after 426");
        }

        // Start Protocol 6 TPM-capable server and test K11 (valid dual-key), K12 (wrong TPM sig), and T7 (mid-flight TPM key removal)!
        std::atomic<int> tpm_srv_mode{0}; // 0 = ok, 1 = wrong TPM sig, 2 = downgrade record to hello_1_6 mid-flight (T7)
        rt::ServerConfig v6_cfg;
        v6_cfg.listen_host = "127.0.0.1";
        v6_cfg.listen_port = 0;
        v6_cfg.expected_host_header = "reader.home.internal:8443";
        v6_cfg.credentials = {ca.cert_pem, srv.cert_pem, srv.key_pem};
        v6_cfg.supports_windows_hello = true;
        v6_cfg.supports_windows_hello_tpm = true;
        v6_cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            if (!ctx.on_reserved(5s)) {
                return rt::HelloProxyResponse{502, "Bad Gateway"};
            }
            const int tm = tpm_srv_mode.load();
            if (tm == 2) {
                set_pam_test_hello_record(make_record("multi-user")); // T7: stripped TPM policy mid-flight
            } else if (tm == 3) {
                auto swapped = make_tpm_record("multi-user");
                swapped.tpm_public_key = pub_from_evp(rogue_ec.get());
                set_pam_test_hello_record(std::move(swapped));
            }
            const auto bound_c = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
            const auto exp_e = ctx.derive_exporter(bound_c);
            const auto w = hello::derive_challenge(hello::Ceremony::get, bound_c, exp_e);
            const auto t = hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, bound_c, exp_e);
            const auto [ad, hsig] = sign_w(hello_ec.get(), w);
            const auto tsig = sign_t(tm == 1 ? rogue_ec.get() : tpm_ec.get(), t);
            auto wire = hello::encode_wire_tpm_assertion_proof(
                hello::WireTpmAssertionProof{hello::WireAssertionProof{cred_id, {}, ad, hsig}, tsig});
            return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, std::move(wire)};
        };
        rt::RemoteReaderServer v6_srv(
            std::move(v6_cfg), allow, rt::with_approval,
            [&](const rt::ApprovalRequest&) -> rt::ProxyResponse {
                ++card_handler_calls;
                return {503, "Unexpected", std::nullopt};
            });
        v6_srv.start();

        const auto conf_v6_tpm_off = write_tpm_conf("v6-tpm-off.conf", v6_srv.bound_port(), "optional", "off");
        const auto conf_v6_tpm_req = write_tpm_conf("v6-tpm-req.conf", v6_srv.bound_port(), "required", "required");

        // K11: valid dual-key login succeeds under both windows_hello_tpm = off and required!
        set_pam_test_hello_record(make_tpm_record("multi-user"));
        for (const auto& cfg_p : {conf_v6_tpm_off, conf_v6_tpm_req}) {
            check(directory, "K11: dual-key Hello+TPM PAM login", "present", "multi-user",
                  auth + " remote=" + cfg_p.string() + "\nauth required pam_permit.so\n",
                  PAM_SUCCESS);
        }

        // K12 + T7: wrong TPM signature (1), mid-flight policy downgrade (2), mid-flight TPM key change (3) all refuse!
        for (const int fail_tm : {1, 2, 3}) {
            set_pam_test_hello_record(make_tpm_record("multi-user"));
            tpm_srv_mode.store(fail_tm);
            write_policy_and_case(directory, "present", auth + " remote=" + conf_v6_tpm_req.string() + "\n");
            CapturedInfo shown;
            const pam_conv conv{capture_info_prompt, &shown};
            const int st = run_pam_conversation(directory, "multi-user", 0, conv);
            verify_pam_outcome("K12/T7 dual-key PAM refusal", st, PAM_AUTH_ERR,
                               "Cannot verify the Pyloros Windows Hello and TPM approval", 0);
            if (shown.errors
                    != std::vector<std::string>{
                           "Pyloros: Windows Hello and TPM approval could not be verified for this account."}
                || card_handler_calls.load() != 0) {
                throw std::runtime_error("K12/T7: unexpected PAM error message or card fallback");
            }
        }
        v6_srv.stop();
    }

    server.stop();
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
        constexpr auto no_binding_failure = "No Pyloros account binding for the user";
        constexpr auto legacy_disabled_failure =
            "Legacy Pyloros card UID binding requires the allow_legacy_uid option";
        // Legacy card UID accounts authenticate only with the explicit opt-in.
        const std::string legacy_auth = auth + " allow_legacy_uid";
        const std::string legacy = legacy_auth + "\n";
        take_pam_test_uid_calls();
        check(directory, "legacy UID refused by default", "present", enrolled, required, PAM_AUTH_ERR,
              legacy_disabled_failure, 0, 0);
        if (take_pam_test_uid_calls() != 0) {
            throw std::runtime_error("Legacy UID account read the card without allow_legacy_uid");
        }
        check(directory, "enrolled card", "present", enrolled, legacy, PAM_SUCCESS);
        check(directory, "allow_legacy_uid before reader", "multiple-readers", enrolled,
              legacy_auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00] timeout_ms=500\n",
              PAM_SUCCESS);
        static_cast<void>(take_fail_delay());
        check(directory, "different user", "present", "another-user", required, PAM_AUTH_ERR, no_binding_failure);
        // libpam randomizes the requested delay (up to 50 percent in either direction).
        if (const auto delay = take_fail_delay(); delay.calls != 1 || delay.usec < 1000000 || delay.usec > 3000000) {
            throw std::runtime_error("A failed authentication did not request the 2 s fail delay: calls=" + std::to_string(delay.calls) + " usec=" + std::to_string(delay.usec));
        }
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
        check(directory, "wrong UID", "wrong-uid", enrolled, legacy, PAM_AUTH_ERR);
        for (const char* scenario : {"no-reader", "no-card", "bad-status", "service-stopped"}) {
            check(directory, scenario, scenario, enrolled, legacy, PAM_AUTH_ERR, reader_failure);
        }
        check(directory, "reader failure in a silent service", "service-stopped", enrolled, legacy, PAM_AUTH_ERR,
              reader_failure, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
        check(directory, "binding failure", "binding-error", enrolled, required, PAM_AUTH_ERR, binding_failure);
        check(directory, "unexpected exception", "unexpected-exception", enrolled, legacy, PAM_AUTH_ERR,
              binding_failure);
        check(directory, "ambiguous readers", "multiple-readers", enrolled, legacy, PAM_AUTH_ERR, reader_failure);
        check(directory, "unescaped slot bracket", "multiple-readers", enrolled,
              auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00]\n", PAM_AUTH_ERR,
              options_failure);
        check(directory, "escaped slot bracket", "multiple-readers", enrolled,
              legacy_auth + " [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n", PAM_SUCCESS);
        check(directory, "unknown option prefix", "multiple-readers", enrolled,
              auth + " [bogusx=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\\] 00 00]\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        check(directory, "different reader", "present", enrolled, legacy_auth + " reader=missing\n", PAM_AUTH_ERR,
              reader_failure);
        check(directory, "empty reader option", "present", enrolled, auth + " reader=\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        check(directory, "unknown argument", "present", enrolled, auth + " invalid\n",
              PAM_AUTH_ERR, options_failure, 0, 0);
        for (const char* bad_opts : {
                 " timeout_ms=",
                 " timeout_ms=abc",
                 " timeout_ms=100x",
                 " timeout_ms=99",
                 " timeout_ms=60001",
                 " reader=a reader=b",
                 " timeout_ms=500 timeout_ms=600",
                 " remote=/etc/a remote=/etc/b",
                 " remote=/etc/a reader=b",
                 " reader=b remote=/etc/a",
                 " remote=/etc/a timeout_ms=500",
                 " timeout_ms=500 remote=/etc/a",
                 " reader=a timeout_ms=500 extra",
                 " allow_legacy_uid allow_legacy_uid",
                 " allow_legacy_uid remote=/etc/a",
                 " remote=/etc/a allow_legacy_uid",
                 " allow_legacy_uid supervisor=/run/a.sock",
                 " supervisor=/run/a.sock allow_legacy_uid",
                 " allow_legacy_uid reader=a timeout_ms=500 extra",
             }) {
            check(directory, bad_opts, "present", enrolled, auth + bad_opts + "\n",
                  PAM_AUTH_ERR, options_failure, 0, 0);
        }
        test_direct_entry_points_with_handle(directory, enrolled, options_failure);
        const std::string both_accepted = legacy + "auth required pam_permit.so\n";
        check(directory, "both factors accepted", "present", enrolled, both_accepted, PAM_SUCCESS);
        check(directory, "card required", "wrong-uid", enrolled, both_accepted, PAM_AUTH_ERR);
        check(directory, "second factor required", "present", enrolled,
              legacy + "auth required pam_deny.so\n", PAM_AUTH_ERR);
        test_piv_stack(directory, auth, required, reader_failure, binding_failure);
        test_remote_proxy_stack(directory, module, options_failure, binding_failure);
        test_supervised_stack(directory, auth, options_failure);
        test_remote_windows_hello_stack(directory, auth);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
