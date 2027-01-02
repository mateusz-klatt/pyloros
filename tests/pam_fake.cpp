#include "bindings.hpp"
#include "emv_fixture.hpp"
#include "hello_bindings.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <security/pam_modules.h>
#include <syslog.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern "C" int __real_pam_get_user(pam_handle_t*, const char**, const char*);
extern "C" int __real_pam_get_item(const pam_handle_t*, int, const void**);

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

std::array<char, 256> log_message{};
unsigned list_readers_calls = 0;
unsigned uid_read_calls = 0;
unsigned uid_match_calls = 0;
unsigned with_card_calls = 0;
std::array<std::uint8_t, 32> last_piv_digest{};
std::optional<pyloros::HelloKeyRecord> fake_hello_record{};
bool fake_hello_throw = false;

std::string key_to_pem(EVP_PKEY* key)
{
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    if (!bio || PEM_write_bio_PUBKEY(bio.get(), key) != 1) {
        std::abort();
    }
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    if (size <= 0) {
        std::abort();
    }
    return {data, static_cast<std::size_t>(size)};
}

struct SyntheticRsaToken {
    PkeyPtr key{nullptr, &EVP_PKEY_free};
    pyloros::emv::RsaPublicKey public_key;

    SyntheticRsaToken()
    {
        key.reset(EVP_RSA_gen(1024));
        if (!key) {
            std::abort();
        }
        public_key = pyloros::emv::read_public_key(key_to_pem(key.get()));
    }

    std::vector<std::uint8_t> sign_dynamic(std::uint8_t format,
                                           const std::vector<std::uint8_t>& dyn,
                                           const std::vector<std::uint8_t>& ctx_tail) const
    {
        const std::size_t mod_len = public_key.modulus.size();
        const std::size_t pad_body = mod_len - 21;
        std::vector<std::uint8_t> block(mod_len, 0xbb);
        block[0] = 0x6a;
        block[1] = format;
        block[2] = 0x01;
        block[3] = static_cast<std::uint8_t>(dyn.size());
        std::ranges::copy(dyn, block.begin() + 4);
        std::vector<std::uint8_t> to_hash(block.begin() + 1, block.begin() + static_cast<std::ptrdiff_t>(pad_body));
        to_hash.insert(to_hash.end(), ctx_tail.begin(), ctx_tail.end());
        std::array<std::uint8_t, 20> sha1{};
        if (EVP_Q_digest(nullptr, "SHA1", nullptr, to_hash.data(), to_hash.size(), sha1.data(), nullptr) != 1) {
            throw std::runtime_error("SHA-1 failed");
        }
        std::ranges::copy(sha1, block.begin() + static_cast<std::ptrdiff_t>(pad_body));
        block.back() = 0xbc;

        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        if (EVP_PKEY_get_bn_param(key.get(), "n", &raw_n) != 1
            || EVP_PKEY_get_bn_param(key.get(), "d", &raw_d) != 1) {
            throw std::runtime_error("Missing RSA private parameters");
        }
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n(raw_n, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> d(raw_d, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> sig_bn(BN_new(), &BN_free);
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), &BN_CTX_free);
        if (!m || !sig_bn || !ctx || BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) != 1) {
            throw std::runtime_error("Raw RSA sign failed");
        }
        std::vector<std::uint8_t> sig(mod_len);
        if (BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
            != static_cast<int>(sig.size())) {
            throw std::runtime_error("Raw RSA padding failed");
        }
        return sig;
    }
};

struct TestTokenKeys {
    PkeyPtr piv_enrolled{nullptr, &EVP_PKEY_free};
    PkeyPtr piv_other{nullptr, &EVP_PKEY_free};
    pyloros::piv::P256PublicKey piv_enrolled_public{};
    SyntheticRsaToken mc_enrolled;
    SyntheticRsaToken visa_enrolled;
    SyntheticRsaToken emv_other;

    TestTokenKeys()
    {
        piv_enrolled.reset(EVP_EC_gen("P-256"));
        piv_other.reset(EVP_EC_gen("P-256"));
        if (!piv_enrolled || !piv_other) {
            std::abort();
        }
        piv_enrolled_public = pyloros::piv::read_public_key_pem(key_to_pem(piv_enrolled.get()));
    }
};

const TestTokenKeys& token_keys()
{
    static const TestTokenKeys keys;
    return keys;
}

std::vector<std::uint8_t> sign_piv_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1
        || EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) != 1) {
        throw std::runtime_error("Failed to initialize fake PIV signer");
    }
    std::size_t length = 0;
    if (EVP_PKEY_sign(ctx.get(), nullptr, &length, digest.data(), digest.size()) != 1) {
        throw std::runtime_error("Failed to query fake PIV signature length");
    }
    std::vector<std::uint8_t> signature(length);
    if (EVP_PKEY_sign(ctx.get(), signature.data(), &length, digest.data(), digest.size()) != 1) {
        throw std::runtime_error("Failed to create fake PIV signature");
    }
    signature.resize(length);
    return signature;
}

std::vector<std::uint8_t> wrap_piv_signature(std::span<const std::uint8_t> signature)
{
    std::vector<std::uint8_t> reply{
        0x7c, static_cast<std::uint8_t>(signature.size() + 2),
        0x82, static_cast<std::uint8_t>(signature.size()),
    };
    reply.insert(reply.end(), signature.begin(), signature.end());
    reply.push_back(0x90);
    reply.push_back(0x00);
    return reply;
}

} // namespace

extern "C" void __wrap_pam_syslog(const pam_handle_t* handle, int priority, const char* format, ...)
{
    if (handle == nullptr || priority != LOG_WARNING || log_message.front() != '\0') {
        std::abort();
    }
    std::va_list args;
    va_start(args, format);
    std::vsnprintf(log_message.data(), log_message.size(), format, args);
    va_end(args);
}

std::string take_pam_test_log()
{
    const std::string message(log_message.data());
    log_message.front() = '\0';
    return message;
}

unsigned take_pam_test_list_calls()
{
    const unsigned calls = list_readers_calls;
    list_readers_calls = 0;
    return calls;
}

unsigned take_pam_test_uid_calls()
{
    const unsigned calls = uid_read_calls + uid_match_calls;
    uid_read_calls = 0;
    uid_match_calls = 0;
    return calls;
}

unsigned take_pam_test_with_card_calls()
{
    const unsigned calls = with_card_calls;
    with_card_calls = 0;
    return calls;
}

std::array<std::uint8_t, 32> take_pam_test_piv_digest()
{
    const auto digest = last_piv_digest;
    last_piv_digest.fill(0);
    return digest;
}

void set_pam_test_hello_record(std::optional<pyloros::HelloKeyRecord> record)
{
    fake_hello_record = std::move(record);
    fake_hello_throw = false;
}

void set_pam_test_hello_throw(bool should_throw) noexcept
{
    fake_hello_throw = should_throw;
}

void bump_pam_test_hello_generation() noexcept
{
    if (fake_hello_record.has_value()) {
        ++fake_hello_record->generation;
    }
}

pyloros::ApduExchange make_pam_test_remote_exchange(std::string_view mode)
{
    const auto select_cmd = pyloros::piv::build_select_command();
    if (mode == "emv-mc-valid" || mode == "emv-mc-wrong-key") {
        const auto base = emv_fixture::replies(pyloros::emv::Profile::mastercard_cda);
        auto step = std::make_shared<std::size_t>(0);
        const bool wrong = (mode == "emv-mc-wrong-key");
        return [select_cmd, base, step, wrong](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
            if (std::ranges::equal(command, select_cmd)) {
                return {0x6a, 0x82};
            }
            if (*step < base.size() - 1) {
                return base[(*step)++];
            }
            const auto un = command.subspan(command.size() - 5, 4);
            const auto& signer = wrong ? token_keys().emv_other : token_keys().mc_enrolled;
            std::vector<std::uint8_t> dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
            dyn.insert(dyn.end(), 28, 0x55);
            const auto sig = signer.sign_dynamic(0x05, dyn, {un.begin(), un.end()});
            return emv_fixture::ok(emv_fixture::tlv(
                "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                         emv_fixture::tlv("9F4B", sig)})));
        };
    }
    if (mode == "emv-visa-valid" || mode == "emv-visa-wrong-key") {
        const auto base = emv_fixture::replies(pyloros::emv::Profile::visa_fdda);
        auto step = std::make_shared<std::size_t>(0);
        auto captured_un = std::make_shared<std::array<std::uint8_t, 4>>();
        const bool wrong = (mode == "emv-visa-wrong-key");
        return [select_cmd, base, step, captured_un, wrong](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
            if (std::ranges::equal(command, select_cmd)) {
                return {0x6a, 0x82};
            }
            if (*step == 2) {
                std::ranges::copy(command.subspan(command.size() - 5, 4), captured_un->begin());
            }
            if (*step < base.size() - 1) {
                return base[(*step)++];
            }
            const auto& signer = wrong ? token_keys().emv_other : token_keys().visa_enrolled;
            const std::vector<std::uint8_t> card_auth{0x01, 0x02, 0x03, 0x04, 0x05};
            std::vector<std::uint8_t> ctx(captured_un->begin(), captured_un->end());
            ctx.insert(ctx.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
            ctx.insert(ctx.end(), card_auth.begin(), card_auth.end());
            const auto sig = signer.sign_dynamic(0x95, {0x04, 0xaa, 0xbb, 0xcc, 0xdd}, ctx);
            return emv_fixture::ok(emv_fixture::tlv(
                "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                         emv_fixture::tlv("9F69", card_auth)})));
        };
    }
    const bool wrong = (mode == "piv-wrong-key");
    return [select_cmd, wrong](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
        if (std::ranges::equal(command, select_cmd)) {
            return {0x61, 0x00, 0x90, 0x00};
        }
        auto* const signer = wrong ? token_keys().piv_other.get() : token_keys().piv_enrolled.get();
        return wrap_piv_signature(sign_piv_digest(signer, command.subspan(11, 32)));
    };
}

extern "C" int __wrap_pam_get_user(pam_handle_t* handle, const char** user, const char* prompt)
{
    const char* mode = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (mode && std::string_view(mode) == "missing-user-on-success") {
        *user = nullptr;
        return PAM_SUCCESS;
    }
    if (mode && std::string_view(mode) == "user-error-with-name") {
        *user = "enrolled-user";
        return PAM_SYSTEM_ERR;
    }
    return __real_pam_get_user(handle, user, prompt);
}

// A service name is required to start the real libpam stack, so only the
// module's view of it can be absent. Other cases use actual PAM items.
extern "C" int __wrap_pam_get_item(const pam_handle_t* handle, int type, const void** value)
{
    const char* mode = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (mode && type == PAM_SERVICE && std::string_view(mode) == "missing-service") {
        *value = nullptr;
        return PAM_SUCCESS;
    }
    if (mode && type == PAM_RUSER && std::string_view(mode) == "item-read-error") {
        return PAM_SYSTEM_ERR;
    }
    return __real_pam_get_item(handle, type, value);
}

namespace pyloros {
namespace {

constexpr std::string_view reader_name = "ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00";
constexpr std::array<std::uint8_t, 4> enrolled_uid{0x11, 0x22, 0x33, 0x44};

std::string_view scenario()
{
    const char* value = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (!value) {
        throw std::runtime_error("Missing test scenario");
    }
    return value;
}

} // namespace

std::vector<std::string> list_readers()
{
    ++list_readers_calls;
    if (scenario() == "service-stopped") {
        throw std::runtime_error("PC/SC service unavailable during enumeration");
    }
    if (scenario() == "no-reader") {
        return {};
    }
    if (scenario() == "multiple-readers") {
        return {"ACS ACR1252U Test PICC", std::string(reader_name)};
    }
    return {std::string(reader_name)};
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader)
{
    ++uid_read_calls;
    if (reader != reader_name || scenario() == "no-card") {
        throw std::runtime_error("Test card unavailable");
    }
    std::vector<std::uint8_t> response(enrolled_uid.begin(), enrolled_uid.end());
    if (scenario() == "wrong-uid") {
        response.front() ^= 0xff;
    }
    response.push_back(scenario() == "bad-status" ? 0x6a : 0x90);
    response.push_back(0x00);
    return response;
}

void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use)
{
    ++with_card_calls;
    const auto mode = scenario();
    if (reader != reader_name || mode == "no-card") {
        throw std::runtime_error("Test token unavailable");
    }
    const auto select_cmd = piv::build_select_command();
    const bool is_mc = (mode == "emv-mc-valid" || mode == "emv-mc-wrong-key" || mode == "emv-mc-tampered");
    const bool is_visa = (mode == "emv-visa-valid" || mode == "emv-visa-wrong-key");
    if (is_mc || is_visa) {
        const auto base = emv_fixture::replies(is_mc ? emv::Profile::mastercard_cda : emv::Profile::visa_fdda);
        std::size_t step = 0;
        std::array<std::uint8_t, 4> captured_un{};
        use([&](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
            if (std::ranges::equal(command, select_cmd)) {
                return {0x6a, 0x82}; // Not a PIV token -> triggers EMV auto-detection!
            }
            if (is_visa && step == 2) {
                std::ranges::copy(command.subspan(command.size() - 5, 4), captured_un.begin());
            }
            if (step < base.size() - 1) {
                return base[step++];
            }
            if (is_mc) {
                const auto un = command.subspan(command.size() - 5, 4);
                const auto& signer = (mode == "emv-mc-wrong-key") ? token_keys().emv_other
                                                                  : token_keys().mc_enrolled;
                std::vector<std::uint8_t> dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
                dyn.insert(dyn.end(), 28, 0x55);
                auto sig = signer.sign_dynamic(0x05, dyn, {un.begin(), un.end()});
                if (mode == "emv-mc-tampered") {
                    sig.back() ^= 0x01;
                }
                return emv_fixture::ok(emv_fixture::tlv(
                    "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                             emv_fixture::tlv("9F4B", sig)})));
            }
            const auto& signer = (mode == "emv-visa-wrong-key") ? token_keys().emv_other
                                                                : token_keys().visa_enrolled;
            const std::vector<std::uint8_t> card_auth{0x01, 0x02, 0x03, 0x04, 0x05};
            std::vector<std::uint8_t> ctx(captured_un.begin(), captured_un.end());
            ctx.insert(ctx.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
            ctx.insert(ctx.end(), card_auth.begin(), card_auth.end());
            const auto sig = signer.sign_dynamic(0x95, {0x04, 0xaa, 0xbb, 0xcc, 0xdd}, ctx);
            return emv_fixture::ok(emv_fixture::tlv(
                "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                         emv_fixture::tlv("9F69", card_auth)})));
        });
        return;
    }

    bool selected = false;
    use([&](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
        if (mode == "piv-uid-only") {
            return {0x6a, 0x82}; // Rejects both SELECT PIV and SELECT PPSE.
        }
        if (!selected) {
            if (!std::ranges::equal(command, select_cmd)) {
                throw std::runtime_error("Expected PIV SELECT as first APDU");
            }
            selected = true;
            return {0x61, 0x00, 0x90, 0x00};
        }
        if (command.size() != 44) {
            throw std::runtime_error("Unexpected PIV GENERAL AUTHENTICATE APDU length");
        }
        std::ranges::copy(command.subspan(11, 32), last_piv_digest.begin());
        if (mode == "piv-removed" || (mode == "piv-lifted-once" && with_card_calls == 1)) {
            throw std::runtime_error("Token removed during GENERAL AUTHENTICATE");
        }
        if (mode == "piv-empty-slot") {
            return {0x6a, 0x80};
        }
        if (mode == "piv-pin-required") {
            return {0x69, 0x82};
        }
        if (mode == "piv-malformed") {
            return {0x7c, 0x02, 0x82, 0x00, 0x90, 0x00};
        }
        std::array<std::uint8_t, 32> digest = last_piv_digest;
        if (mode == "piv-different-challenge") {
            digest.front() ^= 0x01;
        } else if (mode == "piv-missing-context") {
            std::array<std::uint8_t, 32> raw{};
            unsigned int length = 0;
            if (EVP_Digest(raw.data(), raw.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1) {
                throw std::runtime_error("Failed to compute raw digest");
            }
        }
        auto* const signer = (mode == "piv-wrong-key") ? token_keys().piv_other.get()
                                                       : token_keys().piv_enrolled.get();
        auto signature = sign_piv_digest(signer, digest);
        if (mode == "piv-altered-sig") {
            signature.back() ^= 0x01;
        }
        return wrap_piv_signature(signature);
    });
}

void watch_reader_status(const std::string& reader, const std::function<void(const ReaderStatusPoll&)>& use)
{
    const auto mode = scenario();
    if (reader != reader_name || mode == "local-watch-error") {
        throw std::runtime_error("Test reader status watch unavailable");
    }

    std::vector<ReaderObservation> events;
    if (mode == "local-reader-unavailable") {
        events = {{ReaderCardState::unavailable, false}};
    } else if (mode == "local-already-seated") {
        events = {{ReaderCardState::present_usable, false}};
    } else if (mode == "local-timeout-empty") {
        events = {{ReaderCardState::empty, false}};
    } else if (mode == "local-remove-and-retap") {
        events = {{ReaderCardState::present_usable, false},
                  {ReaderCardState::empty, false},
                  {ReaderCardState::present_usable, false}};
    } else if (mode == "local-mute-then-retap") {
        events = {{ReaderCardState::empty, false},
                  {ReaderCardState::present_mute, false},
                  {ReaderCardState::empty, false},
                  {ReaderCardState::present_usable, false}};
    } else if (mode == "local-mute-stuck") {
        events = {{ReaderCardState::empty, false},
                  {ReaderCardState::present_mute, false},
                  {ReaderCardState::present_usable, false}};
    } else if (mode == "local-disappear-while-waiting") {
        events = {{ReaderCardState::empty, false},
                  {ReaderCardState::unavailable, false}};
    } else {
        events = {{ReaderCardState::empty, false},
                  {ReaderCardState::present_usable, false}};
    }

    std::size_t index = 0;
    use([&](std::chrono::milliseconds timeout) -> ReaderObservation {
        if (index < events.size()) {
            return events[index++];
        }
        if (timeout > std::chrono::milliseconds::zero()) {
            std::this_thread::sleep_for(std::min(timeout, std::chrono::milliseconds(25)));
        }
        return {ReaderCardState::unchanged, true};
    });
}

AccountBinding load_binding(std::string_view user)
{
    if (scenario() == "binding-error") {
        throw std::runtime_error("Cannot open a binding file for " + std::string(user));
    }
    if (user == "enrolled-user") {
        return {BindingKind::uid, {}};
    }
    if (user == "piv-user") {
        return {BindingKind::keys,
                {token::EnrolledKey{token::Kind::piv_p256, token_keys().piv_enrolled_public}}};
    }
    if (user == "multi-user") {
        return {BindingKind::keys,
                {token::EnrolledKey{token::Kind::emv_mastercard_cda, token_keys().mc_enrolled.public_key},
                 token::EnrolledKey{token::Kind::piv_p256, token_keys().piv_enrolled_public},
                 token::EnrolledKey{token::Kind::emv_visa_fdda, token_keys().visa_enrolled.public_key}}};
    }
    if (user == "piv-empty-keys") {
        return {BindingKind::keys, {}};
    }
    if (user == "piv-corrupt-key") {
        piv::P256PublicKey corrupt{};
        corrupt[0] = 0x04;
        return {BindingKind::keys, {token::EnrolledKey{token::Kind::piv_p256, corrupt}}};
    }
    return {};
}

bool matches_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    ++uid_match_calls;
    if (scenario() == "unexpected-exception") {
        struct Unexpected {};
        throw Unexpected{};
    }
    return user == "enrolled-user" && std::ranges::equal(uid, enrolled_uid);
}

uid_t supervisor_owner_uid() noexcept
{
    const char* mode = std::getenv("PYLOROS_PAM_TEST_CASE");
    if (mode && std::string_view(mode) == "supervisor-wrong-uid") {
        return ::geteuid() == 0 ? static_cast<uid_t>(1) : static_cast<uid_t>(0);
    }
    return ::geteuid();
}

std::optional<HelloKeyRecord> find_hello_record(std::string_view user, std::string_view server_dns_name)
{
    if (fake_hello_throw) {
        throw std::runtime_error("Simulated damaged Windows Hello record");
    }
    if (!fake_hello_record.has_value()) {
        return std::nullopt;
    }
    const auto normalized = hello::normalize_server_dns_name(server_dns_name);
    if (fake_hello_record->account == user && fake_hello_record->server_dns_name == normalized) {
        return fake_hello_record;
    }
    return std::nullopt;
}

} // namespace pyloros
