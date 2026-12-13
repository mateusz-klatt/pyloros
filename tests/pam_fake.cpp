#include "bindings.hpp"
#include "pyloros/pcsc.hpp"
#include "pyloros/piv.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <security/pam_modules.h>
#include <syslog.h>

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

extern "C" int __real_pam_get_user(pam_handle_t*, const char**, const char*);

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

std::array<char, 256> log_message{};
unsigned list_readers_calls = 0;
unsigned uid_read_calls = 0;
unsigned uid_match_calls = 0;
std::array<std::uint8_t, 32> last_piv_digest{};

struct PivTestKeys {
    PkeyPtr enrolled{nullptr, &EVP_PKEY_free};
    PkeyPtr other{nullptr, &EVP_PKEY_free};
    pyloros::piv::P256PublicKey enrolled_public{};

    PivTestKeys()
    {
        enrolled.reset(EVP_EC_gen("P-256"));
        other.reset(EVP_EC_gen("P-256"));
        if (!enrolled || !other) {
            std::abort();
        }
        BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
        if (!bio || PEM_write_bio_PUBKEY(bio.get(), enrolled.get()) != 1) {
            std::abort();
        }
        const char* data = nullptr;
        const auto size = BIO_get_mem_data(bio.get(), &data);
        if (size <= 0) {
            std::abort();
        }
        enrolled_public = pyloros::piv::read_public_key_pem({data, static_cast<std::size_t>(size)});
    }
};

const PivTestKeys& piv_keys()
{
    static const PivTestKeys keys;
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

std::array<std::uint8_t, 32> take_pam_test_piv_digest()
{
    const auto digest = last_piv_digest;
    last_piv_digest.fill(0);
    return digest;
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
    const auto mode = scenario();
    if (reader != reader_name || mode == "no-card") {
        throw std::runtime_error("Test PIV token unavailable");
    }
    const auto select_cmd = piv::build_select_command();
    bool selected = false;
    use([&](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
        if (!selected) {
            if (!std::ranges::equal(command, select_cmd)) {
                throw std::runtime_error("Expected PIV SELECT as first APDU");
            }
            if (mode == "piv-uid-only") {
                return {0x6a, 0x82};
            }
            selected = true;
            return {0x61, 0x00, 0x90, 0x00};
        }
        if (command.size() != 44) {
            throw std::runtime_error("Unexpected PIV GENERAL AUTHENTICATE APDU length");
        }
        std::ranges::copy(command.subspan(11, 32), last_piv_digest.begin());
        if (mode == "piv-removed") {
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
            // Sign a digest that omits the Pyloros context prefix.
            std::array<std::uint8_t, 32> raw{};
            unsigned int length = 0;
            if (EVP_Digest(raw.data(), raw.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1) {
                throw std::runtime_error("Failed to compute raw digest");
            }
        }
        auto* const signer = (mode == "piv-wrong-key") ? piv_keys().other.get() : piv_keys().enrolled.get();
        auto signature = sign_piv_digest(signer, digest);
        if (mode == "piv-altered-sig") {
            signature.back() ^= 0x01;
        }
        return wrap_piv_signature(signature);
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
        return {BindingKind::piv_p256, piv_keys().enrolled_public};
    }
    if (user == "piv-corrupt-key") {
        AccountBinding corrupt{BindingKind::piv_p256, {}};
        corrupt.piv_public_key[0] = 0x04;
        return corrupt;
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

} // namespace pyloros
