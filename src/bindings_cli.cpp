#include "bindings_cli.hpp"

#include "pyloros/token.hpp"

#include <array>
#include <cstddef>
#include <memory>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pyloros {
namespace {

constexpr std::size_t min_prefix_hex_len = 8;
constexpr std::size_t sha256_hex_len = SHA256_DIGEST_LENGTH * 2;
constexpr std::string_view sha256_label = "sha256:";
constexpr std::string_view account_name_error =
    "Account names must be 1 to 32 ASCII letters, digits, underscores, dots or hyphens, "
    "starting with a letter, digit or underscore.\n";

using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

void crypto_free(void* ptr) noexcept
{
    OPENSSL_free(ptr);
}

using CryptoCharPtr = std::unique_ptr<char, decltype(&crypto_free)>;
using CryptoBytePtr = std::unique_ptr<unsigned char, decltype(&crypto_free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool normalize_hex_char(char ch, char& lower) noexcept
{
    if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
        lower = ch;
        return true;
    }
    if (ch >= 'A' && ch <= 'F') {
        lower = static_cast<char>(ch - 'A' + 'a');
        return true;
    }
    return false;
}

bool normalize_sha256_prefix(std::string_view input, std::string& out)
{
    if (input.starts_with(sha256_label)) {
        input.remove_prefix(sha256_label.size());
    }
    if (input.size() < min_prefix_hex_len || input.size() > sha256_hex_len) {
        return false;
    }
    out.resize(input.size());
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (!normalize_hex_char(input[i], out[i])) {
            return false;
        }
    }
    return true;
}

struct KeyMatch {
    std::size_t index{0};
    std::string fingerprint;
};

void find_unique_key_match(std::span<const token::EnrolledKey> keys,
                           std::string_view prefix,
                           KeyMatch& out)
{
    std::size_t count = 0;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        const auto fp = key_fingerprint_sha256(keys[i]);
        if (fp.starts_with(prefix)) {
            if (count == 0) {
                out.index = i;
                out.fingerprint = fp;
            }
            ++count;
        }
    }
    require(count != 0, "No enrolled key matches the given SHA-256 prefix.");
    require(count == 1, "SHA-256 prefix matches multiple enrolled keys; provide a longer prefix.");
}

} // namespace

std::string key_fingerprint_sha256(const token::EnrolledKey& key)
{
    const auto pem = token::write_public_key_pem(key);
    const BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    require(bio != nullptr, "Could not create memory BIO for key fingerprint.");

    char* raw_name = nullptr;
    char* raw_header = nullptr;
    unsigned char* raw_der = nullptr;
    long der_len = 0;
    const int ok = PEM_read_bio(bio.get(), &raw_name, &raw_header, &raw_der, &der_len);
    const CryptoCharPtr name(raw_name, &crypto_free);
    const CryptoCharPtr header(raw_header, &crypto_free);
    const CryptoBytePtr der(raw_der, &crypto_free);
    require(ok == 1, "Could not decode SPKI DER for key fingerprint.");
    require(der_len > 0, "Decoded empty SPKI DER for key fingerprint.");

    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(der.get(), static_cast<std::size_t>(der_len), digest.data());

    constexpr std::string_view hex_digits = "0123456789abcdef";
    std::array<char, sha256_hex_len> hex{};
    for (std::size_t i = 0; i < digest.size(); ++i) {
        hex[i * 2] = hex_digits[digest[i] >> 4];
        hex[i * 2 + 1] = hex_digits[digest[i] & 0x0f];
    }
    return std::string(hex.data(), hex.size());
}

int run_list_keys_cli(std::span<const std::string_view> args,
                      std::ostream& out,
                      std::ostream& err,
                      const BindingsCliRuntime& runtime)
{
    if (args.size() != 1) {
        err << "Usage:\n" << list_keys_usage;
        return 2;
    }
    if (!detail::valid_account_name(args[0])) {
        err << account_name_error;
        return 2;
    }

    const auto binding = runtime.load_binding(args[0]);
    if (binding.kind == BindingKind::none) {
        out << "No binding enrolled.\n";
        return 0;
    }
    if (binding.kind == BindingKind::uid) {
        out << "legacy-uid\n";
        return 0;
    }
    for (std::size_t i = 0; i < binding.keys.size(); ++i) {
        out << (i + 1) << "  " << token::kind_name(binding.keys[i].kind)
            << "  " << sha256_label << key_fingerprint_sha256(binding.keys[i]) << '\n';
    }
    return 0;
}

int run_list_keys_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    return run_list_keys_cli(args, out, err, BindingsCliRuntime{});
}

int run_revoke_key_cli(std::span<const std::string_view> args,
                       std::ostream& out,
                       std::ostream& err,
                       const BindingsCliRuntime& runtime)
{
    if (args.size() != 2) {
        err << "Usage:\n" << revoke_key_usage;
        return 2;
    }
    if (!detail::valid_account_name(args[0])) {
        err << account_name_error;
        return 2;
    }
    if (args[1] == "--all") {
        runtime.remove_binding(args[0]);
        out << "Revoked all bindings.\n";
        return 0;
    }

    std::string prefix;
    if (!normalize_sha256_prefix(args[1], prefix)) {
        err << "Usage:\n" << revoke_key_usage;
        return 2;
    }

    const auto binding = runtime.load_binding(args[0]);
    require(binding.kind != BindingKind::none, "No binding exists for this account.");
    require(binding.kind != BindingKind::uid,
            "Account uses a legacy UID binding. Pass --all to revoke it.");

    KeyMatch match;
    find_unique_key_match(binding.keys, prefix, match);
    const auto kind = token::kind_name(binding.keys[match.index].kind);
    if (binding.keys.size() == 1) {
        runtime.remove_binding(args[0]);
        out << "Revoked final key (" << kind << ' ' << sha256_label << match.fingerprint
            << "); account binding removed.\n";
        return 0;
    }

    std::vector<token::EnrolledKey> remaining;
    remaining.reserve(binding.keys.size() - 1);
    for (std::size_t i = 0; i < binding.keys.size(); ++i) {
        if (i != match.index) {
            remaining.push_back(binding.keys[i]);
        }
    }
    runtime.replace_key_binding(args[0], remaining);
    out << "Revoked key (" << kind << ' ' << sha256_label << match.fingerprint
        << "); " << remaining.size() << " key(s) remaining.\n";
    return 0;
}

int run_revoke_key_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    return run_revoke_key_cli(args, out, err, BindingsCliRuntime{});
}

} // namespace pyloros
