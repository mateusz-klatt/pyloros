#include "c_api_internal.hpp"
#include "pyloros/emv.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/pyloros.h"
#include "pyloros/remote_config.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"
#include "pyloros/token.hpp"
#include "remote_socket_internal.hpp"
#include "remote_tls_internal.hpp"

#ifdef _WIN32
#include "windows_acl_test_helper.hpp"
#else
#include <arpa/inet.h>
#include <csignal>
#include <dlfcn.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif
#endif

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
namespace c_api = pyloros::c_api::detail;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;
using Bytes = pyloros::token::Bytes;
using Challenge = pyloros::token::Challenge;
using EnrolledKey = pyloros::token::EnrolledKey;
using Kind = pyloros::token::Kind;
using Proof = pyloros::token::Proof;

void check(bool cond, const std::string& msg)
{
    if (!cond) {
        throw std::runtime_error(msg);
    }
}

void close_sock(rt::detail::NativeSocket fd) noexcept
{
    if (fd != rt::detail::invalid_socket) {
#ifdef _WIN32
        static_cast<void>(::closesocket(fd));
#else
        ::close(fd);
#endif
    }
}

void shutdown_sock_both(rt::detail::NativeSocket fd) noexcept
{
    if (fd != rt::detail::invalid_socket) {
#ifdef _WIN32
        static_cast<void>(::shutdown(fd, SD_BOTH));
#else
        static_cast<void>(::shutdown(fd, SHUT_RDWR));
#endif
    }
}

#ifdef _WIN32
std::wstring utf8_to_wide(std::string_view text)
{
    const int len = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    check(len > 0, "MultiByteToWideChar size failed");
    std::wstring wide(static_cast<std::size_t>(len), L'\0');
    check(::MultiByteToWideChar(
              CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(), len)
              == len,
          "MultiByteToWideChar convert failed");
    return wide;
}

std::string path_to_utf8(const std::filesystem::path& p)
{
    const std::wstring wide = p.wstring();
    const int len = ::WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    check(len > 0, "WideCharToMultiByte size failed");
    std::string out(static_cast<std::size_t>(len), '\0');
    check(::WideCharToMultiByte(
              CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
              out.data(), len, nullptr, nullptr)
              == len,
          "WideCharToMultiByte convert failed");
    return out;
}

template<typename Fn>
Fn load_dll_symbol(HMODULE module, const char* name)
{
    const FARPROC raw = ::GetProcAddress(module, name);
    check(raw != nullptr, std::string("GetProcAddress failed for ") + name);
    Fn fn = nullptr;
    static_assert(sizeof(fn) == sizeof(raw));
    std::memcpy(&fn, &raw, sizeof(fn));
    return fn;
}

void create_test_cancel_pair(rt::detail::NativeSocket fds[2])
{
    rt::detail::ensure_socket_runtime();
    const auto listener = ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    const auto writer = ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    check(listener != rt::detail::invalid_socket && writer != rt::detail::invalid_socket, "test pair socket failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
    check(::bind(listener, static_cast<sockaddr*>(static_cast<void*>(&addr)), len) == 0, "test pair bind failed");
    check(::getsockname(listener, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0,
          "test pair getsockname failed");
    check(::listen(listener, 1) == 0, "test pair listen failed");
    check(::connect(writer, static_cast<sockaddr*>(static_cast<void*>(&addr)), len) == 0, "test pair connect failed");
    const auto reader = ::accept(listener, nullptr, nullptr);
    close_sock(listener);
    check(reader != rt::detail::invalid_socket, "test pair accept failed");
    fds[0] = reader;
    fds[1] = writer;
}
#else
std::string path_to_utf8(const std::filesystem::path& p)
{
    return p.string();
}

void create_test_cancel_pair(rt::detail::NativeSocket fds[2])
{
    check(::pipe(fds) == 0, "scripted sink pipe failed");
}
#endif

struct TempDir {
    std::filesystem::path path;

    TempDir()
    {
#ifdef _WIN32
        std::random_device rd;
        const auto base = std::filesystem::temp_directory_path();
        for (int attempt = 0; attempt < 32; ++attempt) {
            const auto candidate = base / ("pyloros-capi-" + std::to_string(rd()) + "-" + std::to_string(attempt));
            std::error_code ec;
            if (std::filesystem::create_directory(candidate, ec) && !ec) {
                pyloros::test_support::restrict_windows_test_dir(candidate);
                path = candidate;
                return;
            }
        }
        throw std::runtime_error("Failed to create unique temp directory");
#else
        std::string tmpl = (std::filesystem::temp_directory_path() / "pyloros-capi-XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* created = ::mkdtemp(buf.data());
        check(created != nullptr, "mkdtemp failed");
        path = created;
#endif
    }

    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

#ifdef _WIN32
void write_file_mode(const std::filesystem::path& path, std::string_view content, unsigned int mode)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    check(out.is_open(), "Failed to write " + path_to_utf8(path));
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    if (mode == 0600U) {
        pyloros::test_support::restrict_windows_key_file(path);
    }
}
#else
void write_file_mode(const std::filesystem::path& path, std::string_view content, mode_t mode)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    check(out.is_open(), "Failed to write " + path.string());
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    check(::chmod(path.c_str(), mode) == 0, "chmod failed on " + path.string());
}
#endif

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct SyntheticPivKey {
    EvpPkeyPtr pkey;
    std::string pem;

    SyntheticPivKey()
        : pkey(EVP_EC_gen("prime256v1"))
    {
        check(pkey != nullptr, "EVP_EC_gen failed");
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
        check(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1, "PEM_write_bio_PUBKEY failed");
        BUF_MEM* mem = nullptr;
        BIO_get_mem_ptr(bio.get(), &mem);
        pem.assign(mem->data, mem->length);
    }

    Proof sign(const Challenge& challenge) const
    {
        const auto message = pyloros::piv::authentication_message(challenge);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        check(ctx != nullptr, "EVP_MD_CTX_new failed");
        std::size_t sig_len = 0;
        check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1, "DigestSignInit failed");
        check(EVP_DigestSign(ctx.get(), nullptr, &sig_len, message.data(), message.size()) == 1,
              "DigestSign size failed");
        Bytes sig(sig_len);
        check(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, message.data(), message.size()) == 1,
              "DigestSign failed");
        sig.resize(sig_len);
        return Proof{Kind::piv_p256, std::move(sig), {}};
    }
};

struct SyntheticEmvKey {
    EvpPkeyPtr pkey;
    pyloros::emv::RsaPublicKey pub;
    std::string pem;

    SyntheticEmvKey()
        : pkey(EVP_RSA_gen(1024))
    {
        check(pkey != nullptr, "EVP_RSA_gen failed");
        BIGNUM* n_bn = nullptr;
        BIGNUM* e_bn = nullptr;
        check(EVP_PKEY_get_bn_param(pkey.get(), "n", &n_bn) == 1, "get n failed");
        check(EVP_PKEY_get_bn_param(pkey.get(), "e", &e_bn) == 1, "get e failed");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n_guard(n_bn, BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> e_guard(e_bn, BN_free);
        pub.modulus.resize(static_cast<std::size_t>(BN_num_bytes(n_bn)));
        pub.exponent.resize(static_cast<std::size_t>(BN_num_bytes(e_bn)));
        BN_bn2bin(n_bn, pub.modulus.data());
        BN_bn2bin(e_bn, pub.exponent.data());
        pem = pyloros::token::write_public_key_pem(EnrolledKey{Kind::emv_mastercard_cda, pub});
    }

    Bytes sign_raw_rsa(const Bytes& block) const
    {
        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        check(EVP_PKEY_get_bn_param(pkey.get(), "n", &raw_n) == 1, "get n failed");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n(raw_n, BN_free);
        check(EVP_PKEY_get_bn_param(pkey.get(), "d", &raw_d) == 1, "get d failed");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> d(raw_d, BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> sig_bn(BN_new(), BN_free);
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
        check(m != nullptr && sig_bn != nullptr && ctx != nullptr
                  && BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
              "Raw RSA signing failed");
        Bytes sig(pub.modulus.size());
        check(BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
                  == static_cast<int>(sig.size()),
              "Raw RSA serialization failed");
        return sig;
    }

    Bytes build_dynamic_signature(std::uint8_t format, const Bytes& dynamic_data, const Bytes& context_tail) const
    {
        const std::size_t mod_len = pub.modulus.size();
        check(mod_len >= 25U && dynamic_data.size() <= mod_len - 25U && dynamic_data.size() <= 255U,
              "Invalid synthetic EMV dynamic data size");
        const std::size_t pad_body_len = mod_len - 21;
        Bytes block(mod_len, 0xbb);
        block[0] = 0x6a;
        block[1] = format;
        block[2] = 0x01;
        block[3] = static_cast<std::uint8_t>(dynamic_data.size());
        for (std::size_t i = 0; i < dynamic_data.size(); ++i)
        {
            block[4U + i] = dynamic_data[i];
        }

        Bytes to_hash(block.begin() + 1, block.begin() + static_cast<std::ptrdiff_t>(pad_body_len));
        to_hash.insert(to_hash.end(), context_tail.begin(), context_tail.end());
        std::array<std::uint8_t, SHA_DIGEST_LENGTH> digest{};
        SHA1(to_hash.data(), to_hash.size(), digest.data());
        for (std::size_t i = 0; i < digest.size(); ++i)
        {
            block[pad_body_len + i] = digest[i];
        }
        block.back() = 0xbc;
        return sign_raw_rsa(block);
    }

    Proof sign_mastercard(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        Bytes dyn(34U, 0x55);
        dyn[0] = 0x04;
        dyn[1] = 0x11;
        dyn[2] = 0x22;
        dyn[3] = 0x33;
        dyn[4] = 0x44;
        dyn[5] = 0x80;
        const Bytes context(un.begin(), un.end());
        return Proof{Kind::emv_mastercard_cda, build_dynamic_signature(0x05, dyn, context), {}};
    }

    Proof sign_visa(const Challenge& challenge) const
    {
        const auto un = pyloros::token::derive_emv_challenge(challenge);
        const Bytes cad{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), cad.begin(), cad.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        return Proof{Kind::emv_visa_fdda, build_dynamic_signature(0x95, dyn, context), cad};
    }
};

struct KeyBundle {
    SyntheticPivKey piv0;
    SyntheticPivKey piv1;
    SyntheticPivKey piv_other;
    SyntheticEmvKey emv0;
    SyntheticEmvKey emv1;
    SyntheticEmvKey emv_other;

    std::string pem_for(std::uint32_t profile, int index) const
    {
        if (profile == PYLOROS_PROFILE_PIV_P256) {
            return index == 0 ? piv0.pem : piv1.pem;
        }
        return index == 0 ? emv0.pem : emv1.pem;
    }

    Proof sign_for(std::uint32_t profile, int index, const Challenge& ch) const
    {
        if (profile == PYLOROS_PROFILE_PIV_P256) {
            if (index == 0) return piv0.sign(ch);
            if (index == 1) return piv1.sign(ch);
            return piv_other.sign(ch);
        }
        if (profile == PYLOROS_PROFILE_MASTERCARD_CDA) {
            if (index == 0) return emv0.sign_mastercard(ch);
            if (index == 1) return emv1.sign_mastercard(ch);
            return emv_other.sign_mastercard(ch);
        }
        if (index == 0) return emv0.sign_visa(ch);
        if (index == 1) return emv1.sign_visa(ch);
        return emv_other.sign_visa(ch);
    }
};

struct PkiFixtures {
    pyloros::pki::KeyPairPem ca;
    pyloros::pki::KeyPairPem server;
    pyloros::pki::KeyPairPem client;
    pyloros::pki::KeyPairPem wrong_ca;
    pyloros::pki::KeyPairPem wrong_san_server;

    PkiFixtures()
        : ca(pyloros::pki::generate_ca("pyloros-capi-test-ca", 30)),
          server(pyloros::pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.capi.internal", 30)),
          client(pyloros::pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "sdk-client.internal", 30)),
          wrong_ca(pyloros::pki::generate_ca("pyloros-other-ca", 30)),
          wrong_san_server(pyloros::pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "other.capi.internal", 30))
    {
    }

    rr::TlsCredentials client_creds() const
    {
        return rr::TlsCredentials{ca.cert_pem, client.cert_pem, client.key_pem};
    }

    rr::TlsCredentials server_creds() const
    {
        return rr::TlsCredentials{ca.cert_pem, server.cert_pem, server.key_pem};
    }
};

void wait_workers_zero()
{
    const auto limit = std::chrono::steady_clock::now() + 5s;
    while (c_api::active_worker_count_for_tests() != 0U) {
        check(std::chrono::steady_clock::now() < limit, "Timed out waiting for active workers to exit");
        std::this_thread::sleep_for(2ms);
    }
}

pyloros_bytes_v1 make_bytes(std::string_view sv)
{
    return pyloros_bytes_v1{
        static_cast<const std::uint8_t*>(static_cast<const void*>(sv.data())),
        static_cast<std::uint32_t>(sv.size()),
        0U,
    };
}

pyloros_result_v1 make_result()
{
    pyloros_result_v1 res{};
    res.struct_size = sizeof(res);
    return res;
}

pyloros_prompt_v1 make_prompt()
{
    pyloros_prompt_v1 p{};
    p.struct_size = sizeof(p);
    return p;
}

// ---------------------------------------------------------------------------
// 1. Direct helper & edge-case coverage tests
// ---------------------------------------------------------------------------
void test_helpers_and_validation(const KeyBundle& keys, const PkiFixtures& pki)
{
    // UTF-8 + NUL validation covering every lead-byte class and rejection branch.
    auto utf8 = [](std::initializer_list<std::uint8_t> bytes) {
        std::vector<std::uint8_t> v(bytes);
        return c_api::is_valid_utf8_no_nul(v.data(), static_cast<std::uint32_t>(v.size()));
    };
    check(utf8({0x01, 0x41, 0x7F}), "1-byte UTF-8 rejected");
    check(utf8({0xC2, 0x80, 0xDF, 0xBF}), "2-byte UTF-8 rejected");
    check(utf8({0xE0, 0xA0, 0x80, 0xE1, 0x80, 0x80, 0xED, 0x9F, 0xBF, 0xEE, 0x80, 0x80, 0xEF, 0xBF, 0xBF}),
          "3-byte UTF-8 rejected");
    check(utf8({0xF0, 0x90, 0x80, 0x80, 0xF1, 0x80, 0x80, 0x80, 0xF4, 0x8F, 0xBF, 0xBF}), "4-byte UTF-8 rejected");
    check(!utf8({0x00}), "NUL accepted");
    check(!utf8({0x80}), "Bare continuation accepted");
    check(!utf8({0xC0, 0x80}), "Overlong 2-byte accepted");
    check(!utf8({0xF5, 0x80, 0x80, 0x80}), "Invalid >F4 lead accepted");
    check(!utf8({0xC2}), "Truncated 2-byte accepted");
    check(!utf8({0xE0, 0x9F, 0x80}), "Overlong 3-byte E0 accepted");
    check(!utf8({0xED, 0xA0, 0x80}), "UTF-16 surrogate accepted");
    check(!utf8({0xF0, 0x8F, 0x80, 0x80}), "Overlong 4-byte F0 accepted");
    check(!utf8({0xF4, 0x90, 0x80, 0x80}), "Out-of-range >10FFFF accepted");
    check(!utf8({0xE1, 0x80, 0x41}), "Bad 3rd-byte continuation accepted");
    check(!utf8({0xF1, 0x80, 0x80, 0x41}), "Bad 4th-byte continuation accepted");

    // Prompt DNS & comparison code validation.
    check(c_api::is_valid_prompt_dns("reader.home.internal"), "Valid DNS rejected");
    check(c_api::is_valid_prompt_dns("a-1.b2"), "Valid hyphen DNS rejected");
    check(!c_api::is_valid_prompt_dns(""), "Empty DNS accepted");
    check(!c_api::is_valid_prompt_dns(std::string(254, 'a')), "254-char DNS accepted");
    check(!c_api::is_valid_prompt_dns(std::string(64, 'a')), "64-char label accepted");
    check(!c_api::is_valid_prompt_dns("a..b"), "Empty label accepted");
    check(!c_api::is_valid_prompt_dns("-abc"), "Leading hyphen accepted");
    check(!c_api::is_valid_prompt_dns("abc-"), "Trailing hyphen accepted");
    check(!c_api::is_valid_prompt_dns("bad_host"), "Underscore in DNS accepted");

    check(c_api::is_valid_comparison_code("0123-ABCD"), "Valid Crockford code rejected");
    check(c_api::is_valid_comparison_code("WXYZ-9876"), "Valid Crockford code 2 rejected");
    check(!c_api::is_valid_comparison_code("0123-ABC"), "Short code accepted");
    check(!c_api::is_valid_comparison_code("0123_ABCD"), "Wrong separator accepted");
    check(!c_api::is_valid_comparison_code("0123-ABCI"), "Forbidden I accepted");
    check(!c_api::is_valid_comparison_code("0123-abcd"), "Lowercase accepted");

    // Numeric IP helper.
    check(c_api::is_numeric_ip_literal("127.0.0.1"), "IPv4 not detected");
    check(c_api::is_numeric_ip_literal("::1"), "IPv6 not detected");
    check(!c_api::is_numeric_ip_literal("localhost"), "Hostname misclassified as IP");

    // Pinning helper branches (nullptr, nonexistent path, loader error vs success, unified pin_library_once).
    static const int pin_test_anchor = 0;
#ifdef _WIN32
    const void* const pin_probe_first = &pin_test_anchor;
#else
    void* const pin_probe_first = ::dlsym(RTLD_DEFAULT, "SSL_CTX_new");
    check(pin_probe_first != nullptr, "dlsym(RTLD_DEFAULT, SSL_CTX_new) failed");
    check(!c_api::pin_dlopen_path(nullptr), "pin_dlopen_path(nullptr) should return false");
    check(!c_api::pin_dlopen_path("/nonexistent/libpyloros-missing.so"),
          "pin_dlopen_path(nonexistent) should return false");
#endif
    check(!c_api::pin_library_image(nullptr), "pin_library_image(nullptr) should return false");
    c_api::configure_pin_for_tests(true, nullptr, true);
    check(!c_api::pin_library_once(), "pin_library_once() should return false on injected loader error");
    c_api::configure_pin_for_tests(false, nullptr, true);
    static_cast<void>(c_api::pin_library_once());
    c_api::configure_pin_for_tests(false, pin_probe_first, true);
    check(c_api::pin_library_once(), "pin_library_once() failed on loaded module");
    // Once pinned succeeds, the fast-path stays latched even if loader injection is toggled on.
    c_api::configure_pin_for_tests(true, pin_probe_first, false);
    check(c_api::pin_library_once(), "pin_library_once() fast-path did not remain latched");
    c_api::configure_pin_for_tests(false, pin_probe_first, false);
    static_cast<void>(c_api::pin_library_image(&pin_test_anchor));
    static_cast<void>(c_api::pin_library_image(&pin_test_anchor));

    // ABI version & null/bad-struct/bad-reserved checks on all C API functions.
    check(pyloros_abi_version() == PYLOROS_ABI_V1_0, "pyloros_abi_version mismatch");
    check(pyloros_client_open_remote(nullptr, 0, nullptr) == PYLOROS_E_ARGUMENT, "null out_client");
    {
        pyloros_client_t c = 7;
        check(pyloros_client_open_remote(nullptr, 1, &c) == PYLOROS_E_ARGUMENT && c == 0, "null path");
        const std::string empty_s;
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(empty_s.data())), 0U, &c)
                  == PYLOROS_E_ARGUMENT
                  && c == 0,
              "empty path");
        const std::string short_rel = "a";
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(short_rel.data())),
                  static_cast<std::uint32_t>(short_rel.size()), &c)
                  == PYLOROS_E_ARGUMENT
                  && c == 0,
              "short relative path");
        const std::string rel = "relative/remote.conf";
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(rel.data())),
                  static_cast<std::uint32_t>(rel.size()), &c)
                  == PYLOROS_E_ARGUMENT
                  && c == 0,
              "relative path");
        const std::string huge(4097, 'a');
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(huge.data())),
                  static_cast<std::uint32_t>(huge.size()), &c)
                  == PYLOROS_E_ARGUMENT
                  && c == 0,
              "oversized path");
        const std::string bad_utf8 = "/tmp/\xFF/remote.conf";
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(bad_utf8.data())),
                  static_cast<std::uint32_t>(bad_utf8.size()), &c)
                  == PYLOROS_E_ARGUMENT
                  && c == 0,
              "malformed utf8 path");
#ifdef _WIN32
        for (const std::string& bad_win : {
                 std::string("/etc/remote.conf"),
                 std::string("\\remote.conf"),
                 std::string("C:remote.conf"),
                 std::string("\\\\server\\share\\remote.conf"),
                 std::string("1:\\remote.conf"),
                 std::string("C:\\tmp\\\xFF\\remote.conf"),
                 std::string("C:\\tmp\\\xC0\xAF\\remote.conf"),
             }) {
            c = 7;
            check(pyloros_client_open_remote(
                      static_cast<const std::uint8_t*>(static_cast<const void*>(bad_win.data())),
                      static_cast<std::uint32_t>(bad_win.size()), &c)
                      == PYLOROS_E_ARGUMENT
                      && c == 0,
                  "invalid Windows config path accepted: " + bad_win);
        }
        const std::string lower_fwd = "c:/pyloros-nonexistent-capi-test.conf";
        c = 7;
        check(pyloros_client_open_remote(
                  static_cast<const std::uint8_t*>(static_cast<const void*>(lower_fwd.data())),
                  static_cast<std::uint32_t>(lower_fwd.size()), &c)
                  == PYLOROS_E_CONFIG
                  && c == 0,
              "lowercase drive-letter forward-slash Windows path rejected as E_ARGUMENT");
#endif
    }

    check(pyloros_attempt_start(0, nullptr, nullptr) == PYLOROS_E_ARGUMENT, "null out_attempt");
    check(pyloros_attempt_poll(0, nullptr) == PYLOROS_E_ARGUMENT, "null out_result");
    {
        pyloros_result_v1 bad{};
        bad.struct_size = 4;
        check(pyloros_attempt_poll(0, &bad) == PYLOROS_E_ABI, "bad result struct_size");
        bad = make_result();
        bad.reserved = 1;
        check(pyloros_attempt_poll(0, &bad) == PYLOROS_E_ARGUMENT, "nonzero result reserved");
        bad = make_result();
        check(pyloros_attempt_poll(UINTPTR_MAX, &bad) == PYLOROS_E_HANDLE, "UINTPTR_MAX attempt poll");
        // Out-of-range slot index with valid attempt tag (2ULL << 61 | 1ULL << 16 | 999)
        const auto bad_idx_handle = static_cast<pyloros_attempt_t>((UINT64_C(2) << 61) | (UINT64_C(1) << 16) | 999U);
        check(pyloros_attempt_poll(bad_idx_handle, &bad) == PYLOROS_E_HANDLE, "out-of-range attempt index");
    }
    check(pyloros_attempt_get_prompt(0, nullptr) == PYLOROS_E_ARGUMENT, "null out_prompt");
    {
        pyloros_prompt_v1 bad{};
        bad.struct_size = 4;
        check(pyloros_attempt_get_prompt(0, &bad) == PYLOROS_E_ABI, "bad prompt struct_size");
        bad = make_prompt();
        bad.reserved = 1;
        check(pyloros_attempt_get_prompt(0, &bad) == PYLOROS_E_ARGUMENT, "nonzero prompt reserved");
        bad = make_prompt();
        check(pyloros_attempt_get_prompt(0, &bad) == PYLOROS_E_HANDLE, "zero handle get_prompt");
    }
    check(pyloros_attempt_ack_prompt(0, 1) == PYLOROS_E_HANDLE, "zero handle ack");
    check(pyloros_attempt_cancel(0) == PYLOROS_E_HANDLE, "zero handle cancel");
    check(pyloros_attempt_release(0) == PYLOROS_E_HANDLE, "zero handle release");
    check(pyloros_client_close(0, 0) == PYLOROS_E_HANDLE, "zero handle close");
    check(pyloros_client_release(0) == PYLOROS_E_HANDLE, "zero handle client_release");

    // Table limits, generation retirement, pipe failure, wrong-type handles, and key/input corner cases.
    c_api::RuntimeOverrides ov;
    ov.max_client_handles = 1;
    ov.max_attempt_handles = 1;
    ov.max_handle_gen = 2;
    ov.transport = [](const c_api::AttemptTransportRequest&, c_api::AttemptSink& sink) {
        sink.on_transport_error(PYLOROS_UNREACHABLE);
    };
    c_api::set_runtime_overrides_for_tests(ov);

    pyloros::remote_config::ClientConfig cfg;
    cfg.connect_host = "127.0.0.1";
    cfg.port = 8443;
    cfg.server_dns_name = "reader.capi.internal";
    cfg.host_header = "reader.capi.internal:8443";
    cfg.timeout = 15000ms;

    pyloros_client_t c1 = 0;
    pyloros_client_t c2 = 0;
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1)
              == PYLOROS_OK
              && c1 > 0U && c1 <= static_cast<std::uintptr_t>(INT64_MAX),
          "open c1 failed or handle bit 63 set");
    // Client table full -> E_CAPACITY
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c2)
              == PYLOROS_E_CAPACITY
              && c2 == 0,
          "client table cap not enforced");
    // Passing client handle to attempt API -> E_HANDLE
    check(pyloros_attempt_cancel(c1) == PYLOROS_E_HANDLE, "wrong-type client handle accepted by attempt API");
    // Null input to start -> E_ARGUMENT
    pyloros_attempt_t a1 = 9;
    check(pyloros_attempt_start(c1, nullptr, &a1) == PYLOROS_E_ARGUMENT && a1 == 0, "null start input");

    // Key validation edge cases: keys == nullptr, key.reserved != 0, pem.reserved != 0, pem.data == nullptr,
    // pem.size == 0, pem.size > max_pem_size, pem with embedded NUL, duplicate key in filtered entry.
    const std::string acc = "alice";
    pyloros_start_v1 st{};
    st.struct_size = sizeof(st);
    st.account_utf8 = make_bytes(acc);
    st.key_count = 1;
    st.keys = nullptr;
    st.allowed_profiles = PYLOROS_PROFILE_PIV_P256;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_ARGUMENT && a1 == 0, "null keys ptr");

    pyloros_key_v1 k{};
    k.profile = PYLOROS_PROFILE_PIV_P256;
    k.reserved = 1;
    k.public_key_pem = make_bytes(keys.piv0.pem);
    st.keys = &k;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_ARGUMENT, "key.reserved != 0");

    k.reserved = 0;
    k.public_key_pem.reserved = 1;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_ARGUMENT, "pem.reserved != 0");

    k.public_key_pem.reserved = 0;
    k.public_key_pem.data = nullptr;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_ARGUMENT, "pem.data == nullptr");

    k.public_key_pem = make_bytes("");
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_KEY, "empty pem");

    const std::string huge_pem(rr::max_pem_size + 1, 'A');
    k.public_key_pem = make_bytes(huge_pem);
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_KEY, "oversized pem");

    const std::string nul_pem = keys.piv0.pem + '\0';
    k.public_key_pem = make_bytes(nul_pem);
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_KEY, "pem with embedded NUL");

    // Strict single PEM block enforcement + malformed base64 inside valid PEM wrapper (hits parse_public_key_pem catch).
    for (const std::string& bad_pem : {
             std::string("   \r\n\t "),
             std::string("leading\n") + keys.piv0.pem,
             keys.piv0.pem + "\ntrailing",
             keys.piv0.pem + "\n" + keys.piv1.pem,
             std::string("-----BEGIN PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----"),
             std::string("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"),
         }) {
        k.public_key_pem = make_bytes(bad_pem);
        check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_KEY, "non-single PEM accepted");
    }

    // Duplicate key in filtered-out profile (policy allows only PIV, duplicate EMV keys must still fail E_KEY).
    pyloros_key_v1 filtered_dup[3]{};
    filtered_dup[0].profile = PYLOROS_PROFILE_PIV_P256;
    filtered_dup[0].public_key_pem = make_bytes(keys.piv0.pem);
    filtered_dup[1].profile = PYLOROS_PROFILE_MASTERCARD_CDA;
    filtered_dup[1].public_key_pem = make_bytes(keys.emv0.pem);
    filtered_dup[2].profile = PYLOROS_PROFILE_MASTERCARD_CDA;
    filtered_dup[2].public_key_pem = make_bytes(keys.emv0.pem);
    st.keys = filtered_dup;
    st.key_count = 3;
    st.allowed_profiles = PYLOROS_PROFILE_PIV_P256;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_KEY, "duplicate filtered key accepted");

    // Release c1 (gen 1 -> 2), re-open c1 (reuses slot 0 with gen 2), release again (gen 2 == max_gen -> retired!),
    // third open hits E_CAPACITY (no wraparound reuse!).
    check(pyloros_client_release(c1) == PYLOROS_OK, "release c1 gen 1");
    pyloros_client_t c1_gen2 = 0;
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1_gen2)
              == PYLOROS_OK
              && c1_gen2 != c1,
          "re-open slot with gen 2");
    check(pyloros_client_close(c1, 0) == PYLOROS_E_HANDLE, "stale gen 1 handle accepted after slot reuse");
    check(pyloros_client_release(c1_gen2) == PYLOROS_OK, "release c1 gen 2 (retires slot)");
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c2)
              == PYLOROS_E_CAPACITY,
          "retired generation slot wrapped around!");

    // Pipe failure (both pipe() and fcntl() paths on non-Linux) -> E_INTERNAL;
    // Pinning failure -> E_INTERNAL (non-latching); thread spawn failure -> E_INTERNAL;
    // Attempt table full -> E_CAPACITY; worker exception -> INTERNAL_ERROR.
    ov.max_client_handles = 4;
    ov.max_attempt_handles = 1;
    ov.max_handle_gen = 100;
    k.profile = PYLOROS_PROFILE_PIV_P256;
    k.public_key_pem = make_bytes(keys.piv0.pem);
    st.keys = &k;
    st.key_count = 1;
    st.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

#ifdef _WIN32
    const auto pipe_faults = {
        c_api::PipeFault::fail_pipe,
        c_api::PipeFault::fail_writer,
        c_api::PipeFault::fail_connect,
        c_api::PipeFault::fail_connect_timeout,
        c_api::PipeFault::fail_accept_timeout,
        c_api::PipeFault::fail_fcntl,
    };
#else
    const auto pipe_faults = {c_api::PipeFault::fail_pipe, c_api::PipeFault::fail_fcntl};
#endif
    for (const auto pf : pipe_faults) {
        ov.pipe_fault = pf;
        c_api::set_runtime_overrides_for_tests(ov);
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1)
                  == PYLOROS_OK,
              "open c1 for pipe fail");
        const auto t0 = std::chrono::steady_clock::now();
        a1 = 0x1234;
        check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_INTERNAL && a1 == 0,
              "pipe failure not E_INTERNAL");
        check(std::chrono::steady_clock::now() - t0 < 1500ms,
              "pipe failure hung instead of returning in bounded time");
        check(c_api::active_worker_count_for_tests() == 0U, "worker slot leaked on pipe failure");
        check(pyloros_client_release(c1) == PYLOROS_OK, "release c1 after pipe fail");
    }

    // Loader pinning failure -> E_INTERNAL, handle + worker slot rolled back, failure NOT latched.
    ov.pipe_fault = c_api::PipeFault::none;
    c_api::set_runtime_overrides_for_tests(ov);
#ifdef _WIN32
    const void* const pin_probe = &pin_test_anchor;
#else
    void* const pin_probe = ::dlsym(RTLD_DEFAULT, "SSL_CTX_new");
    check(pin_probe != nullptr, "dlsym(RTLD_DEFAULT, SSL_CTX_new) failed in pin fault test");
#endif
    c_api::configure_pin_for_tests(true, pin_probe, true);
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1)
              == PYLOROS_OK,
          "open c1 for pin fail");
    a1 = 0x4444;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_INTERNAL && a1 == 0,
          "pin failure not E_INTERNAL with zero handle");
    check(c_api::active_worker_count_for_tests() == 0U, "worker slot leaked on pin failure");

    // Fault injection #1 (Fable 1 / Neon Holzera 1): thread spawn failure inside noexcept pyloros_attempt_start
    // must return E_INTERNAL, zero *out_attempt, remove attempt handle from table, and release worker slot.
    // Disable fail_pin WITHOUT resetting pinned state -> proves prior pin failure was NOT latched!
    c_api::configure_pin_for_tests(false, pin_probe, false);
    ov.fail_thread_spawn = true;
    c_api::set_runtime_overrides_for_tests(ov);
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1)
              == PYLOROS_OK,
          "open c1 for thread spawn fail");
    a1 = 0x5555;
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_E_INTERNAL && a1 == 0,
          "thread spawn failure not E_INTERNAL with zero handle");
    check(c_api::active_worker_count_for_tests() == 0U, "worker slot leaked on thread spawn failure");
    // Attempt table capacity is 1; starting again now proves the rolled-back handle slot was freed!
    ov.fail_thread_spawn = false;
    ov.transport = [](const c_api::AttemptTransportRequest&, c_api::AttemptSink&) {
        throw std::runtime_error("simulated invariant failure");
    };
    c_api::set_runtime_overrides_for_tests(ov);
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c1)
              == PYLOROS_OK,
          "open c1 for throw test");
    check(pyloros_attempt_start(c1, &st, &a1) == PYLOROS_OK
              && a1 > 0U && a1 <= static_cast<std::uintptr_t>(INT64_MAX),
          "start throwing attempt failed or handle bit 63 set");
    pyloros_attempt_t a2 = 0;
    check(pyloros_attempt_start(c1, &st, &a2) == PYLOROS_E_CAPACITY && a2 == 0, "attempt table cap");
    wait_workers_zero();
    auto res = make_result();
    check(pyloros_attempt_poll(a1, &res) == PYLOROS_OK && res.state == PYLOROS_INTERNAL_ERROR,
          "worker throw did not yield INTERNAL_ERROR");
    // Release already-resolved attempt (hits is_terminal_state == true branch in cancel_on_release).
    check(pyloros_attempt_release(a1) == PYLOROS_OK, "release resolved attempt");
    check(pyloros_client_close(c1, 0) == PYLOROS_OK, "close idle client");
    check(pyloros_client_release(c1) == PYLOROS_OK, "release c1");

    c_api::reset_runtime_overrides_for_tests();
}

// ---------------------------------------------------------------------------
// 2. POSIX config & file security tests (trust-files, key-access)
// ---------------------------------------------------------------------------
void test_config_and_file_security(const PkiFixtures& pki)
{
    TempDir dir;
    const auto ca_path = dir.path / "ca.pem";
    const auto cert_path = dir.path / "client.pem";
    const auto key_path = dir.path / "client.key";
    const auto conf_path = dir.path / "remote.conf";

    write_file_mode(ca_path, pki.ca.cert_pem, 0644);
    write_file_mode(cert_path, pki.client.cert_pem, 0644);
    write_file_mode(key_path, pki.client.key_pem, 0600);

    auto make_conf = [&](const std::string& ca_p, const std::string& cert_p, const std::string& key_p) {
        return "connect_host = 127.0.0.1\n"
               "port = 8443\n"
               "server_dns_name = reader.capi.internal\n"
               "ca_cert = " + ca_p + "\n"
               "client_cert = " + cert_p + "\n"
               "client_key = " + key_p + "\n"
               "timeout_ms = 15000\n";
    };
    write_file_mode(conf_path, make_conf(ca_path.string(), cert_path.string(), key_path.string()), 0644);

    auto open_path = [](const std::filesystem::path& p, pyloros_client_t* out) {
        const std::string s = path_to_utf8(p);
        return pyloros_client_open_remote(
            static_cast<const std::uint8_t*>(static_cast<const void*>(s.data())),
            static_cast<std::uint32_t>(s.size()), out);
    };

    // pyloros_abi_version must stay side-effect free (must not initialize private OpenSSL).
    c_api::configure_openssl_init_for_tests(false, true);
    check(pyloros_abi_version() == PYLOROS_ABI_V1_0, "abi version mismatch");
    check(!c_api::is_private_openssl_initialized(), "pyloros_abi_version initialized private OpenSSL");

    // Pinning failure in pyloros_client_open_remote -> E_INTERNAL before reading config, non-latching.
#ifdef _WIN32
    static const int open_pin_anchor = 0;
    const void* const open_pin_probe = &open_pin_anchor;
#else
    void* const open_pin_probe = ::dlsym(RTLD_DEFAULT, "SSL_CTX_new");
    check(open_pin_probe != nullptr, "dlsym(RTLD_DEFAULT, SSL_CTX_new) failed in open pin test");
#endif
    c_api::configure_pin_for_tests(true, open_pin_probe, true);
    pyloros_client_t client = 0x9999;
    check(open_path(conf_path, &client) == PYLOROS_E_INTERNAL && client == 0,
          "open_remote pin failure did not return E_INTERNAL");
    c_api::configure_pin_for_tests(false, open_pin_probe, false);

    // Private OpenSSL initialization failure -> E_INTERNAL before reading config, non-latching.
    c_api::configure_openssl_init_for_tests(true, true);
    client = 0x9999;
    check(open_path(conf_path, &client) == PYLOROS_E_INTERNAL && client == 0,
          "open_remote OpenSSL init failure did not return E_INTERNAL");
    check(!c_api::is_private_openssl_initialized(), "failed OpenSSL init was latched");
    c_api::configure_openssl_init_for_tests(false, false);

    // Valid config -> OK (pins module and initializes private OpenSSL even without any attempt).
    check(open_path(conf_path, &client) == PYLOROS_OK && client != 0, "valid remote.conf failed");
    check(c_api::is_private_openssl_initialized(), "open_remote did not initialize private OpenSSL");
    check(pyloros_client_release(client) == PYLOROS_OK, "release valid client");
    // Second open exercises the already-initialized fast path.
    check(open_path(conf_path, &client) == PYLOROS_OK && client != 0, "2nd valid remote.conf failed");
    check(pyloros_client_release(client) == PYLOROS_OK, "release 2nd valid client");

#ifdef _WIN32
    // Non-ASCII UTF-8 config path on Windows -> OK (exercises MultiByteToWideChar UTF-8 decoding).
    const auto utf8_conf = dir.path / std::wstring(L"konfig-\u0105\u0119.conf");
    write_file_mode(utf8_conf, make_conf(ca_path.string(), cert_path.string(), key_path.string()), 0644);
    check(open_path(utf8_conf, &client) == PYLOROS_OK && client != 0, "UTF-8 Windows remote.conf failed");
    check(pyloros_client_release(client) == PYLOROS_OK, "release UTF-8 Windows client");
#endif

    // Missing config -> E_CONFIG
    check(open_path(dir.path / "missing.conf", &client) == PYLOROS_E_CONFIG && client == 0, "missing config");

    // V7 / V12: windows_hello = optional is accepted over Protocol 3, while windows_hello = required fails closed with E_CONFIG.
    const auto hello_opt_conf = dir.path / "hello_opt.conf";
    write_file_mode(
        hello_opt_conf,
        make_conf(ca_path.string(), cert_path.string(), key_path.string()) + "windows_hello = optional\n",
        0644);
    check(open_path(hello_opt_conf, &client) == PYLOROS_OK && client != 0,
          "windows_hello = optional rejected by C ABI");
    check(pyloros_client_release(client) == PYLOROS_OK, "release hello_opt client");

    const auto hello_req_conf = dir.path / "hello_req.conf";
    write_file_mode(
        hello_req_conf,
        make_conf(ca_path.string(), cert_path.string(), key_path.string()) + "windows_hello = required\n",
        0644);
    client = 0x7777;
    check(open_path(hello_req_conf, &client) == PYLOROS_E_CONFIG && client == 0,
          "windows_hello = required accepted by C ABI");

    // Relative TLS path inside config -> E_CONFIG
    const auto rel_conf = dir.path / "rel_tls.conf";
    write_file_mode(rel_conf, make_conf("ca.pem", cert_path.string(), key_path.string()), 0644);
    check(open_path(rel_conf, &client) == PYLOROS_E_CONFIG && client == 0, "relative ca_cert accepted");

#ifndef _WIN32
    // Symlink to config -> E_CONFIG
    const auto conf_link = dir.path / "conf.link";
    std::filesystem::create_symlink(conf_path, conf_link);
    check(open_path(conf_link, &client) == PYLOROS_E_CONFIG && client == 0, "config symlink accepted");

    // Symlink to private key -> E_CONFIG
    const auto key_link = dir.path / "key.link";
    std::filesystem::create_symlink(key_path, key_link);
    const auto key_link_conf = dir.path / "key_link.conf";
    write_file_mode(key_link_conf, make_conf(ca_path.string(), cert_path.string(), key_link.string()), 0644);
    check(open_path(key_link_conf, &client) == PYLOROS_E_CONFIG && client == 0, "key symlink accepted");

    // Private key readable by group (0640) -> E_CONFIG (owner_only enforced!)
    check(::chmod(key_path.c_str(), 0640) == 0, "chmod 0640 failed");
    check(open_path(conf_path, &client) == PYLOROS_E_CONFIG && client == 0, "group-readable key accepted");
    check(::chmod(key_path.c_str(), 0600) == 0, "chmod 0600 restore failed");

    // Group-writable config (0664) -> E_CONFIG
    check(::chmod(conf_path.c_str(), 0664) == 0, "chmod 0664 failed");
    check(open_path(conf_path, &client) == PYLOROS_E_CONFIG && client == 0, "group-writable config accepted");
#endif
}

// ---------------------------------------------------------------------------
// 3. Minimal JSON parser & full replay of all 68 traces from tests/abi/cases.json
// ---------------------------------------------------------------------------
struct TraceSpec {
    std::string id;
    std::vector<std::string> steps;
    std::vector<std::string> profiles;
    std::uint32_t config_ms{22000};
    std::uint32_t requested_ms{15000};
    std::uint32_t key_count{2};
    std::uint32_t clock_ms{0};
    std::uint32_t result_flags{0};
    std::string invalid_input;
};

std::vector<std::string> extract_json_string_array(std::string_view obj, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto kpos = obj.find(needle);
    if (kpos == std::string_view::npos) {
        return {};
    }
    const auto lb = obj.find('[', kpos + needle.size());
    const auto rb = obj.find(']', lb);
    check(lb != std::string_view::npos && rb != std::string_view::npos, "Malformed JSON array");
    std::vector<std::string> out;
    std::size_t pos = lb + 1;
    while (pos < rb) {
        const auto q1 = obj.find('"', pos);
        if (q1 == std::string_view::npos || q1 >= rb) {
            break;
        }
        const auto q2 = obj.find('"', q1 + 1);
        check(q2 != std::string_view::npos && q2 < rb, "Unterminated JSON string");
        out.emplace_back(obj.substr(q1 + 1, q2 - q1 - 1));
        pos = q2 + 1;
    }
    return out;
}

std::optional<std::string> extract_json_string(std::string_view obj, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto kpos = obj.find(needle);
    if (kpos == std::string_view::npos) {
        return std::nullopt;
    }
    const auto colon = obj.find(':', kpos + needle.size());
    const auto q1 = obj.find('"', colon + 1);
    const auto q2 = obj.find('"', q1 + 1);
    check(q1 != std::string_view::npos && q2 != std::string_view::npos, "Malformed JSON string");
    return std::string(obj.substr(q1 + 1, q2 - q1 - 1));
}

std::optional<std::uint32_t> extract_json_uint(std::string_view obj, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto kpos = obj.find(needle);
    if (kpos == std::string_view::npos) {
        return std::nullopt;
    }
    const auto colon = obj.find(':', kpos + needle.size());
    std::size_t p = colon + 1;
    while (p < obj.size() && (obj[p] == ' ' || obj[p] == '\t')) {
        ++p;
    }
    std::uint32_t val = 0;
    while (p < obj.size() && obj[p] >= '0' && obj[p] <= '9') {
        val = val * 10U + static_cast<std::uint32_t>(obj[p] - '0');
        ++p;
    }
    return val;
}

std::vector<TraceSpec> load_cases_json(const std::string& path)
{
    std::ifstream in(path);
    check(in.is_open(), "Failed to open cases.json: " + path);
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string content = ss.str();

    const auto traces_key = content.find("\"traces\"");
    const auto integration_key = content.find("\"integration\"");
    check(traces_key != std::string::npos && integration_key != std::string::npos, "Malformed cases.json");
    const std::string_view slice(content.data() + traces_key, integration_key - traces_key);

    std::vector<TraceSpec> specs;
    std::size_t pos = 0;
    while (true) {
        const auto lb = slice.find('{', pos);
        if (lb == std::string_view::npos) {
            break;
        }
        const auto rb = slice.find('}', lb);
        check(rb != std::string_view::npos, "Unterminated trace object");
        const auto obj = slice.substr(lb, rb - lb + 1);
        TraceSpec spec;
        spec.id = extract_json_string(obj, "id").value();
        spec.steps = extract_json_string_array(obj, "steps");
        spec.profiles = extract_json_string_array(obj, "profiles");
        if (spec.profiles.empty()) {
            spec.profiles.push_back("PIV_P256");
        }
        if (auto v = extract_json_uint(obj, "config_ms")) spec.config_ms = *v;
        if (auto v = extract_json_uint(obj, "requested_ms")) spec.requested_ms = *v;
        if (auto v = extract_json_uint(obj, "key_count")) spec.key_count = *v;
        if (auto v = extract_json_uint(obj, "clock_ms")) spec.clock_ms = *v;
        if (auto v = extract_json_uint(obj, "result_flags")) spec.result_flags = *v;
        if (auto v = extract_json_string(obj, "invalid_input")) spec.invalid_input = *v;
        specs.push_back(std::move(spec));
        pos = rb + 1;
    }
    return specs;
}

std::uint32_t parse_profile_name(std::string_view name)
{
    if (name == "PIV_P256") return PYLOROS_PROFILE_PIV_P256;
    if (name == "MASTERCARD_CDA") return PYLOROS_PROFILE_MASTERCARD_CDA;
    if (name == "VISA_FDDA") return PYLOROS_PROFILE_VISA_FDDA;
    throw std::runtime_error("Unknown profile: " + std::string(name));
}

pyloros_rc_t parse_rc_name(std::string_view name)
{
    static const std::map<std::string_view, pyloros_rc_t> map{
        {"OK", PYLOROS_OK},
        {"E_ARGUMENT", PYLOROS_E_ARGUMENT},
        {"E_ABI", PYLOROS_E_ABI},
        {"E_HANDLE", PYLOROS_E_HANDLE},
        {"E_CONFIG", PYLOROS_E_CONFIG},
        {"E_KEY", PYLOROS_E_KEY},
        {"E_CAPACITY", PYLOROS_E_CAPACITY},
        {"E_NO_PROMPT", PYLOROS_E_NO_PROMPT},
        {"E_PROMPT_ID", PYLOROS_E_PROMPT_ID},
        {"E_RESOLVED", PYLOROS_E_RESOLVED},
        {"E_INTERNAL", PYLOROS_E_INTERNAL},
        {"E_DRAIN_TIMEOUT", PYLOROS_E_DRAIN_TIMEOUT},
        {"E_CLOSED", PYLOROS_E_CLOSED},
        {"E_POLICY", PYLOROS_E_POLICY},
    };
    return map.at(name);
}

pyloros_state_t parse_state_name(std::string_view name)
{
    static const std::map<std::string_view, pyloros_state_t> map{
        {"PENDING", PYLOROS_PENDING},
        {"PROMPT", PYLOROS_PROMPT},
        {"VERIFIED", PYLOROS_VERIFIED},
        {"NOT_VERIFIED", PYLOROS_NOT_VERIFIED},
        {"HOST_DENIED", PYLOROS_HOST_DENIED},
        {"REJECTED", PYLOROS_REJECTED},
        {"BUSY", PYLOROS_BUSY},
        {"TIMEOUT", PYLOROS_TIMEOUT},
        {"CANCELLED", PYLOROS_CANCELLED},
        {"UNAVAILABLE", PYLOROS_UNAVAILABLE},
        {"SIGNING_FAILED", PYLOROS_SIGNING_FAILED},
        {"UNREACHABLE", PYLOROS_UNREACHABLE},
        {"TLS_ERROR", PYLOROS_TLS_ERROR},
        {"PROTOCOL_MISMATCH", PYLOROS_PROTOCOL_MISMATCH},
        {"PROTOCOL_ERROR", PYLOROS_PROTOCOL_ERROR},
        {"REMOTE_ERROR", PYLOROS_REMOTE_ERROR},
        {"INTERNAL_ERROR", PYLOROS_INTERNAL_ERROR},
        {"PROMPT_NOT_SHOWN", PYLOROS_PROMPT_NOT_SHOWN},
        {"PROFILE_DENIED", PYLOROS_PROFILE_DENIED},
    };
    return map.at(name);
}

void run_invalid_input_trace(const TraceSpec& spec, const KeyBundle& keys, const PkiFixtures& pki)
{
    std::atomic<bool> transport_called{false};
    c_api::RuntimeOverrides ov;
    ov.max_workers = (spec.invalid_input == "saturated-pool") ? 0U : 64U;
    ov.transport = [&](const c_api::AttemptTransportRequest&, c_api::AttemptSink&) {
        transport_called.store(true);
    };
    c_api::set_runtime_overrides_for_tests(ov);

    pyloros::remote_config::ClientConfig cfg;
    cfg.connect_host = "127.0.0.1";
    cfg.port = 8443;
    cfg.server_dns_name = "reader.capi.internal";
    cfg.host_header = "reader.capi.internal:8443";
    cfg.timeout = std::chrono::milliseconds(spec.config_ms);

    pyloros_client_t client = 0;
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &client)
              == PYLOROS_OK,
          spec.id + ": open_test_client failed");

    std::string account = "alice";
    std::vector<std::string> pem_storage{keys.piv0.pem};
    std::vector<pyloros_key_v1> key_vec(1);
    key_vec[0].profile = PYLOROS_PROFILE_PIV_P256;
    key_vec[0].public_key_pem = make_bytes(pem_storage[0]);

    pyloros_start_v1 start{};
    start.struct_size = sizeof(start);
    start.timeout_ms = spec.requested_ms;
    start.account_utf8 = make_bytes(account);
    start.keys = key_vec.data();
    start.key_count = 1;
    start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

    const auto& kind = spec.invalid_input;
    if (kind == "no-keys") {
        start.key_count = 0;
    } else if (kind == "too-many-keys") {
        start.key_count = 17;
    } else if (kind == "malformed-key") {
        pem_storage[0] = "not-a-valid-pem";
        key_vec[0].public_key_pem = make_bytes(pem_storage[0]);
    } else if (kind == "duplicate-key") {
        key_vec.push_back(key_vec[0]);
        start.keys = key_vec.data();
        start.key_count = 2;
    } else if (kind == "unknown-profile-key") {
        key_vec[0].profile = 8U;
    } else if (kind == "long-account") {
        account.assign(257, 'a');
        start.account_utf8 = make_bytes(account);
    } else if (kind == "empty-account") {
        account.clear();
        start.account_utf8 = make_bytes(account);
    } else if (kind == "embedded-nul") {
        account.assign("al\0ce", 5);
        start.account_utf8 = make_bytes(account);
    } else if (kind == "malformed-utf8") {
        account = "\xC0\xAF";
        start.account_utf8 = make_bytes(account);
    } else if (kind == "null-buffer") {
        start.account_utf8.data = nullptr;
    } else if (kind == "short-struct") {
        start.struct_size = sizeof(start) - 4;
    } else if (kind == "nonzero-reserved") {
        start.account_utf8.reserved = 1;
    } else if (kind == "timeout-99") {
        start.timeout_ms = 99;
    } else if (kind == "timeout-60001") {
        start.timeout_ms = 60001;
    } else if (kind == "empty-policy") {
        start.allowed_profiles = 0;
    } else if (kind == "unknown-policy-bit") {
        start.allowed_profiles = 8U;
    } else if (kind == "no-eligible-key") {
        start.allowed_profiles = PYLOROS_PROFILE_VISA_FDDA;
    }

    const auto expected_str = spec.steps.at(0).substr(std::string("start:").size());
    const auto expected_rc = parse_rc_name(expected_str);
    pyloros_attempt_t attempt = 0x1234;
    const auto rc = pyloros_attempt_start(client, &start, &attempt);
    check(rc == expected_rc, spec.id + ": expected rc " + expected_str + ", got " + std::to_string(rc));
    check(attempt == 0, spec.id + ": failed start did not zero handle");
    check(!transport_called.load(), spec.id + ": invalid start triggered transport I/O");

    check(pyloros_client_release(client) == PYLOROS_OK, spec.id + ": client_release failed");
    c_api::reset_runtime_overrides_for_tests();
}

struct ControlledWorker {
    std::mutex mu;
    std::condition_variable cv;
    bool attached{false};
    bool done{false};
    c_api::AttemptSink* sink{nullptr};
    Challenge challenge{};
    std::function<void()> pending_action;
    bool action_done{false};

    void run(const c_api::AttemptTransportRequest& req, c_api::AttemptSink& s)
    {
        std::unique_lock<std::mutex> lock(mu);
        sink = &s;
        challenge = req.challenge;
        attached = true;
        cv.notify_all();
        while (!done) {
            cv.wait(lock, [&] { return done || pending_action != nullptr; });
            if (pending_action) {
                auto act = std::move(pending_action);
                pending_action = nullptr;
                lock.unlock();
                act();
                lock.lock();
                action_done = true;
                cv.notify_all();
            }
        }
    }

    void wait_attached()
    {
        std::unique_lock<std::mutex> lock(mu);
        cv.wait(lock, [&] { return attached; });
    }

    void exec(std::function<void(c_api::AttemptSink&, const Challenge&)> fn)
    {
        std::unique_lock<std::mutex> lock(mu);
        action_done = false;
        pending_action = [this, f = std::move(fn)] { f(*sink, challenge); };
        cv.notify_all();
        cv.wait(lock, [&] { return action_done; });
    }

    void finish()
    {
        {
            std::lock_guard<std::mutex> lock(mu);
            done = true;
        }
        cv.notify_all();
    }
};

void run_single_trace(const TraceSpec& spec, const std::string& profile_name,
                      const KeyBundle& keys, const PkiFixtures& pki)
{
    if (!spec.invalid_input.empty()) {
        run_invalid_input_trace(spec, keys, pki);
        return;
    }

    const std::uint32_t profile = parse_profile_name(profile_name);
    const std::uint32_t other_profile =
        (profile == PYLOROS_PROFILE_PIV_P256) ? PYLOROS_PROFILE_VISA_FDDA : PYLOROS_PROFILE_PIV_P256;

    const auto base_time = c_api::TimePoint{1000s};
    std::atomic<std::int64_t> clock_ms{spec.clock_ms};
    auto worker = std::make_shared<ControlledWorker>();

    c_api::RuntimeOverrides ov;
    ov.clock = [&] { return base_time + std::chrono::milliseconds(clock_ms.load()); };
    ov.transport = [worker](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
        worker->run(req, sink);
    };
    c_api::set_runtime_overrides_for_tests(ov);

    pyloros::remote_config::ClientConfig cfg;
    cfg.connect_host = "127.0.0.1";
    cfg.port = 8443;
    cfg.server_dns_name = "reader.capi.internal";
    cfg.host_header = "reader.capi.internal:8443";
    cfg.timeout = std::chrono::milliseconds(spec.config_ms);

    pyloros_client_t client = 0;
    check(c_api::open_test_client_for_tests(
              cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &client)
              == PYLOROS_OK,
          spec.id + ": open_test_client failed");

    std::string account = "alice";
    std::vector<std::string> pems;
    std::vector<pyloros_key_v1> key_vec(spec.key_count);
    for (std::uint32_t i = 0; i < spec.key_count; ++i) {
        pems.push_back(keys.pem_for(profile, static_cast<int>(i)));
    }
    for (std::uint32_t i = 0; i < spec.key_count; ++i) {
        key_vec[i].profile = profile;
        key_vec[i].public_key_pem = make_bytes(pems[i]);
    }
    pyloros_start_v1 start{};
    start.struct_size = sizeof(start);
    start.timeout_ms = spec.requested_ms;
    start.account_utf8 = make_bytes(account);
    start.keys = key_vec.data();
    start.key_count = spec.key_count;
    start.allowed_profiles = profile;

    pyloros_attempt_t attempt = 0;
    check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK && attempt != 0,
          spec.id + ": start failed");
    worker->wait_attached();

    std::uint64_t saved_prompt_id = 0;
    bool client_released = false;
    bool attempt_released = false;
    bool dns_held = false;

    for (const auto& step : spec.steps) {
        std::vector<std::string> tokens;
        std::size_t pos = 0;
        while (pos <= step.size()) {
            const auto plus = step.find('+', pos);
            if (plus == std::string::npos) {
                tokens.push_back(step.substr(pos));
                break;
            }
            tokens.push_back(step.substr(pos, plus - pos));
            pos = plus + 1;
        }
        for (const auto& token : tokens) {
            const auto colon = token.find(':');
            const std::string op = colon == std::string::npos ? token : token.substr(0, colon);
            const std::string arg = colon == std::string::npos ? std::string{} : token.substr(colon + 1);

            if (op == "poll") {
                auto res = make_result();
                const auto rc = pyloros_attempt_poll(attempt, &res);
                if (arg == "E_HANDLE") {
                    check(rc == PYLOROS_E_HANDLE, spec.id + ": poll expected E_HANDLE");
                } else {
                    check(rc == PYLOROS_OK, spec.id + ": poll failed with rc " + std::to_string(rc));
                    const auto c2 = arg.find(':');
                    const std::string state_str = c2 == std::string::npos ? arg : arg.substr(0, c2);
                    const auto exp_state = parse_state_name(state_str);
                    check(res.state == exp_state,
                          spec.id + ": poll expected " + state_str + ", got " + std::to_string(res.state));
                    if (exp_state == PYLOROS_VERIFIED) {
                        const auto exp_idx = static_cast<std::uint32_t>(std::stoul(arg.substr(c2 + 1)));
                        check(res.key_index == exp_idx, spec.id + ": VERIFIED key_index mismatch");
                        check(res.profile == profile, spec.id + ": VERIFIED profile mismatch");
                        check(res.flags == spec.result_flags, spec.id + ": VERIFIED flags mismatch");
                    } else {
                        check(res.key_index == PYLOROS_NO_KEY && res.profile == 0U && res.flags == 0U,
                              spec.id + ": non-VERIFIED result had non-default fields");
                    }
                }
            } else if (op == "get") {
                auto p = make_prompt();
                const auto rc = pyloros_attempt_get_prompt(attempt, &p);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc, spec.id + ": get expected rc " + std::to_string(exp_rc)
                                        + ", got " + std::to_string(rc));
                if (rc == PYLOROS_OK) {
                    check(p.prompt_id != 0U && p.host_size == cfg.server_dns_name.size() && p.code_size == 9U,
                          spec.id + ": invalid prompt fields");
                    if (saved_prompt_id != 0U) {
                        check(p.prompt_id == saved_prompt_id, spec.id + ": prompt_id drifted on repeat read");
                    }
                    saved_prompt_id = p.prompt_id;
                }
            } else if (op == "ack" || op == "ack_bad") {
                const std::uint64_t id = (op == "ack_bad") ? (saved_prompt_id + 999U) : saved_prompt_id;
                const auto rc = pyloros_attempt_ack_prompt(attempt, id);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc, spec.id + ": " + op + " expected rc " + std::to_string(exp_rc)
                                        + ", got " + std::to_string(rc));
            } else if (op == "cancel") {
                const auto rc = pyloros_attempt_cancel(attempt);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc, spec.id + ": cancel expected rc " + std::to_string(exp_rc)
                                        + ", got " + std::to_string(rc));
            } else if (op == "release") {
                const auto rc = pyloros_attempt_release(attempt);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc, spec.id + ": release expected rc " + std::to_string(exp_rc)
                                        + ", got " + std::to_string(rc));
                attempt_released = true;
            } else if (op == "client_release") {
                const auto rc = pyloros_client_release(client);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc, spec.id + ": client_release expected rc " + std::to_string(exp_rc)
                                        + ", got " + std::to_string(rc));
                client_released = true;
            } else if (op == "start_same") {
                pyloros_attempt_t a2 = 1;
                const auto rc = pyloros_attempt_start(client, &start, &a2);
                const auto exp_rc = arg.empty() ? PYLOROS_OK : parse_rc_name(arg);
                check(rc == exp_rc && a2 == 0, spec.id + ": start_same mismatch");
            } else if (op == "at") {
                clock_ms.store(std::stoll(arg));
            } else if (op == "mutate_inputs") {
                account.assign(account.size(), 'Z');
                for (auto& p : pems) {
                    std::fill(p.begin(), p.end(), 'X');
                }
            } else if (op == "dns_hold") {
                dns_held = true;
            } else if (op == "dns_resume") {
                check(dns_held, spec.id + ": dns_resume without dns_hold");
                dns_held = false;
                worker->finish();
            } else if (op == "no_token_io") {
                auto res = make_result();
                check(pyloros_attempt_poll(attempt, &res) == PYLOROS_OK
                          && (res.state == PYLOROS_PROFILE_DENIED || res.state == PYLOROS_PROTOCOL_MISMATCH),
                      spec.id + ": no_token_io unexpected state");
            } else if (op == "http102" || op == "http102_short") {
                const auto rem = (op == "http102_short") ? 5000ms : 15000ms;
                worker->exec([&](c_api::AttemptSink& sink, const Challenge&) {
                    static_cast<void>(sink.on_reservation(cfg.server_dns_name, "2345-ABCD", rem));
                });
            } else if (op == "http102_bad") {
                worker->exec([](c_api::AttemptSink& sink, const Challenge&) {
                    sink.on_transport_error(PYLOROS_PROTOCOL_ERROR);
                });
            } else if (op == "proof") {
                worker->exec([&](c_api::AttemptSink& sink, const Challenge& ch) {
                    if (arg == "trailing") {
                        const auto raw = rr::format_proof_response_v3(keys.sign_for(profile, 0, ch));
                        sink.on_http_response(raw, true);
                    } else if (arg == "other") {
                        const auto raw = rr::format_proof_response_v3(keys.sign_for(profile, 99, ch));
                        sink.on_http_response(raw, false);
                    } else if (arg == "outside-policy") {
                        const auto raw = rr::format_proof_response_v3(keys.sign_for(other_profile, 0, ch));
                        sink.on_http_response(raw, false);
                    } else {
                        const int idx = std::stoi(arg);
                        const auto raw = rr::format_proof_response_v3(keys.sign_for(profile, idx, ch));
                        sink.on_http_response(raw, false);
                    }
                });
            } else if (op == "http") {
                worker->exec([&](c_api::AttemptSink& sink, const Challenge&) {
                    Bytes raw;
                    if (arg == "422") {
                        raw = rr::format_profile_denied_response();
                    } else if (arg == "422-unversioned") {
                        raw = rr::format_error_response(422, "Unprocessable Content");
                    } else if (arg == "403") {
                        raw = rr::format_error_response_v3(403, "Forbidden");
                    } else if (arg == "409") {
                        raw = rr::format_error_response_v3(409, "Conflict");
                    } else if (arg == "426") {
                        raw = rr::format_error_response(426, "Upgrade Required");
                    } else if (arg == "502") {
                        raw = rr::format_error_response_v3(502, "Bad Gateway");
                    } else if (arg == "503") {
                        raw = rr::format_error_response_v3(503, "Service Unavailable");
                    } else if (arg == "504") {
                        raw = rr::format_error_response_v3(504, "Gateway Timeout");
                    } else {
                        raw = rr::format_error_response_v3(500, "Internal Server Error");
                    }
                    sink.on_http_response(std::move(raw), false);
                });
            } else if (op == "net") {
                worker->exec([&](c_api::AttemptSink& sink, const Challenge&) {
                    sink.on_transport_error(arg == "connect" ? PYLOROS_UNREACHABLE : PYLOROS_TLS_ERROR);
                });
            } else if (op == "proxy") {
                worker->exec([](c_api::AttemptSink& sink, const Challenge&) {
                    sink.on_http_response(rr::format_error_response(426, "Upgrade Required"), false);
                });
            } else {
                throw std::runtime_error("Unhandled op in cases.json: " + op);
            }
        }
    }

    worker->finish();
    if (!attempt_released) {
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, spec.id + ": final release failed");
    }
    wait_workers_zero();
    if (!client_released) {
        check(pyloros_client_release(client) == PYLOROS_OK, spec.id + ": final client_release failed");
    }
    c_api::reset_runtime_overrides_for_tests();
}

void test_all_cases_json(const KeyBundle& keys, const PkiFixtures& pki)
{
    const auto specs = load_cases_json(PYLOROS_ABI_CASES_PATH);
    check(specs.size() >= 68, "Expected >= 68 traces in cases.json");
    std::size_t total_runs = 0;
    for (const auto& spec : specs) {
        for (const auto& profile : spec.profiles) {
            run_single_trace(spec, profile, keys, pki);
            ++total_runs;
        }
    }
    check(total_runs >= 80, "Expected >= 80 trace runs from cases.json");
}

// ---------------------------------------------------------------------------
// 4. Core integration & concurrency/race specs (TSan + ASan + UBSan clean)
// ---------------------------------------------------------------------------
void test_integration_and_races(const KeyBundle& keys, const PkiFixtures& pki)
{
    pyloros::remote_config::ClientConfig cfg;
    cfg.connect_host = "127.0.0.1";
    cfg.port = 8443;
    cfg.server_dns_name = "reader.capi.internal";
    cfg.host_header = "reader.capi.internal:8443";
    cfg.timeout = 15000ms;

    // A. mixed-registry + prompt-source + double-buffered 200 + bad status/error framing + ack(0).
    {
        auto worker = std::make_shared<ControlledWorker>();
        c_api::RuntimeOverrides ov;
        ov.transport = [worker](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
            worker->run(req, sink);
        };
        c_api::set_runtime_overrides_for_tests(ov);

        pyloros_client_t client = 0;
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &client)
                  == PYLOROS_OK,
              "mixed-registry open failed");

        const std::string acc = "alice";
        pyloros_key_v1 mixed[3]{};
        mixed[0].profile = PYLOROS_PROFILE_PIV_P256;
        mixed[0].public_key_pem = make_bytes(keys.piv0.pem);
        mixed[1].profile = PYLOROS_PROFILE_MASTERCARD_CDA;
        mixed[1].public_key_pem = make_bytes(keys.emv0.pem);
        mixed[2].profile = PYLOROS_PROFILE_VISA_FDDA;
        mixed[2].public_key_pem = make_bytes(keys.emv1.pem);
        pyloros_start_v1 start{};
        start.struct_size = sizeof(start);
        start.account_utf8 = make_bytes(acc);
        start.keys = mixed;
        start.key_count = 3;
        start.allowed_profiles = PYLOROS_PROFILE_MASTERCARD_CDA | PYLOROS_PROFILE_VISA_FDDA;

        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "mixed-registry start failed");
        worker->wait_attached();
        worker->exec([&](c_api::AttemptSink& sink, const Challenge& ch) {
#ifdef _WIN32
            DWORD handle_flags = 0;
            check(::GetHandleInformation(
                      reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(sink.cancel_read_fd())),
                      &handle_flags)
                      != 0
                      && (handle_flags & HANDLE_FLAG_INHERIT) == 0,
                  "cancel reader socket must not be inheritable by child processes");
#endif
            check(sink.on_reservation(cfg.server_dns_name, "2345-ABCD", 10000ms), "102 failed");
            // Verify ack(0) returns E_PROMPT_ID after get, then valid ack + Visa proof returns original index 2!
            auto p = make_prompt();
            check(pyloros_attempt_get_prompt(attempt, &p) == PYLOROS_OK, "get_prompt failed");
            check(pyloros_attempt_ack_prompt(attempt, 0U) == PYLOROS_E_PROMPT_ID, "ack(0) not E_PROMPT_ID");
            check(pyloros_attempt_ack_prompt(attempt, p.prompt_id) == PYLOROS_OK, "ack valid failed");
            sink.on_http_response(rr::format_proof_response_v3(keys.emv1.sign_visa(ch)), false);
        });
        auto res = make_result();
        check(pyloros_attempt_poll(attempt, &res) == PYLOROS_OK && res.state == PYLOROS_VERIFIED
                  && res.key_index == 2U && res.profile == PYLOROS_PROFILE_VISA_FDDA && res.flags == 0U,
              "mixed-registry did not preserve original key_index 2");
        worker->finish();
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "release mixed-registry");
        wait_workers_zero();

        // prompt-source (invalid DNS & invalid code) + malformed HTTP + double-buffered 200 + v2 200 downgrade.
        auto run_raw_case = [&](std::function<void(c_api::AttemptSink&, const Challenge&)> fn, pyloros_state_t expect) {
            auto w = std::make_shared<ControlledWorker>();
            ov.transport = [w](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
                w->run(req, sink);
            };
            c_api::set_runtime_overrides_for_tests(ov);
            pyloros_client_t c = 0;
            check(c_api::open_test_client_for_tests(
                      cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c)
                      == PYLOROS_OK,
                  "raw case client failed");
            pyloros_attempt_t a = 0;
            check(pyloros_attempt_start(c, &start, &a) == PYLOROS_OK, "raw case start failed");
            w->wait_attached();
            w->exec(std::move(fn));
            auto r = make_result();
            check(pyloros_attempt_poll(a, &r) == PYLOROS_OK && r.state == expect, "raw case state mismatch");
            w->finish();
            check(pyloros_attempt_release(a) == PYLOROS_OK, "raw case release");
            wait_workers_zero();
            check(pyloros_client_release(c) == PYLOROS_OK, "raw case client release");
        };

        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            check(!s.on_reservation("bad_dns_name", "2345-ABCD", 5000ms), "bad dns accepted");
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            check(!s.on_reservation("reader.capi.internal", "bad-code!", 5000ms), "bad code accepted");
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw = "NO_CRLF";
            s.on_http_response(Bytes(raw.begin(), raw.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw = "HTTP/1.1 abc Bad\r\n\r\n";
            s.on_http_response(Bytes(raw.begin(), raw.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw = "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n";
            s.on_http_response(Bytes(raw.begin(), raw.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw = "HTTP/1.1 600 Bad\r\nContent-Length: 0\r\n\r\n";
            s.on_http_response(Bytes(raw.begin(), raw.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw = "HTTP/1.1 500 Err\r\nTransfer-Encoding: chunked\r\n\r\n";
            s.on_http_response(Bytes(raw.begin(), raw.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([](c_api::AttemptSink& s, const Challenge&) {
            s.on_http_response(rr::format_error_response(500, "Err"), true);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge& ch) {
            check(s.on_reservation(cfg.server_dns_name, "2345-ABCD", 5000ms), "102 failed");
            const auto v3_ok = rr::format_proof_response_v3(keys.emv1.sign_visa(ch));
            s.on_http_response(v3_ok, false);
            s.on_http_response(v3_ok, false); // second early 200 -> PROTOCOL_ERROR
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge& ch) {
            check(s.on_reservation(cfg.server_dns_name, "2345-ABCD", 5000ms), "102 failed");
            // Downgraded v2 200 response (no X-Pyloros-Protocol: 3) -> PROTOCOL_ERROR after ACK
            const auto v2_ok = rr::format_proof_response(keys.emv1.sign_visa(ch));
            s.on_http_response(v2_ok, false);
        }, PYLOROS_PROMPT);
        // Also verify v2 200 response rejected as PROTOCOL_ERROR immediately after ACK!
        {
            auto w = std::make_shared<ControlledWorker>();
            ov.transport = [w](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
                w->run(req, sink);
            };
            c_api::set_runtime_overrides_for_tests(ov);
            pyloros_client_t c = 0;
            check(c_api::open_test_client_for_tests(
                      cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c)
                      == PYLOROS_OK,
                  "v2-downgrade client failed");
            pyloros_attempt_t a = 0;
            check(pyloros_attempt_start(c, &start, &a) == PYLOROS_OK, "v2-downgrade start failed");
            w->wait_attached();
            w->exec([&](c_api::AttemptSink& s, const Challenge&) {
                check(s.on_reservation(cfg.server_dns_name, "2345-ABCD", 5000ms), "102 failed");
            });
            auto p = make_prompt();
            check(pyloros_attempt_get_prompt(a, &p) == PYLOROS_OK, "v2-downgrade get failed");
            check(pyloros_attempt_ack_prompt(a, p.prompt_id) == PYLOROS_OK, "v2-downgrade ack failed");
            w->exec([&](c_api::AttemptSink& s, const Challenge& ch) {
                s.on_http_response(rr::format_proof_response(keys.emv1.sign_visa(ch)), false);
            });
            auto r = make_result();
            check(pyloros_attempt_poll(a, &r) == PYLOROS_OK && r.state == PYLOROS_PROTOCOL_ERROR,
                  "v2 200 downgrade was not rejected as PROTOCOL_ERROR");
            w->finish();
            check(pyloros_attempt_release(a) == PYLOROS_OK, "v2-downgrade release");
            wait_workers_zero();
            check(pyloros_client_release(c) == PYLOROS_OK, "v2-downgrade client release");
        }

        // Observe is_cancelled_or_resolved() turning true purely via monotonic clock expiry before poll.
        {
            const auto base_t = c_api::TimePoint{500s};
            std::atomic<std::int64_t> ms{0};
            auto w = std::make_shared<ControlledWorker>();
            c_api::RuntimeOverrides ov_exp;
            ov_exp.clock = [&] { return base_t + std::chrono::milliseconds(ms.load()); };
            ov_exp.transport = [w](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
                w->run(req, sink);
            };
            c_api::set_runtime_overrides_for_tests(ov_exp);
            pyloros_client_t c = 0;
            check(c_api::open_test_client_for_tests(
                      cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c)
                      == PYLOROS_OK,
                  "expiry sink client failed");
            pyloros_attempt_t a = 0;
            check(pyloros_attempt_start(c, &start, &a) == PYLOROS_OK, "expiry sink start failed");
            w->wait_attached();
            w->exec([&](c_api::AttemptSink& s, const Challenge&) {
                check(!s.is_cancelled_or_resolved(), "unexpected early expiry");
                ms.store(15000);
                check(s.is_cancelled_or_resolved(), "deadline expiry not observed by is_cancelled_or_resolved");
            });
            w->finish();
            check(pyloros_attempt_release(a) == PYLOROS_OK, "expiry sink release");
            wait_workers_zero();
            check(pyloros_client_release(c) == PYLOROS_OK, "expiry sink client release");
        }

        // Fault injection #3 & #4 (Fable 3 & 4): non-std::exception from verification and missing key index
        // must both produce INTERNAL_ERROR, never VERIFIED and never std::terminate.
        for (const bool missing_idx_mode : {false, true}) {
            auto w = std::make_shared<ControlledWorker>();
            c_api::RuntimeOverrides ov_v;
            ov_v.fail_verify_exception = !missing_idx_mode;
            ov_v.force_missing_key_index = missing_idx_mode;
            ov_v.transport = [w](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
                w->run(req, sink);
            };
            c_api::set_runtime_overrides_for_tests(ov_v);
            pyloros_client_t cv = 0;
            check(c_api::open_test_client_for_tests(
                      cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &cv)
                      == PYLOROS_OK,
                  "open verify fault client");
            pyloros_attempt_t av = 0;
            check(pyloros_attempt_start(cv, &start, &av) == PYLOROS_OK, "start verify fault attempt");
            w->wait_attached();
            w->exec([&](c_api::AttemptSink& s, const Challenge&) {
                check(s.on_reservation(cfg.server_dns_name, "2345-ABCD", 5000ms), "102 verify fault");
            });
            auto p = make_prompt();
            check(pyloros_attempt_get_prompt(av, &p) == PYLOROS_OK, "get verify fault");
            check(pyloros_attempt_ack_prompt(av, p.prompt_id) == PYLOROS_OK, "ack verify fault");
            w->exec([&](c_api::AttemptSink& s, const Challenge& ch) {
                s.on_http_response(rr::format_proof_response_v3(keys.emv1.sign_visa(ch)), false);
            });
            auto rv = make_result();
            check(pyloros_attempt_poll(av, &rv) == PYLOROS_OK && rv.state == PYLOROS_INTERNAL_ERROR
                      && rv.key_index == PYLOROS_NO_KEY,
                  "verify fault did not yield INTERNAL_ERROR");
            w->finish();
            check(pyloros_attempt_release(av) == PYLOROS_OK, "release verify fault");
            wait_workers_zero();
            check(pyloros_client_release(cv) == PYLOROS_OK, "release verify fault client");
        }

        // Atomic single-read 102+response error paths (102+403 -> REJECTED, 102+102/600/trailing -> PROTOCOL_ERROR,
        // bad DNS + 200 -> PROTOCOL_ERROR).
        run_raw_case([&](c_api::AttemptSink& s, const Challenge&) {
            s.on_reservation_and_response(
                cfg.server_dns_name, "2345-ABCD", 5000ms, rr::format_error_response_v3(403, "Forbidden"), false);
        }, PYLOROS_REJECTED);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge&) {
            s.on_reservation_and_response(
                cfg.server_dns_name, "2345-ABCD", 5000ms, rr::format_processing_response_v3(5000ms), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge&) {
            const std::string raw600 = "HTTP/1.1 600 Bad\r\nContent-Length: 0\r\n\r\n";
            s.on_reservation_and_response(
                cfg.server_dns_name, "2345-ABCD", 5000ms, Bytes(raw600.begin(), raw600.end()), false);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge&) {
            s.on_reservation_and_response(
                cfg.server_dns_name, "2345-ABCD", 5000ms, rr::format_error_response_v3(403, "Forbidden"), true);
        }, PYLOROS_PROTOCOL_ERROR);
        run_raw_case([&](c_api::AttemptSink& s, const Challenge&) {
            s.on_reservation_and_response(
                "bad_dns", "2345-ABCD", 5000ms, rr::format_error_response_v3(403, "Forbidden"), false);
        }, PYLOROS_PROTOCOL_ERROR);

        // Verification runs OUTSIDE AttemptState::mutex_: concurrent poll() never blocks during verify,
        // and effective shortened deadline expiring during verify yields TIMEOUT (not VERIFIED/NOT_VERIFIED).
        for (const bool release_instead_of_timeout : {false, true}) {
            const auto base_t = c_api::TimePoint{600s};
            std::atomic<std::int64_t> clock_ms{0};
            std::mutex vmu;
            std::condition_variable vcv;
            bool entered_verify = false;
            bool resume_verify = false;

            auto w = std::make_shared<ControlledWorker>();
            c_api::RuntimeOverrides ov_off;
            ov_off.clock = [&] { return base_t + std::chrono::milliseconds(clock_ms.load()); };
            ov_off.transport = [w](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
                w->run(req, sink);
            };
            ov_off.on_verify_outside_lock = [&] {
                std::unique_lock<std::mutex> lock(vmu);
                entered_verify = true;
                vcv.notify_all();
                vcv.wait(lock, [&] { return resume_verify; });
            };
            c_api::set_runtime_overrides_for_tests(ov_off);

            pyloros_client_t cv = 0;
            check(c_api::open_test_client_for_tests(
                      cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &cv)
                      == PYLOROS_OK,
                  "offline verify open failed");
            pyloros_attempt_t av = 0;
            check(pyloros_attempt_start(cv, &start, &av) == PYLOROS_OK, "offline verify start failed");
            w->wait_attached();
            w->exec([&](c_api::AttemptSink& s, const Challenge& ch) {
                s.on_reservation_and_response(
                    cfg.server_dns_name, "2345-ABCD", 5000ms,
                    rr::format_proof_response_v3(keys.emv1.sign_visa(ch)), false);
            });
            auto p = make_prompt();
            check(pyloros_attempt_get_prompt(av, &p) == PYLOROS_OK, "offline verify get failed");

            std::thread ack_thread([&] {
                check(pyloros_attempt_ack_prompt(av, p.prompt_id) == PYLOROS_OK, "offline verify ack failed");
            });
            {
                std::unique_lock<std::mutex> lock(vmu);
                check(vcv.wait_for(lock, 5s, [&] { return entered_verify; }), "verify hook not reached");
            }
            // While verify is paused, poll() returns PENDING immediately (proving AttemptState::mutex_ is NOT held!).
            auto r_mid = make_result();
            check(pyloros_attempt_poll(av, &r_mid) == PYLOROS_OK && r_mid.state == PYLOROS_PENDING,
                  "poll blocked or wrong state while verify ran outside lock");

            if (release_instead_of_timeout) {
                check(pyloros_attempt_release(av) == PYLOROS_OK, "non-blocking release during verify failed");
            } else {
                // Advance clock past the 102-shortened 5000ms deadline BEFORE verify finishes -> TIMEOUT wins!
                clock_ms.store(5000);
            }
            {
                std::lock_guard<std::mutex> lock(vmu);
                resume_verify = true;
            }
            vcv.notify_all();
            ack_thread.join();

            if (!release_instead_of_timeout) {
                auto r_end = make_result();
                check(pyloros_attempt_poll(av, &r_end) == PYLOROS_OK && r_end.state == PYLOROS_TIMEOUT,
                      "shortened deadline expiry during verify did not win over VERIFIED");
                check(pyloros_attempt_release(av) == PYLOROS_OK, "offline verify release");
            }
            w->finish();
            wait_workers_zero();
            check(pyloros_client_release(cv) == PYLOROS_OK, "offline verify client release");
        }
    }

    // B. bounded-close, real busy-worker pool saturation, barrier-proven non-blocking release, two-releases.
    {
        std::mutex barrier_mu;
        std::condition_variable barrier_cv;
        bool release_dns = false;
        int in_dns = 0;

        c_api::RuntimeOverrides ov;
        ov.max_workers = 2;
        ov.transport = [&](const c_api::AttemptTransportRequest&, c_api::AttemptSink& sink) {
            {
                std::unique_lock<std::mutex> lock(barrier_mu);
                ++in_dns;
                barrier_cv.notify_all();
                barrier_cv.wait(lock, [&] { return release_dns; });
            }
            // Late transport error after cancel/release must be ignored cleanly.
            sink.on_transport_error(PYLOROS_UNREACHABLE);
        };
        c_api::set_runtime_overrides_for_tests(ov);

        pyloros_client_t client = 0;
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &client)
                  == PYLOROS_OK,
              "bounded-close open failed");

        const std::string acc = "bob";
        pyloros_key_v1 k{};
        k.profile = PYLOROS_PROFILE_PIV_P256;
        k.public_key_pem = make_bytes(keys.piv0.pem);
        pyloros_start_v1 start{};
        start.struct_size = sizeof(start);
        start.account_utf8 = make_bytes(acc);
        start.keys = &k;
        start.key_count = 1;
        start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

        // Fill BOTH slots of max_workers=2 with real blocked workers -> 3rd start hits real E_CAPACITY!
        pyloros_attempt_t a1 = 0;
        pyloros_attempt_t a2 = 0;
        pyloros_attempt_t a3 = 9;
        check(pyloros_attempt_start(client, &start, &a1) == PYLOROS_OK, "bounded-close start 1 failed");
        check(pyloros_attempt_start(client, &start, &a2) == PYLOROS_OK, "bounded-close start 2 failed");
        {
            std::unique_lock<std::mutex> lock(barrier_mu);
            check(barrier_cv.wait_for(lock, 5s, [&] { return in_dns == 2; }), "blocked DNS workers timed out");
        }
        check(c_api::active_worker_count_for_tests() == 2U, "expected 2 active workers");
        check(pyloros_attempt_start(client, &start, &a3) == PYLOROS_E_CAPACITY && a3 == 0,
              "real busy pool saturation did not return E_CAPACITY");

        // Release a1 while DNS barrier is STILL held -> proves release never joins AND slot stays counted until exit!
        check(pyloros_attempt_release(a1) == PYLOROS_OK, "attempt_release a1 failed");
        {
            std::lock_guard<std::mutex> lock(barrier_mu);
            check(!release_dns, "DNS barrier was unexpectedly released");
        }
        check(c_api::active_worker_count_for_tests() == 2U, "released DNS worker dropped slot prematurely");
        check(pyloros_attempt_start(client, &start, &a3) == PYLOROS_E_CAPACITY && a3 == 0,
              "released DNS worker freed capacity before exit");

        // bounded-close: 0ms and 10ms timeout return E_DRAIN_TIMEOUT, new start returns E_CLOSED.
        check(pyloros_client_close(client, 0) == PYLOROS_E_DRAIN_TIMEOUT, "close(0) did not timeout");
        check(pyloros_client_close(client, 10) == PYLOROS_E_DRAIN_TIMEOUT, "close(10) did not timeout");
        pyloros_attempt_t a_closed = 1;
        check(pyloros_attempt_start(client, &start, &a_closed) == PYLOROS_E_CLOSED && a_closed == 0,
              "start after close not E_CLOSED");

        check(pyloros_attempt_release(a2) == PYLOROS_OK, "attempt_release a2 failed");

        // Unblock DNS; retry client_close(2000) succeeds!
        {
            std::lock_guard<std::mutex> lock(barrier_mu);
            release_dns = true;
        }
        barrier_cv.notify_all();
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "retry close after drain failed");
        check(c_api::active_worker_count_for_tests() == 0U, "workers still active after drain");

        // two-releases race on client handle.
        std::atomic<int> ready_count{0};
        std::atomic<bool> go{false};
        pyloros_rc_t r1 = PYLOROS_E_INTERNAL;
        pyloros_rc_t r2 = PYLOROS_E_INTERNAL;
        auto racer = [&](pyloros_rc_t& out) {
            ready_count.fetch_add(1);
            while (!go.load()) {
                std::this_thread::yield();
            }
            out = pyloros_client_release(client);
        };
        std::thread t1(racer, std::ref(r1));
        std::thread t2(racer, std::ref(r2));
        while (ready_count.load() < 2) {
            std::this_thread::yield();
        }
        go.store(true);
        t1.join();
        t2.join();
        check((r1 == PYLOROS_OK && r2 == PYLOROS_E_HANDLE) || (r2 == PYLOROS_OK && r1 == PYLOROS_E_HANDLE),
              "two-releases race did not produce exactly one OK and one E_HANDLE");
    }

    // C. cross-prompt + prompt-race + cancel-race.
    {
        auto w_a = std::make_shared<ControlledWorker>();
        auto w_b = std::make_shared<ControlledWorker>();
        std::atomic<int> call_idx{0};
        c_api::RuntimeOverrides ov;
        ov.transport = [&](const c_api::AttemptTransportRequest& req, c_api::AttemptSink& sink) {
            if (call_idx.fetch_add(1) == 0) {
                w_a->run(req, sink);
            } else {
                w_b->run(req, sink);
            }
        };
        c_api::set_runtime_overrides_for_tests(ov);

        pyloros_client_t ca = 0;
        pyloros_client_t cb = 0;
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &ca)
                  == PYLOROS_OK,
              "ca open failed");
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &cb)
                  == PYLOROS_OK,
              "cb open failed");

        const std::string acc = "alice";
        pyloros_key_v1 k{};
        k.profile = PYLOROS_PROFILE_PIV_P256;
        k.public_key_pem = make_bytes(keys.piv0.pem);
        pyloros_start_v1 start{};
        start.struct_size = sizeof(start);
        start.account_utf8 = make_bytes(acc);
        start.keys = &k;
        start.key_count = 1;
        start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

        pyloros_attempt_t aa = 0;
        pyloros_attempt_t ab = 0;
        check(pyloros_attempt_start(ca, &start, &aa) == PYLOROS_OK, "start A failed");
        check(pyloros_attempt_start(cb, &start, &ab) == PYLOROS_OK, "start B failed");
        w_a->wait_attached();
        w_b->wait_attached();
        w_a->exec([&](c_api::AttemptSink& s, const Challenge&) {
            check(s.on_reservation(cfg.server_dns_name, "2345-ABCD", 10000ms), "102 A failed");
        });
        w_b->exec([&](c_api::AttemptSink& s, const Challenge&) {
            check(s.on_reservation(cfg.server_dns_name, "6789-EFGH", 10000ms), "102 B failed");
        });

        auto pa = make_prompt();
        auto pb = make_prompt();
        check(pyloros_attempt_get_prompt(aa, &pa) == PYLOROS_OK, "get A failed");
        check(pyloros_attempt_get_prompt(ab, &pb) == PYLOROS_OK, "get B failed");
        check(pa.prompt_id != pb.prompt_id, "distinct attempts shared prompt_id");
        check(pyloros_attempt_ack_prompt(ab, pa.prompt_id) == PYLOROS_E_PROMPT_ID,
              "cross-prompt ACK succeeded on B");

        // prompt-race: two concurrent ACKs on A -> strictly one OK, one E_NO_PROMPT.
        std::atomic<int> ack_ready{0};
        std::atomic<bool> ack_go{false};
        pyloros_rc_t ar1 = PYLOROS_E_INTERNAL;
        pyloros_rc_t ar2 = PYLOROS_E_INTERNAL;
        auto ack_racer = [&](pyloros_rc_t& out) {
            ack_ready.fetch_add(1);
            while (!ack_go.load()) {
                std::this_thread::yield();
            }
            out = pyloros_attempt_ack_prompt(aa, pa.prompt_id);
        };
        std::thread ta1(ack_racer, std::ref(ar1));
        std::thread ta2(ack_racer, std::ref(ar2));
        while (ack_ready.load() < 2) {
            std::this_thread::yield();
        }
        ack_go.store(true);
        ta1.join();
        ta2.join();
        check((ar1 == PYLOROS_OK && ar2 == PYLOROS_E_NO_PROMPT)
                  || (ar2 == PYLOROS_OK && ar1 == PYLOROS_E_NO_PROMPT),
              "prompt-race did not yield one OK and one E_NO_PROMPT");

        // cancel-race on A: race cancel() vs proof delivery -> one terminal state, repeated polls agree.
        std::thread t_cancel([&] { static_cast<void>(pyloros_attempt_cancel(aa)); });
        w_a->exec([&](c_api::AttemptSink& s, const Challenge& ch) {
            s.on_http_response(rr::format_proof_response_v3(keys.piv0.sign(ch)), false);
        });
        t_cancel.join();
        auto r_a1 = make_result();
        auto r_a2 = make_result();
        check(pyloros_attempt_poll(aa, &r_a1) == PYLOROS_OK && pyloros_attempt_poll(aa, &r_a2) == PYLOROS_OK,
              "cancel-race poll failed");
        check((r_a1.state == PYLOROS_CANCELLED || r_a1.state == PYLOROS_VERIFIED) && r_a1.state == r_a2.state,
              "cancel-race state inconsistent");

        w_a->finish();
        w_b->finish();
        check(pyloros_attempt_release(aa) == PYLOROS_OK, "release A");
        check(pyloros_attempt_release(ab) == PYLOROS_OK, "release B");
        wait_workers_zero();
        check(pyloros_client_release(ca) == PYLOROS_OK, "release ca");
        check(pyloros_client_release(cb) == PYLOROS_OK, "release cb");
    }

    c_api::reset_runtime_overrides_for_tests();
}

// ---------------------------------------------------------------------------
// 5. Real Loopback mTLS 1.3 Network Transport E2E + 1.0.x Proxy 426 + Shared Library dlopen
// ---------------------------------------------------------------------------
struct LoopbackTlsServer {
    rt::detail::NativeSocket listen_fd{rt::detail::invalid_socket};
    std::uint16_t port{0};
    rr::detail::SslCtxPtr ctx{nullptr, SSL_CTX_free};
    std::thread worker;

    using Handler = std::function<void(SSL*, const Challenge&, rr::TokenKindMask)>;

    LoopbackTlsServer(const rr::TlsCredentials& creds,
                      Handler handler,
                      bool raw_tcp_only = false,
                      int expected_connections = 1)
        : ctx(rr::detail::create_mtls_context(creds, true))
    {
        rt::detail::ensure_socket_runtime();
        listen_fd = rt::detail::create_stream_socket(AF_INET, SOCK_STREAM, 0);
        check(listen_fd != rt::detail::invalid_socket, "server socket failed");
        rt::detail::configure_socket_cloexec(listen_fd);
        int one = 1;
        ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR,
                     static_cast<const char*>(static_cast<const void*>(&one)),
                     static_cast<rt::detail::SockLen>(sizeof(one)));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        check(::bind(listen_fd, static_cast<sockaddr*>(static_cast<void*>(&addr)),
                     static_cast<rt::detail::SockLen>(sizeof(addr))) == 0,
              "server bind failed");
        check(::listen(listen_fd, 8) == 0, "server listen failed");
        rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
        check(::getsockname(listen_fd, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0,
              "getsockname failed");
        port = ntohs(addr.sin_port);

        worker = std::thread([this, h = std::move(handler), raw_tcp_only, expected_connections] {
            for (int conn = 0; conn < expected_connections; ++conn) {
                const rt::detail::NativeSocket client_fd = ::accept(listen_fd, nullptr, nullptr);
                if (client_fd == rt::detail::invalid_socket) {
                    return;
                }
                if (raw_tcp_only) {
                    // Close immediately without TLS handshake -> TLS_ERROR on client.
                    close_sock(client_fd);
                    continue;
                }
                rt::detail::OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx.get()), SSL_free);
                SSL_set_fd(ssl.get(), static_cast<int>(client_fd));
                if (SSL_accept(ssl.get()) != 1) {
                    close_sock(client_fd);
                    continue;
                }
                std::vector<std::uint8_t> req;
                std::array<std::uint8_t, 4096> buf{};
                while (req.size() < 4096) {
                    const int n = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
                    if (n <= 0) {
                        break;
                    }
                    req.insert(req.end(), buf.data(), buf.data() + n);
                    const std::string_view sv(
                        static_cast<const char*>(static_cast<const void*>(req.data())), req.size());
                    const auto sep = sv.find("\r\n\r\n");
                    if (sep != std::string_view::npos && req.size() >= sep + 4 + 32) {
                        break;
                    }
                }
                const auto parsed = rr::parse_versioned_challenge_request(
                    req, "reader.capi.internal:" + std::to_string(port));
                if (parsed.status == rr::RequestParseStatus::ok && parsed.requested_token_kinds.has_value()) {
                    h(ssl.get(), parsed.challenge, *parsed.requested_token_kinds);
                }
                static_cast<void>(SSL_shutdown(ssl.get()));
                close_sock(client_fd);
            }
        });
    }

    ~LoopbackTlsServer()
    {
        if (listen_fd != rt::detail::invalid_socket) {
            shutdown_sock_both(listen_fd);
            close_sock(listen_fd);
        }
        if (worker.joinable()) {
            worker.join();
        }
    }
};

void ssl_write_all(SSL* ssl, const Bytes& data)
{
    std::size_t sent = 0;
    while (sent < data.size()) {
        const int n = SSL_write(ssl, data.data() + sent, static_cast<int>(data.size() - sent));
        if (n <= 0) {
            return;
        }
        sent += static_cast<std::size_t>(n);
    }
}

pyloros_result_v1 poll_until_state(pyloros_attempt_t attempt,
                                   std::function<bool(pyloros_state_t)> pred,
                                   std::chrono::milliseconds limit = 5000ms,
                                   pyloros_rc_t (PYLOROS_CALL* poll_fn)(pyloros_attempt_t, pyloros_result_v1*) = pyloros_attempt_poll)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        auto res = make_result();
        check(poll_fn(attempt, &res) == PYLOROS_OK, "poll_until_state failed");
        if (pred(res.state)) {
            return res;
        }
        std::this_thread::sleep_for(2ms);
    }
    throw std::runtime_error("Timed out waiting for expected attempt state");
}

void test_real_mtls_v3_transport(const KeyBundle& keys, const PkiFixtures& pki)
{
    c_api::reset_runtime_overrides_for_tests();

    auto open_loopback_client = [&](const std::string& connect_host, std::uint16_t port,
                                    std::chrono::milliseconds timeout = 5000ms) {
        pyloros::remote_config::ClientConfig cfg;
        cfg.connect_host = connect_host;
        cfg.port = port;
        cfg.server_dns_name = "reader.capi.internal";
        cfg.host_header = "reader.capi.internal:" + std::to_string(port);
        cfg.timeout = timeout;
        pyloros_client_t c = 0;
        check(c_api::open_test_client_for_tests(
                  cfg, rr::detail::create_mtls_context(pki.client_creds(), false), &c)
                  == PYLOROS_OK,
              "open_loopback_client failed");
        return c;
    };

    const std::string acc = "mateusz";
    pyloros_key_v1 two_piv[2]{};
    two_piv[0].profile = PYLOROS_PROFILE_PIV_P256;
    two_piv[0].public_key_pem = make_bytes(keys.piv0.pem);
    two_piv[1].profile = PYLOROS_PROFILE_PIV_P256;
    two_piv[1].public_key_pem = make_bytes(keys.piv1.pem);

    pyloros_start_v1 start{};
    start.struct_size = sizeof(start);
    start.account_utf8 = make_bytes(acc);
    start.keys = two_piv;
    start.key_count = 2;
    start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

    // A 1.0.x peer returns an unversioned 426 for a well-formed v3 request.
    // The stub accepts exactly one connection. Any retry stays in the listen backlog.
    {
        LoopbackTlsServer legacy_proxy(pki.server_creds(), [](SSL* ssl, const Challenge&, rr::TokenKindMask) {
            ssl_write_all(ssl, rr::format_error_response(426, "Upgrade Required"));
        });
        const auto client = open_loopback_client("127.0.0.1", legacy_proxy.port);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "legacy proxy start failed");
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s != PYLOROS_PENDING; });
        check(res.state == PYLOROS_PROTOCOL_MISMATCH, "1.0.x proxy did not yield PROTOCOL_MISMATCH");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "legacy proxy release failed");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "legacy proxy close failed");
        check(pyloros_client_release(client) == PYLOROS_OK, "legacy proxy client release failed");
        rt::detail::PollFd listener{legacy_proxy.listen_fd, POLLRDNORM, 0};
        check(rt::detail::poll_native_socket(&listener, 1, 0) == 0, "client retried after a legacy 426");
    }

    // 2. Full real mTLS 1.3 v3 E2E (102 -> prompt comparison code matches EKM -> ACK -> 200 -> VERIFIED:1)
    //    using hostname "localhost" to exercise non-numeric getaddrinfo resolution!
    {
        std::string server_code;
        std::mutex code_mu;
        std::condition_variable acked_cv;
        bool client_acked = false;

        LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge& ch, rr::TokenKindMask mask) {
            check(mask == rr::token_kind_mask_piv_p256, "server saw wrong v3 token mask");
            {
                std::lock_guard<std::mutex> lock(code_mu);
                server_code = rt::detail::derive_comparison_code(ssl, ch);
            }
            ssl_write_all(ssl, rr::format_processing_response_v3(10000ms));
            {
                std::unique_lock<std::mutex> lock(code_mu);
                acked_cv.wait_for(lock, 5s, [&] { return client_acked; });
            }
            ssl_write_all(ssl, rr::format_proof_response_v3(keys.piv1.sign(ch)));
        });

        const auto client = open_loopback_client("localhost", server.port);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "v3 e2e start failed");
        poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });

        auto prompt = make_prompt();
        check(pyloros_attempt_get_prompt(attempt, &prompt) == PYLOROS_OK, "v3 e2e get_prompt failed");
        const std::string client_code(
            static_cast<const char*>(static_cast<const void*>(prompt.comparison_code)), prompt.code_size);
        {
            std::lock_guard<std::mutex> lock(code_mu);
            check(client_code == server_code, "client/server EKM comparison codes diverged");
            check(pyloros_attempt_ack_prompt(attempt, prompt.prompt_id) == PYLOROS_OK, "v3 e2e ack failed");
            client_acked = true;
        }
        acked_cv.notify_all();

        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_VERIFIED && res.key_index == 1U
                  && res.profile == PYLOROS_PROFILE_PIV_P256 && res.flags == 0U,
              "v3 e2e did not verify key 1 cleanly");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "v3 e2e release failed");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "v3 e2e close failed");
        check(pyloros_client_release(client) == PYLOROS_OK, "v3 e2e client release failed");
    }

    // 3a. Single-read 102 + COMPLETE 200 in ONE SSL_write -> atomic PROMPT + buffered 200 -> RESPONSE_BEFORE_ACK!
    {
        LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge& ch, rr::TokenKindMask) {
            Bytes combined = rr::format_processing_response_v3(10000ms);
            const auto proof_resp = rr::format_proof_response_v3(keys.piv0.sign(ch));
            combined.insert(combined.end(), proof_resp.begin(), proof_resp.end());
            ssl_write_all(ssl, combined);
        });

        const auto client = open_loopback_client("127.0.0.1", server.port);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "single-read start failed");
        poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });
        auto prompt = make_prompt();
        check(pyloros_attempt_get_prompt(attempt, &prompt) == PYLOROS_OK, "single-read get failed");
        check(pyloros_attempt_ack_prompt(attempt, prompt.prompt_id) == PYLOROS_OK, "single-read ack failed");
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_VERIFIED && res.key_index == 0U
                  && res.flags == PYLOROS_RESULT_RESPONSE_BEFORE_ACK,
              "single-read 102+200 missing RESPONSE_BEFORE_ACK");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "single-read release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "single-read close");
        check(pyloros_client_release(client) == PYLOROS_OK, "single-read client release");
    }

    // 3b. Single-read 102 + PARTIAL 200 body in ONE SSL_write while server holds rest of 200:
    //     client MUST publish PROMPT immediately and apply shorter proxy TTL without waiting for the rest of 200!
    {
        std::mutex part_mu;
        std::condition_variable part_cv;
        bool release_tail = false;
        LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge& ch, rr::TokenKindMask) {
            const auto proof_resp = rr::format_proof_response_v3(keys.piv0.sign(ch));
            // Keep full 200 headers + first half of body in the same SSL_write as 102, hold final bytes.
            const std::size_t split = proof_resp.size() - 8U;
            Bytes first = rr::format_processing_response_v3(1500ms);
            first.insert(first.end(), proof_resp.begin(),
                         proof_resp.begin() + static_cast<std::ptrdiff_t>(split));
            ssl_write_all(ssl, first);
            {
                std::unique_lock<std::mutex> lock(part_mu);
                part_cv.wait_for(lock, 5s, [&] { return release_tail; });
            }
            const Bytes tail(proof_resp.begin() + static_cast<std::ptrdiff_t>(split), proof_resp.end());
            ssl_write_all(ssl, tail);
        });

        const auto client = open_loopback_client("127.0.0.1", server.port, 5000ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "partial-200 start failed");
        // Must reach PROMPT while server is STILL holding the remaining 8 bytes of 200!
        poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });
        auto prompt = make_prompt();
        check(pyloros_attempt_get_prompt(attempt, &prompt) == PYLOROS_OK, "partial-200 get failed");
        check(prompt.remaining_ms > 0U && prompt.remaining_ms <= 1600U,
              "partial-200 did not apply shorter proxy TTL immediately");
        check(pyloros_attempt_ack_prompt(attempt, prompt.prompt_id) == PYLOROS_OK, "partial-200 ack failed");
        // Now release remaining 8 bytes of 200 -> verifies cleanly with flags == 0 (arrived AFTER ack).
        {
            std::lock_guard<std::mutex> lock(part_mu);
            release_tail = true;
        }
        part_cv.notify_all();
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_VERIFIED && res.key_index == 0U && res.flags == 0U,
              "partial-200 did not verify cleanly after tail arrival");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "partial-200 release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "partial-200 close");
        check(pyloros_client_release(client) == PYLOROS_OK, "partial-200 client release");
    }

    // 3c. Single-read 102 + PARTIAL 200 headers (no \r\n\r\n) with short proxy TTL (180ms vs 5000ms budget):
    //     proves PROMPT is published immediately and shortened proxy deadline expires -> PROMPT_NOT_SHOWN!
    {
        std::mutex part_mu;
        std::condition_variable part_cv;
        bool done_stall = false;
        LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge&, rr::TokenKindMask) {
            Bytes first = rr::format_processing_response_v3(180ms);
            const std::string partial_hdr = "HTTP/1.1 200 OK\r\nX-Pyloros-Token-Kind: ";
            first.insert(first.end(), partial_hdr.begin(), partial_hdr.end());
            ssl_write_all(ssl, first);
            std::unique_lock<std::mutex> lock(part_mu);
            part_cv.wait_for(lock, 5s, [&] { return done_stall; });
        });

        const auto client = open_loopback_client("127.0.0.1", server.port, 5000ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "partial-hdr start failed");
        poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });
        const auto t0 = std::chrono::steady_clock::now();
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_PROMPT_NOT_SHOWN, "partial-hdr did not expire with PROMPT_NOT_SHOWN");
        check(std::chrono::steady_clock::now() - t0 < 2000ms,
              "partial-hdr did not honor shortened proxy deadline");
        {
            std::lock_guard<std::mutex> lock(part_mu);
            done_stall = true;
        }
        part_cv.notify_all();
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "partial-hdr release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "partial-hdr close");
        check(pyloros_client_release(client) == PYLOROS_OK, "partial-hdr client release");
    }

    // 4. Unexpected 100 Continue 1xx, duplicate 102, abrupt EOF, malformed Content-Length/headers,
    //    oversized Content-Length, and oversized header without \r\n\r\n -> PROTOCOL_ERROR.
    for (const int mode : {0, 1, 2, 3, 4, 5}) {
        LoopbackTlsServer server(pki.server_creds(), [mode](SSL* ssl, const Challenge&, rr::TokenKindMask) {
            if (mode == 0) {
                const std::string s = "HTTP/1.1 100 Continue\r\n\r\n";
                ssl_write_all(ssl, Bytes(s.begin(), s.end()));
            } else if (mode == 1) {
                const auto p102 = rr::format_processing_response_v3(5000ms);
                ssl_write_all(ssl, p102);
                ssl_write_all(ssl, p102);
            } else if (mode == 3) {
                const std::string s = "HTTP/1.1 200 OK\r\nmalformed-no-colon\r\nContent-Length: nope\r\n\r\n";
                ssl_write_all(ssl, Bytes(s.begin(), s.end()));
            } else if (mode == 4) {
                const std::string s = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
                ssl_write_all(ssl, Bytes(s.begin(), s.end()));
            } else if (mode == 5) {
                const Bytes flood(rr::max_http_message_size, static_cast<std::uint8_t>('A'));
                ssl_write_all(ssl, flood);
            }
            // mode == 2: close immediately without writing HTTP response -> EOF -> PROTOCOL_ERROR
        });
        const auto client = open_loopback_client("127.0.0.1", server.port);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "proto err start");
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_PROTOCOL_ERROR, "expected PROTOCOL_ERROR for mode " + std::to_string(mode));
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "proto err release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "proto err close");
        check(pyloros_client_release(client) == PYLOROS_OK, "proto err client release");
    }

    // 5. Real active cancel waking blocking poll() on stalled server (fast wakeup!) + real deadline timeout.
    {
        std::mutex hold_mu;
        std::condition_variable hold_cv;
        bool release_srv = false;
        LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge&, rr::TokenKindMask) {
            ssl_write_all(ssl, rr::format_processing_response_v3(10000ms));
            std::unique_lock<std::mutex> lock(hold_mu);
            hold_cv.wait_for(lock, 5s, [&] { return release_srv; });
        });
        const auto client = open_loopback_client("127.0.0.1", server.port, 5000ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "cancel wakeup start");
        poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });
        const auto t0 = std::chrono::steady_clock::now();
        check(pyloros_attempt_cancel(attempt) == PYLOROS_OK, "cancel wakeup cancel");
        check(pyloros_client_close(client, 1000) == PYLOROS_OK, "cancel did not wake worker promptly");
        check(std::chrono::steady_clock::now() - t0 < 500ms, "cancel wakeup too slow");
        {
            std::lock_guard<std::mutex> lock(hold_mu);
            release_srv = true;
        }
        hold_cv.notify_all();
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "cancel wakeup release");
        check(pyloros_client_release(client) == PYLOROS_OK, "cancel wakeup client release");
    }

    // 6. Real deadline timeout while server stalls before 102 -> TIMEOUT (hits poll() == 0 timeout branch!).
    {
        std::mutex hold_mu;
        std::condition_variable hold_cv;
        bool release_srv = false;
        LoopbackTlsServer server(pki.server_creds(), [&](SSL*, const Challenge&, rr::TokenKindMask) {
            std::unique_lock<std::mutex> lock(hold_mu);
            hold_cv.wait_for(lock, 5s, [&] { return release_srv; });
        });
        const auto client = open_loopback_client("127.0.0.1", server.port, 120ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "real timeout start");
        // Wait past 120ms before polling so worker's ::poll() genuinely expires with rc == 0!
        std::this_thread::sleep_for(200ms);
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_TIMEOUT, "real stall did not yield TIMEOUT");
        check(pyloros_client_close(client, 1500) == PYLOROS_OK, "real timeout close");
        {
            std::lock_guard<std::mutex> lock(hold_mu);
            release_srv = true;
        }
        hold_cv.notify_all();
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "real timeout release");
        check(pyloros_client_release(client) == PYLOROS_OK, "real timeout client release");
    }

    // 7. Real TLS_ERROR (wrong SAN server AND abrupt TCP close during handshake).
    for (const bool raw_close : {false, true}) {
        const rr::TlsCredentials bad_srv_creds{pki.ca.cert_pem, pki.wrong_san_server.cert_pem, pki.wrong_san_server.key_pem};
        LoopbackTlsServer server(bad_srv_creds, [](SSL*, const Challenge&, rr::TokenKindMask) {}, raw_close);
        const auto client = open_loopback_client("127.0.0.1", server.port, 2000ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "tls error start");
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_TLS_ERROR, "expected TLS_ERROR");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "tls error release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "tls error close");
        check(pyloros_client_release(client) == PYLOROS_OK, "tls error client release");
    }

    // 7b. TLS 1.2-only server -> PYLOROS_TLS_ERROR (never std::terminate!).
    {
        auto tls12_ctx = rr::detail::create_mtls_context(pki.server_creds(), true);
        check(SSL_CTX_set_min_proto_version(tls12_ctx.get(), TLS1_2_VERSION) == 1
                  && SSL_CTX_set_max_proto_version(tls12_ctx.get(), TLS1_2_VERSION) == 1,
              "TLS 1.2 server ctx setup failed");
        rt::detail::NativeSocket lfd = rt::detail::create_stream_socket(AF_INET, SOCK_STREAM, 0);
        rt::detail::configure_socket_cloexec(lfd);
        int one = 1;
        ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR,
                     static_cast<const char*>(static_cast<const void*>(&one)),
                     static_cast<rt::detail::SockLen>(sizeof(one)));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        check(::bind(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)),
                     static_cast<rt::detail::SockLen>(sizeof(addr))) == 0,
              "bind tls12");
        check(::listen(lfd, 4) == 0, "listen tls12");
        rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
        check(::getsockname(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0, "getsockname tls12");
        const std::uint16_t port = ntohs(addr.sin_port);
        std::thread srv_t([lfd, ctx = tls12_ctx.get()] {
            const rt::detail::NativeSocket cfd = ::accept(lfd, nullptr, nullptr);
            if (cfd != rt::detail::invalid_socket) {
                rt::detail::OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx), SSL_free);
                SSL_set_fd(ssl.get(), static_cast<int>(cfd));
                static_cast<void>(SSL_accept(ssl.get()));
                close_sock(cfd);
            }
        });
        const auto client = open_loopback_client("127.0.0.1", port, 2000ms);
        pyloros_attempt_t attempt = 0;
        check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "tls12 start");
        const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
        check(res.state == PYLOROS_TLS_ERROR, "TLS 1.2 server did not yield TLS_ERROR");
        check(pyloros_attempt_release(attempt) == PYLOROS_OK, "tls12 release");
        check(pyloros_client_close(client, 2000) == PYLOROS_OK, "tls12 close");
        check(pyloros_client_release(client) == PYLOROS_OK, "tls12 client release");
        shutdown_sock_both(lfd);
        close_sock(lfd);
        srv_t.join();
    }

    // 8. Real UNREACHABLE (closed port on 127.0.0.1 + unresolvable hostname + cancel during TLS handshake).
    {
        // Closed ephemeral port
        rt::detail::NativeSocket tmp = rt::detail::create_stream_socket(AF_INET, SOCK_STREAM, 0);
        rt::detail::configure_socket_cloexec(tmp);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        check(::bind(tmp, static_cast<sockaddr*>(static_cast<void*>(&addr)),
                     static_cast<rt::detail::SockLen>(sizeof(addr))) == 0,
              "bind tmp");
        rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
        check(::getsockname(tmp, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0, "getsockname tmp");
        const std::uint16_t closed_port = ntohs(addr.sin_port);
        close_sock(tmp);

        // The name never reaches a real DNS server, whose delay could end the attempt as a timeout.
        static std::atomic<int> refused_names{0};
        refused_names = 0;
        c_api::set_resolver_for_tests([](const char* host, const char* service, const addrinfo* hints,
                                         addrinfo** result) {
            if (std::string_view(host) == "nonexistent.pyloros.invalid") {
                ++refused_names;
                return static_cast<int>(EAI_NONAME);
            }
            return static_cast<int>(::getaddrinfo(host, service, hints, result));
        });
        for (const std::string& host : {std::string("127.0.0.1"), std::string("nonexistent.pyloros.invalid")}) {
            const auto client = open_loopback_client(host, closed_port, 5000ms);
            pyloros_attempt_t attempt = 0;
            check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "unreachable start");
            const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
            check(res.state == PYLOROS_UNREACHABLE, "expected UNREACHABLE for " + host);
            check(pyloros_attempt_release(attempt) == PYLOROS_OK, "unreachable release");
            check(pyloros_client_close(client, 2000) == PYLOROS_OK, "unreachable close");
            check(pyloros_client_release(client) == PYLOROS_OK, "unreachable client release");
        }
        c_api::set_resolver_for_tests(nullptr);
        check(refused_names.load() == 1, "the unresolvable name did not reach the resolver");
    }

    // 8b. Direct transport cancellation & TCP RST coverage (cancel after resolve, cancel after connect,
    //     cancel during TLS handshake, and TCP RST causing non-retryable ECONNRESET on BIO read).
    {
        struct ScriptedSink final : c_api::AttemptSink {
            int cancel_at_call{0};
            mutable int cancel_calls{0};
            rt::detail::NativeSocket pipe_fds[2]{rt::detail::invalid_socket, rt::detail::invalid_socket};
            c_api::TimePoint dl{std::chrono::steady_clock::now() + 5s};
            std::optional<pyloros_state_t> err;

            explicit ScriptedSink(int at_call)
                : cancel_at_call(at_call)
            {
                create_test_cancel_pair(pipe_fds);
            }
            ~ScriptedSink()
            {
                close_sock(pipe_fds[0]);
                close_sock(pipe_fds[1]);
            }
            bool on_reservation(std::string, std::string, std::chrono::milliseconds) noexcept override { return true; }
            void on_reservation_and_response(std::string, std::string, std::chrono::milliseconds,
                                             Bytes, bool) noexcept override {}
            void on_http_response(Bytes, bool) noexcept override {}
            void on_transport_error(pyloros_state_t s) noexcept override { err = s; }
            bool is_cancelled_or_resolved() const noexcept override
            {
                ++cancel_calls;
                return cancel_at_call > 0 && cancel_calls >= cancel_at_call;
            }
            c_api::TimePoint deadline() const noexcept override { return dl; }
            c_api::TimePoint now() const noexcept override { return std::chrono::steady_clock::now(); }
            rt::detail::NativeSocket cancel_read_fd() const noexcept override { return pipe_fds[0]; }
        };

        auto client_ctx = rr::detail::create_mtls_context(pki.client_creds(), false);

        // Cancel right after DNS resolution (call #1): must never connect or report error.
        {
            ScriptedSink sink(1);
            c_api::AttemptTransportRequest req{
                "127.0.0.1", 1, "reader.capi.internal", "reader.capi.internal:1",
                client_ctx.get(), pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256};
            c_api::run_mtls_v3_transport(req, sink);
            check(!sink.err.has_value(), "post-resolve cancel reported error");
        }

        // Cancel right after DNS resolution (#1), at connect loop entry (#2), at wait_socket_or_cancel (#3),
        // right after connect (#4), and right at SSL_connect entry (#5 -> cancel_bio_io early exit).
        for (const int cancel_step : {2, 3, 4, 5}) {
            rt::detail::NativeSocket lfd = rt::detail::create_stream_socket(AF_INET, SOCK_STREAM, 0);
            rt::detail::configure_socket_cloexec(lfd);
            int one = 1;
            ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR,
                         static_cast<const char*>(static_cast<const void*>(&one)),
                         static_cast<rt::detail::SockLen>(sizeof(one)));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            check(::bind(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)),
                         static_cast<rt::detail::SockLen>(sizeof(addr))) == 0,
                  "bind");
            check(::listen(lfd, 4) == 0, "listen");
            rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
            check(::getsockname(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0, "getsockname");
            const std::uint16_t port = ntohs(addr.sin_port);
            std::thread acc_t([lfd] {
                const rt::detail::NativeSocket cfd = ::accept(lfd, nullptr, nullptr);
                if (cfd != rt::detail::invalid_socket) {
                    std::this_thread::sleep_for(30ms);
                    close_sock(cfd);
                }
            });
            ScriptedSink sink(cancel_step);
            c_api::AttemptTransportRequest req{
                "127.0.0.1", port, "reader.capi.internal", "reader.capi.internal:" + std::to_string(port),
                client_ctx.get(), pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256};
            c_api::run_mtls_v3_transport(req, sink);
            check(!sink.err.has_value(), "cancelled transport reported spurious error");
            shutdown_sock_both(lfd);
            close_sock(lfd);
            acc_t.join();
        }

        // Fault injection #2 (Fable 2 / Neon Holzera 1): socket creation exception (e.g. EMFILE) inside
        // noexcept run_mtls_v3_transport must yield INTERNAL_ERROR (never std::terminate), and if already
        // cancelled, must not report an error.
        {
            c_api::set_transport_faults_for_tests(true, c_api::PollFault::none);
            ScriptedSink sink(0);
            c_api::AttemptTransportRequest req{
                "127.0.0.1", 8443, "reader.capi.internal", "reader.capi.internal:8443",
                client_ctx.get(), pyloros::piv::generate_challenge(), rr::token_kind_mask_piv_p256};
            c_api::run_mtls_v3_transport(req, sink);
            check(sink.err == PYLOROS_INTERNAL_ERROR, "socket fault did not yield INTERNAL_ERROR");

            ScriptedSink cancelled_sink(3); // #1 post-resolve, #2 connect loop entry, #3 inside catch
            c_api::run_mtls_v3_transport(req, cancelled_sink);
            check(!cancelled_sink.err.has_value(), "cancelled socket fault reported error");
            c_api::set_transport_faults_for_tests(false, c_api::PollFault::none);
        }

        // Fault injection (Fable e / Neon Holzera 4): poll EINTR retries cleanly, permanent poll error exits immediately.
        {
            // EINTR once -> retries poll and connects/completes cleanly.
            LoopbackTlsServer server(pki.server_creds(), [&](SSL* ssl, const Challenge& ch, rr::TokenKindMask) {
                Bytes combined = rr::format_processing_response_v3(10000ms);
                const auto proof_resp = rr::format_proof_response_v3(keys.piv0.sign(ch));
                combined.insert(combined.end(), proof_resp.begin(), proof_resp.end());
                ssl_write_all(ssl, combined);
            });
            c_api::set_transport_faults_for_tests(false, c_api::PollFault::eintr_once);
            const auto client = open_loopback_client("127.0.0.1", server.port, 2000ms);
            pyloros_attempt_t attempt = 0;
            check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "eintr start");
            poll_until_state(attempt, [](pyloros_state_t s) { return s == PYLOROS_PROMPT; });
            auto p = make_prompt();
            check(pyloros_attempt_get_prompt(attempt, &p) == PYLOROS_OK, "eintr get");
            check(pyloros_attempt_ack_prompt(attempt, p.prompt_id) == PYLOROS_OK, "eintr ack");
            const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
            check(res.state == PYLOROS_VERIFIED && res.flags == PYLOROS_RESULT_RESPONSE_BEFORE_ACK,
                  "poll EINTR retry did not recover cleanly");
            check(pyloros_attempt_release(attempt) == PYLOROS_OK, "eintr release");
            check(pyloros_client_close(client, 2000) == PYLOROS_OK, "eintr close");
            check(pyloros_client_release(client) == PYLOROS_OK, "eintr client release");

            // Permanent poll error (ENOMEM) -> exits poll loop immediately instead of spinning to deadline.
            c_api::set_transport_faults_for_tests(false, c_api::PollFault::permanent_error);
            const auto client2 = open_loopback_client("127.0.0.1", server.port, 5000ms);
            pyloros_attempt_t attempt2 = 0;
            check(pyloros_attempt_start(client2, &start, &attempt2) == PYLOROS_OK, "perm poll start");
            const auto res2 = poll_until_state(attempt2, [](pyloros_state_t s) { return s >= 100; });
            check(res2.state == PYLOROS_UNREACHABLE, "permanent poll error did not abort connect cleanly");
            check(pyloros_attempt_release(attempt2) == PYLOROS_OK, "perm poll release");
            check(pyloros_client_close(client2, 2000) == PYLOROS_OK, "perm poll close");
            check(pyloros_client_release(client2) == PYLOROS_OK, "perm poll client release");
            c_api::set_transport_faults_for_tests(false, c_api::PollFault::none);
        }

        // TCP RST (SO_LINGER {1, 0}) right after TLS handshake -> ECONNRESET (non-retryable BIO error -> PROTOCOL_ERROR).
        {
            auto srv_ctx = rr::detail::create_mtls_context(pki.server_creds(), true);
            rt::detail::NativeSocket lfd = rt::detail::create_stream_socket(AF_INET, SOCK_STREAM, 0);
            rt::detail::configure_socket_cloexec(lfd);
            int one = 1;
            ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR,
                         static_cast<const char*>(static_cast<const void*>(&one)),
                         static_cast<rt::detail::SockLen>(sizeof(one)));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            check(::bind(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)),
                         static_cast<rt::detail::SockLen>(sizeof(addr))) == 0,
                  "bind rst");
            check(::listen(lfd, 4) == 0, "listen rst");
            rt::detail::SockLen len = static_cast<rt::detail::SockLen>(sizeof(addr));
            check(::getsockname(lfd, static_cast<sockaddr*>(static_cast<void*>(&addr)), &len) == 0, "getsockname rst");
            const std::uint16_t port = ntohs(addr.sin_port);
            std::thread srv_t([lfd, ctx = srv_ctx.get()] {
                const rt::detail::NativeSocket cfd = ::accept(lfd, nullptr, nullptr);
                if (cfd != rt::detail::invalid_socket) {
                    rt::detail::OpenSslPtr<SSL, SSL_free> ssl(SSL_new(ctx), SSL_free);
                    SSL_set_fd(ssl.get(), static_cast<int>(cfd));
                    if (SSL_accept(ssl.get()) == 1) {
                        std::array<std::uint8_t, 512> buf{};
                        static_cast<void>(SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size())));
                    }
                    struct linger lg{1, 0};
                    static_cast<void>(::setsockopt(
                        cfd, SOL_SOCKET, SO_LINGER,
                        static_cast<const char*>(static_cast<const void*>(&lg)),
                        static_cast<rt::detail::SockLen>(sizeof(lg))));
                    close_sock(cfd);
                }
            });
            const auto client = open_loopback_client("127.0.0.1", port, 2000ms);
            pyloros_attempt_t attempt = 0;
            check(pyloros_attempt_start(client, &start, &attempt) == PYLOROS_OK, "rst start");
            const auto res = poll_until_state(attempt, [](pyloros_state_t s) { return s >= 100; });
            check(res.state == PYLOROS_PROTOCOL_ERROR, "TCP RST after handshake did not yield PROTOCOL_ERROR");
            check(pyloros_attempt_release(attempt) == PYLOROS_OK, "rst release");
            check(pyloros_client_close(client, 2000) == PYLOROS_OK, "rst close");
            check(pyloros_client_release(client) == PYLOROS_OK, "rst client release");
            shutdown_sock_both(lfd);
            close_sock(lfd);
            srv_t.join();
        }
    }

    // 9. Real dynamic load (dlopen / LoadLibraryW) + live mTLS 1.3 handshake + Q8 self-pinning + unload.
    {
        using AbiFn = uint32_t (PYLOROS_CALL*)();
        using OpenFn = pyloros_rc_t (PYLOROS_CALL*)(const uint8_t*, uint32_t, pyloros_client_t*);
        using StartFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t, const pyloros_start_v1*, pyloros_attempt_t*);
        using PollFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, pyloros_result_v1*);
        using GetPromptFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, pyloros_prompt_v1*);
        using AckFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, uint64_t);
        using RelAttemptFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t);
        using CloseClientFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t, uint32_t);
        using RelClientFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t);

#ifdef _WIN32
        const std::wstring dll_path_w = utf8_to_wide(PYLOROS_SHARED_LIB_PATH);
        HMODULE dll = ::LoadLibraryW(dll_path_w.c_str());
        check(dll != nullptr, "LoadLibraryW(pyloros.dll) failed");
        const auto fn_abi = load_dll_symbol<AbiFn>(dll, "pyloros_abi_version");
        const auto fn_open = load_dll_symbol<OpenFn>(dll, "pyloros_client_open_remote");
        const auto fn_start = load_dll_symbol<StartFn>(dll, "pyloros_attempt_start");
        const auto fn_poll = load_dll_symbol<PollFn>(dll, "pyloros_attempt_poll");
        const auto fn_get = load_dll_symbol<GetPromptFn>(dll, "pyloros_attempt_get_prompt");
        const auto fn_ack = load_dll_symbol<AckFn>(dll, "pyloros_attempt_ack_prompt");
        const auto fn_rel_a = load_dll_symbol<RelAttemptFn>(dll, "pyloros_attempt_release");
        const auto fn_close_c = load_dll_symbol<CloseClientFn>(dll, "pyloros_client_close");
        const auto fn_rel_c = load_dll_symbol<RelClientFn>(dll, "pyloros_client_release");
        check(fn_abi() == PYLOROS_ABI_V1_0, "LoadLibraryW abi_version mismatch");
        check(::GetProcAddress(dll, "SSL_CTX_new") == nullptr, "pyloros.dll exported OpenSSL symbol directly");
#else
        void* so = ::dlopen(PYLOROS_SHARED_LIB_PATH, RTLD_NOW | RTLD_LOCAL);
        check(so != nullptr, "dlopen(libpyloros.so) failed");
        auto sym = [&](const char* name) {
            void* p = ::dlsym(so, name);
            check(p != nullptr, std::string("dlsym failed for ") + name);
            return p;
        };
        const auto fn_abi = reinterpret_cast<AbiFn>(sym("pyloros_abi_version"));
        const auto fn_open = reinterpret_cast<OpenFn>(sym("pyloros_client_open_remote"));
        const auto fn_start = reinterpret_cast<StartFn>(sym("pyloros_attempt_start"));
        const auto fn_poll = reinterpret_cast<PollFn>(sym("pyloros_attempt_poll"));
        const auto fn_get = reinterpret_cast<GetPromptFn>(sym("pyloros_attempt_get_prompt"));
        const auto fn_ack = reinterpret_cast<AckFn>(sym("pyloros_attempt_ack_prompt"));
        const auto fn_rel_a = reinterpret_cast<RelAttemptFn>(sym("pyloros_attempt_release"));
        const auto fn_close_c = reinterpret_cast<CloseClientFn>(sym("pyloros_client_close"));
        const auto fn_rel_c = reinterpret_cast<RelClientFn>(sym("pyloros_client_release"));

        check(fn_abi() == PYLOROS_ABI_V1_0, "dlopen abi_version mismatch");
        Dl_info ssl_info{};
        void* ssl_sym = ::dlsym(so, "SSL_CTX_new");
        check(ssl_sym == nullptr
                  || (::dladdr(ssl_sym, &ssl_info) != 0
                      && std::string_view(ssl_info.dli_fname).find("libpyloros") == std::string_view::npos),
              "libpyloros defined OpenSSL symbol directly");
#endif

        // Hold server after 102 so we can unload the handle WHILE a live worker is running inside the shared library!
        std::mutex dl_mu;
        std::condition_variable dl_cv;
        bool release_dl_server = false;
        std::atomic<unsigned> handler_calls{0};
        std::string comparison_code;
        rr::ClientAllowlist allowlist;
        allowlist.enroll(rr::certificate_sha256_pem(pki.client.cert_pem), "sdk-client");
        rt::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.credentials = pki.server_creds();
        srv_cfg.allowed_token_kinds = rr::token_kind_mask_piv_p256;
        rt::RemoteReaderServer server(srv_cfg, allowlist, rt::with_approval,
            [&](const rt::ApprovalRequest& request) -> rt::ProxyResponse {
                ++handler_calls;
                check(request.protocol == rr::ProtocolVersion::v3 && request.authorized_client_host == "sdk-client"
                          && request.allowed_token_kinds == rr::token_kind_mask_piv_p256,
                      "unexpected SDK request at proxy");
                {
                    std::lock_guard lock(dl_mu);
                    comparison_code = request.comparison_code;
                    release_dl_server = false;
                }
                check(request.on_reserved(5000ms), "proxy failed to send v3 reservation");
                {
                    std::unique_lock lock(dl_mu);
                    check(dl_cv.wait_for(lock, 5s, [&] { return release_dl_server; }),
                          "timeout waiting for client acknowledgement");
                }
                return {200, "OK", keys.piv0.sign(request.challenge)};
            });
        server.start();

        TempDir dir;
        write_file_mode(dir.path / "ca.pem", pki.ca.cert_pem, 0644);
        write_file_mode(dir.path / "client.pem", pki.client.cert_pem, 0644);
        write_file_mode(dir.path / "client.key", pki.client.key_pem, 0600);
        const auto conf = dir.path / "remote.conf";
        write_file_mode(
            conf,
            "connect_host = 127.0.0.1\nport = " + std::to_string(server.bound_port())
                + "\nserver_dns_name = reader.capi.internal\n"
                + "host_header = " + server.expected_host_header() + "\n"
                + "ca_cert = " + (dir.path / "ca.pem").string() + "\n"
                + "client_cert = " + (dir.path / "client.pem").string() + "\n"
                + "client_key = " + (dir.path / "client.key").string() + "\n"
                + "timeout_ms = 5000\n",
            0644);

        const std::string conf_s = path_to_utf8(conf);
        pyloros_client_t so_client = 0;
        check(fn_open(static_cast<const std::uint8_t*>(static_cast<const void*>(conf_s.data())),
                      static_cast<std::uint32_t>(conf_s.size()), &so_client)
                  == PYLOROS_OK
                  && so_client > 0U && so_client <= static_cast<std::uintptr_t>(INT64_MAX),
              "dynamic library client open failed");
        pyloros_attempt_t so_attempt = 0;
        check(fn_start(so_client, &start, &so_attempt) == PYLOROS_OK
                  && so_attempt > 0U && so_attempt <= static_cast<std::uintptr_t>(INT64_MAX),
              "dynamic library attempt start failed");

        const auto poll_shared = [&](pyloros_attempt_t handle) {
            return poll_until_state(handle, [](pyloros_state_t state) { return state != PYLOROS_PENDING; },
                                    5s, fn_poll);
        };
        check(poll_shared(so_attempt).state == PYLOROS_PROMPT, "dynamic library did not reach PROMPT");

        // Close the caller's module handle WHILE the worker thread is still active inside the shared library!
        // Rely EXCLUSIVELY on internal pin_library_once() — never pin from the test before unloading.
#ifdef _WIN32
        check(::FreeLibrary(dll) != 0, "FreeLibrary failed");
        HMODULE still_loaded = nullptr;
        check(::GetModuleHandleExW(
                  GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, dll_path_w.c_str(), &still_loaded)
                      != 0
                  && still_loaded == dll,
              "pyloros.dll was not self-pinned across FreeLibrary while worker active");
#else
        check(::dlclose(so) == 0, "dlclose failed");
        void* pinned = ::dlopen(PYLOROS_SHARED_LIB_PATH, RTLD_NOW | RTLD_NOLOAD);
        check(pinned != nullptr, "libpyloros was not self-pinned across dlclose while worker active");
        check(::dlclose(pinned) == 0, "dlclose pinned check failed");
#endif

        // Complete the live attempt after unload -> proves library code stayed mapped and functional!
        auto p = make_prompt();
        check(fn_get(so_attempt, &p) == PYLOROS_OK, "dynamic library get_prompt failed");
        check(fn_ack(so_attempt, p.prompt_id) == PYLOROS_OK, "dynamic library ack failed");
        {
            std::lock_guard<std::mutex> lock(dl_mu);
            check(std::string_view(reinterpret_cast<const char*>(p.comparison_code), p.code_size)
                      == comparison_code, "proxy and dynamic library client comparison codes differ");
            release_dl_server = true;
        }
        dl_cv.notify_all();
        auto res = poll_shared(so_attempt);
        check(res.state == PYLOROS_VERIFIED && res.key_index == 0U && res.flags == 0U,
              "dynamic library real E2E after unload did not verify cleanly");
        check(fn_rel_a(so_attempt) == PYLOROS_OK, "dynamic library rel_a");

        // Run a second attempt through the already-pinned shared library (exercises pin_library_once fast-path).
        pyloros_attempt_t so_attempt2 = 0;
        check(fn_start(so_client, &start, &so_attempt2) == PYLOROS_OK, "dynamic library 2nd attempt start failed");
        check(poll_shared(so_attempt2).state == PYLOROS_PROMPT, "dynamic library 2nd attempt did not reach PROMPT");
        auto p2 = make_prompt();
        check(fn_get(so_attempt2, &p2) == PYLOROS_OK, "dynamic library 2nd get_prompt failed");
        check(fn_ack(so_attempt2, p2.prompt_id) == PYLOROS_OK, "dynamic library 2nd ack failed");
        {
            std::lock_guard<std::mutex> lock(dl_mu);
            release_dl_server = true;
        }
        dl_cv.notify_all();
        res = poll_shared(so_attempt2);
        check(res.state == PYLOROS_VERIFIED && res.key_index == 0U && res.flags == 0U,
              "dynamic library 2nd attempt did not verify cleanly");
        check(fn_rel_a(so_attempt2) == PYLOROS_OK, "dynamic library rel_a 2");

        // A disjoint request must be denied before a third prompt, reservation or signature.
        pyloros_key_v1 visa{};
        visa.profile = PYLOROS_PROFILE_VISA_FDDA;
        visa.public_key_pem = make_bytes(keys.emv0.pem);
        auto denied_start = start;
        denied_start.keys = &visa;
        denied_start.key_count = 1;
        denied_start.allowed_profiles = visa.profile;
        pyloros_attempt_t denied = 0;
        check(fn_start(so_client, &denied_start, &denied) == PYLOROS_OK, "dynamic library profile denial start");
        res = poll_shared(denied);
        check(res.state == PYLOROS_PROFILE_DENIED && res.key_index == PYLOROS_NO_KEY
                  && res.profile == 0U && res.flags == 0U && handler_calls.load() == 2U,
              "v3 proxy did not reject disjoint profiles before reservation");
        check(fn_rel_a(denied) == PYLOROS_OK, "dynamic library denied attempt release");

        check(fn_close_c(so_client, 2000) == PYLOROS_OK, "dynamic library close_c");
        check(fn_rel_c(so_client) == PYLOROS_OK, "dynamic library rel_c");

#ifndef _WIN32
        // AFTER proving self-pinning above, exercise c_api_test's own pin_dlopen_path twice (both CAS branches).
        check(c_api::pin_dlopen_path(PYLOROS_SHARED_LIB_PATH), "pin_dlopen_path 1st call returned false");
        check(c_api::pin_dlopen_path(PYLOROS_SHARED_LIB_PATH), "pin_dlopen_path 2nd call returned false");
#endif
    }
}

// ---------------------------------------------------------------------------
// 10. Subprocess tests: process exit with active worker & OpenSSL config isolation
// ---------------------------------------------------------------------------
std::string g_self_exe_path;

std::string read_text_file(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    check(in.is_open(), "Failed to open " + path_to_utf8(p));
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

struct SharedAbiFunctions {
    using AbiFn = uint32_t (PYLOROS_CALL*)();
    using OpenFn = pyloros_rc_t (PYLOROS_CALL*)(const uint8_t*, uint32_t, pyloros_client_t*);
    using StartFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t, const pyloros_start_v1*, pyloros_attempt_t*);
    using PollFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, pyloros_result_v1*);
    using GetPromptFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, pyloros_prompt_v1*);
    using AckFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t, uint64_t);
    using RelAttemptFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_attempt_t);
    using CloseClientFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t, uint32_t);
    using RelClientFn = pyloros_rc_t (PYLOROS_CALL*)(pyloros_client_t);

#ifdef _WIN32
    HMODULE handle{nullptr};
    std::wstring path_w;
#else
    void* handle{nullptr};
    std::string path_s;
#endif
    AbiFn abi{nullptr};
    OpenFn open{nullptr};
    StartFn start{nullptr};
    PollFn poll{nullptr};
    GetPromptFn get_prompt{nullptr};
    AckFn ack{nullptr};
    RelAttemptFn rel_attempt{nullptr};
    CloseClientFn close_client{nullptr};
    RelClientFn rel_client{nullptr};

    explicit SharedAbiFunctions(const std::string& lib_path)
    {
#ifdef _WIN32
        path_w = utf8_to_wide(lib_path);
        handle = ::LoadLibraryW(path_w.c_str());
        check(handle != nullptr, "Child LoadLibraryW failed for " + lib_path);
        abi = load_dll_symbol<AbiFn>(handle, "pyloros_abi_version");
        open = load_dll_symbol<OpenFn>(handle, "pyloros_client_open_remote");
        start = load_dll_symbol<StartFn>(handle, "pyloros_attempt_start");
        poll = load_dll_symbol<PollFn>(handle, "pyloros_attempt_poll");
        get_prompt = load_dll_symbol<GetPromptFn>(handle, "pyloros_attempt_get_prompt");
        ack = load_dll_symbol<AckFn>(handle, "pyloros_attempt_ack_prompt");
        rel_attempt = load_dll_symbol<RelAttemptFn>(handle, "pyloros_attempt_release");
        close_client = load_dll_symbol<CloseClientFn>(handle, "pyloros_client_close");
        rel_client = load_dll_symbol<RelClientFn>(handle, "pyloros_client_release");
#else
        path_s = lib_path;
        handle = ::dlopen(lib_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        check(handle != nullptr, "Child dlopen failed for " + lib_path);
        auto sym = [&](const char* name) {
            void* p = ::dlsym(handle, name);
            check(p != nullptr, std::string("Child dlsym failed for ") + name);
            return p;
        };
        abi = reinterpret_cast<AbiFn>(sym("pyloros_abi_version"));
        open = reinterpret_cast<OpenFn>(sym("pyloros_client_open_remote"));
        start = reinterpret_cast<StartFn>(sym("pyloros_attempt_start"));
        poll = reinterpret_cast<PollFn>(sym("pyloros_attempt_poll"));
        get_prompt = reinterpret_cast<GetPromptFn>(sym("pyloros_attempt_get_prompt"));
        ack = reinterpret_cast<AckFn>(sym("pyloros_attempt_ack_prompt"));
        rel_attempt = reinterpret_cast<RelAttemptFn>(sym("pyloros_attempt_release"));
        close_client = reinterpret_cast<CloseClientFn>(sym("pyloros_client_close"));
        rel_client = reinterpret_cast<RelClientFn>(sym("pyloros_client_release"));
#endif
    }

    void unload_and_verify_pinned()
    {
#ifdef _WIN32
        check(::FreeLibrary(handle) != 0, "Child FreeLibrary failed");
        HMODULE still_loaded = nullptr;
        check(::GetModuleHandleExW(
                  GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, path_w.c_str(), &still_loaded)
                      != 0
                  && still_loaded == handle,
              "Child pyloros.dll was not self-pinned");
#else
        check(::dlclose(handle) == 0, "Child dlclose failed");
        void* pinned = ::dlopen(path_s.c_str(), RTLD_NOW | RTLD_NOLOAD);
        check(pinned != nullptr, "Child libpyloros was not self-pinned");
        check(::dlclose(pinned) == 0, "Child dlclose pinned check failed");
#endif
        handle = nullptr;
    }
};

int run_child_exit_active_worker(const std::string& lib_path,
                                 const std::string& conf_path,
                                 const std::string& pem_path)
{
    SharedAbiFunctions lib(lib_path);
    check(lib.abi() == PYLOROS_ABI_V1_0, "Child ABI mismatch");
    pyloros_client_t client = 0;
    check(lib.open(static_cast<const std::uint8_t*>(static_cast<const void*>(conf_path.data())),
                   static_cast<std::uint32_t>(conf_path.size()), &client)
              == PYLOROS_OK
              && client != 0,
          "Child client_open_remote failed");

    const std::string pem = read_text_file(std::filesystem::path(pem_path));
    const std::string account = "exit-worker-user";
    pyloros_key_v1 key{};
    key.profile = PYLOROS_PROFILE_PIV_P256;
    key.public_key_pem = make_bytes(pem);
    pyloros_start_v1 start{};
    start.struct_size = sizeof(start);
    start.account_utf8 = make_bytes(account);
    start.keys = &key;
    start.key_count = 1;
    start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

    pyloros_attempt_t attempt = 0;
    check(lib.start(client, &start, &attempt) == PYLOROS_OK && attempt != 0,
          "Child attempt_start failed");
    const auto res = poll_until_state(
        attempt, [](pyloros_state_t s) { return s != PYLOROS_PENDING; }, 5s, lib.poll);
    check(res.state == PYLOROS_PROMPT, "Child attempt did not reach PROMPT");

    // Unload caller handle while worker is active, then exit(0) WITHOUT pyloros_client_close!
    lib.unload_and_verify_pinned();
    return 0;
}

int run_child_openssl_conf_probe(const std::string& lib_path,
                                 const std::string& conf_path,
                                 const std::string& pem_path,
                                 bool expect_isolated,
                                 bool host_first)
{
    if (expect_isolated && host_first) {
        // Host-first order: host OpenSSL initializes with poisoned OPENSSL_CONF and fails,
        // yet pyloros.dll's private copy must still initialize and verify cleanly afterward.
        EvpPkeyPtr host_key(EVP_EC_gen("prime256v1"));
        check(host_key == nullptr,
              "Host OpenSSL did not observe poisoned OPENSSL_CONF before SDK open");
    }

    SharedAbiFunctions lib(lib_path);
    check(lib.abi() == PYLOROS_ABI_V1_0, "Child probe ABI mismatch");

    pyloros_client_t client = 0;
    const auto open_rc = lib.open(
        static_cast<const std::uint8_t*>(static_cast<const void*>(conf_path.data())),
        static_cast<std::uint32_t>(conf_path.size()), &client);
    if (!expect_isolated) {
        // Positive control for shared-OpenSSL development builds: poisoned OPENSSL_CONF / OPENSSL_MODULES
        // must affect OpenSSL initialization so the negative control in packaged builds is meaningful.
        check(open_rc == PYLOROS_E_CONFIG && client == 0,
              "Positive control failed: shared OpenSSL ignored poisoned OPENSSL_CONF");
        return 0;
    }

    check(open_rc == PYLOROS_OK && client != 0,
          "Private static OpenSSL failed under poisoned OPENSSL_CONF / OPENSSL_MODULES");
    const std::string pem = read_text_file(std::filesystem::path(pem_path));
    const std::string account = "openssl-isolation-user";
    pyloros_key_v1 key{};
    key.profile = PYLOROS_PROFILE_PIV_P256;
    key.public_key_pem = make_bytes(pem);
    pyloros_start_v1 start{};
    start.struct_size = sizeof(start);
    start.account_utf8 = make_bytes(account);
    start.keys = &key;
    start.key_count = 1;
    start.allowed_profiles = PYLOROS_PROFILE_PIV_P256;

    pyloros_attempt_t attempt = 0;
    check(lib.start(client, &start, &attempt) == PYLOROS_OK && attempt != 0,
          "Isolated probe attempt_start failed");
    const auto prompt_res = poll_until_state(
        attempt, [](pyloros_state_t s) { return s != PYLOROS_PENDING; }, 5s, lib.poll);
    check(prompt_res.state == PYLOROS_PROMPT, "Isolated probe did not reach PROMPT");
    auto prompt = make_prompt();
    check(lib.get_prompt(attempt, &prompt) == PYLOROS_OK, "Isolated probe get_prompt failed");
    check(lib.ack(attempt, prompt.prompt_id) == PYLOROS_OK, "Isolated probe ack failed");
    const auto final_res = poll_until_state(
        attempt, [](pyloros_state_t s) { return s >= 100; }, 5s, lib.poll);
    check(final_res.state == PYLOROS_VERIFIED && final_res.key_index == 0U
              && (final_res.flags & ~PYLOROS_RESULT_RESPONSE_BEFORE_ACK) == 0U,
          "Isolated probe did not verify cleanly");
    check(lib.rel_attempt(attempt) == PYLOROS_OK, "Isolated probe release attempt");
    check(lib.close_client(client, 2000) == PYLOROS_OK, "Isolated probe close client");
    check(lib.rel_client(client) == PYLOROS_OK, "Isolated probe release client");

    if (!host_first) {
        // SDK-first order: host OpenSSL copy (linked into the child executable separately from
        // the library's hidden private copy) must still observe OPENSSL_CONF after SDK work.
        EvpPkeyPtr host_key(EVP_EC_gen("prime256v1"));
        check(host_key == nullptr,
              "Host OpenSSL did not retain its own OPENSSL_CONF after isolated SDK attempt");
    }
    return 0;
}

#ifdef _WIN32
std::wstring quote_win_arg(const std::wstring& arg)
{
    std::wstring out = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2U + 1U, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            backslashes = 0;
            out.push_back(ch);
        }
    }
    out.append(backslashes * 2U, L'\\');
    out.push_back(L'"');
    return out;
}

struct ScopedWinEnvVar {
    std::wstring name;
    bool had_value{false};
    std::wstring old_value;

    ScopedWinEnvVar(std::wstring var_name, const std::wstring& new_value)
        : name(std::move(var_name))
    {
        const DWORD needed = ::GetEnvironmentVariableW(name.c_str(), nullptr, 0);
        if (needed > 0) {
            had_value = true;
            old_value.resize(needed);
            const DWORD written = ::GetEnvironmentVariableW(name.c_str(), old_value.data(), needed);
            old_value.resize(written);
        }
        check(::SetEnvironmentVariableW(name.c_str(), new_value.c_str()) != 0, "SetEnvironmentVariableW failed");
    }

    ~ScopedWinEnvVar()
    {
        static_cast<void>(::SetEnvironmentVariableW(name.c_str(), had_value ? old_value.c_str() : nullptr));
    }

    ScopedWinEnvVar(const ScopedWinEnvVar&) = delete;
    ScopedWinEnvVar& operator=(const ScopedWinEnvVar&) = delete;
};

int run_subprocess_with_timeout(const std::vector<std::string>& args,
                                const std::map<std::string, std::string>& env_overrides,
                                std::chrono::milliseconds timeout)
{
    std::wstring exe_w(32768, L'\0');
    const DWORD exe_len = ::GetModuleFileNameW(nullptr, exe_w.data(), static_cast<DWORD>(exe_w.size()));
    check(exe_len > 0 && exe_len < exe_w.size(), "GetModuleFileNameW failed");
    exe_w.resize(exe_len);

    std::wstring cmdline = quote_win_arg(exe_w);
    for (const auto& arg : args) {
        cmdline.push_back(L' ');
        cmdline.append(quote_win_arg(utf8_to_wide(arg)));
    }

    std::vector<std::unique_ptr<ScopedWinEnvVar>> env_guards;
    env_guards.reserve(env_overrides.size());
    for (const auto& [k, v] : env_overrides) {
        env_guards.push_back(std::make_unique<ScopedWinEnvVar>(utf8_to_wide(k), utf8_to_wide(v)));
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    const BOOL started = ::CreateProcessW(
        exe_w.c_str(), cmdline.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
    env_guards.clear();
    check(started != 0, "CreateProcessW failed");

    const DWORD wait_rc = ::WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout.count()));
    if (wait_rc != WAIT_OBJECT_0) {
        static_cast<void>(::TerminateProcess(pi.hProcess, 1));
        static_cast<void>(::WaitForSingleObject(pi.hProcess, 2000));
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
        throw std::runtime_error("Subprocess timed out");
    }
    DWORD exit_code = 1;
    check(::GetExitCodeProcess(pi.hProcess, &exit_code) != 0, "GetExitCodeProcess failed");
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return static_cast<int>(exit_code);
}
#else
int run_subprocess_with_timeout(const std::vector<std::string>& args,
                                const std::map<std::string, std::string>& env_overrides,
                                std::chrono::milliseconds timeout)
{
    std::vector<std::string> argv_storage;
    argv_storage.reserve(args.size() + 1U);
    argv_storage.push_back(g_self_exe_path);
    for (const auto& arg : args) {
        argv_storage.push_back(arg);
    }
    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size() + 1U);
    for (auto& item : argv_storage) {
        argv_ptrs.push_back(item.data());
    }
    argv_ptrs.push_back(nullptr);

    std::map<std::string, std::string> env_map;
#ifdef __APPLE__
    char** raw_env = *_NSGetEnviron();
#else
    char** raw_env = environ;
#endif
    if (raw_env != nullptr) {
        for (char** p = raw_env; *p != nullptr; ++p) {
            const std::string_view entry(*p);
            const auto eq = entry.find('=');
            if (eq != std::string_view::npos) {
                env_map[std::string(entry.substr(0, eq))] = std::string(entry.substr(eq + 1U));
            }
        }
    }
    for (const auto& [k, v] : env_overrides) {
        if (k == "ASAN_OPTIONS" && env_map.contains(k) && !env_map[k].empty()) {
            env_map[k] += ":" + v;
        } else {
            env_map[k] = v;
        }
    }
    std::vector<std::string> env_storage;
    env_storage.reserve(env_map.size());
    for (const auto& [k, v] : env_map) {
        env_storage.push_back(k + "=" + v);
    }
    std::vector<char*> env_ptrs;
    env_ptrs.reserve(env_storage.size() + 1U);
    for (auto& item : env_storage) {
        env_ptrs.push_back(item.data());
    }
    env_ptrs.push_back(nullptr);

    const pid_t pid = ::fork();
    check(pid >= 0, "fork failed");
    if (pid == 0) {
        ::execve(g_self_exe_path.c_str(), argv_ptrs.data(), env_ptrs.data());
        ::_exit(127);
    }

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    int status = 0;
    for (;;) {
        const pid_t got = ::waitpid(pid, &status, WNOHANG);
        if (got == pid) {
            return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
        }
        check(got == 0, "waitpid failed");
        if (std::chrono::steady_clock::now() >= deadline) {
            static_cast<void>(::kill(pid, SIGKILL));
            static_cast<void>(::waitpid(pid, &status, 0));
            throw std::runtime_error("Subprocess timed out");
        }
        std::this_thread::sleep_for(10ms);
    }
}
#endif

void test_subprocess_exit_and_openssl_isolation(const KeyBundle& keys, const PkiFixtures& pki)
{
    TempDir dir;
    write_file_mode(dir.path / "ca.pem", pki.ca.cert_pem, 0644);
    write_file_mode(dir.path / "client.pem", pki.client.cert_pem, 0644);
    write_file_mode(dir.path / "client.key", pki.client.key_pem, 0600);
    const auto pem_path = dir.path / "piv0.pub.pem";
    write_file_mode(pem_path, keys.piv0.pem, 0644);

    // 10a. Subprocess exits (exit 0) while a worker is actively blocked in libpyloros (no client_close).
    {
        std::mutex mu;
        std::condition_variable cv;
        bool stop_handler = false;

        rr::ClientAllowlist allowlist;
        allowlist.enroll(rr::certificate_sha256_pem(pki.client.cert_pem), "exit-client");
        rt::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.credentials = pki.server_creds();
        srv_cfg.allowed_token_kinds = rr::token_kind_mask_piv_p256;
        rt::RemoteReaderServer server(srv_cfg, allowlist, rt::with_approval,
            [&](const rt::ApprovalRequest& request) -> rt::ProxyResponse {
                static_cast<void>(request.on_reserved(5000ms));
                std::unique_lock<std::mutex> lock(mu);
                cv.wait_for(lock, 5s, [&] { return stop_handler; });
                return {503, "Service Unavailable", std::nullopt};
            });
        server.start();

        const auto conf = dir.path / "exit_worker.conf";
        write_file_mode(
            conf,
            "connect_host = 127.0.0.1\nport = " + std::to_string(server.bound_port())
                + "\nserver_dns_name = reader.capi.internal\n"
                + "host_header = " + server.expected_host_header() + "\n"
                + "ca_cert = " + (dir.path / "ca.pem").string() + "\n"
                + "client_cert = " + (dir.path / "client.pem").string() + "\n"
                + "client_key = " + (dir.path / "client.key").string() + "\n"
                + "timeout_ms = 5000\n",
            0644);

        std::map<std::string, std::string> child_env;
        // Live abandoned worker intentionally retains heap allocations at exit(0); keep ASan memory checks on.
        child_env["ASAN_OPTIONS"] = "detect_leaks=0";
        const int rc = run_subprocess_with_timeout(
            {"--child-exit-active-worker", PYLOROS_SHARED_LIB_PATH, path_to_utf8(conf), path_to_utf8(pem_path)},
            child_env, 10000ms);
        {
            std::lock_guard<std::mutex> lock(mu);
            stop_handler = true;
        }
        cv.notify_all();
        server.stop();
        check(rc == 0, "Subprocess with active worker failed to exit(0) cleanly (rc=" + std::to_string(rc) + ")");
    }

    // 10b. Positive/negative control for OPENSSL_CONF & OPENSSL_MODULES isolation.
    {
        const auto poison_conf = dir.path / "poison_openssl.cnf";
        const auto empty_modules = dir.path / "no_modules";
        std::filesystem::create_directory(empty_modules);
        write_file_mode(
            poison_conf,
            "config_diagnostics = 1\n"
            "openssl_conf = openssl_init\n\n"
            "[openssl_init]\n"
            "providers = provider_sect\n\n"
            "[provider_sect]\n"
            "pyloros_nonexistent_provider = nonexistent_sect\n\n"
            "[nonexistent_sect]\n"
            "activate = 1\n",
            0644);

        rr::ClientAllowlist allowlist;
        allowlist.enroll(rr::certificate_sha256_pem(pki.client.cert_pem), "iso-client");
        rt::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.credentials = pki.server_creds();
        srv_cfg.allowed_token_kinds = rr::token_kind_mask_piv_p256;
        rt::RemoteReaderServer server(srv_cfg, allowlist, rt::with_approval,
            [&](const rt::ApprovalRequest& request) -> rt::ProxyResponse {
                check(request.on_reserved(5000ms), "iso proxy reservation failed");
                return {200, "OK", keys.piv0.sign(request.challenge)};
            });
        server.start();

        const auto conf = dir.path / "iso.conf";
        write_file_mode(
            conf,
            "connect_host = 127.0.0.1\nport = " + std::to_string(server.bound_port())
                + "\nserver_dns_name = reader.capi.internal\n"
                + "host_header = " + server.expected_host_header() + "\n"
                + "ca_cert = " + (dir.path / "ca.pem").string() + "\n"
                + "client_cert = " + (dir.path / "client.pem").string() + "\n"
                + "client_key = " + (dir.path / "client.key").string() + "\n"
                + "timeout_ms = 5000\n",
            0644);

        std::map<std::string, std::string> child_env;
        child_env["OPENSSL_CONF"] = path_to_utf8(poison_conf);
        child_env["OPENSSL_MODULES"] = path_to_utf8(empty_modules);
#ifdef PYLOROS_PRIVATE_OPENSSL
        const int rc_sdk_first = run_subprocess_with_timeout(
            {"--child-openssl-conf", PYLOROS_SHARED_LIB_PATH, path_to_utf8(conf),
             path_to_utf8(pem_path), "1", "0"},
            child_env, 10000ms);
        check(rc_sdk_first == 0,
              "OpenSSL config isolation probe (SDK-first) failed (rc=" + std::to_string(rc_sdk_first) + ")");
        const int rc_host_first = run_subprocess_with_timeout(
            {"--child-openssl-conf", PYLOROS_SHARED_LIB_PATH, path_to_utf8(conf),
             path_to_utf8(pem_path), "1", "1"},
            child_env, 10000ms);
        server.stop();
        check(rc_host_first == 0,
              "OpenSSL config isolation probe (host-first) failed (rc=" + std::to_string(rc_host_first) + ")");
#else
        const int rc = run_subprocess_with_timeout(
            {"--child-openssl-conf", PYLOROS_SHARED_LIB_PATH, path_to_utf8(conf),
             path_to_utf8(pem_path), "0", "0"},
            child_env, 10000ms);
        server.stop();
        check(rc == 0, "OpenSSL config positive-control probe failed (rc=" + std::to_string(rc) + ")");
#endif
    }
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc > 0 && argv[0] != nullptr) {
            g_self_exe_path = argv[0];
        }
        if (argc == 5 && std::string_view(argv[1]) == "--child-exit-active-worker") {
            return run_child_exit_active_worker(argv[2], argv[3], argv[4]);
        }
        if (argc == 7 && std::string_view(argv[1]) == "--child-openssl-conf") {
            return run_child_openssl_conf_probe(
                argv[2], argv[3], argv[4], std::string_view(argv[5]) == "1", std::string_view(argv[6]) == "1");
        }
        if (argc == 2 && std::string_view(argv[1]) == "--only-subprocess-openssl") {
            rt::detail::ensure_socket_runtime();
            const KeyBundle keys;
            const PkiFixtures pki;
            test_subprocess_exit_and_openssl_isolation(keys, pki);
            wait_workers_zero();
            return 0;
        }

        rt::detail::ensure_socket_runtime();
        const KeyBundle keys;
        const PkiFixtures pki;
        test_helpers_and_validation(keys, pki);
        test_config_and_file_security(pki);
        test_all_cases_json(keys, pki);
        test_integration_and_races(keys, pki);
        test_real_mtls_v3_transport(keys, pki);
        test_subprocess_exit_and_openssl_isolation(keys, pki);
        wait_workers_zero();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
