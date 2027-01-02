#include "pyloros/hello_protocol.hpp"

#include "hello_pipe_io.hpp"
#include "tpm_test_fixture.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
namespace hp = pyloros::hello_protocol;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;
namespace hello = pyloros::hello;
namespace op = pyloros::operation;
namespace pki = pyloros::pki;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throws(Fn&& fn, std::string_view needle, const char* message)
{
    try {
        static_cast<void>(fn());
    } catch (const std::exception& error) {
        check(std::string_view(error.what()).find(needle) != std::string_view::npos, message);
        return;
    }
    throw std::runtime_error(message);
}

hello::Bytes to_bytes(std::string_view text)
{
    hello::Bytes out(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(text[i]);
    }
    return out;
}

struct HelloTestKey {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> pkey{nullptr, EVP_PKEY_free};
    pyloros::piv::P256PublicKey public_key{};

    HelloTestKey()
    {
        pkey.reset(EVP_EC_gen("prime256v1"));
        check(pkey != nullptr, "Failed to generate P-256 test key");
        OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
        check(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1,
              "Failed to serialize P-256 test public key");
        const char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        check(len > 0, "Empty P-256 test PEM");
        public_key = pyloros::piv::read_public_key_pem(
            std::string_view(data, static_cast<std::size_t>(len)));
    }

    [[nodiscard]] hello::Bytes build_registration_auth_data(
        std::string_view rp_id,
        std::span<const std::uint8_t> credential_id,
        std::uint32_t sign_count = 1) const
    {
        hello::Digest rp_hash{};
        unsigned int md_len = 0;
        check(EVP_Digest(rp_id.data(), rp_id.size(), rp_hash.data(), &md_len, EVP_sha256(), nullptr) == 1,
              "SHA-256 failed");

        hello::Bytes auth;
        auth.insert(auth.end(), rp_hash.begin(), rp_hash.end());
        auth.push_back(hello::registration_flags);
        auth.push_back(static_cast<std::uint8_t>((sign_count >> 24U) & 0xffU));
        auth.push_back(static_cast<std::uint8_t>((sign_count >> 16U) & 0xffU));
        auth.push_back(static_cast<std::uint8_t>((sign_count >> 8U) & 0xffU));
        auth.push_back(static_cast<std::uint8_t>(sign_count & 0xffU));
        for (int i = 0; i < 16; ++i) {
            auth.push_back(static_cast<std::uint8_t>(i));
        }
        auth.push_back(static_cast<std::uint8_t>((credential_id.size() >> 8U) & 0xffU));
        auth.push_back(static_cast<std::uint8_t>(credential_id.size() & 0xffU));
        auth.insert(auth.end(), credential_id.begin(), credential_id.end());

        // Canonical 77-byte COSE P-256 key: {1: 2, 3: -7, -1: 1, -2: x(32), -3: y(32)}
        constexpr std::array<std::uint8_t, 10> prefix{
            0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
        constexpr std::array<std::uint8_t, 3> infix{0x22, 0x58, 0x20};
        auth.insert(auth.end(), prefix.begin(), prefix.end());
        auth.insert(auth.end(), public_key.begin() + 1, public_key.begin() + 33);
        auth.insert(auth.end(), infix.begin(), infix.end());
        auth.insert(auth.end(), public_key.begin() + 33, public_key.begin() + 65);
        return auth;
    }

    [[nodiscard]] std::pair<hello::Bytes, hello::Bytes> sign_webauthn_assertion(
        std::string_view rp_id,
        hello::Ceremony ceremony,
        const hello::Digest& challenge_w,
        std::string_view origin = hello::default_origin,
        std::uint32_t sign_count = 7) const
    {
        hello::Digest rp_hash{};
        unsigned int md_len = 0;
        check(EVP_Digest(rp_id.data(), rp_id.size(), rp_hash.data(), &md_len, EVP_sha256(), nullptr) == 1,
              "RP SHA-256 failed");

        hello::Bytes auth_data(37, 0);
        std::ranges::copy(rp_hash, auth_data.begin());
        auth_data[32] = hello::assertion_flags;
        auth_data[33] = static_cast<std::uint8_t>((sign_count >> 24U) & 0xffU);
        auth_data[34] = static_cast<std::uint8_t>((sign_count >> 16U) & 0xffU);
        auth_data[35] = static_cast<std::uint8_t>((sign_count >> 8U) & 0xffU);
        auth_data[36] = static_cast<std::uint8_t>(sign_count & 0xffU);

        const std::string client_data = hello::build_client_data_json(ceremony, challenge_w, origin);
        hello::Digest client_hash{};
        check(EVP_Digest(client_data.data(), client_data.size(), client_hash.data(), &md_len, EVP_sha256(), nullptr)
                  == 1,
              "clientData SHA-256 failed");

        std::array<std::uint8_t, 69> signed_msg{};
        std::ranges::copy(auth_data, signed_msg.begin());
        std::ranges::copy(client_hash, signed_msg.begin() + 37);

        OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        check(ctx != nullptr && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) == 1,
              "EVP_DigestSignInit failed");
        std::size_t sig_len = 0;
        check(EVP_DigestSign(ctx.get(), nullptr, &sig_len, signed_msg.data(), signed_msg.size()) == 1,
              "EVP_DigestSign size query failed");
        hello::Bytes sig(sig_len);
        check(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, signed_msg.data(), signed_msg.size()) == 1,
              "EVP_DigestSign failed");
        sig.resize(sig_len);
        return {std::move(auth_data), std::move(sig)};
    }
};

// Re-issue a server certificate for an existing server private key under a given CA (for V17).
std::string issue_server_cert_with_existing_key(const pki::KeyPairPem& ca_pair,
                                                std::string_view server_key_pem,
                                                std::string_view dns_san)
{
    OpenSslPtr<BIO, BIO_free> ca_cert_bio(
        BIO_new_mem_buf(ca_pair.cert_pem.data(), static_cast<int>(ca_pair.cert_pem.size())),
        BIO_free);
    OpenSslPtr<X509, X509_free> ca_cert(PEM_read_bio_X509(ca_cert_bio.get(), nullptr, nullptr, nullptr), X509_free);
    OpenSslPtr<BIO, BIO_free> ca_key_bio(
        BIO_new_mem_buf(ca_pair.key_pem.data(), static_cast<int>(ca_pair.key_pem.size())),
        BIO_free);
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> ca_key(
        PEM_read_bio_PrivateKey(ca_key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    OpenSslPtr<BIO, BIO_free> srv_key_bio(
        BIO_new_mem_buf(server_key_pem.data(), static_cast<int>(server_key_pem.size())), BIO_free);
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> srv_key(
        PEM_read_bio_PrivateKey(srv_key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);

    OpenSslPtr<X509, X509_free> cert(X509_new(), X509_free);
    check(ca_cert && ca_key && srv_key && cert, "Failed to load keys for V17 certificate re-issuance");
    check(X509_set_version(cert.get(), 2) == 1, "X509_set_version failed");
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 77);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400 * 30);
    OpenSslPtr<X509_NAME, X509_NAME_free> subj(X509_NAME_new(), X509_NAME_free);
    check(subj != nullptr
              && X509_NAME_add_entry_by_txt(
                     subj.get(), "CN", MBSTRING_ASC,
                     reinterpret_cast<const unsigned char*>(dns_san.data()),
                     static_cast<int>(dns_san.size()), -1, 0) == 1
              && X509_set_subject_name(cert.get(), subj.get()) == 1,
          "set_subject failed");
    check(X509_set_issuer_name(cert.get(), X509_get_subject_name(ca_cert.get())) == 1, "set_issuer failed");
    check(X509_set_pubkey(cert.get(), srv_key.get()) == 1, "set_pubkey failed");

    X509V3_CTX v3{};
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, ca_cert.get(), cert.get(), nullptr, nullptr, 0);
    auto add_ext = [&](int nid, const char* value) {
        OpenSslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
            X509V3_EXT_conf_nid(nullptr, &v3, nid, value), X509_EXTENSION_free);
        check(ext != nullptr && X509_add_ext(cert.get(), ext.get(), -1) == 1, "X509_add_ext failed");
    };
    add_ext(NID_basic_constraints, "critical,CA:FALSE");
    add_ext(NID_key_usage, "critical,digitalSignature");
    add_ext(NID_ext_key_usage, "serverAuth");
    const std::string san = "DNS:" + std::string(dns_san);
    add_ext(NID_subject_alt_name, san.c_str());

    check(X509_sign(cert.get(), ca_key.get(), EVP_sha256()) > 0, "X509_sign failed");
    OpenSslPtr<BIO, BIO_free> out(BIO_new(BIO_s_mem()), BIO_free);
    check(out != nullptr && PEM_write_bio_X509(out.get(), cert.get()) == 1, "PEM_write_bio_X509 failed");
    const char* pem_data = nullptr;
    const long pem_len = BIO_get_mem_data(out.get(), &pem_data);
    check(pem_len > 0, "Empty re-issued PEM");
    return std::string(pem_data, static_cast<std::size_t>(pem_len));
}

void test_http_framing_and_parsing_bounds()
{
    const auto nonce = pyloros::piv::generate_challenge();
    const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/1"};
    const hello::Bytes cred_id{0xaa, 0xbb, 0xcc};
    const hello::Bytes user_handle{0x01, 0x02, 0x03, 0x04};

    // Valid auth request (with and without credential_id), enroll request, confirm request.
    const auto auth_with_cred = hp::format_hello_auth_request("reader.home.internal:8443", nonce, pam_op, cred_id);
    const auto parsed_auth = hp::parse_hello_challenge_request(auth_with_cred.bytes, "reader.home.internal:8443", false);
    check(parsed_auth.valid && parsed_auth.purpose == hp::HelloPurpose::auth
              && parsed_auth.nonce == nonce && parsed_auth.credential_id == cred_id
              && parsed_auth.pam_operation.has_value() && parsed_auth.pam_operation->account == "alice"
              && parsed_auth.operation_digest.bytes == auth_with_cred.operation_digest.bytes,
          "Valid auth request with credential_id did not round-trip");

    const auto auth_no_cred = hp::format_hello_auth_request("reader.home.internal:8443", nonce, pam_op, {});
    const auto parsed_no_cred = hp::parse_hello_challenge_request(auth_no_cred.bytes, "reader.home.internal:8443", false);
    check(parsed_no_cred.valid && parsed_no_cred.credential_id.empty(),
          "Valid auth request without credential_id did not round-trip");

    const auto enroll_req = hp::format_hello_enroll_request("reader.home.internal:8443", nonce, "alice", user_handle);
    const auto parsed_enroll = hp::parse_hello_challenge_request(enroll_req.bytes, "reader.home.internal:8443", false);
    check(parsed_enroll.valid && parsed_enroll.purpose == hp::HelloPurpose::enroll
              && parsed_enroll.enroll_account == "alice" && parsed_enroll.user_handle == user_handle,
          "Valid enroll request did not round-trip");

    const auto confirm_req = hp::format_hello_confirm_request("reader.home.internal:8443", nonce, "alice", cred_id);
    // E5: standalone confirm (allow_confirm = false) MUST be rejected!
    check(!hp::parse_hello_challenge_request(confirm_req.bytes, "reader.home.internal:8443", false).valid,
          "Standalone confirm request must be rejected when allow_confirm is false");
    const auto parsed_confirm = hp::parse_hello_challenge_request(confirm_req.bytes, "reader.home.internal:8443", true);
    check(parsed_confirm.valid && parsed_confirm.purpose == hp::HelloPurpose::confirm
              && parsed_confirm.enroll_account == "alice" && parsed_confirm.credential_id == cred_id,
          "Valid confirm request did not round-trip when allow_confirm is true");

    // Formatter input guards.
    expect_throws([&] { static_cast<void>(hp::format_hello_auth_request("", nonce, pam_op, cred_id)); },
                  "Invalid Host header", "Empty Host accepted in auth");
    const hello::Bytes huge_cred(hello::max_credential_id_size + 1, 0x01);
    expect_throws([&] { static_cast<void>(hp::format_hello_auth_request("h:1", nonce, pam_op, huge_cred)); },
                  "credential ID", "Oversized credential ID accepted in auth");
    expect_throws([&] { static_cast<void>(hp::format_hello_enroll_request("", nonce, "alice", user_handle)); },
                  "Invalid Host header", "Empty Host accepted in enroll");
    expect_throws([&] { static_cast<void>(hp::format_hello_enroll_request("h:1", nonce, "alice", {})); },
                  "user handle", "Empty user_handle accepted in enroll");
    const hello::Bytes huge_handle(hello::max_user_handle_size + 1, 0x02);
    expect_throws([&] { static_cast<void>(hp::format_hello_enroll_request("h:1", nonce, "alice", huge_handle)); },
                  "user handle", "Oversized user_handle accepted in enroll");
    expect_throws([&] { static_cast<void>(hp::format_hello_confirm_request("", nonce, "alice", cred_id)); },
                  "Invalid Host header", "Empty Host accepted in confirm");
    expect_throws([&] { static_cast<void>(hp::format_hello_confirm_request("h:1", nonce, "alice", {})); },
                  "credential ID", "Empty credential_id accepted in confirm");
    expect_throws([&] { static_cast<void>(hp::format_hello_confirm_request("h:1", nonce, "alice", huge_cred)); },
                  "credential ID", "Oversized credential_id accepted in confirm");

    // Parser rejection branches (A16).
    const std::string body32(32, 'N');
    for (const std::string& bad_req : std::vector<std::string>{
             std::string("not-http"),
             std::string("POST /v1/pyloros/challenge HTTP/1.1\r\n\r\n"),
             "GET /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: wrong:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 4\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Transfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Token-Kinds: piv-p256\r\nContent-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Content-Type: text/plain\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 31\r\n\r\n" + std::string(31, 'N'),
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: bogus\r\nX-Pyloros-Operation: 01020205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             // Odd-length, out-of-range ('/', 'g'), or uppercase hex operation/credential/user-handle headers:
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: 123\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: /0\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: 0g\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: 01020205616C696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             // auth with user-handle header:
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Hello-User-Handle: 0102\r\n"
             "X-Pyloros-Operation: 010101047375646f0205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             // enroll with credential header or missing user-handle:
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Hello-Credential: 0102\r\n"
             "X-Pyloros-Operation: 01020205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: 01020205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             // confirm with user-handle or missing credential:
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: confirm\r\nX-Pyloros-Hello-User-Handle: 0102\r\n"
             "X-Pyloros-Operation: 01020205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "X-Pyloros-Hello-Purpose: confirm\r\nX-Pyloros-Operation: 01020205616c696365\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             // Duplicate header or bad header line or oversized HTTP message:
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nHost: h:1\r\nX-Pyloros-Protocol: 5\r\n"
             "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32,
             "POST /v1/pyloros/challenge HTTP/1.1\r\nBadHeaderWithoutColon\r\n\r\n",
             "POST /v1/pyloros/challenge HTTP/1.1\r\nBad Header: x\r\n\r\n",
             "POST /v1/pyloros/challenge HTTP/1.1\r\nBad{Header: x\r\n\r\n",
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h:1\r\nX-Custom-1: x\r\n\r\n",
             "POST /v1/pyloros/challenge HTTP/1.1\r\nHost: h\x01\r\n\r\n",
             std::string(rr::max_http_message_size + 1, 'X'),
         }) {
        check(!hp::parse_hello_challenge_request(to_bytes(bad_req), "h:1", true).valid,
              "Malformed Protocol 5 request was accepted");
    }

    // Stage responses (asserted, registered keep-alive, confirmed).
    const hello::Bytes sample_payload{0x10, 0x20, 0x30};
    for (const auto stage : {hp::HelloResponseStage::asserted,
                             hp::HelloResponseStage::registered,
                             hp::HelloResponseStage::confirmed}) {
        const bool close_conn = (stage != hp::HelloResponseStage::registered);
        const auto raw = hp::format_hello_stage_response(stage, sample_payload, close_conn);
        const auto parsed = hp::parse_hello_stage_response(raw);
        check(parsed.stage == stage && parsed.payload == sample_payload,
              "Hello stage response did not round-trip");
    }
    expect_throws([&] { static_cast<void>(hp::format_hello_stage_response(hp::HelloResponseStage::asserted, {})); },
                  "Empty Protocol 5 response payload", "Empty stage response accepted");
    const hello::Bytes huge_payload(rr::max_http_message_size, 0x42);
    expect_throws([&] { static_cast<void>(hp::format_hello_stage_response(hp::HelloResponseStage::asserted, huge_payload)); },
                  "Oversized", "Oversized stage response accepted");

    for (const std::string& bad_resp : {
             std::string("HTTP/1.1 500 Internal Server Error\r\nX-Pyloros-Protocol: 5\r\nContent-Length: 0\r\n\r\n"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 4\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: 1\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: text/plain\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: 1\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nTransfer-Encoding: chunked\r\n"
                         "Content-Type: application/octet-stream\r\nX-Pyloros-Hello-Stage: asserted\r\n"
                         "Content-Length: 1\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: unknown\r\nContent-Length: 1\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: 0\r\n\r\n"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: 2\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: +1\r\n\r\nX"),
             std::string("HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nContent-Type: application/octet-stream\r\n"
                         "X-Pyloros-Hello-Stage: asserted\r\nContent-Length: 1a\r\n\r\nX"),
         }) {
        expect_throws([&] { static_cast<void>(hp::parse_hello_stage_response(to_bytes(bad_resp))); },
                      "", "Malformed stage response accepted");
    }
}

void test_pending_attempt_verification_rules()
{
    const HelloTestKey enrolled_key;
    const HelloTestKey other_key;
    hello::Digest spki{};
    spki.fill(0x5a);
    const hello::Bytes cred_id{0x11, 0x22, 0x33, 0x44};
    const hello::Bytes user_handle{0xaa, 0xbb, 0xcc, 0xdd};
    const auto nonce = pyloros::piv::generate_challenge();
    const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/0"};
    const auto op_digest = op::digest(op::encode(pam_op));
    const auto bound_c = op::bind_challenge(nonce, op_digest);
    hello::ExporterOutput exporter{};
    exporter.fill(0x7e);
    const auto challenge_w = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter);
    const auto [auth_data, sig] = enrolled_key.sign_webauthn_assertion(
        hello::default_rp_id, hello::Ceremony::get, challenge_w, hello::default_origin);

    auto now = std::chrono::steady_clock::time_point{1000s};
    const rr::Clock clock = [&now] { return now; };

    // Constructor input guards.
    expect_throws([&] {
        hp::HelloPendingAttempt("reader.home.internal", "", 1, spki, "pyloros.native.invalid",
                                "https://pyloros.native.invalid", cred_id, user_handle,
                                enrolled_key.public_key, nonce, 5s, clock);
    }, "account", "Empty account accepted");
    expect_throws([&] {
        hp::HelloPendingAttempt("reader.home.internal", "alice", 0, spki, "pyloros.native.invalid",
                                "https://pyloros.native.invalid", cred_id, user_handle,
                                enrolled_key.public_key, nonce, 5s, clock);
    }, "generation", "Zero generation accepted");
    expect_throws([&] {
        hp::HelloPendingAttempt("reader.home.internal", "alice", 1, spki, "pyloros.native.invalid",
                                "https://pyloros.native.invalid", {}, user_handle,
                                enrolled_key.public_key, nonce, 5s, clock);
    }, "Credential ID", "Empty credential ID accepted");
    expect_throws([&] {
        hp::HelloPendingAttempt("reader.home.internal", "alice", 1, spki, "pyloros.native.invalid",
                                "https://pyloros.native.invalid", cred_id, {},
                                enrolled_key.public_key, nonce, 5s, clock);
    }, "User handle", "Empty user handle accepted");
    expect_throws([&] {
        hp::HelloPendingAttempt("reader.home.internal", "alice", 1, spki, "pyloros.native.invalid",
                                "https://pyloros.native.invalid", cred_id, user_handle,
                                enrolled_key.public_key, nonce, 0s, clock);
    }, "positive", "Zero lifetime accepted");

    // Happy path + getters + A9 (empty user_handle accepted when credential_id_requested == true) + A13 replay.
    {
        hp::HelloPendingAttempt attempt(
            "Reader.Home.Internal", "alice", 3, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock,
            [] { return true; });
        check(attempt.expected_server_dns() == "reader.home.internal"
                  && attempt.target_account() == "alice"
                  && attempt.expected_generation() == 3
                  && attempt.expected_server_spki_sha256() == spki
                  && std::ranges::equal(attempt.requested_credential_id(), cred_id)
                  && attempt.nonce() == nonce
                  && attempt.deadline() == now + 5s,
              "HelloPendingAttempt accessors mismatch");

        const hello::WireAssertionProof valid_no_handle{cred_id, {}, auth_data, sig};
        check(attempt.verify(valid_no_handle, "READER.HOME.INTERNAL", op_digest, exporter),
              "Valid assertion without user_handle (requested credential_id) should pass (A9)");
        // A13: second verify on same attempt MUST fail!
        check(!attempt.verify(valid_no_handle, "reader.home.internal", op_digest, exporter),
              "Replayed verify on consumed attempt must fail (A13)");
    }

    // A9: empty user_handle when credential_id_requested == false -> MUST fail!
    {
        hp::HelloPendingAttempt discoverable(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock, {}, false);
        check(discoverable.requested_credential_id().empty(), "Discoverable attempt should omit requested cred");
        check(!discoverable.verify(hello::WireAssertionProof{cred_id, {}, auth_data, sig},
                                   "reader.home.internal", op_digest, exporter),
              "Discoverable assertion without user_handle must fail (A9)");
    }

    // A8: wrong credential_id or wrong key; A9: wrong user_handle; wrong server DNS; A14: late / aborted; A15: recheck.
    {
        const hello::WireAssertionProof valid_proof{cred_id, user_handle, auth_data, sig};

        hp::HelloPendingAttempt wrong_dns(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        check(!wrong_dns.verify(valid_proof, "other.home.internal", op_digest, exporter),
              "Mismatched server DNS must fail");

        hp::HelloPendingAttempt invalid_dns(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        check(!invalid_dns.verify(valid_proof, "", op_digest, exporter),
              "Invalid server DNS must fail closed");

        int post_sig_clock_calls = 0;
        const rr::Clock post_sig_expiry_clock = [&] {
            ++post_sig_clock_calls;
            return post_sig_clock_calls <= 2 ? now : (now + 10s);
        };
        hp::HelloPendingAttempt expired_after_sig(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, post_sig_expiry_clock);
        check(!expired_after_sig.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Attempt expiring during signature verification must fail (A14)");

        hp::HelloPendingAttempt expired(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        now += 6s;
        check(!expired.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Expired attempt must fail (A14)");
        now -= 6s;

        hp::HelloPendingAttempt aborted(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        aborted.abort();
        check(!aborted.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Aborted attempt must fail (A14)");

        // A15: key revoked (recheck returns false) or damaged (recheck throws) during request!
        hp::HelloPendingAttempt revoked_midflight(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock,
            [] { return false; });
        check(!revoked_midflight.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Revoked key during request must fail (A15)");

        hp::HelloPendingAttempt throwing_recheck(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock,
            []() -> bool { throw std::runtime_error("corrupt store"); });
        check(!throwing_recheck.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Throwing recheck during request must fail closed (V15)");

        // A8: wrong credential_id & wrong signing key.
        hp::HelloPendingAttempt wrong_cred(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        check(!wrong_cred.verify(hello::WireAssertionProof{{0x99}, user_handle, auth_data, sig},
                                 "reader.home.internal", op_digest, exporter),
              "Wrong credential ID must fail (A8)");

        hp::HelloPendingAttempt wrong_key(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, other_key.public_key, nonce, 5s, clock);
        check(!wrong_key.verify(valid_proof, "reader.home.internal", op_digest, exporter),
              "Wrong public key must fail (A8)");

        // A9: wrong user_handle.
        hp::HelloPendingAttempt wrong_handle(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        check(!wrong_handle.verify(hello::WireAssertionProof{cred_id, {0xff}, auth_data, sig},
                                   "reader.home.internal", op_digest, exporter),
              "Wrong user handle must fail (A9)");

        // A13: two concurrent threads verifying simultaneously -> at most 1 returns true!
        hp::HelloPendingAttempt race_attempt(
            "reader.home.internal", "alice", 1, spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, enrolled_key.public_key, nonce, 5s, clock);
        std::atomic<int> wins{0};
        std::thread t1([&] {
            if (race_attempt.verify(valid_proof, "reader.home.internal", op_digest, exporter)) {
                ++wins;
            }
        });
        std::thread t2([&] {
            if (race_attempt.verify(valid_proof, "reader.home.internal", op_digest, exporter)) {
                ++wins;
            }
        });
        t1.join();
        t2.join();
        check(wins.load() == 1, "Concurrent verify accepted more than once (A13)");
    }
}

void test_live_mtls_protocol_v5_auth_and_enrollment()
{
    const auto ca1 = pki::generate_ca("Pyloros Hello Test CA 1", 30);
    const auto ca2 = pki::generate_ca("Pyloros Hello Test CA 2", 30);
    const auto srv1 = pki::issue_server_certificate(
        ca1.cert_pem, ca1.key_pem, "reader.home.internal", 30);
    const auto srv_other_key = pki::issue_server_certificate(
        ca1.cert_pem, ca1.key_pem, "reader.home.internal", 30);
    const auto cli1 = pki::issue_client_certificate(
        ca1.cert_pem, ca1.key_pem, "workstation-1", 30);
    const auto cli2_on_ca2 = pki::issue_client_certificate(
        ca2.cert_pem, ca2.key_pem, "workstation-1", 30);

    const auto srv1_spki = hello::certificate_spki_sha256_pem(srv1.cert_pem);
    const HelloTestKey hello_key;
    const hello::Bytes enrolled_cred_id{0x41, 0x42, 0x43, 0x44, 0x45};
    const hello::Bytes enrolled_handle{0x10, 0x20, 0x30, 0x40};
    const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/2"};

    // 1. V3 / V4: legacy server without supports_windows_hello returns HTTP 426 before reservation!
    {
        rr::ClientAllowlist allow;
        allow.enroll(cli1.fingerprint, "workstation-1", true);
        rt::ServerConfig cfg;
        cfg.listen_host = "127.0.0.1";
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = {ca1.cert_pem, srv1.cert_pem, srv1.key_pem};
        cfg.supports_operation_binding = true;
        cfg.supports_windows_hello = false;

        std::atomic<int> card_calls{0};
        rt::RemoteReaderServer legacy_srv(
            std::move(cfg), allow, rt::with_approval,
            [&](const rt::ApprovalRequest&) -> rt::ProxyResponse {
                ++card_calls;
                return {503, "Unexpected", std::nullopt};
            });
        legacy_srv.start();

        bool prompt_called = false;
        hp::HelloClientEndpoint ep;
        ep.connect_host = "127.0.0.1";
        ep.port = legacy_srv.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = {ca1.cert_pem, cli1.cert_pem, cli1.key_pem};
        ep.operation = pam_op;
        ep.on_approval_prompt = [&](const rt::ApprovalPrompt&) { prompt_called = true; };

        hp::HelloPendingAttempt attempt(
            "reader.home.internal", "alice", 1, srv1_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            enrolled_cred_id, enrolled_handle, hello_key.public_key,
            pyloros::piv::generate_challenge(), 5s);
        const auto res = hp::request_remote_hello_auth(ep, attempt);
        legacy_srv.stop();
        check(!res.verified && !res.reserved && res.http_status == 426
                  && !prompt_called && card_calls.load() == 0,
              "V3/V4: server without Hello support must return 426 before reservation");
    }

    // 2. V10: server with supports_windows_hello = true, but client lacks allow_windows_hello -> HTTP 422!
    {
        rr::ClientAllowlist allow;
        allow.enroll(cli1.fingerprint, "workstation-1", false);
        rt::ServerConfig cfg;
        cfg.listen_host = "127.0.0.1";
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = {ca1.cert_pem, srv1.cert_pem, srv1.key_pem};
        cfg.supports_windows_hello = true;
        std::atomic<int> hello_calls{0};
        cfg.hello_handler = [&](const rt::HelloTransportContext&) -> rt::HelloProxyResponse {
            ++hello_calls;
            return {503, "Unexpected"};
        };
        rt::RemoteReaderServer srv(
            std::move(cfg), allow, rt::with_approval,
            [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        srv.start();

        hp::HelloClientEndpoint ep;
        ep.connect_host = "127.0.0.1";
        ep.port = srv.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = {ca1.cert_pem, cli1.cert_pem, cli1.key_pem};
        ep.operation = pam_op;
        hp::HelloPendingAttempt attempt(
            "reader.home.internal", "alice", 1, srv1_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            enrolled_cred_id, enrolled_handle, hello_key.public_key,
            pyloros::piv::generate_challenge(), 5s);
        const auto res = hp::request_remote_hello_auth(ep, attempt);
        srv.stop();
        check(!res.verified && !res.reserved && res.http_status == 422 && hello_calls.load() == 0,
              "V10: client without allow_windows_hello must receive 422 before reservation");
    }

    // 3. V16: server has same DNS SAN + trusted CA, but rotated keypair -> ServerKeyChangedError BEFORE sending!
    {
        rr::ClientAllowlist allow;
        allow.enroll(cli1.fingerprint, "workstation-1", true);
        rt::ServerConfig cfg;
        cfg.listen_host = "127.0.0.1";
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:8443";
        cfg.credentials = {ca1.cert_pem, srv_other_key.cert_pem, srv_other_key.key_pem};
        cfg.supports_windows_hello = true;
        std::atomic<int> hello_calls{0};
        cfg.hello_handler = [&](const rt::HelloTransportContext&) -> rt::HelloProxyResponse {
            ++hello_calls;
            return {503, "Unexpected"};
        };
        rt::RemoteReaderServer srv(
            std::move(cfg), allow, rt::with_approval,
            [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        srv.start();

        hp::HelloClientEndpoint ep;
        ep.connect_host = "127.0.0.1";
        ep.port = srv.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = "reader.home.internal:8443";
        ep.credentials = {ca1.cert_pem, cli1.cert_pem, cli1.key_pem};
        ep.operation = pam_op;
        hp::HelloPendingAttempt attempt(
            "reader.home.internal", "alice", 1, srv1_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            enrolled_cred_id, enrolled_handle, hello_key.public_key,
            pyloros::piv::generate_challenge(), 5s);
        bool caught_spki_mismatch = false;
        try {
            static_cast<void>(hp::request_remote_hello_auth(ep, attempt));
        } catch (const hp::ServerKeyChangedError&) {
            caught_spki_mismatch = true;
        }
        srv.stop();
        check(caught_spki_mismatch && hello_calls.load() == 0,
              "V16: changed server public key must throw ServerKeyChangedError before sending request");
    }

    // 4. V17 + Full live 2-step enrollment (R1-R4, E1, E4) and auth over rotated CA + same server keypair!
    {
        const std::string srv1_cert_on_ca2 = issue_server_cert_with_existing_key(
            ca2, srv1.key_pem, "reader.home.internal");
        check(hello::certificate_spki_sha256_pem(srv1_cert_on_ca2) == srv1_spki,
              "Re-issued server certificate must preserve SPKI SHA-256");

        rr::ClientAllowlist allow2;
        allow2.enroll(cli2_on_ca2.fingerprint, "workstation-1", true);

        std::atomic<int> mode{0};
        // 0 = valid auth & enroll, 1 = wrong stage on auth, 2 = step2 rejected 403, 3 = step2 wrong stage,
        // 4 = step2 wrong cred_id, 5 = step1 rejected 403
        rt::ServerConfig cfg;
        cfg.listen_host = "127.0.0.1";
        cfg.listen_port = 0;
        cfg.expected_host_header = "reader.home.internal:9443";
        cfg.credentials = {ca2.cert_pem, srv1_cert_on_ca2, srv1.key_pem};
        cfg.supports_windows_hello = true;
        cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            const int m = mode.load();
            if (m == 5) {
                return rt::HelloProxyResponse{403, "Forbidden"};
            }
            if (m == 6) {
                return rt::HelloProxyResponse{422, "Unprocessable Content"};
            }
            check(ctx.on_reserved(10s), "102 reservation write failed");
            if (ctx.request.purpose == hp::HelloPurpose::auth) {
                const auto bound_c = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
                const auto exporter_e = ctx.derive_exporter(bound_c);
                const auto w = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter_e);
                const auto [auth_data, sig] = hello_key.sign_webauthn_assertion(
                    hello::default_rp_id, hello::Ceremony::get, w);
                auto wire = hello::encode_wire_assertion_proof(
                    hello::WireAssertionProof{enrolled_cred_id, {}, auth_data, sig});
                if (m == 1) {
                    return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, std::move(wire)};
                }
                return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, std::move(wire)};
            }

            // Enrollment Step 1 + Step 2 on same TLS connection:
            const auto reg_auth = hello_key.build_registration_auth_data(hello::default_rp_id, enrolled_cred_id);
            const auto confirm_req = ctx.exchange_enrollment_confirm(reg_auth);
            if (!confirm_req.has_value()) {
                return rt::HelloProxyResponse{400, "Bad Request"};
            }
            if (m == 2) {
                return rt::HelloProxyResponse{403, "Forbidden"};
            }
            const auto bound_c2 = op::bind_challenge(confirm_req->nonce, confirm_req->operation_digest);
            const auto exporter_e2 = ctx.derive_exporter(bound_c2);
            const auto w2 = hello::derive_challenge(hello::Ceremony::get, bound_c2, exporter_e2);
            const auto [auth_data2, sig2] = hello_key.sign_webauthn_assertion(
                hello::default_rp_id, hello::Ceremony::get, w2);
            const hello::Bytes step2_cred = (m == 4) ? hello::Bytes{0x99, 0x88} : enrolled_cred_id;
            auto wire2 = hello::encode_wire_assertion_proof(
                hello::WireAssertionProof{step2_cred, ctx.request.user_handle, auth_data2, sig2});
            if (m == 3) {
                return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::asserted, std::move(wire2)};
            }
            return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, std::move(wire2)};
        };

        rt::RemoteReaderServer srv(
            std::move(cfg), allow2, rt::with_approval,
            [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        srv.start();

        // V17: same server keypair + same DNS SAN under new CA2 + new port succeeds when CA2 is trusted...
        std::string prompt_code;
        hp::HelloClientEndpoint auth_ep;
        auth_ep.connect_host = "127.0.0.1";
        auth_ep.port = srv.bound_port();
        auth_ep.server_dns_name = "reader.home.internal";
        auth_ep.host_header = "reader.home.internal:9443";
        auth_ep.credentials = {ca2.cert_pem, cli2_on_ca2.cert_pem, cli2_on_ca2.key_pem};
        auth_ep.operation = pam_op;
        auth_ep.on_approval_prompt = [&](const rt::ApprovalPrompt& p) { prompt_code = p.comparison_code; };

        {
            hp::HelloPendingAttempt attempt(
                "reader.home.internal", "alice", 1, srv1_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                enrolled_cred_id, enrolled_handle, hello_key.public_key,
                pyloros::piv::generate_challenge(), 5s);
            const auto res = hp::request_remote_hello_auth(auth_ep, attempt);
            check(res.verified && res.reserved && res.http_status == 200 && prompt_code.size() == 9,
                  "V17: rotated CA/cert/port with same server key and DNS SAN must verify");
        }

        // Silent prompt callback (on_approval_prompt = {}) on 102 -> 200 auth response + 422 auth response.
        {
            hp::HelloClientEndpoint silent_ep = auth_ep;
            silent_ep.on_approval_prompt = {};
            hp::HelloPendingAttempt attempt(
                "reader.home.internal", "alice", 1, srv1_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                enrolled_cred_id, enrolled_handle, hello_key.public_key,
                pyloros::piv::generate_challenge(), 5s);
            const auto res = hp::request_remote_hello_auth(silent_ep, attempt);
            check(res.verified && res.reserved && res.http_status == 200,
                  "Auth without on_approval_prompt callback must still verify");
        }
        mode.store(6);
        {
            hp::HelloPendingAttempt attempt(
                "reader.home.internal", "alice", 1, srv1_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                enrolled_cred_id, enrolled_handle, hello_key.public_key,
                pyloros::piv::generate_challenge(), 5s);
            const auto res422 = hp::request_remote_hello_auth(auth_ep, attempt);
            check(!res422.verified && !res422.reserved && res422.http_status == 422,
                  "Auth HTTP 422 response must verify v5 header and return status 422");
        }
        mode.store(0);

        // V17 negative: unknown CA1 against CA2 server fails TLS handshake!
        {
            hp::HelloClientEndpoint untrusted_ep = auth_ep;
            untrusted_ep.credentials = {ca1.cert_pem, cli1.cert_pem, cli1.key_pem};
            hp::HelloPendingAttempt attempt(
                "reader.home.internal", "alice", 1, srv1_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                enrolled_cred_id, enrolled_handle, hello_key.public_key,
                pyloros::piv::generate_challenge(), 5s);
            expect_throws([&] { static_cast<void>(hp::request_remote_hello_auth(untrusted_ep, attempt)); },
                          "handshake", "V17: unknown CA must fail mTLS handshake");
        }

        // Wrong stage on auth response throws.
        mode.store(1);
        {
            hp::HelloPendingAttempt attempt(
                "reader.home.internal", "alice", 1, srv1_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                enrolled_cred_id, enrolled_handle, hello_key.public_key,
                pyloros::piv::generate_challenge(), 5s);
            expect_throws([&] { static_cast<void>(hp::request_remote_hello_auth(auth_ep, attempt)); },
                          "stage", "Wrong Hello stage on auth accepted");
        }

        // Full 2-step enrollment happy path + negative paths (E1, E4 precheck, R3).
        mode.store(0);
        hp::HelloEnrollEndpoint enroll_ep;
        enroll_ep.connect_host = "127.0.0.1";
        enroll_ep.port = srv.bound_port();
        enroll_ep.server_dns_name = "reader.home.internal";
        enroll_ep.host_header = "reader.home.internal:9443";
        enroll_ep.credentials = {ca2.cert_pem, cli2_on_ca2.cert_pem, cli2_on_ca2.key_pem};
        enroll_ep.account = "alice";
        enroll_ep.user_handle = enrolled_handle;
        enroll_ep.registration_nonce = pyloros::piv::generate_challenge();
        enroll_ep.confirmation_nonce = pyloros::piv::generate_challenge();
        enroll_ep.timeout = 10s;
        bool saw_enroll_prompt = false;
        enroll_ep.on_approval_prompt = [&](const rt::ApprovalPrompt&) { saw_enroll_prompt = true; };

        const auto enroll_ok = hp::request_remote_hello_enrollment(enroll_ep);
        check(enroll_ok.completed && enroll_ok.reserved && enroll_ok.http_status == 200
                  && saw_enroll_prompt
                  && enroll_ok.server_spki_sha256 == srv1_spki
                  && enroll_ok.credential_id == enrolled_cred_id
                  && enroll_ok.public_key == hello_key.public_key,
              "2-step enrollment exchange failed");

        // Endpoint input guards (reused nonces, non-positive timeout).
        {
            hp::HelloEnrollEndpoint same_nonce = enroll_ep;
            same_nonce.confirmation_nonce = same_nonce.registration_nonce;
            expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(same_nonce)); },
                          "differ", "Identical registration and confirmation nonces accepted");
            hp::HelloEnrollEndpoint bad_timeout = enroll_ep;
            bad_timeout.timeout = 0ms;
            expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(bad_timeout)); },
                          "positive", "Non-positive enrollment timeout accepted");
        }

        // E4 precheck abort after Step 1 (duplicate credential_id detected before Step 2).
        {
            hp::HelloEnrollEndpoint precheck_ep = enroll_ep;
            precheck_ep.registration_nonce = pyloros::piv::generate_challenge();
            precheck_ep.confirmation_nonce = pyloros::piv::generate_challenge();
            precheck_ep.on_registered_precheck = [](const hello::VerifiedRegistration&) {
                throw std::runtime_error("duplicate credential ID precheck");
            };
            expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(precheck_ep)); },
                          "duplicate credential ID precheck", "on_registered_precheck exception swallowed");
        }

        // Step 1 non-200 (403 & 422 before reservation) & Step 2 non-200 (R3: 403 after Step 1).
        mode.store(5);
        {
            const auto r1 = hp::request_remote_hello_enrollment(enroll_ep);
            check(!r1.completed && !r1.reserved && r1.http_status == 403, "Step 1 403 mismatch");
        }
        mode.store(6);
        {
            const auto r422 = hp::request_remote_hello_enrollment(enroll_ep);
            check(!r422.completed && !r422.reserved && r422.http_status == 422, "Step 1 422 mismatch");
        }
        mode.store(2);
        {
            const auto r2 = hp::request_remote_hello_enrollment(enroll_ep);
            check(!r2.completed && r2.reserved && r2.http_status == 403, "Step 2 403 (R3) mismatch");
        }
        // Step 2 wrong stage & Step 2 wrong credential_id.
        mode.store(3);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(enroll_ep)); },
                      "confirmed stage", "Step 2 wrong stage accepted");
        mode.store(4);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_enrollment(enroll_ep)); },
                      "credential ID", "Step 2 mismatched credential ID accepted");

        srv.stop();
    }
}

void test_hello_pipe_io_and_broker()
{
    // 1. OS pipe descriptor / handle validation (L1) + real OS pipe round-trip!
#ifdef _WIN32
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_handles("", "1")); },
                  "Windows Hello pipe", "Empty handle text accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_handles("0", "1")); },
                  "Windows Hello pipe", "Zero handle accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_handles("abc", "1")); },
                  "Windows Hello pipe", "Non-numeric handle accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_handles("12abc", "1")); },
                  "Windows Hello pipe", "Trailing handle characters accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_handles("42", "42")); },
                  "distinct", "Identical in/out handles accepted");

    // Non-pipe file handle must be rejected (L1).
    const auto temp_file = std::filesystem::temp_directory_path() / "pyloros-non-pipe-test.tmp";
    {
        std::ofstream f(temp_file);
        f << "x";
    }
    HANDLE file_h = ::CreateFileW(temp_file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(file_h != INVALID_HANDLE_VALUE, "CreateFileW failed");
    HANDLE pipe_r = INVALID_HANDLE_VALUE;
    HANDLE pipe_w = INVALID_HANDLE_VALUE;
    check(::CreatePipe(&pipe_r, &pipe_w, nullptr, 0) != 0, "CreatePipe failed");
    expect_throws([&] {
        static_cast<void>(pyloros::open_hello_pipe_handles(
            std::to_string(reinterpret_cast<std::uintptr_t>(file_h)),
            std::to_string(reinterpret_cast<std::uintptr_t>(pipe_w))));
    }, "pipe", "Regular file handle accepted as Hello pipe");
    ::CloseHandle(file_h);
    std::filesystem::remove(temp_file);

    // Real Win32 anonymous pipe pair through open_hello_pipe_handles + HelloPipeBroker!
    HANDLE tray_to_proxy_r = INVALID_HANDLE_VALUE;
    HANDLE tray_to_proxy_w = INVALID_HANDLE_VALUE;
    check(::CreatePipe(&tray_to_proxy_r, &tray_to_proxy_w, nullptr, 0) != 0, "CreatePipe 2 failed");
    ::CloseHandle(pipe_r);
    // Recreate proxy_to_tray pair cleanly:
    HANDLE proxy_to_tray_r = INVALID_HANDLE_VALUE;
    HANDLE proxy_to_tray_w = INVALID_HANDLE_VALUE;
    ::CloseHandle(pipe_w);
    check(::CreatePipe(&proxy_to_tray_r, &proxy_to_tray_w, nullptr, 0) != 0, "CreatePipe 3 failed");

    auto endpoints = pyloros::open_hello_pipe_handles(
        std::to_string(reinterpret_cast<std::uintptr_t>(tray_to_proxy_r)),
        std::to_string(reinterpret_cast<std::uintptr_t>(proxy_to_tray_w)));
    {
        pyloros::HelloPipeBroker broker(std::move(endpoints));
        broker.begin_request(11);
        hello::Digest d{};
        d.fill(0x33);
        // Stale request_id 10 must be ignored (L2), request_id 11 delivered:
        const auto stale = hello::encode_pipe_frame(hello::PipeFrame{10, hello::PipeApprove{d}});
        const auto match = hello::encode_pipe_frame(hello::PipeFrame{11, hello::PipeApprove{d}});
        DWORD written = 0;
        check(::WriteFile(tray_to_proxy_w, stale.data(), static_cast<DWORD>(stale.size()), &written, nullptr) != 0,
              "WriteFile stale failed");
        check(::WriteFile(tray_to_proxy_w, match.data(), static_cast<DWORD>(match.size()), &written, nullptr) != 0,
              "WriteFile match failed");
        const auto got = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return false; });
        check(got.has_value() && got->request_id == 11, "Win32 pipe broker did not receive matching frame");

        // Deadline timeout (with and without abort predicate) & non-matching end_request while pipe stays open.
        broker.end_request(999);
        const auto timed_out = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 25ms, {});
        check(!timed_out.has_value() && !broker.closed(), "Win32 timeout should return nullopt without closing broker");
        const auto aborted = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return true; });
        check(!aborted.has_value(), "Win32 abort predicate must return nullopt immediately");

        broker.write_frame(hello::PipeFrame{11, hello::PipeCancel{hello::PipeCancelReason::rejected}});
        std::array<std::uint8_t, 64> out_buf{};
        DWORD rd = 0;
        check(::ReadFile(proxy_to_tray_r, out_buf.data(), 15, &rd, nullptr) != 0 && rd == 15,
              "ReadFile cancel frame failed");
        const auto parsed_out = hello::decode_pipe_frame(std::span<const std::uint8_t>(out_buf.data(), 15));
        check(parsed_out.request_id == 11 && std::holds_alternative<hello::PipeCancel>(parsed_out.payload),
              "Win32 pipe outbound cancel mismatch");

        // Close Tray writer -> pipe EOF (L3) wakes wait_for_frame with nullopt!
        ::CloseHandle(tray_to_proxy_w);
        tray_to_proxy_w = INVALID_HANDLE_VALUE;
        const auto eof_res = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return false; });
        check(!eof_res.has_value() && broker.closed(), "Win32 pipe EOF must close broker");
        broker.end_request(11);
    }
    ::CloseHandle(proxy_to_tray_r);

    // Writing to Win32 endpoints.write after the peer read end closes fails cleanly.
    {
        HANDLE p_in_r = INVALID_HANDLE_VALUE;
        HANDLE p_in_w = INVALID_HANDLE_VALUE;
        HANDLE p_out_r = INVALID_HANDLE_VALUE;
        HANDLE p_out_w = INVALID_HANDLE_VALUE;
        check(::CreatePipe(&p_in_r, &p_in_w, nullptr, 0) != 0
                  && ::CreatePipe(&p_out_r, &p_out_w, nullptr, 0) != 0,
              "CreatePipe pair 2 failed");
        auto ep2 = pyloros::open_hello_pipe_handles(
            std::to_string(reinterpret_cast<std::uintptr_t>(p_in_r)),
            std::to_string(reinterpret_cast<std::uintptr_t>(p_out_w)));
        ::CloseHandle(p_out_r);
        const std::array<std::uint8_t, 1> one_byte{0x01};
        expect_throws([&] { ep2.write(one_byte); },
                      "output pipe write failed", "Writing to broken Win32 output pipe must throw");
        {
            pyloros::HelloPipeBroker stop_while_open(std::move(ep2));
            std::this_thread::sleep_for(20ms);
            stop_while_open.stop();
            check(stop_while_open.closed(), "Stopped Win32 pipe broker must report closed");
        }
        ::CloseHandle(p_in_w);
    }
#else
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_fds("", "4")); },
                  "Windows Hello pipe", "Empty fd text accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_fds("2", "4")); },
                  "Windows Hello pipe", "stdio fd 2 accepted as Hello pipe");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_fds("abc", "4")); },
                  "Windows Hello pipe", "Non-numeric fd accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_fds("5", "5")); },
                  "distinct", "Identical in/out fds accepted");
    expect_throws([] { static_cast<void>(pyloros::open_hello_pipe_fds("9999", "9998")); },
                  "not open", "Closed fds accepted");

    // Non-FIFO regular file descriptor must be rejected (L1).
    const auto temp_file = std::filesystem::temp_directory_path()
        / ("pyloros-non-fifo-" + std::to_string(::getpid()) + ".tmp");
    const int reg_fd = ::open(temp_file.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    check(reg_fd >= 3, "Failed to create temporary regular file");
    int dummy_pipe[2]{-1, -1};
    check(::pipe(dummy_pipe) == 0, "pipe() failed");
    expect_throws([&] {
        static_cast<void>(pyloros::open_hello_pipe_fds(
            std::to_string(reg_fd), std::to_string(dummy_pipe[1])));
    }, "pipe", "Regular file fd accepted as Hello pipe");
    ::close(reg_fd);
    ::close(dummy_pipe[0]);
    ::close(dummy_pipe[1]);
    std::filesystem::remove(temp_file);

    // Real POSIX pipe pair through open_hello_pipe_fds + HelloPipeBroker!
    int tray_to_proxy[2]{-1, -1};
    int proxy_to_tray[2]{-1, -1};
    check(::pipe(tray_to_proxy) == 0 && ::pipe(proxy_to_tray) == 0, "pipe() pair failed");

    auto endpoints = pyloros::open_hello_pipe_fds(
        std::to_string(tray_to_proxy[0]), std::to_string(proxy_to_tray[1]));
    check((::fcntl(tray_to_proxy[0], F_GETFD) & FD_CLOEXEC) != 0
              && (::fcntl(proxy_to_tray[1], F_GETFD) & FD_CLOEXEC) != 0,
          "open_hello_pipe_fds must set FD_CLOEXEC on both descriptors");
    {
        pyloros::HelloPipeBroker broker(std::move(endpoints));
        broker.begin_request(11);
        hello::Digest d{};
        d.fill(0x33);
        // Stale request_id 10 ignored (L2), request_id 11 delivered:
        const auto stale = hello::encode_pipe_frame(hello::PipeFrame{10, hello::PipeApprove{d}});
        const auto match = hello::encode_pipe_frame(hello::PipeFrame{11, hello::PipeApprove{d}});
        check(::write(tray_to_proxy[1], stale.data(), stale.size()) == static_cast<ssize_t>(stale.size()),
              "write stale failed");
        check(::write(tray_to_proxy[1], match.data(), match.size()) == static_cast<ssize_t>(match.size()),
              "write match failed");
        const auto got = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return false; });
        check(got.has_value() && got->request_id == 11, "POSIX pipe broker did not receive matching frame");

        // Deadline timeout (with and without abort predicate) & non-matching end_request while pipe stays open.
        broker.end_request(999);
        const auto timed_out = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 20ms, {});
        check(!timed_out.has_value() && !broker.closed(), "Timeout should return nullopt without closing broker");
        const auto aborted = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return true; });
        check(!aborted.has_value(), "Abort predicate must return nullopt immediately");

        // Outbound frame write + read back.
        broker.write_frame(hello::PipeFrame{11, hello::PipeCancel{hello::PipeCancelReason::rejected}});
        std::array<std::uint8_t, 32> out_buf{};
        check(::read(proxy_to_tray[0], out_buf.data(), 15) == 15, "read cancel frame failed");
        const auto parsed_out = hello::decode_pipe_frame(std::span<const std::uint8_t>(out_buf.data(), 15));
        check(parsed_out.request_id == 11 && std::holds_alternative<hello::PipeCancel>(parsed_out.payload),
              "POSIX pipe outbound cancel mismatch");

        // Close Tray writer -> pipe EOF (L3) wakes wait_for_frame with nullopt!
        ::close(tray_to_proxy[1]);
        tray_to_proxy[1] = -1;
        const auto eof_res = broker.wait_for_frame(11, std::chrono::steady_clock::now() + 3s, [] { return false; });
        check(!eof_res.has_value() && broker.closed(), "POSIX pipe EOF must close broker");
        expect_throws([&] {
            broker.write_frame(hello::PipeFrame{11, hello::PipeCancel{hello::PipeCancelReason::deadline_expired}});
        }, "closed", "Writing to closed broker must throw");
        broker.end_request(11);
    }
    ::close(proxy_to_tray[0]);

    // Stopping a POSIX pipe broker while the peer write end is still open wakes poll() via stop_pipe,
    // and writing to endpoints.write after the peer read end closes fails cleanly with EPIPE.
    {
        int p_in[2]{-1, -1};
        int p_out[2]{-1, -1};
        check(::pipe(p_in) == 0 && ::pipe(p_out) == 0, "pipe() pair 2 failed");
        auto ep2 = pyloros::open_hello_pipe_fds(std::to_string(p_in[0]), std::to_string(p_out[1]));
        ::close(p_out[0]);
        const std::array<std::uint8_t, 1> one_byte{0x01};
        expect_throws([&] { ep2.write(one_byte); },
                      "output pipe write failed", "Writing to broken output pipe must throw");
        {
            pyloros::HelloPipeBroker stop_while_open(std::move(ep2));
            std::this_thread::sleep_for(15ms);
            stop_while_open.stop();
            check(stop_while_open.closed(), "Stopped POSIX pipe broker must report closed");
        }
        ::close(p_in[1]);
    }
#endif

    // 2. Corrupt length prefix, bounded queue eviction, stop-during-read, and throwing close callback.
    expect_throws([] { pyloros::HelloPipeBroker(pyloros::HelloPipeEndpoints{}); },
                  "Missing Windows Hello pipe reader", "Empty HelloPipeEndpoints accepted");
    {
        bool sent = false;
        pyloros::HelloPipeEndpoints corrupt_ep;
        corrupt_ep.read = [&sent](std::uint8_t* dst, std::size_t max_bytes) -> std::size_t {
            if (sent || max_bytes < 4) {
                return 0;
            }
            sent = true;
            std::memset(dst, 0, 4);
            return 4;
        };
        corrupt_ep.write = [](std::span<const std::uint8_t>) {};
        corrupt_ep.close = []() { throw std::runtime_error("close failure ignored"); };
        pyloros::HelloPipeBroker corrupt_broker(std::move(corrupt_ep));
        corrupt_broker.begin_request(1);
        const auto res = corrupt_broker.wait_for_frame(1, std::chrono::steady_clock::now() + 2s, [] { return false; });
        check(!res.has_value() && corrupt_broker.closed(), "Corrupt frame length must fail closed");
    }
    {
        // L1 directional guard: proxy-originated frame (PipeCancel) sent from Tray must fail closed!
        const auto wrong_dir = hello::encode_pipe_frame(
            hello::PipeFrame{1, hello::PipeCancel{hello::PipeCancelReason::rejected}});
        std::size_t off = 0;
        pyloros::HelloPipeEndpoints wrong_dir_ep;
        wrong_dir_ep.read = [&](std::uint8_t* dst, std::size_t max_bytes) -> std::size_t {
            if (off >= wrong_dir.size()) {
                return 0;
            }
            const auto n = (std::min)(max_bytes, wrong_dir.size() - off);
            std::memcpy(dst, wrong_dir.data() + off, n);
            off += n;
            return n;
        };
        wrong_dir_ep.write = [](std::span<const std::uint8_t>) {};
        pyloros::HelloPipeBroker wrong_dir_broker(std::move(wrong_dir_ep));
        wrong_dir_broker.begin_request(1);
        const auto res = wrong_dir_broker.wait_for_frame(1, std::chrono::steady_clock::now() + 2s, {});
        check(!res.has_value() && wrong_dir_broker.closed(),
              "Proxy-originated frame on Tray->proxy pipe must close broker");
    }
    {
        // Push 10 valid frames before popping -> exercises 8-frame bounded queue eviction,
        // then stop while reader is blocked before releasing one final frame -> exercises stopping break!
        hello::Digest d{};
        d.fill(0x55);
        std::vector<std::uint8_t> stream_bytes;
        for (std::uint64_t i = 0; i < 10; ++i) {
            const auto enc = hello::encode_pipe_frame(hello::PipeFrame{77, hello::PipeApprove{d}});
            stream_bytes.insert(stream_bytes.end(), enc.begin(), enc.end());
        }
        const auto trailing = hello::encode_pipe_frame(hello::PipeFrame{77, hello::PipeApprove{d}});
        std::mutex mu;
        std::condition_variable cv;
        bool release_trailing = false;
        std::size_t pos = 0;
        std::size_t trailing_pos = 0;

        pyloros::HelloPipeEndpoints burst_ep;
        burst_ep.read = [&](std::uint8_t* dst, std::size_t max_bytes) -> std::size_t {
            std::unique_lock lock(mu);
            if (pos < stream_bytes.size()) {
                const auto n = (std::min)(max_bytes, stream_bytes.size() - pos);
                std::memcpy(dst, stream_bytes.data() + pos, n);
                pos += n;
                if (pos == stream_bytes.size()) {
                    cv.notify_all();
                }
                return n;
            }
            cv.wait(lock, [&] { return release_trailing; });
            if (trailing_pos < trailing.size()) {
                const auto n = (std::min)(max_bytes, trailing.size() - trailing_pos);
                std::memcpy(dst, trailing.data() + trailing_pos, n);
                trailing_pos += n;
                return n;
            }
            return 0;
        };
        burst_ep.write = [](std::span<const std::uint8_t>) {};
        pyloros::HelloPipeBroker burst_broker(std::move(burst_ep));
        {
            std::unique_lock lock(mu);
            cv.wait(lock, [&] { return pos == stream_bytes.size(); });
        }
        std::this_thread::sleep_for(15ms);
        // Drain one non-matching ID test before begin_request(77) to cover next.request_id != request_id,
        // then push and receive matching ID 77:
        check(!burst_broker.wait_for_frame(88, std::chrono::steady_clock::now() + 15ms, {}).has_value(),
              "wait_for_frame for different request_id must discard non-matching buffered frames");
        burst_broker.begin_request(77);
        burst_broker.end_request(77);
        burst_broker.stop();
        check(burst_broker.closed(), "Stopped broker must report closed before reader exits");
        check(!burst_broker.wait_for_frame(77, std::chrono::steady_clock::now() + 1s, [] { return false; }).has_value(),
              "wait_for_frame on stopping broker must return nullopt");
        {
            std::scoped_lock lock(mu);
            release_trailing = true;
        }
        cv.notify_all();
    }
}

void test_protocol_v6_tpm_framing_attempt_and_live_mtls()
{
    pyloros::test_support::SimulatedTpm2 tpm;
    const HelloTestKey hello_key;
    const HelloTestKey other_key;
    const auto n1 = pyloros::piv::generate_challenge();
    auto n2 = n1;
    n2[0] ^= 0xff;
    const op::PamOperation pam_op{"sudo", "alice", "alice", "/dev/pts/0"};
    const hello::Bytes cred_id{0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    const hello::Bytes user_handle{0x10, 0x20, 0x30, 0x40, 0x50};
    const hello::Bytes sample_blob{0x01, 0x02, 0x03, 0x04};
    constexpr std::string_view host = "reader.home.internal:8443";

    // 1. UntrustedEndorsementKeyError getter + Protocol 5/6 strict cross-rejection & bounds.
    {
        const hp::UntrustedEndorsementKeyError err(tpm.ek_spki_sha256, "unconfirmed EK");
        check(err.ek_spki_sha256() == tpm.ek_spki_sha256, "UntrustedEndorsementKeyError digest mismatch");
    }

    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_auth_request(host, n1, pam_op, hello::Bytes(1024, 0x01)));
    }, "1023", "Oversized credential_id in Protocol 6 auth");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_enroll_request(host, n1, "alice", {}));
    }, "user handle", "Empty user_handle in Protocol 6 enroll");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_enroll_request(host, n1, "alice", hello::Bytes(65, 0x01)));
    }, "user handle", "Oversized user_handle in Protocol 6 enroll");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_activate_request(host, n2, "alice", {}, sample_blob));
    }, "credential ID", "Empty credential_id in Protocol 6 activate");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_activate_request(host, n2, "alice", hello::Bytes(1024, 1), sample_blob));
    }, "credential ID", "Oversized credential_id in Protocol 6 activate");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_activate_request(host, n2, "alice", cred_id, {}));
    }, "activation blob", "Empty activation_blob in Protocol 6 activate");
    expect_throws([&] {
        static_cast<void>(hp::format_hello_tpm_activate_request(host, n2, "alice", cred_id, hello::Bytes(2049, 1)));
    }, "activation blob", "Oversized activation_blob in Protocol 6 activate");

    // Protocol 5 rejects tpm_attested stage and X-Pyloros-Hello-Nonce header.
    expect_throws([] {
        static_cast<void>(hp::format_hello_stage_response(hp::HelloResponseStage::tpm_attested, hello::Bytes{1}));
    }, "Unknown Windows Hello response stage", "Protocol 5 accepted tpm_attested stage");
    expect_throws([] {
        static_cast<void>(hp::parse_hello_stage_response(to_bytes(
            "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nX-Pyloros-Hello-Stage: tpm-attested\r\n"
            "Content-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nX")));
    }, "X-Pyloros-Hello-Stage", "Protocol 5 parser accepted tpm-attested stage");
    check(!hp::parse_hello_challenge_request(
               to_bytes("POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\n"
                        "X-Pyloros-Protocol: 5\r\nX-Pyloros-Hello-Purpose: auth\r\n"
                        "X-Pyloros-Operation: 010101047375646f0205616c696365\r\n"
                        "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
                        "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n"
                        + std::string(32, 'N')),
               host, true)
               .valid,
          "Protocol 5 accepted X-Pyloros-Hello-Nonce");

    // Round-trip Protocol 6 auth (with and without cred_id), enroll, and activate.
    {
        const auto auth_no_cred = hp::format_hello_tpm_auth_request(host, n1, pam_op);
        const auto p_no_cred = hp::parse_hello_tpm_challenge_request(auth_no_cred.bytes, host, false);
        check(p_no_cred.valid && p_no_cred.protocol == rr::ProtocolVersion::v6
                  && p_no_cred.purpose == hp::HelloPurpose::auth
                  && p_no_cred.nonce == n1 && p_no_cred.credential_id.empty()
                  && p_no_cred.pam_operation == pam_op,
              "Protocol 6 auth (no cred) round-trip failed");

        const auto auth_cred = hp::format_hello_tpm_auth_request(host, n1, pam_op, cred_id);
        const auto p_cred = hp::parse_hello_tpm_challenge_request(auth_cred.bytes, host, false);
        check(p_cred.valid && p_cred.credential_id == cred_id, "Protocol 6 auth (with cred) round-trip failed");

        const auto enr = hp::format_hello_tpm_enroll_request(host, n1, "alice", user_handle);
        const auto p_enr = hp::parse_hello_tpm_challenge_request(enr.bytes, host, false);
        check(p_enr.valid && p_enr.protocol == rr::ProtocolVersion::v6
                  && p_enr.purpose == hp::HelloPurpose::enroll
                  && p_enr.enroll_account == "alice" && p_enr.user_handle == user_handle,
              "Protocol 6 enroll round-trip failed");

        const auto act = hp::format_hello_tpm_activate_request(host, n2, "alice", cred_id, sample_blob);
        check(!hp::parse_hello_tpm_challenge_request(act.bytes, host, false).valid,
              "Standalone activate must be rejected when allow_activate is false");
        const auto p_act = hp::parse_hello_tpm_challenge_request(act.bytes, host, true);
        check(p_act.valid && p_act.protocol == rr::ProtocolVersion::v6
                  && p_act.purpose == hp::HelloPurpose::activate
                  && p_act.nonce == n2 && p_act.enroll_account == "alice"
                  && p_act.credential_id == cred_id && p_act.activation_blob == sample_blob,
              "Protocol 6 activate round-trip failed");

        // Large activate (>4096 B total: 1023-byte credential_id + 2048-byte activation_blob) succeeds when allow_activate!
        const hello::Bytes max_cred(hello::max_credential_id_size, 0x7a);
        const hello::Bytes max_blob(hello::max_tpm_activation_blob_size, 0x5b);
        const auto large_act = hp::format_hello_tpm_activate_request(host, n2, "alice", max_cred, max_blob);
        check(large_act.bytes.size() > rr::max_http_message_size, "Expected large activate > 4096 bytes");
        const auto p_large_act = hp::parse_hello_tpm_challenge_request(large_act.bytes, host, true);
        check(p_large_act.valid && p_large_act.credential_id.size() == 1023
                  && p_large_act.activation_blob.size() == 2048,
              "Large Protocol 6 activate round-trip failed");
    }

    // Protocol 6 parser rejection branches.
    const std::string op_auth_hex = "010101047375646f0205616c696365";
    const std::string op_enr_hex = "01020205616c696365";
    const std::string body32(32, 'N');
    for (const auto& [raw_req, allow_act] : std::vector<std::pair<std::string, bool>>{
             {"", false},
             {std::string(rr::max_http_message_size + 1, 'A'), false},
             {std::string(hp::max_hello_tpm_http_message_size + 1, 'A'), true},
             {"GET /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\n\r\n", false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: wrong:8443\r\nX-Pyloros-Protocol: 6\r\n\r\n", false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 5\r\n\r\n", false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "Content-Type: text/plain\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "Transfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Token-Kinds: piv-p256\r\nContent-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 16\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Operation: " + std::string(470, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Operation: " + op_auth_hex + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 16\r\n\r\n" + std::string(16, 'N'), false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Operation: " + op_auth_hex + "\r\n"
              "X-Pyloros-Hello-User-Handle: 0102\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Operation: " + op_auth_hex + "\r\n"
              "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: auth\r\nX-Pyloros-Operation: " + op_auth_hex + "\r\n"
              "X-Pyloros-Hello-Credential: " + std::string(2048, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 16\r\n\r\n" + std::string(16, 'N'), false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\nX-Pyloros-Hello-User-Handle: 0102\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\nX-Pyloros-Hello-User-Handle: 0102\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: enroll\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-User-Handle: " + std::string(130, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, false},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: confirm\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n" + body32, true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-User-Handle: 0102\r\nX-Pyloros-Hello-Credential: 0102\r\n"
              "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nABCD", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nABCD", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: " + std::string(2048, 'a') + "\r\n"
              "X-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nABCD", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nABCD", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\nX-Pyloros-Hello-Nonce: aabb\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\nABCD", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\nX-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 0\r\n\r\n", true},
             {"POST /v1/pyloros/challenge HTTP/1.1\r\nHost: reader.home.internal:8443\r\nX-Pyloros-Protocol: 6\r\n"
              "X-Pyloros-Hello-Purpose: activate\r\nX-Pyloros-Operation: " + op_enr_hex + "\r\n"
              "X-Pyloros-Hello-Credential: 0102\r\nX-Pyloros-Hello-Nonce: " + std::string(64, 'a') + "\r\n"
              "Content-Type: application/octet-stream\r\nContent-Length: 2049\r\n\r\n" + std::string(2049, 'A'), true},
         }) {
        check(!hp::parse_hello_tpm_challenge_request(to_bytes(raw_req), host, allow_act).valid,
              "Malformed Protocol 6 challenge request accepted");
    }

    // Protocol 6 stage response framing & bounds (including 20 KB payload > 4096 B!).
    for (const auto stage : {hp::HelloResponseStage::asserted,
                             hp::HelloResponseStage::tpm_attested,
                             hp::HelloResponseStage::confirmed}) {
        const hello::Bytes large_payload(stage == hp::HelloResponseStage::tpm_attested ? 20000 : 128, 0x3c);
        const auto encoded = hp::format_hello_tpm_stage_response(
            stage, large_payload, stage != hp::HelloResponseStage::tpm_attested);
        const auto decoded = hp::parse_hello_tpm_stage_response(encoded);
        check(decoded.stage == stage && decoded.payload == large_payload,
              "Protocol 6 stage response round-trip failed");
    }
    expect_throws([] {
        static_cast<void>(hp::format_hello_tpm_stage_response(hp::HelloResponseStage::registered, hello::Bytes{1}));
    }, "Unknown Windows Hello response stage", "Protocol 6 accepted registered stage");
    expect_throws([] {
        static_cast<void>(hp::format_hello_tpm_stage_response(hp::HelloResponseStage::asserted, {}));
    }, "Empty Protocol 6", "Protocol 6 accepted empty payload");
    expect_throws([] {
        static_cast<void>(hp::format_hello_tpm_stage_response(
            hp::HelloResponseStage::tpm_attested, hello::Bytes(hp::max_hello_tpm_stage_payload_size + 1, 1)));
    }, "Oversized Protocol 6", "Protocol 6 accepted >32000 B payload");
    for (const std::string& bad_resp : std::vector<std::string>{
             "HTTP/1.1 500 Err\r\nX-Pyloros-Protocol: 6\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nX",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 5\r\nX-Pyloros-Hello-Stage: asserted\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nX",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 6\r\nX-Pyloros-Hello-Stage: asserted\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nX",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 6\r\nX-Pyloros-Hello-Stage: asserted\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nX",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 6\r\nX-Pyloros-Hello-Stage: registered\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nX",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 6\r\nX-Pyloros-Hello-Stage: asserted\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\n\r\n",
             "HTTP/1.1 200 OK\r\nX-Pyloros-Protocol: 6\r\nX-Pyloros-Hello-Stage: asserted\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\n\r\nX",
         }) {
        expect_throws([&] { static_cast<void>(hp::parse_hello_tpm_stage_response(to_bytes(bad_resp))); },
                      "", "Malformed Protocol 6 stage response accepted");
    }

    // 2. HelloPendingAttempt dual-key verification rules (K10-K14, T7).
    hello::Digest srv_spki{};
    srv_spki.fill(0x22);
    expect_throws([&] {
        static_cast<void>(hp::HelloPendingAttempt(
            "reader.home.internal", "alice", 1, srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, hello_key.public_key, n1));
    }, "differ", "Identical Hello and TPM public keys accepted in HelloPendingAttempt (K10)");

    const auto op_digest = op::digest(op::encode(pam_op));
    hello::ExporterOutput exporter{};
    exporter.fill(0x7e);
    const auto bound_c = op::bind_challenge(n1, op_digest);
    const auto w_get = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter);
    const auto t_get = hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, bound_c, exporter);
    const auto [ad_ok, hsig_ok] = hello_key.sign_webauthn_assertion(
        hello::default_rp_id, hello::Ceremony::get, w_get);
    const auto tsig_ok = tpm.sign_tpm_challenge(t_get);
    const hello::WireAssertionProof single_proof{cred_id, user_handle, ad_ok, hsig_ok};
    const hello::WireTpmAssertionProof dual_proof{single_proof, tsig_ok};

    {
        // Single-key attempt rejects verify_tpm, and dual-key attempt rejects single-key verify (K12/K14)!
        hp::HelloPendingAttempt single_att(
            "reader.home.internal", "alice", 1, srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, n1);
        check(!single_att.requires_tpm()
                  && !single_att.verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Single-key attempt must report !requires_tpm() and reject verify_tpm");

        hp::HelloPendingAttempt dual_att(
            "reader.home.internal", "alice", 1, srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, tpm.tpm_public_key, n1);
        check(dual_att.requires_tpm()
                  && !dual_att.verify(single_proof, "reader.home.internal", op_digest, exporter)
                  && !dual_att.verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Dual-key attempt must reject single-key verify and consume attempt");
    }
    {
        // Valid dual-key verify_tpm + single-use replay rejection + failure branches!
        hp::HelloPendingAttempt ok_att(
            "reader.home.internal", "alice", 1, srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, tpm.tpm_public_key, n1,
            5s, {}, [] { return true; }, true);
        check(ok_att.verify_tpm(dual_proof, "READER.HOME.INTERNAL", op_digest, exporter),
              "Valid dual-key verify_tpm failed (K11)");
        check(!ok_att.verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Replayed dual-key verify_tpm accepted");

        auto make_dual = [&](rr::Clock clk = {}, hp::HelloPendingAttempt::RecordRecheckFn recheck = {}) {
            return hp::HelloPendingAttempt(
                "reader.home.internal", "alice", 1, srv_spki,
                std::string(hello::default_rp_id), std::string(hello::default_origin),
                cred_id, user_handle, hello_key.public_key, tpm.tpm_public_key, n1,
                5s, std::move(clk), std::move(recheck), true);
        };
        check(!make_dual().verify_tpm(dual_proof, "bad..dns", op_digest, exporter), "Bad DNS accepted");
        check(!make_dual().verify_tpm(dual_proof, "other.home.internal", op_digest, exporter), "Wrong DNS accepted");

        const auto base_t = std::chrono::steady_clock::now();
        int tick = 0;
        check(!make_dual([&] { return tick++ == 0 ? base_t : base_t + 10s; })
                   .verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Pre-verify expired dual attempt accepted");
        tick = 0;
        check(!make_dual([&] { return ++tick <= 2 ? base_t : base_t + 10s; })
                   .verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Post-verify expired dual attempt accepted");
        check(!make_dual({}, [] { return false; })
                   .verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Revoked record dual attempt accepted (T7)");
        check(!make_dual({}, []() -> bool { throw std::runtime_error("io"); })
                   .verify_tpm(dual_proof, "reader.home.internal", op_digest, exporter),
              "Throwing recheck dual attempt accepted");

        // Wrong TPM signature purpose (certify instead of approve -> K13)!
        const auto t_cert = hello::derive_tpm_challenge(hello::TpmChallengePurpose::certify, bound_c, exporter);
        const hello::WireTpmAssertionProof wrong_purpose_proof{single_proof, tpm.sign_tpm_challenge(t_cert)};
        check(!make_dual().verify_tpm(wrong_purpose_proof, "reader.home.internal", op_digest, exporter),
              "TPM certify signature accepted for login approval (K13)");
    }

    // 3. Live mTLS 1.3 Protocol 6 auth & 3-step enrollment (K1-K14, R3-R4, V16).
    const auto ca = pki::generate_ca("Protocol 6 Test CA", 30);
    const auto srv_cert = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.home.internal", 30);
    const auto srv_rotated = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.home.internal", 30);
    const auto cli_cert = pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "client-v6", 30);
    const auto cli_no_hello = pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "client-card-only", 30);
    const auto real_srv_spki = hello::certificate_spki_sha256_pem(srv_cert.cert_pem);

    rr::ClientAllowlist allow;
    allow.enroll(cli_cert.fingerprint, "client-v6", true);
    allow.enroll(cli_no_hello.fingerprint, "client-card-only", false);

    // 3a. K14: Against a 1.6.0 Hello-only server (supports_windows_hello = true, supports_windows_hello_tpm = false),
    //     both Protocol 6 auth and Protocol 6 enroll fail closed with HTTP 426 BEFORE reservation!
    {
        std::atomic<int> handler_calls{0};
        rt::ServerConfig v5_only_cfg;
        v5_only_cfg.listen_host = "127.0.0.1";
        v5_only_cfg.listen_port = 0;
        v5_only_cfg.expected_host_header = std::string(host);
        v5_only_cfg.credentials = {ca.cert_pem, srv_cert.cert_pem, srv_cert.key_pem};
        v5_only_cfg.supports_windows_hello = true;
        v5_only_cfg.supports_windows_hello_tpm = false;
        v5_only_cfg.hello_handler = [&](const rt::HelloTransportContext&) -> rt::HelloProxyResponse {
            ++handler_calls;
            return rt::HelloProxyResponse{503, "Unexpected"};
        };
        rt::RemoteReaderServer v5_server(
            std::move(v5_only_cfg), allow, rt::with_approval,
            [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        v5_server.start();

        hp::HelloClientEndpoint auth_ep;
        auth_ep.connect_host = "127.0.0.1";
        auth_ep.port = v5_server.bound_port();
        auth_ep.server_dns_name = "reader.home.internal";
        auth_ep.host_header = std::string(host);
        auth_ep.credentials = {ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};
        auth_ep.operation = pam_op;

        // Non-TPM attempt rejected by request_remote_hello_tpm_auth:
        hp::HelloPendingAttempt non_tpm_att(
            "reader.home.internal", "alice", 1, real_srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, n1, 5s);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_auth(auth_ep, non_tpm_att)); },
                      "no TPM approval key", "request_remote_hello_tpm_auth accepted non-TPM attempt");

        hp::HelloPendingAttempt tpm_att(
            "reader.home.internal", "alice", 1, real_srv_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, tpm.tpm_public_key, n1, 5s);
        const auto auth_426 = hp::request_remote_hello_tpm_auth(auth_ep, tpm_att);
        check(!auth_426.verified && !auth_426.reserved && auth_426.http_status == 426 && handler_calls.load() == 0,
              "K14: Hello-only server must reject Protocol 6 auth with 426 pre-reservation");

        hp::HelloTpmEnrollEndpoint enr_ep;
        enr_ep.connect_host = "127.0.0.1";
        enr_ep.port = v5_server.bound_port();
        enr_ep.server_dns_name = "reader.home.internal";
        enr_ep.host_header = std::string(host);
        enr_ep.credentials = {ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};
        enr_ep.account = "alice";
        enr_ep.user_handle = user_handle;
        enr_ep.registration_nonce = n1;
        enr_ep.confirmation_nonce = n2;
        enr_ep.confirmed_ek_spki_sha256 = tpm.ek_spki_sha256;
        const auto enr_426 = hp::request_remote_hello_tpm_enrollment(enr_ep);
        check(!enr_426.completed && !enr_426.reserved && enr_426.http_status == 426 && handler_calls.load() == 0,
              "K14: Hello-only server must reject Protocol 6 enroll with 426 pre-reservation");
        v5_server.stop();
    }

    // 3b. Full Protocol 6 server (supports_windows_hello_tpm = true): test K1-K13, R3-R4, V16, 422, and large 4-cert EK offer!
    enum class TpmServerMode {
        ok_large_4certs,
        bad_non_restricted_aik,
        bad_short_tpm_area,
        bad_same_tpm_and_hello_key,
        bad_wrong_activated_secret,
        bad_step2_400,
        bad_step2_wrong_stage,
        bad_step2_wrong_tpm_purpose,
        bad_auth_wrong_tpm_sig,
        bad_auth_wrong_stage,
    };
    std::atomic<TpmServerMode> srv_mode{TpmServerMode::ok_large_4certs};
    std::atomic<bool> saw_step2_activate{false};

    rt::ServerConfig v6_cfg;
    v6_cfg.listen_host = "127.0.0.1";
    v6_cfg.listen_port = 0;
    v6_cfg.expected_host_header = std::string(host);
    v6_cfg.credentials = {ca.cert_pem, srv_cert.cert_pem, srv_cert.key_pem};
    v6_cfg.supports_windows_hello = true;
    v6_cfg.supports_windows_hello_tpm = true;
    v6_cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
        check(ctx.on_reserved(15s), "Protocol 6 102 write failed");
        const auto mode = srv_mode.load();
        if (ctx.request.purpose == hp::HelloPurpose::auth) {
            const auto c = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
            const auto e = ctx.derive_exporter(c);
            const auto w = hello::derive_challenge(hello::Ceremony::get, c, e);
            const auto t = hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, c, e);
            const auto [ad, hsig] = hello_key.sign_webauthn_assertion(
                hello::default_rp_id, hello::Ceremony::get, w);
            const auto tsig = tpm.sign_tpm_challenge(
                t, mode == TpmServerMode::bad_auth_wrong_tpm_sig ? other_key.pkey.get() : nullptr);
            auto wire = hello::encode_wire_tpm_assertion_proof(
                hello::WireTpmAssertionProof{hello::WireAssertionProof{cred_id, {}, ad, hsig}, tsig});
            const auto stg = (mode == TpmServerMode::bad_auth_wrong_stage)
                ? hp::HelloResponseStage::confirmed
                : hp::HelloResponseStage::asserted;
            return rt::HelloProxyResponse{200, "OK", stg, std::move(wire)};
        }

        saw_step2_activate.store(false);
        const auto c1 = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
        const auto e1 = ctx.derive_exporter(c1);
        const auto t_cert = hello::derive_tpm_challenge(hello::TpmChallengePurpose::certify, c1, e1);

        hello::WireTpmAttestationOffer offer;
        offer.registration_authenticator_data = hello_key.build_registration_auth_data(hello::default_rp_id, cred_id);
        offer.endorsement_spki_der = tpm.ek_spki_der;
        // Include 4 certs (leaf + issuer + 2 copies of root) -> >3.5 KB, plus test >4096 B HTTP framing!
        offer.endorsement_certificates = {
            tpm.ek_leaf_cert_der, tpm.ek_issuer_cert_der, tpm.ek_root_ca_der, tpm.ek_root_ca_der};
        offer.attestation_public_area = (mode == TpmServerMode::bad_non_restricted_aik)
            ? pyloros::test_support::SimulatedTpm2::build_rsa_aik_area(tpm.aik_key.get(), false)
            : tpm.aik_public_area;
        if (mode == TpmServerMode::bad_short_tpm_area) {
            offer.tpm_public_area = hello::Bytes(40, 0x01);
            offer.tpm_certify_info = hello::Bytes(40, 0x02);
            offer.tpm_certify_signature = hello::Bytes(256, 0x03);
        } else if (mode == TpmServerMode::bad_same_tpm_and_hello_key) {
            offer.tpm_public_area = pyloros::test_support::SimulatedTpm2::build_ecc_login_area(hello_key.public_key);
            auto [ci, cs] = tpm.certify_key(t_cert, offer.tpm_public_area);
            offer.tpm_certify_info = std::move(ci);
            offer.tpm_certify_signature = std::move(cs);
        } else {
            offer.tpm_public_area = tpm.tpm_public_area;
            auto [ci, cs] = tpm.certify_key(t_cert);
            offer.tpm_certify_info = std::move(ci);
            offer.tpm_certify_signature = std::move(cs);
        }

        const auto encoded_offer = hello::encode_wire_tpm_attestation_offer(offer);
        const auto activate = ctx.exchange_tpm_activation(encoded_offer);
        if (!activate.has_value()) {
            return rt::HelloProxyResponse{400, "Bad Request"};
        }
        saw_step2_activate.store(true);
        if (mode == TpmServerMode::bad_step2_400) {
            return rt::HelloProxyResponse{400, "Bad Request"};
        }

        auto recovered_secret = tpm.activate_credential(activate->activation_blob);
        if (mode == TpmServerMode::bad_wrong_activated_secret) {
            recovered_secret[0] ^= 0xff;
        }
        const auto c2 = op::bind_challenge(activate->nonce, activate->operation_digest);
        const auto e2 = ctx.derive_exporter(c2);
        const auto w2 = hello::derive_challenge(hello::Ceremony::get, c2, e2);
        const auto t_conf = hello::derive_tpm_challenge(
            mode == TpmServerMode::bad_step2_wrong_tpm_purpose
                ? hello::TpmChallengePurpose::approve
                : hello::TpmChallengePurpose::enroll_confirm,
            c2, e2);
        const auto [ad2, hsig2] = hello_key.sign_webauthn_assertion(
            hello::default_rp_id, hello::Ceremony::get, w2);
        const auto tsig2 = tpm.sign_tpm_challenge(t_conf);
        auto wire = hello::encode_wire_tpm_activation_confirmation(hello::WireTpmActivationConfirmation{
            recovered_secret,
            hello::WireAssertionProof{cred_id, ctx.request.user_handle, ad2, hsig2},
            tsig2,
        });
        const auto stg = (mode == TpmServerMode::bad_step2_wrong_stage)
            ? hp::HelloResponseStage::asserted
            : hp::HelloResponseStage::confirmed;
        return rt::HelloProxyResponse{200, "OK", stg, std::move(wire)};
    };
    rt::RemoteReaderServer v6_server(
        std::move(v6_cfg), allow, rt::with_approval,
        [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
    v6_server.start();

    auto make_enr_ep = [&]() {
        hp::HelloTpmEnrollEndpoint ep;
        ep.connect_host = "127.0.0.1";
        ep.port = v6_server.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = std::string(host);
        ep.credentials = {ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};
        ep.account = "alice";
        ep.user_handle = user_handle;
        ep.registration_nonce = n1;
        ep.confirmation_nonce = n2;
        ep.confirmed_ek_spki_sha256 = tpm.ek_spki_sha256;
        ep.trusted_ek_root_certs_der = {tpm.ek_root_ca_der};
        return ep;
    };

    // Endpoint input validation checks:
    {
        auto bad_rp = make_enr_ep();
        bad_rp.rp_id = "UPPER.INVALID";
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(bad_rp)); },
                      "RP ID", "Non-normalized RP ID accepted");
        auto bad_to = make_enr_ep();
        bad_to.timeout = 0ms;
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(bad_to)); },
                      "timeout", "Zero timeout accepted");
        auto same_nonce = make_enr_ep();
        same_nonce.confirmation_nonce = same_nonce.registration_nonce;
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(same_nonce)); },
                      "differ", "Same registration and confirmation nonces accepted");
    }

    // 422 when client certificate is not in allow_windows_hello:
    {
        auto no_hello_enr = make_enr_ep();
        no_hello_enr.credentials = {ca.cert_pem, cli_no_hello.cert_pem, cli_no_hello.key_pem};
        const auto r422 = hp::request_remote_hello_tpm_enrollment(no_hello_enr);
        check(!r422.completed && !r422.reserved && r422.http_status == 422,
              "Expected 422 on Protocol 6 enroll for non-Hello client");
    }

    // K2: Unconfirmed EK (nullopt AND mismatched digest) throws UntrustedEndorsementKeyError BEFORE Step 2!
    for (const int k2_case : {0, 1}) {
        auto unconfirmed_ep = make_enr_ep();
        if (k2_case == 0) {
            unconfirmed_ep.confirmed_ek_spki_sha256.reset();
        } else {
            hello::Digest wrong_ek = tpm.ek_spki_sha256;
            wrong_ek[0] ^= 0xff;
            unconfirmed_ep.confirmed_ek_spki_sha256 = wrong_ek;
        }
        bool caught_k2 = false;
        try {
            static_cast<void>(hp::request_remote_hello_tpm_enrollment(unconfirmed_ep));
        } catch (const hp::UntrustedEndorsementKeyError& e) {
            caught_k2 = (e.ek_spki_sha256() == tpm.ek_spki_sha256);
        }
        check(caught_k2 && !saw_step2_activate.load(),
              "K2: unconfirmed EK must throw UntrustedEndorsementKeyError before sending any secret");
    }

    // K4: Confirmed EK fingerprint, but untrusted EK root CA -> refused BEFORE Step 2!
    {
        auto untrusted_ca_ep = make_enr_ep();
        untrusted_ca_ep.trusted_ek_root_certs_der = {tpm.untrusted_root_ca_der};
        untrusted_ca_ep.now = [] { return std::time(nullptr); };
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(untrusted_ca_ep)); },
                      "not trusted", "K4: untrusted EK root CA accepted");
        check(!saw_step2_activate.load(), "K4: secret sent despite untrusted EK root CA");
    }

    // K5 / short TPM area / K10 same key as Hello -> all refused BEFORE Step 2!
    for (const auto bad_pre_secret_mode : {TpmServerMode::bad_non_restricted_aik,
                                           TpmServerMode::bad_short_tpm_area,
                                           TpmServerMode::bad_same_tpm_and_hello_key}) {
        srv_mode.store(bad_pre_secret_mode);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(make_enr_ep())); },
                      "", "Bad AIK / TPM public area accepted before Step 2");
        check(!saw_step2_activate.load(), "Secret sent despite invalid AIK or TPM public area (K5/K10)");
    }

    // K8 / Step 2 failures: wrong secret, Step 2 HTTP 400, wrong stage, wrong TPM confirm purpose (R4/K13).
    srv_mode.store(TpmServerMode::bad_step2_400);
    {
        const auto s2_400 = hp::request_remote_hello_tpm_enrollment(make_enr_ep());
        check(!s2_400.completed && s2_400.reserved && s2_400.http_status == 400,
              "Step 2 HTTP 400 handling mismatch");
    }
    for (const auto& [bad_s2_mode, needle] : std::vector<std::pair<TpmServerMode, const char*>>{
             {TpmServerMode::bad_wrong_activated_secret, "activation secret mismatch"},
             {TpmServerMode::bad_step2_wrong_stage, "Expected confirmed stage"},
             {TpmServerMode::bad_step2_wrong_tpm_purpose, "TPM P-256 ES256 signature verification failed"},
         }) {
        srv_mode.store(bad_s2_mode);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_enrollment(make_enr_ep())); },
                      needle, "Step 2 invalid proof/secret accepted");
    }

    // K1 + K3 + K8 + E1: Valid 3-step Protocol 6 enrollment (with prompt observer & on_attested_precheck)!
    srv_mode.store(TpmServerMode::ok_large_4certs);
    int enroll_prompts = 0;
    bool precheck_ran = false;
    {
        auto ok_ep = make_enr_ep();
        ok_ep.on_approval_prompt = [&](const rt::ApprovalPrompt& p) {
            check(!p.comparison_code.empty(), "Empty comparison code");
            ++enroll_prompts;
        };
        ok_ep.on_attested_precheck = [&](const hello::VerifiedRegistration& reg, const pyloros::piv::P256PublicKey& tpub) {
            check(reg.credential_id == cred_id && tpub == tpm.tpm_public_key, "on_attested_precheck mismatch");
            precheck_ran = true;
        };
        const auto ok_enr = hp::request_remote_hello_tpm_enrollment(ok_ep);
        check(ok_enr.completed && ok_enr.reserved && ok_enr.http_status == 200
                  && enroll_prompts == 1 && precheck_ran
                  && ok_enr.server_spki_sha256 == real_srv_spki
                  && ok_enr.credential_id == cred_id
                  && ok_enr.public_key == hello_key.public_key
                  && ok_enr.tpm_public_key == tpm.tpm_public_key
                  && ok_enr.ek_spki_sha256 == tpm.ek_spki_sha256,
              "Full 3-step Protocol 6 TPM enrollment failed");
    }

    // Valid Protocol 6 login auth + wrong TPM signature + wrong stage + 422 + V16 changed SPKI + endpoint mismatches!
    auto make_auth_ep = [&]() {
        hp::HelloClientEndpoint ep;
        ep.connect_host = "127.0.0.1";
        ep.port = v6_server.bound_port();
        ep.server_dns_name = "reader.home.internal";
        ep.host_header = std::string(host);
        ep.credentials = {ca.cert_pem, cli_cert.cert_pem, cli_cert.key_pem};
        ep.operation = pam_op;
        return ep;
    };
    auto make_tpm_att = [&](const hello::Digest& expected_spki) {
        return hp::HelloPendingAttempt(
            "reader.home.internal", "alice", 1, expected_spki,
            std::string(hello::default_rp_id), std::string(hello::default_origin),
            cred_id, user_handle, hello_key.public_key, tpm.tpm_public_key,
            pyloros::piv::generate_challenge(), 5s);
    };

    {
        auto bad_dns_ep = make_auth_ep();
        bad_dns_ep.server_dns_name = "other.home.internal";
        auto a1 = make_tpm_att(real_srv_spki);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_auth(bad_dns_ep, a1)); },
                      "server_dns_name", "Mismatched server_dns_name accepted");

        auto bad_acct_ep = make_auth_ep();
        bad_acct_ep.operation.account = "bob";
        auto a2 = make_tpm_att(real_srv_spki);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_auth(bad_acct_ep, a2)); },
                      "account", "Mismatched PAM account accepted");

        // V16: wrong expected server SPKI throws ServerKeyChangedError before sending request!
        const auto wrong_spki = hello::certificate_spki_sha256_pem(srv_rotated.cert_pem);
        auto a_v16 = make_tpm_att(wrong_spki);
        bool caught_v16 = false;
        try {
            static_cast<void>(hp::request_remote_hello_tpm_auth(make_auth_ep(), a_v16));
        } catch (const hp::ServerKeyChangedError&) {
            caught_v16 = true;
        }
        check(caught_v16, "V16: Protocol 6 auth did not throw ServerKeyChangedError");

        // 422 on non-Hello client:
        auto no_hello_auth = make_auth_ep();
        no_hello_auth.credentials = {ca.cert_pem, cli_no_hello.cert_pem, cli_no_hello.key_pem};
        auto a_422 = make_tpm_att(real_srv_spki);
        const auto r_422 = hp::request_remote_hello_tpm_auth(no_hello_auth, a_422);
        check(!r_422.verified && !r_422.reserved && r_422.http_status == 422,
              "Protocol 6 auth expected 422 for non-Hello client");

        // K11: valid dual-key auth!
        srv_mode.store(TpmServerMode::ok_large_4certs);
        auto a_ok = make_tpm_att(real_srv_spki);
        const auto r_ok = hp::request_remote_hello_tpm_auth(make_auth_ep(), a_ok);
        check(r_ok.verified && r_ok.reserved && r_ok.http_status == 200, "K11: valid Protocol 6 auth failed");

        // K12: wrong TPM signature -> verified == false!
        srv_mode.store(TpmServerMode::bad_auth_wrong_tpm_sig);
        auto a_bad_sig = make_tpm_att(real_srv_spki);
        const auto r_bad_sig = hp::request_remote_hello_tpm_auth(make_auth_ep(), a_bad_sig);
        check(!r_bad_sig.verified && r_bad_sig.reserved && r_bad_sig.http_status == 200,
              "K12: wrong TPM signature accepted in Protocol 6 auth");

        // Wrong stage in login response -> throws!
        srv_mode.store(TpmServerMode::bad_auth_wrong_stage);
        auto a_bad_stg = make_tpm_att(real_srv_spki);
        expect_throws([&] { static_cast<void>(hp::request_remote_hello_tpm_auth(make_auth_ep(), a_bad_stg)); },
                      "stage in login response", "Wrong stage accepted in Protocol 6 auth");
    }

    v6_server.stop();
}

} // namespace

int main()
{
#ifndef _WIN32
    static_cast<void>(std::signal(SIGPIPE, SIG_IGN));
#endif
    try {
        test_http_framing_and_parsing_bounds();
        test_pending_attempt_verification_rules();
        test_live_mtls_protocol_v5_auth_and_enrollment();
        test_hello_pipe_io_and_broker();
        test_protocol_v6_tpm_framing_attempt_and_live_mtls();
        std::cout << "Windows Hello Protocol 5/6 and pipe I/O tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
