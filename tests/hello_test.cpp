#include "pyloros/hello.hpp"

#include "hello_tpm_vectors.hpp"
#include "hello_vectors.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/pki.hpp"

#include <openssl/ec.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace hello = pyloros::hello;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throws(Fn&& fn, const char* context)
{
    bool threw = false;
    try {
        fn();
    } catch (const std::exception&) {
        threw = true;
    }
    if (!threw) {
        throw std::runtime_error(std::string("Expected failure: ") + context);
    }
}

int hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F') {
        return 10 + (ch - 'A');
    }
    throw std::runtime_error("Invalid hex digit in vector");
}

hello::Bytes from_hex(std::string_view hex)
{
    require((hex.size() % 2) == 0, "Odd-length hex string");
    hello::Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((hex_nibble(hex[i * 2]) << 4) | hex_nibble(hex[i * 2 + 1]));
    }
    return out;
}

template<std::size_t N>
std::array<std::uint8_t, N> fixed_from_hex(std::string_view hex)
{
    const auto raw = from_hex(hex);
    require(raw.size() == N, "Unexpected fixed hex size");
    std::array<std::uint8_t, N> out{};
    std::ranges::copy(raw, out.begin());
    return out;
}

hello::Digest sha256_string(std::string_view text)
{
    hello::Digest out{};
    unsigned int len = 0;
    require(EVP_Digest(text.data(), text.size(), out.data(), &len, EVP_sha256(), nullptr) == 1
                && len == out.size(),
            "EVP_Digest failed");
    return out;
}

pyloros::piv::P256PublicKey vector_public_key()
{
    pyloros::piv::P256PublicKey key{};
    key[0] = 0x04;
    const auto x = fixed_from_hex<32>(hello_vectors::public_x);
    const auto y = fixed_from_hex<32>(hello_vectors::public_y);
    std::ranges::copy(x, key.begin() + 1);
    std::ranges::copy(y, key.begin() + 33);
    return pyloros::piv::read_public_key_bytes(key);
}

void test_challenge_and_client_data_vectors()
{
    const auto exporter = fixed_from_hex<32>(hello_vectors::tls_exporter);
    const auto login_op = from_hex(hello_vectors::login_operation);
    const auto login_nonce = fixed_from_hex<32>(hello_vectors::login_nonce);
    const auto login_bound = pyloros::operation::bind_challenge(
        login_nonce, pyloros::operation::digest(login_op));

    const auto login_w = hello::derive_challenge(hello::Ceremony::get, login_bound, exporter);
    require(login_w == fixed_from_hex<32>(hello_vectors::login_challenge),
            "Login WebAuthn challenge W mismatch");

    const auto login_client_data = hello::build_client_data_json(
        hello::Ceremony::get, login_w, hello_vectors::origin);
    require(login_client_data == hello_vectors::login_client_data,
            "Login clientDataJSON mismatch");
    require(login_client_data.size() == 147, "Login clientDataJSON must be 147 bytes");
    require(sha256_string(login_client_data)
                == fixed_from_hex<32>("efa85f81907461286d53d1c7399957d2bb5706b7a5857335977e958a7c7a87c0"),
            "Login clientDataJSON SHA-256 fixture mismatch");

    // Origin validation edge cases (port numbers, scheme, case).
    require(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://pyloros.native.invalid:8443")
                .find("\"origin\":\"https://pyloros.native.invalid:8443\"")
                != std::string::npos,
            "Origin with valid port must succeed");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "http://pyloros.native.invalid")); },
        "Non-HTTPS origin must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://PYLOROS.native.invalid")); },
        "Uppercase origin host must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://pyloros.native.invalid:")); },
        "Empty origin port must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://pyloros.native.invalid:0")); },
        "Zero origin port must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://pyloros.native.invalid:84a3")); },
        "Non-digit origin port must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::build_client_data_json(hello::Ceremony::get, login_w, "https://pyloros.native.invalid:70000")); },
        "Out-of-range origin port must be rejected");

    expect_throws(
        [&] { static_cast<void>(hello::derive_challenge(hello::Ceremony::get, login_bound, exporter, 0x02)); },
        "profile 0x02 must be rejected");
    expect_throws(
        [&] { static_cast<void>(hello::derive_challenge(hello::Ceremony::get, login_bound, exporter, 0x00)); },
        "profile 0x00 must be rejected");

    const auto reg_op = hello::encode_enrollment_operation("alice");
    require(reg_op == from_hex(hello_vectors::registration_operation),
            "Enrollment operation bytes mismatch");
    require(hello::decode_enrollment_operation(reg_op) == "alice",
            "Enrollment operation decode mismatch");

    const auto reg_nonce = fixed_from_hex<32>(hello_vectors::registration_nonce);
    const auto reg_bound = pyloros::operation::bind_challenge(
        reg_nonce, pyloros::operation::digest(reg_op));
    const auto reg_w = hello::derive_challenge(hello::Ceremony::create, reg_bound, exporter);
    require(reg_w == fixed_from_hex<32>(hello_vectors::registration_challenge),
            "Registration challenge W mismatch");
    require(hello::build_client_data_json(hello::Ceremony::create, reg_w, hello_vectors::origin)
                == hello_vectors::registration_client_data,
            "Registration clientDataJSON mismatch");

    const auto test_nonce = fixed_from_hex<32>(hello_vectors::test_approval_nonce);
    const auto test_bound = pyloros::operation::bind_challenge(
        test_nonce, pyloros::operation::digest(reg_op));
    const auto test_w = hello::derive_challenge(hello::Ceremony::get, test_bound, exporter);
    require(test_w == fixed_from_hex<32>(hello_vectors::test_approval_challenge),
            "Possession test challenge W mismatch");
    require(hello::build_client_data_json(hello::Ceremony::get, test_w, hello_vectors::origin)
                == hello_vectors::test_approval_client_data,
            "Possession test clientDataJSON mismatch");

    // Base64url padding-free lengths for 0, 1, 2, 3, and 32 bytes.
    require(hello::encode_base64url({}).empty(), "Empty base64url must be empty");
    require(hello::encode_base64url(std::array<std::uint8_t, 1>{0xff}) == "_w", "1-byte base64url mismatch");
    require(hello::encode_base64url(std::array<std::uint8_t, 2>{0xff, 0xfe}) == "__4", "2-byte base64url mismatch");
    require(hello::encode_base64url(std::array<std::uint8_t, 3>{0xfb, 0xff, 0xbf}) == "-_-_", "3-byte base64url mismatch");
}

void test_all_72_official_vectors()
{
    const auto pubkey = vector_public_key();
    const auto expected_cred_id = from_hex(hello_vectors::credential_id);

    std::size_t login_count = 0;
    for (const auto& item : hello_vectors::logins) {
        const auto auth_data = from_hex(item.authenticator_data);
        const auto sig = from_hex(item.signature);
        bool accepted = false;
        try {
            static_cast<void>(hello::verify_assertion_signature(
                hello_vectors::rp_id, hello_vectors::login_client_data, pubkey, auth_data, sig));
            accepted = true;
        } catch (const std::runtime_error&) {
            accepted = false;
        }
        if (accepted != item.accepted) {
            throw std::runtime_error("Login vector mismatch: " + std::string(item.name));
        }
        ++login_count;
    }
    require(login_count == hello_vectors::logins.size() && login_count >= 40,
            "Unexpected login vector count");

    // 1-byte minimal DER scalar (r=1, s=1) must parse cleanly and fail cryptographic verification.
    const auto valid_login_auth_data = from_hex(hello_vectors::logins[0].authenticator_data);
    const std::array<std::uint8_t, 8> minimal_one_byte_der{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_assertion_signature(
                hello_vectors::rp_id, hello_vectors::login_client_data,
                pubkey, valid_login_auth_data, minimal_one_byte_der));
        },
        "1-byte DER signature r=1,s=1 must fail ECDSA verification");

    // 33-byte scalar with non-zero leading byte (0x01 followed by 32 zero bytes) must fail 256-bit bound.
    hello::Bytes oversized_33_der{0x30, 0x26, 0x02, 0x21, 0x01};
    oversized_33_der.resize(oversized_33_der.size() + 32, 0x00);
    oversized_33_der.insert(oversized_33_der.end(), {0x02, 0x01, 0x01});
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_assertion_signature(
                hello_vectors::rp_id, hello_vectors::login_client_data,
                pubkey, valid_login_auth_data, oversized_33_der));
        },
        "33-byte scalar exceeding 256 bits must be rejected");

    std::size_t reg_count = 0;
    for (const auto& item : hello_vectors::registrations) {
        const auto auth_data = from_hex(item.authenticator_data);
        bool accepted = false;
        try {
            const auto parsed = hello::parse_registration_authenticator_data(auth_data, hello_vectors::rp_id);
            require(parsed.public_key == pubkey, "Parsed registration public key mismatch");
            if (item.name == "valid") {
                require(parsed.credential_id == expected_cred_id && parsed.sign_count == 0,
                        "Valid registration fields mismatch");
            }
            accepted = true;
        } catch (const std::runtime_error&) {
            accepted = false;
        }
        if (accepted != item.accepted) {
            throw std::runtime_error("Registration vector mismatch: " + std::string(item.name));
        }
        ++reg_count;
    }
    require(reg_count == hello_vectors::registrations.size() && reg_count >= 25,
            "Unexpected registration vector count");

    std::size_t test_approval_count = 0;
    for (const auto& item : hello_vectors::test_approvals) {
        const auto sig = from_hex(item.signature);
        bool accepted = false;
        try {
            static_cast<void>(hello::verify_assertion_signature(
                hello_vectors::rp_id, hello_vectors::test_approval_client_data,
                pubkey, valid_login_auth_data, sig));
            accepted = true;
        } catch (const std::runtime_error&) {
            accepted = false;
        }
        if (accepted != item.accepted) {
            throw std::runtime_error("Test approval vector mismatch: " + std::string(item.name));
        }
        ++test_approval_count;
    }
    require(test_approval_count == hello_vectors::test_approvals.size(),
            "Unexpected test approval vector count");
}

void test_credential_id_and_user_handle_rules()
{
    const auto pubkey = vector_public_key();
    const auto cred_id = from_hex(hello_vectors::credential_id);
    const auto auth_data = from_hex(hello_vectors::logins[0].authenticator_data);
    const auto sig = from_hex(hello_vectors::logins[0].signature);
    const hello::Bytes handle{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    const hello::ExpectedCredential allow_listed{cred_id, handle, pubkey, true};
    const hello::ExpectedCredential discoverable{cred_id, handle, pubkey, false};

    // Matching user handle succeeds in both modes.
    require(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{cred_id, handle, auth_data, sig})
                == 0,
            "Matching handle must be accepted");
    require(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, discoverable,
                hello::AssertionInput{cred_id, handle, auth_data, sig})
                == 0,
            "Discoverable assertion with matching handle must be accepted");

    // A9: absent user handle is accepted when Linux requested this credential ID, refused when discoverable.
    require(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{cred_id, {}, auth_data, sig})
                == 0,
            "Allow-listed assertion without user handle must be accepted");
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, discoverable,
                hello::AssertionInput{cred_id, {}, auth_data, sig}));
        },
        "Discoverable assertion without user handle must be refused");

    // A8 & A9 negative cases (both same-length mismatch and different-length mismatch).
    auto wrong_cred = cred_id;
    wrong_cred.back() ^= 0x01;
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{wrong_cred, handle, auth_data, sig}));
        },
        "Mismatched credential ID must be refused");

    auto shorter_cred = cred_id;
    shorter_cred.pop_back();
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{shorter_cred, handle, auth_data, sig}));
        },
        "Different-length credential ID must be refused");

    auto wrong_handle = handle;
    wrong_handle.front() ^= 0xff;
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{cred_id, wrong_handle, auth_data, sig}));
        },
        "Another account's user handle must be refused");

    const hello::Bytes oversized_handle(65, 0x42);
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, allow_listed,
                hello::AssertionInput{cred_id, oversized_handle, auth_data, sig}));
        },
        "User handle > 64 bytes must be refused");
}

void test_dns_normalization_and_server_spki()
{
    require(hello::normalize_server_dns_name("Reader-Host1.Example.INTERNAL")
                == "reader-host1.example.internal",
            "DNS normalization mismatch");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("")); }, "empty DNS");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name(".leading.example")); }, "leading dot");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("trailing.example.")); }, "trailing dot");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad..example")); }, "double dot");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("-bad.example")); }, "leading hyphen");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad-.example")); }, "trailing hyphen");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad.example-")); }, "final trailing hyphen");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad!char.example")); }, "bang");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad:char.example")); }, "colon");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad_char.example")); }, "underscore");
    expect_throws([] { static_cast<void>(hello::normalize_server_dns_name("bad~char.example")); }, "tilde");

    // V16 & V17: certificate SPKI SHA-256 depends only on the server's public key, not the CA or serial.
    const auto ca1 = pyloros::pki::generate_ca("Pyloros Test CA 1", 30);
    const auto server1 = pyloros::pki::issue_server_certificate(
        ca1.cert_pem, ca1.key_pem, "reader.home.internal", 30);
    const auto server2 = pyloros::pki::issue_server_certificate(
        ca1.cert_pem, ca1.key_pem, "reader.home.internal", 30);

    const auto spki1 = hello::certificate_spki_sha256_pem(server1.cert_pem);
    const auto spki1_again = hello::certificate_spki_sha256_pem(server1.cert_pem);
    const auto spki2 = hello::certificate_spki_sha256_pem(server2.cert_pem);
    require(spki1 == spki1_again, "SPKI SHA-256 must be deterministic");
    require(spki1 != spki2, "Different server keys must produce distinct SPKI SHA-256 digests (V16)");

    expect_throws([] { static_cast<void>(hello::certificate_spki_sha256_pem("not a pem")); }, "invalid PEM");
}

void test_enrollment_operation_and_wire_codecs()
{
    expect_throws([] { static_cast<void>(hello::encode_enrollment_operation("")); }, "empty account");
    expect_throws([] { static_cast<void>(hello::encode_enrollment_operation("../root")); }, "path traversal");
    const auto pam_bytes = pyloros::operation::encode(pyloros::operation::PamOperation{"sudo", "alice", "", ""});
    expect_throws([&] { static_cast<void>(hello::decode_enrollment_operation(pam_bytes)); },
                  "PAM operation kind 1 must not decode as enrollment kind 2");

    hello::WireAssertionProof wire_assertion{
        from_hex(hello_vectors::credential_id),
        {0x01, 0x02, 0x03, 0x04},
        from_hex(hello_vectors::logins[0].authenticator_data),
        from_hex(hello_vectors::logins[0].signature),
    };
    const auto encoded_assertion = hello::encode_wire_assertion_proof(wire_assertion);
    const auto decoded_assertion = hello::decode_wire_assertion_proof(encoded_assertion);
    require(hello::encode_wire_assertion_proof(decoded_assertion) == encoded_assertion,
            "Wire assertion round-trip mismatch");

    auto truncated = encoded_assertion;
    truncated.pop_back();
    expect_throws([&] { static_cast<void>(hello::decode_wire_assertion_proof(truncated)); },
                  "Truncated wire assertion must be refused (A16)");
    auto trailing = encoded_assertion;
    trailing.push_back(0x00);
    expect_throws([&] { static_cast<void>(hello::decode_wire_assertion_proof(trailing)); },
                  "Trailing byte in wire assertion must be refused (A16)");

    auto bad_assertion = wire_assertion;
    bad_assertion.credential_id.clear();
    expect_throws([&] { static_cast<void>(hello::encode_wire_assertion_proof(bad_assertion)); },
                  "Empty credential_id in wire assertion encode must be refused");

    hello::WireEnrollmentProof wire_enroll{
        from_hex(hello_vectors::registrations[0].authenticator_data),
        wire_assertion,
    };
    const auto encoded_enroll = hello::encode_wire_enrollment_proof(wire_enroll);
    const auto decoded_enroll = hello::decode_wire_enrollment_proof(encoded_enroll);
    require(hello::encode_wire_enrollment_proof(decoded_enroll) == encoded_enroll,
            "Wire enrollment round-trip mismatch");

    auto truncated_enroll = encoded_enroll;
    truncated_enroll.pop_back();
    expect_throws([&] { static_cast<void>(hello::decode_wire_enrollment_proof(truncated_enroll)); },
                  "Truncated wire enrollment must be refused (A16)");
    auto trailing_enroll = encoded_enroll;
    trailing_enroll.push_back(0x00);
    expect_throws([&] { static_cast<void>(hello::decode_wire_enrollment_proof(trailing_enroll)); },
                  "Trailing byte in wire enrollment must be refused (A16)");

    auto bad_enroll = wire_enroll;
    bad_enroll.possession_proof.credential_id.clear();
    expect_throws([&] { static_cast<void>(hello::encode_wire_enrollment_proof(bad_enroll)); },
                  "Invalid possession proof in wire enrollment encode must be refused");
}

void test_all_6_pipe_frames()
{
    const auto challenge = fixed_from_hex<32>(hello_vectors::login_challenge);
    const auto cred_id = from_hex(hello_vectors::credential_id);
    const auto login_auth = from_hex(hello_vectors::logins[0].authenticator_data);
    const auto login_sig = from_hex(hello_vectors::logins[0].signature);
    const auto reg_auth = from_hex(hello_vectors::registrations[0].authenticator_data);

    const std::array<hello::PipeFrame, 9> frames{
        hello::PipeFrame{1, hello::PipeApprove{challenge}},
        hello::PipeFrame{2, hello::PipeGetAssertion{
            30000, challenge, std::string(hello::default_rp_id), std::string(hello::default_origin), cred_id}},
        hello::PipeFrame{3, hello::PipeGetAssertion{
            15000, challenge, std::string(hello::default_rp_id), "https://pyloros.native.invalid:8443", {}}},
        hello::PipeFrame{4, hello::PipeAssertionResult{
            hello::PipeResultStatus::ok, cred_id, {}, login_auth, login_sig}},
        hello::PipeFrame{5, hello::PipeAssertionResult{
            hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}}},
        hello::PipeFrame{6, hello::PipeMakeCredential{
            30000, challenge, std::string(hello::default_rp_id), std::string(hello::default_origin),
            {0xaa, 0xbb, 0xcc, 0xdd}, "alice"}},
        hello::PipeFrame{7, hello::PipeCredentialResult{
            hello::PipeResultStatus::ok, cred_id, reg_auth}},
        hello::PipeFrame{8, hello::PipeCredentialResult{
            hello::PipeResultStatus::user_cancelled, {}, {}}},
        hello::PipeFrame{9, hello::PipeCancel{hello::PipeCancelReason::deadline_expired}},
    };

    for (const auto& frame : frames) {
        const auto raw = hello::encode_pipe_frame(frame);
        const auto decoded = hello::decode_pipe_frame(raw);
        require(decoded.request_id == frame.request_id, "Pipe frame request_id mismatch");
        require(hello::encode_pipe_frame(decoded) == raw, "Pipe frame canonical round-trip mismatch");

        auto cut = raw;
        cut.pop_back();
        expect_throws([&] { static_cast<void>(hello::decode_pipe_frame(cut)); },
                      "Cut pipe frame must fail (A16)");

        auto extra = raw;
        extra.push_back(0x00);
        expect_throws([&] { static_cast<void>(hello::decode_pipe_frame(extra)); },
                      "Extra byte after pipe frame must fail (A16)");
    }

    // request_id == 0 and non-OK status with extra bytes must fail.
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(
                hello::PipeFrame{0, hello::PipeCancel{hello::PipeCancelReason::rejected}}));
        },
        "Zero request_id must be rejected");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                10, hello::PipeAssertionResult{hello::PipeResultStatus::timeout, cred_id, {}, {}, {}}}));
        },
        "Non-OK pipe assertion result with credential_id must be rejected");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                11, hello::PipeCredentialResult{hello::PipeResultStatus::timeout, cred_id, {}}}));
        },
        "Non-OK pipe credential result with credential_id must be rejected");

    // 0x05 credential_result with credential_id mismatching authenticatorData must be rejected on encode & decode.
    auto wrong_cred_id = cred_id;
    wrong_cred_id.back() ^= 0x01;
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                12, hello::PipeCredentialResult{hello::PipeResultStatus::ok, wrong_cred_id, reg_auth}}));
        },
        "Mismatched credential_id in 0x05 credential_result encode must be rejected");

    auto raw_cred_frame = hello::encode_pipe_frame(
        hello::PipeFrame{7, hello::PipeCredentialResult{hello::PipeResultStatus::ok, cred_id, reg_auth}});
    // Flip first byte of standalone credential_id field (offset: 4 len + 10 header + 1 status + 2 cred_len = 17).
    raw_cred_frame[17] ^= 0xff;
    expect_throws(
        [&] { static_cast<void>(hello::decode_pipe_frame(raw_cred_frame)); },
        "Mismatched credential_id in 0x05 credential_result decode must be rejected");
}

std::pair<pyloros::piv::P256PublicKey, hello::Bytes> sign_p256_der_for_test(std::span<const std::uint8_t> message)
{
    using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using CtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    KeyPtr key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    require(key != nullptr, "EVP_EC_gen failed");

    std::size_t pt_len = 0;
    require(EVP_PKEY_get_octet_string_param(key.get(), "encoded-pub-key", nullptr, 0, &pt_len) == 1
                && pt_len == 65,
            "encoded-pub-key size query failed");
    pyloros::piv::P256PublicKey pub{};
    require(EVP_PKEY_get_octet_string_param(key.get(), "encoded-pub-key", pub.data(), pub.size(), &pt_len) == 1,
            "encoded-pub-key extraction failed");

    CtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    std::size_t sig_len = 72;
    hello::Bytes sig(sig_len);
    require(mctx != nullptr
                && EVP_DigestSignInit(mctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1
                && EVP_DigestSign(mctx.get(), sig.data(), &sig_len, message.data(), message.size()) == 1,
            "EVP_DigestSign failed");
    sig.resize(sig_len);
    return {pub, std::move(sig)};
}

void test_tpm_dual_key_challenges_wire_and_pipe_frames()
{
    pyloros::piv::Challenge bound_c{};
    bound_c.fill(0x5a);
    hello::ExporterOutput exporter_e{};
    exporter_e.fill(0xa5);

    // K9, K11-K13, R4: all 3 TPM domain challenges are deterministic, mutually distinct, and distinct from WebAuthn W!
    const auto w_get = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter_e);
    const auto w_create = hello::derive_challenge(hello::Ceremony::create, bound_c, exporter_e);
    const auto t_approve = hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, bound_c, exporter_e);
    const auto t_certify = hello::derive_tpm_challenge(hello::TpmChallengePurpose::certify, bound_c, exporter_e);
    const auto t_confirm =
        hello::derive_tpm_challenge(hello::TpmChallengePurpose::enroll_confirm, bound_c, exporter_e);
    require(t_approve != w_get && t_approve != w_create && t_approve != t_certify && t_approve != t_confirm
                && t_certify != t_confirm,
            "TPM domain-separated challenges collided");

    expect_throws(
        [&] {
            static_cast<void>(hello::derive_tpm_challenge(
                hello::TpmChallengePurpose::approve, bound_c, exporter_e, 0x02));
        },
        "Unsupported profile in derive_tpm_challenge must throw");
    expect_throws(
        [&] {
            static_cast<void>(hello::derive_tpm_challenge(
                static_cast<hello::TpmChallengePurpose>(99), bound_c, exporter_e));
        },
        "Unknown TPM challenge purpose must throw");

    // K11, K12, K13: dual-key verification accepts matching Hello + TPM signatures and refuses missing/wrong/same key!
    const auto hello_pub = vector_public_key();
    const auto cred_id = from_hex(hello_vectors::credential_id);
    const auto auth_data = from_hex(hello_vectors::logins[0].authenticator_data);
    const auto hello_sig = from_hex(hello_vectors::logins[0].signature);
    const hello::Bytes handle{0x10, 0x20, 0x30, 0x40};
    const hello::ExpectedCredential expected_hello{cred_id, handle, hello_pub, true};

    const auto [tpm_pub, tpm_sig] = sign_p256_der_for_test(t_approve);
    hello::verify_tpm_approval_signature(tpm_pub, t_approve, tpm_sig);
    require(hello::verify_dual_tpm_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, expected_hello,
                tpm_pub, t_approve,
                hello::AssertionInput{cred_id, handle, auth_data, hello_sig}, tpm_sig)
                == 0,
            "Valid dual Hello + TPM approval failed (K11)");

    // K13: signature over enroll_confirm challenge (or wrong key) rejected for login approval!
    const auto [other_tpm_pub, wrong_purpose_sig] = sign_p256_der_for_test(t_confirm);
    expect_throws(
        [&] { hello::verify_tpm_approval_signature(other_tpm_pub, t_approve, wrong_purpose_sig); },
        "TPM signature over wrong purpose label must fail (K13)");
    expect_throws(
        [&] { hello::verify_tpm_approval_signature(other_tpm_pub, t_approve, tpm_sig); },
        "TPM signature from wrong key must fail (K12)");
    expect_throws(
        [&] {
            static_cast<void>(hello::verify_dual_tpm_login_assertion(
                hello_vectors::rp_id, hello_vectors::login_client_data, expected_hello,
                hello_pub, t_approve,
                hello::AssertionInput{cred_id, handle, auth_data, hello_sig}, tpm_sig));
        },
        "Identical Hello and TPM public keys must be refused (K10/K12)");

    // Wire codecs 0x03 (WireTpmAssertionProof), 0x04 (WireTpmAttestationOffer), 0x05 (WireTpmActivationConfirmation).
    const hello::WireAssertionProof base_assertion{cred_id, handle, auth_data, hello_sig};
    const auto reg_auth = from_hex(hello_vectors::registrations[0].authenticator_data);

    const hello::WireTpmAssertionProof w_assert{base_assertion, tpm_sig};
    const auto enc_w_assert = hello::encode_wire_tpm_assertion_proof(w_assert);
    const auto dec_w_assert = hello::decode_wire_tpm_assertion_proof(enc_w_assert);
    require(hello::encode_wire_tpm_assertion_proof(dec_w_assert) == enc_w_assert,
            "WireTpmAssertionProof round-trip mismatch");
    for (auto bad : {hello::Bytes{0x01, 0x03},
                     hello::Bytes{0x02, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
                     hello::Bytes{0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}) {
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_assertion_proof(bad)); }, "bad 0x03 header");
    }
    auto trail_assert = enc_w_assert;
    trail_assert.push_back(0);
    expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_assertion_proof(trail_assert)); }, "trailing 0x03");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_wire_tpm_assertion_proof(hello::WireTpmAssertionProof{base_assertion, {}}));
        },
        "Empty TPM signature in WireTpmAssertionProof must throw");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_wire_tpm_assertion_proof(
                hello::WireTpmAssertionProof{base_assertion, hello::Bytes(73, 0x30)}));
        },
        "Oversized TPM signature in WireTpmAssertionProof must throw");

    for (const std::vector<hello::Bytes>& ek_certs :
         {std::vector<hello::Bytes>{}, std::vector<hello::Bytes>{{0x30, 0x01, 0x05}, {0x30, 0x01, 0x06}}}) {
        const hello::WireTpmAttestationOffer offer{
            reg_auth, {0x30, 0x02, 0x01, 0x02}, ek_certs,
            {0x00, 0x01}, {0x00, 0x23}, {0xff, 0x54, 0x43, 0x47}, {0xaa, 0xbb}};
        const auto enc_offer = hello::encode_wire_tpm_attestation_offer(offer);
        const auto dec_offer = hello::decode_wire_tpm_attestation_offer(enc_offer);
        require(hello::encode_wire_tpm_attestation_offer(dec_offer) == enc_offer,
                "WireTpmAttestationOffer round-trip mismatch");
        auto cut = enc_offer;
        cut.pop_back();
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(cut)); }, "cut 0x04");
        auto extra = enc_offer;
        extra.push_back(0);
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(extra)); }, "trailing 0x04");
    }
    for (auto bad : {hello::Bytes(10, 0x01),
                     hello::Bytes(20, 0x02),
                     hello::Bytes(20, 0x01)}) {
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(bad)); }, "bad 0x04 header");
    }
    {
        hello::WireTpmAttestationOffer too_many{
            reg_auth, {0x30}, std::vector<hello::Bytes>(5, hello::Bytes{0x01}), {0x01}, {0x02}, {0x03}, {0x04}};
        expect_throws([&] { static_cast<void>(hello::encode_wire_tpm_attestation_offer(too_many)); },
                      ">4 EK certs in offer encode must throw");
        auto enc_valid = hello::encode_wire_tpm_attestation_offer(hello::WireTpmAttestationOffer{
            reg_auth, {0x30}, {}, {0x01}, {0x02}, {0x03}, {0x04}});
        // cert_count byte sits right after [ver, kind, u16(reg), reg, u16(spki), spki] = 2 + 2 + reg.size() + 2 + 1.
        enc_valid[7 + reg_auth.size()] = 5;
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(enc_valid)); },
                      ">4 EK certs in offer decode must throw");
        // Also test read_u16_be_bytes < min_len (0 length spki) and > max_len (2049 length spki):
        auto zero_spki = enc_valid;
        zero_spki[4 + reg_auth.size()] = 0;
        zero_spki[5 + reg_auth.size()] = 0;
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(zero_spki)); },
                      "0-byte SPKI in offer decode must throw");
        auto huge_spki = enc_valid;
        huge_spki[4 + reg_auth.size()] = 0x08;
        huge_spki[5 + reg_auth.size()] = 0x01; // 2049 > 2048
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_attestation_offer(huge_spki)); },
                      "Oversized SPKI in offer decode must throw");
    }

    const hello::WireTpmActivationConfirmation w_conf{t_confirm, base_assertion, tpm_sig};
    const auto enc_conf = hello::encode_wire_tpm_activation_confirmation(w_conf);
    const auto dec_conf = hello::decode_wire_tpm_activation_confirmation(enc_conf);
    require(hello::encode_wire_tpm_activation_confirmation(dec_conf) == enc_conf,
            "WireTpmActivationConfirmation round-trip mismatch");
    for (auto bad : {hello::Bytes(20, 0x01),
                     hello::Bytes(45, 0x02),
                     hello::Bytes(45, 0x01)}) {
        expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_activation_confirmation(bad)); },
                      "bad 0x05 header");
    }
    auto trail_conf = enc_conf;
    trail_conf.push_back(0);
    expect_throws([&] { static_cast<void>(hello::decode_wire_tpm_activation_confirmation(trail_conf)); },
                  "trailing 0x05");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_wire_tpm_activation_confirmation(
                hello::WireTpmActivationConfirmation{t_confirm, base_assertion, {}}));
        },
        "Empty tpm_signature in WireTpmActivationConfirmation encode");

    // Pipe frames 0x07..0x0c round-trip, directional helper, and validation bounds.
    const std::vector<hello::PipeFrame> tpm_frames{
        hello::PipeFrame{21, hello::PipeTpmGetAssertion{
            30000, w_get, t_approve, std::string(hello::default_rp_id), std::string(hello::default_origin), cred_id}},
        hello::PipeFrame{22, hello::PipeTpmAssertionResult{
            hello::PipeResultStatus::ok, cred_id, handle, auth_data, hello_sig, tpm_sig}},
        hello::PipeFrame{23, hello::PipeTpmAssertionResult{
            hello::PipeResultStatus::user_cancelled, {}, {}, {}, {}, {}}},
        hello::PipeFrame{24, hello::PipeTpmMakeCredential{
            45000, w_create, t_certify, std::string(hello::default_rp_id), std::string(hello::default_origin),
            handle, "alice"}},
        hello::PipeFrame{25, hello::PipeTpmCredentialResult{
            hello::PipeResultStatus::ok, cred_id, reg_auth, {0x30, 0x01}, {{0x30, 0x02}},
            {0x01}, {0x02}, {0x03}, {0x04}}},
        hello::PipeFrame{26, hello::PipeTpmCredentialResult{
            hello::PipeResultStatus::no_credential_or_unsupported, {}, {}, {}, {}, {}, {}, {}, {}}},
        hello::PipeFrame{27, hello::PipeTpmActivateConfirm{
            30000, {0xaa, 0xbb, 0xcc}, w_get, t_confirm, std::string(hello::default_rp_id),
            std::string(hello::default_origin), cred_id}},
        hello::PipeFrame{28, hello::PipeTpmActivateResult{
            hello::PipeResultStatus::ok, t_confirm, cred_id, handle, auth_data, hello_sig, tpm_sig}},
        hello::PipeFrame{29, hello::PipeTpmActivateResult{
            hello::PipeResultStatus::user_cancelled,
            {}, {}, {}, {}, {}, {}}},
    };
    for (const auto& f : tpm_frames) {
        const auto raw = hello::encode_pipe_frame(f);
        const auto dec = hello::decode_pipe_frame(raw);
        require(hello::encode_pipe_frame(dec) == raw, "TPM pipe frame round-trip mismatch");
    }

    require(hello::is_tray_to_proxy_payload(hello::PipeApprove{})
                && hello::is_tray_to_proxy_payload(hello::PipeAssertionResult{})
                && hello::is_tray_to_proxy_payload(hello::PipeCredentialResult{})
                && hello::is_tray_to_proxy_payload(hello::PipeTpmAssertionResult{})
                && hello::is_tray_to_proxy_payload(hello::PipeTpmCredentialResult{})
                && hello::is_tray_to_proxy_payload(hello::PipeTpmActivateResult{})
                && !hello::is_tray_to_proxy_payload(hello::PipeGetAssertion{})
                && !hello::is_tray_to_proxy_payload(hello::PipeMakeCredential{})
                && !hello::is_tray_to_proxy_payload(hello::PipeCancel{})
                && !hello::is_tray_to_proxy_payload(hello::PipeTpmGetAssertion{})
                && !hello::is_tray_to_proxy_payload(hello::PipeTpmMakeCredential{})
                && !hello::is_tray_to_proxy_payload(hello::PipeTpmActivateConfirm{}),
            "is_tray_to_proxy_payload direction classification mismatch");

    // Non-OK pipe result frames carrying proof bytes or non-zero secret must fail, and >4 EK certs must fail.
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                30, hello::PipeTpmAssertionResult{hello::PipeResultStatus::error, cred_id, {}, {}, {}, {}}}));
        },
        "Non-OK PipeTpmAssertionResult with credential_id");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                31, hello::PipeTpmCredentialResult{
                        hello::PipeResultStatus::error, cred_id, {}, {}, {}, {}, {}, {}, {}}}));
        },
        "Non-OK PipeTpmCredentialResult with credential_id");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                32, hello::PipeTpmCredentialResult{
                        hello::PipeResultStatus::ok, cred_id, reg_auth, {0x30},
                        std::vector<hello::Bytes>(5, hello::Bytes{0x01}), {1}, {2}, {3}, {4}}}));
        },
        ">4 EK certs in PipeTpmCredentialResult encode");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                33, hello::PipeTpmActivateResult{
                        hello::PipeResultStatus::timeout, t_confirm, {}, {}, {}, {}, {}}}));
        },
        "Non-OK PipeTpmActivateResult with non-zero secret");
    expect_throws(
        [&] {
            static_cast<void>(hello::encode_pipe_frame(hello::PipeFrame{
                34, hello::PipeTpmActivateResult{
                        hello::PipeResultStatus::timeout, {}, cred_id, {}, {}, {}, {}}}));
        },
        "Non-OK PipeTpmActivateResult with credential_id");
}

void test_independent_tpm_spec_vectors()
{
    auto bytes_to_digest = [](std::string_view hex) {
        const auto raw = from_hex(hex);
        require(raw.size() == 32, "Expected 32-byte digest vector");
        hello::Digest out{};
        std::ranges::copy(raw, out.begin());
        return out;
    };
    auto bytes_to_p256 = [](std::string_view hex) {
        const auto raw = from_hex(hex);
        require(raw.size() == 65, "Expected 65-byte P-256 public key vector");
        pyloros::piv::P256PublicKey out{};
        std::ranges::copy(raw, out.begin());
        return out;
    };

    const auto c_login = bytes_to_digest(hello_tpm_vectors::bound_login_c);
    const auto c_reg1 = bytes_to_digest(hello_tpm_vectors::bound_reg1_c);
    const auto c_reg2 = bytes_to_digest(hello_tpm_vectors::bound_reg2_c);
    const auto exporter_e = bytes_to_digest(hello_tpm_vectors::exporter_e);
    auto bad_exporter_e = exporter_e;
    bad_exporter_e.back() = 0x3e;
    pyloros::operation::Challenge next_nonce{};
    for (std::size_t i = 0; i < next_nonce.size(); ++i) {
        next_nonce[i] = static_cast<std::uint8_t>(0x40 + i);
    }
    const auto c_next_login = pyloros::operation::bind_challenge(
        next_nonce, pyloros::operation::digest(from_hex(hello_vectors::login_operation)));

    require(hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, c_login, exporter_e)
                == bytes_to_digest(hello_tpm_vectors::expected_t_get),
            "Independent T_get challenge vector mismatch");
    require(hello::derive_tpm_challenge(hello::TpmChallengePurpose::certify, c_reg1, exporter_e)
                == bytes_to_digest(hello_tpm_vectors::expected_t_cert),
            "Independent T_cert challenge vector mismatch");
    require(hello::derive_tpm_challenge(hello::TpmChallengePurpose::enroll_confirm, c_reg2, exporter_e)
                == bytes_to_digest(hello_tpm_vectors::expected_t_confirm),
            "Independent T_confirm challenge vector mismatch");
    expect_throws(
        [&] {
            static_cast<void>(hello::derive_tpm_challenge(
                hello::TpmChallengePurpose::approve, c_login, exporter_e, 0x02));
        },
        "profile=0x02 TPM challenge derivation must throw");
    require(hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, c_login, bad_exporter_e)
                == bytes_to_digest(hello_tpm_vectors::expected_t_bad_exporter),
            "Independent bad-exporter TPM challenge vector mismatch");
    require(hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, c_next_login, exporter_e)
                == bytes_to_digest(hello_tpm_vectors::expected_t_bad_nonce),
            "Independent bad-nonce TPM challenge vector mismatch");

    const auto cred_id = from_hex(hello_tpm_vectors::credential_id);
    const auto handle = from_hex(hello_tpm_vectors::user_handle);
    const auto get_ad = from_hex(hello_tpm_vectors::get_authenticator_data);
    const auto reg_ad = from_hex(hello_tpm_vectors::reg_authenticator_data);
    const auto hello_pub = bytes_to_p256(hello_tpm_vectors::hello_public_key);
    const auto tpm_pub = bytes_to_p256(hello_tpm_vectors::tpm_public_key);
    const auto hello_sig = from_hex(hello_tpm_vectors::hello_login_signature);
    const auto tpm_sig = from_hex(hello_tpm_vectors::tpm_login_signature);
    const auto tpm_confirm_sig = from_hex(hello_tpm_vectors::tpm_confirm_signature);
    const auto t_get = bytes_to_digest(hello_tpm_vectors::expected_t_get);
    const auto sample_secret = bytes_to_digest(hello_tpm_vectors::sample_secret);
    const auto expected_hello = hello::ExpectedCredential{cred_id, handle, hello_pub, true};

    for (const auto& tc : hello_tpm_vectors::dual_login_cases) {
        const auto sig = from_hex(tc.tpm_signature);
        const auto& key_to_check = tc.same_as_hello_key ? hello_pub : tpm_pub;
        const std::string label = "Independent TPM dual login vector: " + std::string(tc.name);
        if (tc.accepted) {
            require(hello::verify_dual_tpm_login_assertion(
                        hello_tpm_vectors::rp_id, hello_tpm_vectors::login_client_data, expected_hello,
                        key_to_check, t_get,
                        hello::AssertionInput{cred_id, handle, get_ad, hello_sig}, sig)
                        == 0,
                    label.c_str());
        } else {
            expect_throws(
                [&] {
                    static_cast<void>(hello::verify_dual_tpm_login_assertion(
                        hello_tpm_vectors::rp_id, hello_tpm_vectors::login_client_data, expected_hello,
                        key_to_check, t_get,
                        hello::AssertionInput{cred_id, handle, get_ad, hello_sig}, sig));
                },
                label.c_str());
        }
    }

    // Wire 0x03, 0x04 (0 and 2 certs), 0x05 byte-for-byte match against independent Python generator.
    const auto expected_03 = from_hex(hello_tpm_vectors::wire_tpm_assertion_03);
    const auto dec_03 = hello::decode_wire_tpm_assertion_proof(expected_03);
    require(hello::encode_wire_tpm_assertion_proof(dec_03) == expected_03,
            "Independent wire 0x03 mismatch");

    const auto expected_04_0 = from_hex(hello_tpm_vectors::wire_tpm_attestation_04_no_certs);
    const auto dec_04_0 = hello::decode_wire_tpm_attestation_offer(expected_04_0);
    require(dec_04_0.endorsement_certificates.empty()
                && dec_04_0.registration_authenticator_data == reg_ad
                && dec_04_0.endorsement_spki_der == from_hex(hello_tpm_vectors::ek_spki_der)
                && dec_04_0.attestation_public_area == from_hex(hello_tpm_vectors::good_aik_area)
                && hello::encode_wire_tpm_attestation_offer(dec_04_0) == expected_04_0,
            "Independent wire 0x04 (0 certs) mismatch");

    const auto expected_04_2 = from_hex(hello_tpm_vectors::wire_tpm_attestation_04_two_certs);
    const auto dec_04_2 = hello::decode_wire_tpm_attestation_offer(expected_04_2);
    require(dec_04_2.endorsement_certificates.size() == 2
                && dec_04_2.endorsement_certificates[0] == from_hex(hello_tpm_vectors::ek_cert_a)
                && dec_04_2.endorsement_certificates[1] == from_hex(hello_tpm_vectors::ek_cert_b)
                && hello::encode_wire_tpm_attestation_offer(dec_04_2) == expected_04_2,
            "Independent wire 0x04 (2 certs) mismatch");

    const auto expected_05 = from_hex(hello_tpm_vectors::wire_tpm_confirmed_05);
    const auto dec_05 = hello::decode_wire_tpm_activation_confirmation(expected_05);
    require(dec_05.activated_secret == sample_secret
                && dec_05.tpm_signature == tpm_confirm_sig
                && hello::encode_wire_tpm_activation_confirmation(dec_05) == expected_05,
            "Independent wire 0x05 mismatch");

    // Pipe frames 0x07..0x0c exact bytes and direction checks.
    for (const auto& pc : hello_tpm_vectors::pipe_frame_cases) {
        const auto encoded = from_hex(pc.encoded);
        const auto body = std::span<const std::uint8_t>(encoded).subspan(4);
        const auto decoded = hello::decode_pipe_frame_body(body);
        require(hello::is_tray_to_proxy_payload(decoded.payload) == pc.tray_to_proxy,
                "Independent pipe frame direction mismatch");
        require(hello::encode_pipe_frame(decoded) == encoded,
                "Independent pipe frame encoding mismatch");
    }

    // Confirm encode_wire_tpm_assertion_proof matches vector directly from fields too.
    require(hello::encode_wire_tpm_assertion_proof(
                hello::WireTpmAssertionProof{hello::WireAssertionProof{cred_id, handle, get_ad, hello_sig}, tpm_sig})
                == expected_03,
            "Independent wire 0x03 field encoding mismatch");
}

} // namespace

int main()
{
    test_challenge_and_client_data_vectors();
    test_all_72_official_vectors();
    test_credential_id_and_user_handle_rules();
    test_dns_normalization_and_server_spki();
    test_enrollment_operation_and_wire_codecs();
    test_all_6_pipe_frames();
    test_tpm_dual_key_challenges_wire_and_pipe_frames();
    test_independent_tpm_spec_vectors();
    std::cout << "All Windows Hello 1.6.0 vector and framing tests passed.\n";
    return 0;
}
