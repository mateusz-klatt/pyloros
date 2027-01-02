#include "cli.hpp"
#include "doctor_cli.hpp"
#include "emv_cli.hpp"
#include "file_error.hpp"
#include "piv_cli.hpp"
#include "pki_cli.hpp"
#include "proxy_cli.hpp"
#include "remote_cli.hpp"
#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#include "bindings_cli.hpp"
#include "deadline_cli.hpp"
#include "hello_cli.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"
#include <memory>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <ios>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace {

const std::string picc = "ACS ACR1252 1S CL Reader PICC 0";
const std::string sam = "ACS ACR1252 1S CL Reader SAM 0";
const std::string compatible = "Test Contactless Reader 0";
std::vector<std::string> available;
std::vector<std::uint8_t> response;
unsigned int enumerations{};
unsigned int reads{};
bool disconnected{};
using pyloros::emv::Profile;
Profile card_profile = Profile::mastercard_cda;
unsigned int emv_sessions{};
unsigned int doctor_calls{};
unsigned int piv_cli_calls{};
unsigned int pki_cli_calls{};
unsigned int proxy_calls{};
unsigned int remote_calls{};
#ifdef __linux__
unsigned int deadline_calls{};
unsigned int hello_calls{};
unsigned int list_keys_calls{};
unsigned int revoke_key_calls{};
unsigned int enrollments{};
unsigned int piv_enrollments{};
unsigned int key_enrollments{};
bool last_key_add_flag{};
pyloros::token::EnrolledKey expected_enrolled_key{};
unsigned int piv_sessions{};
unsigned int enrollment_sessions{};
unsigned int picc_data_reads{};
bool already_enrolled{};
std::vector<std::uint8_t> picc_data;
pyloros::piv::P256PublicKey expected_piv_key{};
std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)> piv_responder;
#endif

struct Result {
    int status;
    std::string out;
    std::string err;
};

Result run(std::initializer_list<std::string_view> args)
{
    enumerations = reads = emv_sessions = doctor_calls = piv_cli_calls = pki_cli_calls = proxy_calls = remote_calls = 0;
#ifdef __linux__
    deadline_calls = hello_calls = list_keys_calls = revoke_key_calls = enrollments = piv_enrollments = key_enrollments = piv_sessions = enrollment_sessions = picc_data_reads = 0;
#endif
    std::ostringstream out;
    std::ostringstream err;
    const auto status = pyloros::run_cli(std::span(args.begin(), args.size()), out, err);
    return {status, out.str(), err.str()};
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void expect_usage_error(std::initializer_list<std::string_view> args)
{
    const auto result = run(args);
    require(result.status == 2 && result.out.empty() && result.err.starts_with("Usage:")
            && enumerations == 0 && reads == 0 && emv_sessions == 0,
            "Invalid command must show usage before reader access");
}

void expect_command_help(std::initializer_list<std::string_view> args, std::string_view usage)
{
    const auto result = run(args);
    unsigned int calls = enumerations + reads + emv_sessions + doctor_calls + piv_cli_calls + pki_cli_calls
                         + proxy_calls + remote_calls;
#ifdef __linux__
    calls += deadline_calls + hello_calls + list_keys_calls + revoke_key_calls + enrollments + piv_enrollments
             + key_enrollments;
#endif
    require(result.status == 0 && result.err.empty() && result.out == "Usage:\n" + std::string(usage) && calls == 0,
            "A command must answer --help with its own usage and do nothing else");
}

void test_command_help()
{
    require(pyloros::proxy_usage.find("--jsonl-events 1|2|3|4") != std::string_view::npos,
            "The tray checks serve-proxy --help for the supported JSONL event versions");
    constexpr std::string_view uid_usage = "       pylorosctl uid [--reader <exact PC/SC name>]\n";
    for (const std::string_view flag : {"--help", "-h"}) {
        expect_command_help({"readers", flag}, "       pylorosctl readers\n");
        expect_command_help({"uid", flag}, uid_usage);
        expect_command_help({"doctor", flag}, pyloros::doctor_usage);
        expect_command_help({"serve-proxy", flag}, pyloros::proxy_usage);
        expect_command_help({"remote", flag}, pyloros::remote_usage);
        expect_command_help({"remote", "verify", flag}, pyloros::remote_usage);
        expect_command_help({"pki", "init-ca", flag}, pyloros::pki_usage);
        expect_command_help({"piv", flag}, pyloros::piv_usage);
        expect_command_help({"emv", "prove", flag}, pyloros::emv_usage);
#ifdef __linux__
        expect_command_help({"enroll", flag},
                            "       pylorosctl enroll <user> [--reader <exact PC/SC name>]\n");
        expect_command_help({"enroll-piv", flag},
                            "       pylorosctl enroll-piv <user> <public-key.pem> [--reader <exact PC/SC name>]\n");
        expect_command_help({"enroll-key", flag},
                            "       pylorosctl enroll-key <user> <piv-p256|emv-mastercard-cda|emv-visa-fdda> "
                            "<public-key.pem> [--add] [--offline | --reader <exact PC/SC name>]\n");
        expect_command_help({"list-keys", flag}, pyloros::list_keys_usage);
        expect_command_help({"revoke-key", flag}, pyloros::revoke_key_usage);
        expect_command_help({"hello", flag}, pyloros::hello_usage);
        expect_command_help({"hello", "enroll", flag}, pyloros::hello_usage);
        expect_command_help({"serve-deadline", flag}, pyloros::deadline_usage);
#endif

        // Later in the command line it can be a value, so the command itself must see it. A script
        // may trust exit status 0 of "remote verify" with an account name from somebody else.
        static_cast<void>(run({"remote", "verify", "--config", "c", "--key", "k", "--user", flag}));
        require(remote_calls == 1, "remote verify must run when the account name looks like a request for help");
        require(run({"emv", "verify", "missing.key", "challenge", flag}).status != 0,
                "emv verify must not report success without verifying");
        expect_usage_error({"uid", "--reader", "ACS", flag});
#ifdef __linux__
        static_cast<void>(run({"revoke-key", "alice", flag}));
        require(revoke_key_calls == 1, "revoke-key must see every argument after the account");
        expect_usage_error({"enroll-piv", "alice", flag});
        expect_usage_error({"enroll-key", "alice", "piv-p256", "missing.pem", "--offline", flag});
#endif
    }

    const auto all = run({"--help"});
    require(run({"-h"}).out == all.out, "-h and --help must print the same list");
    for (const std::string_view unknown : {"help", "enrol", "--invalid", ""}) {
        const auto result = run({unknown});
        require(result.status == 2 && result.out.empty() && result.err == all.out,
                "An unknown command must print the list of all commands");
    }
    const auto wrong_option = run({"uid", "--unknown"});
    require(wrong_option.status == 2 && wrong_option.out.empty()
                && wrong_option.err == "Usage:\n" + std::string(uid_usage),
            "A wrong option must print the usage of its command only");
}

void test_file_error_reason()
{
    using pyloros::detail::with_reason;
    require(with_reason("Could not open file", {EACCES, std::generic_category()})
                == "Could not open file: " + std::generic_category().message(EACCES),
            "A file error must give the reason of the system");
    require(with_reason("Could not open file", {}) == "Could not open file",
            "A file error without a known reason must not make one up");
    require(with_reason("Could not open file", std::make_error_code(std::io_errc::stream)) == "Could not open file",
            "A reason without a portable meaning must be left out");
}

struct TestFiles {
    std::filesystem::path directory = std::filesystem::temp_directory_path()
        / ("pyloros-cli-test-" + std::to_string(std::random_device{}()));

    TestFiles() { require(std::filesystem::create_directory(directory), "Cannot create CLI test directory"); }
    ~TestFiles()
    {
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    }

    void write(std::string_view name, std::string_view value) const
    {
        std::ofstream file(directory / name, std::ios::binary);
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file << value;
        file.close();
    }
};

std::string card_command(std::initializer_list<std::string_view> args, std::string_view expected_err = {})
{
    const pyloros::emv::AuthorityLookup lookup = [](Profile profile, std::span<const std::uint8_t> index) {
        require(profile == card_profile && index.size() == 1 && index.front() == 0x7f,
                "Unexpected test authority lookup");
        return emv_fixture::ca_key();
    };
    std::ostringstream out, err;
    emv_sessions = 0;
    require(pyloros::run_emv_cli(args, out, err, lookup) == 0 && err.str() == expected_err && emv_sessions == 1,
            "Card command did not complete in one simulated session");
    return out.str();
}

void test_emv()
{
    const auto help = run({"--help"});
    require(help.status == 0 && help.err.empty() && help.out.starts_with("Usage:")
            && help.out.find("       pylorosctl uid [--reader <exact PC/SC name>]\n") != std::string::npos
#ifdef __linux__
            && help.out.find("       pylorosctl enroll <user> [--reader <exact PC/SC name>]\n") != std::string::npos
            && help.out.find("       pylorosctl enroll-piv <user> <public-key.pem> [--reader <exact PC/SC name>]\n")
                != std::string::npos
            && help.out.find("       pylorosctl enroll-key <user> <piv-p256|emv-mastercard-cda|emv-visa-fdda> "
                             "<public-key.pem> [--add] [--offline | --reader <exact PC/SC name>]\n")
                != std::string::npos
#endif
            && help.out.ends_with(pyloros::emv_usage) && enumerations == 0,
            "Help must list the CLI and EMV commands on stdout without opening a reader");
    expect_usage_error({"--help", "extra"});
    expect_usage_error({"emv"});
    expect_usage_error({"emv", "unknown"});
    expect_usage_error({"emv", "challenge", "extra"});
    expect_usage_error({"emv", "verify", "key", emv_vectors::nonce});
    expect_usage_error({"emv", "prove"});
    expect_usage_error({"emv", "export-key", "--reader"});
    expect_usage_error({"emv", "export-key", "--reader", ""});
    expect_usage_error({"emv", "export-key", "--unknown", picc});
    const auto fresh = run({"emv", "challenge"});
    require(fresh.status == 0 && fresh.err.empty() && fresh.out.size() == 9 && fresh.out.back() == '\n'
            && fresh.out.find_first_not_of("0123456789abcdef") == 8 && enumerations == 0,
            "Expected one four-byte challenge in lowercase hex");
    for (const auto invalid : {"123456", "G1234567", "0G234567"}) {
        const auto result = run({"emv", "prove", invalid});
        require(result.status == 1 && result.out.empty() && !result.err.empty() && enumerations == 0,
                "Invalid challenge reached a reader");
    }

    const TestFiles files;
    const auto key_path = (files.directory / "public.pem").string();
    const auto proof_path = (files.directory / "proof.txt").string();
    const auto verify = [&](std::string_view challenge) {
        return run({"emv", "verify", key_path, challenge, proof_path});
    };
    const auto rejected = [&](std::string_view challenge) {
        const auto result = verify(challenge);
        require(result.status == 1 && result.out.empty() && !result.err.empty()
                && enumerations == 0 && emv_sessions == 0, "Invalid offline verification result");
    };
    rejected(emv_vectors::nonce); // key file is absent
    available = {sam, picc};
    for (const auto profile : {Profile::mastercard_cda, Profile::visa_fdda}) {
        card_profile = profile;
        const auto key = card_command({"export-key", "--reader", picc}, "EMV card key: 1536 bits RSA.\n");
        require(key == pyloros::emv::write_public_key(emv_fixture::icc_key()), "Wrong exported ICC public key");
        files.write("public.pem", key);
        const auto proof = card_command({"prove", emv_vectors::nonce});
        const std::string_view tag = profile == Profile::mastercard_cda ? "pyloros-emv1-cda " : "pyloros-emv1-fdda ";
        require(proof.starts_with(tag) && proof.back() == '\n', "Wrong exported proof format");
        files.write("proof.txt", proof);
        const auto result = verify(emv_vectors::nonce);
        require(result.status == 0 && result.out == "EMV challenge signature verified.\n"
                && result.err.empty() && enumerations == 0 && emv_sessions == 0, "Offline verification failed");
        rejected("00000000"); // proof is intact, but was signed for a different challenge
    }
    for (const auto invalid : {"unknown 01", "pyloros-emv1-fdda", "pyloros-emv1-cda",
                               "pyloros-emv1-cda 00 extra", "pyloros-emv1-cda 0"}) {
        files.write("proof.txt", invalid);
        rejected(emv_vectors::nonce);
    }
    files.write("proof.txt", std::string(4097, '0'));
    rejected(emv_vectors::nonce);
}

#ifdef __linux__
void test_random_uid_enrollment()
{
    response = {0x08, 0x11, 0x22, 0x33, 0x90, 0x00};
    picc_data = {0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x20, 0x90, 0x00};
    const auto rejected = run({"enroll", "test-user"});
    require(rejected.status == 1 && rejected.out.empty()
            && rejected.err == "pylorosctl: This Type A card uses a random UID. Enroll a card with a stable UID.\n"
            && enrollment_sessions == 1 && reads == 1 && picc_data_reads == 1 && enrollments == 0,
            "Confirmed random identifier must be rejected before enrollment");

    const auto uid = run({"uid"});
    require(uid.status == 0 && uid.out == "UID read successfully (4 bytes).\n"
            && reads == 1 && picc_data_reads == 0, "UID diagnostics must remain independent of enrollment");

    available.push_back(compatible);
    const auto explicit_reader = run({"enroll", "test-user", "--reader", compatible});
    require(explicit_reader.status == 0 && enrollment_sessions == 0 && picc_data_reads == 0 && enrollments == 1,
            "Explicit compatible readers must not receive the ACS-specific command");
    available.pop_back();

    const std::vector<std::vector<std::uint8_t>> unconfirmed{
        {0x50, 0x08, 0x11, 0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0x90, 0x00}, // Type B ATQB
        {0x6a, 0x81}, // firmware lacks the command
        {0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x20, 0x6a, 0x00},
        {0x04, 0x00, 0x08, 0x11, 0x22, 0x33, 0x20, 0x90, 0x01},
        {0x04, 0x00, 0x08, 0xff, 0x22, 0x33, 0x20, 0x90, 0x00}, // different identifier
    };
    for (const auto& reply : unconfirmed) {
        picc_data = reply;
        const auto accepted = run({"enroll", "test-user"});
        require(accepted.status == 0 && enrollment_sessions == 1 && reads == 1
                && picc_data_reads == 1 && enrollments == 1,
                "Unconfirmed random identifier must preserve the existing enrollment behavior");
    }

    response = {0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x90, 0x00};
    require(run({"enroll", "test-user"}).status == 0 && picc_data_reads == 0 && enrollments == 1,
            "Seven-byte UID must not be interpreted as a random four-byte UID");
}

void test_piv_enrollment()
{
    using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
    using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

    const auto make_key = [] {
        PkeyPtr key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
        require(key != nullptr, "Failed to generate test P-256 key");
        return key;
    };
    const auto to_pem = [](EVP_PKEY* key) {
        BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
        require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to serialize P-256 PEM");
        const char* data = nullptr;
        const auto size = BIO_get_mem_data(bio.get(), &data);
        require(size > 0, "Empty P-256 PEM");
        return std::string(data, static_cast<std::size_t>(size));
    };
    const auto sign_digest = [](EVP_PKEY* key, std::span<const std::uint8_t> digest) {
        CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), &EVP_PKEY_CTX_free);
        require(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
                && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
                "Failed to initialize test P-256 signer");
        std::size_t len = 0;
        require(EVP_PKEY_sign(ctx.get(), nullptr, &len, digest.data(), digest.size()) == 1,
                "Failed to measure test P-256 signature");
        std::vector<std::uint8_t> sig(len);
        require(EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), digest.size()) == 1,
                "Failed to sign test PIV digest");
        sig.resize(len);
        return sig;
    };
    const auto wrap_sig = [](std::span<const std::uint8_t> sig) {
        std::vector<std::uint8_t> reply{
            0x7c, static_cast<std::uint8_t>(sig.size() + 2), 0x82, static_cast<std::uint8_t>(sig.size())};
        reply.insert(reply.end(), sig.begin(), sig.end());
        reply.push_back(0x90);
        reply.push_back(0x00);
        return reply;
    };

    const auto key_a = make_key();
    const auto key_b = make_key();
    const auto pem_a = to_pem(key_a.get());
    expected_piv_key = pyloros::piv::read_public_key_pem(pem_a);

    const TestFiles files;
    files.write("piv.pem", pem_a);
    files.write("oversized.pem", std::string(4097, 'a'));
    files.write("bad.pem", "not a pem\n");
    const auto key_path = (files.directory / "piv.pem").string();
    const auto missing_path = (files.directory / "missing.pem").string();
    const auto oversized_path = (files.directory / "oversized.pem").string();
    const auto bad_path = (files.directory / "bad.pem").string();

    expect_usage_error({"enroll-piv"});
    expect_usage_error({"enroll-piv", "test-user"});
    expect_usage_error({"enroll-piv", "-x", key_path});
    expect_usage_error({"enroll-piv", "test-user", ""});
    expect_usage_error({"enroll-piv", "test-user", "--reader", picc});
    expect_usage_error({"enroll-piv", "test-user", key_path, "--reader"});
    expect_usage_error({"enroll-piv", "test-user", key_path, "--reader", ""});
    expect_usage_error({"enroll-piv", "test-user", key_path, "--unknown", picc});
    expect_usage_error({"enroll-piv", "test-user", key_path, "extra"});

    constexpr std::string_view account_error =
        "pylorosctl: Invalid account name. Use 1 to 32 ASCII letters, digits, "
        "underscores, dots or hyphens. Start with a letter, digit or underscore.\n";
    const auto bad_user = run({"enroll-piv", ".hidden", key_path});
    require(bad_user.status == 2 && bad_user.out.empty() && bad_user.err == account_error
            && enumerations == 0 && piv_sessions == 0 && piv_enrollments == 0,
            "Invalid PIV account name must fail before reading key or accessing reader");

    const auto missing_file = run({"enroll-piv", "test-user", missing_path});
    require(missing_file.status == 1
                && missing_file.err == "pylorosctl: Could not open public key file: "
                                           + std::generic_category().message(ENOENT) + "\n",
            "A missing public key file must be reported with the reason");
    for (const auto& invalid_file : {missing_path, oversized_path, bad_path}) {
        const auto bad_file = run({"enroll-piv", "test-user", invalid_file});
        require(bad_file.status == 1 && bad_file.out.empty() && !bad_file.err.empty()
                && enumerations == 0 && piv_sessions == 0 && piv_enrollments == 0,
                "Invalid PIV key file must fail before accessing reader");
    }

    struct ResponderGuard {
        ResponderGuard() { already_enrolled = false; }
        ~ResponderGuard()
        {
            piv_responder = nullptr;
            already_enrolled = false;
        }
    } const reset_responder;

    const auto select_cmd = pyloros::piv::build_select_command();
    auto set_signer = [&](EVP_PKEY* signer, bool tamper = false) {
        piv_responder = [&, signer, tamper](std::span<const std::uint8_t> command) {
            if (std::ranges::equal(command, select_cmd)) {
                return std::vector<std::uint8_t>{0x61, 0x00, 0x90, 0x00};
            }
            require(command.size() == 44, "Unexpected PIV GENERAL AUTHENTICATE length");
            auto sig = sign_digest(signer, command.subspan(11, 32));
            if (tamper) {
                sig.back() ^= 0x01;
            }
            return wrap_sig(sig);
        };
    };

    available = {sam, picc};
    set_signer(key_a.get());
    const auto enrolled = run({"enroll-piv", "test-user", key_path});
    require(enrolled.status == 0 && enrolled.out == "PIV key enrolled.\n" && enrolled.err.empty()
            && piv_sessions == 1 && piv_enrollments == 1,
            "Valid PIV enrollment failed");

    const auto enrolled_explicit = run({"enroll-piv", "test-user", key_path, "--reader", picc});
    require(enrolled_explicit.status == 0 && enrolled_explicit.out == "PIV key enrolled.\n"
            && piv_sessions == 1 && piv_enrollments == 1,
            "Explicit-reader PIV enrollment failed");

    set_signer(key_b.get());
    const auto wrong_token = run({"enroll-piv", "test-user", key_path});
    require(wrong_token.status == 1 && wrong_token.out.empty() && !wrong_token.err.empty()
            && piv_sessions == 1 && piv_enrollments == 0,
            "PIV enrollment accepted signature from a different key");

    set_signer(key_a.get(), true);
    const auto tampered = run({"enroll-piv", "test-user", key_path});
    require(tampered.status == 1 && tampered.out.empty() && !tampered.err.empty()
            && piv_sessions == 1 && piv_enrollments == 0,
            "PIV enrollment accepted a tampered signature");

    piv_responder = [](std::span<const std::uint8_t>) {
        return std::vector<std::uint8_t>{0x6a, 0x82};
    };
    const auto non_piv = run({"enroll-piv", "test-user", key_path});
    require(non_piv.status == 1 && non_piv.out.empty() && !non_piv.err.empty()
            && piv_sessions == 1 && piv_enrollments == 0,
            "PIV enrollment accepted a non-PIV card");

    set_signer(key_a.get());
    already_enrolled = true;
    const auto conflict = run({"enroll-piv", "test-user", key_path});
    require(conflict.status == 1 && conflict.out.empty()
            && conflict.err == "pylorosctl: Binding already exists\n"
            && piv_sessions == 1 && piv_enrollments == 1,
            "Conflicting PIV enrollment must fail without retrying");

    // Multi-token enroll-key tests (PIV P-256, Mastercard CDA, Visa fDDA, live + offline + --add).
    already_enrolled = false;
    PkeyPtr rsa_key(EVP_RSA_gen(1024), &EVP_PKEY_free);
    require(rsa_key != nullptr, "Failed to generate test RSA key");
    const auto rsa_pem = to_pem(rsa_key.get());
    const auto rsa_pub = pyloros::emv::read_public_key(rsa_pem);
    files.write("emv.pem", rsa_pem);
    const auto rsa_path = (files.directory / "emv.pem").string();

    auto sign_emv_dynamic = [&](std::uint8_t format, const std::vector<std::uint8_t>& dyn,
                                const std::vector<std::uint8_t>& ctx_tail) {
        const std::size_t mod_len = rsa_pub.modulus.size();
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
        require(EVP_Q_digest(nullptr, "SHA1", nullptr, to_hash.data(), to_hash.size(), sha1.data(), nullptr) == 1,
                "SHA-1 failed");
        std::ranges::copy(sha1, block.begin() + static_cast<std::ptrdiff_t>(pad_body));
        block.back() = 0xbc;
        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        require(EVP_PKEY_get_bn_param(rsa_key.get(), "n", &raw_n) == 1
                && EVP_PKEY_get_bn_param(rsa_key.get(), "d", &raw_d) == 1,
                "Missing RSA components");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n(raw_n, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> d(raw_d, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> s(BN_new(), &BN_free);
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), &BN_CTX_free);
        require(m && s && ctx && BN_mod_exp(s.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
                "RSA signing failed");
        std::vector<std::uint8_t> sig(mod_len);
        require(BN_bn2binpad(s.get(), sig.data(), static_cast<int>(sig.size())) == static_cast<int>(sig.size()),
                "RSA padding failed");
        return sig;
    };

    expect_usage_error({"enroll-key"});
    expect_usage_error({"enroll-key", "test-user", "piv-p256"});
    expect_usage_error({"enroll-key", "-x", "piv-p256", key_path});
    expect_usage_error({"enroll-key", "test-user", "-x", key_path});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", ""});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", "--offline"});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", key_path, "--bad"});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", key_path, "--reader", ""});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", key_path, "--unknown", picc});
    expect_usage_error({"enroll-key", "test-user", "piv-p256", key_path, "--offline", "--reader", picc});

    const auto bad_key_user = run({"enroll-key", ".hidden", "piv-p256", key_path, "--offline"});
    require(bad_key_user.status == 2 && bad_key_user.err == account_error && key_enrollments == 0,
            "Invalid account name for enroll-key must fail before reading key");
    const auto bad_kind = run({"enroll-key", "test-user", "unknown-kind", key_path, "--offline"});
    require(bad_kind.status == 1 && enumerations == 0 && key_enrollments == 0,
            "Unsupported token kind for enroll-key must fail before reader access");

    // Offline enrollment (remote sudo host without a local NFC reader) for Walletmor Mastercard CDA & Visa.
    expected_enrolled_key = pyloros::token::EnrolledKey{pyloros::token::Kind::emv_mastercard_cda, rsa_pub};
    const auto off_mc = run({"enroll-key", "test-user", "emv-mastercard-cda", rsa_path, "--offline"});
    require(off_mc.status == 0 && off_mc.out == "Key enrolled (emv-mastercard-cda).\n"
            && enumerations == 0 && piv_sessions == 0 && key_enrollments == 1 && !last_key_add_flag,
            "Offline Mastercard CDA enrollment failed");

    expected_enrolled_key = pyloros::token::EnrolledKey{pyloros::token::Kind::emv_visa_fdda, rsa_pub};
    const auto off_visa = run({"enroll-key", "test-user", "emv-visa-fdda", rsa_path, "--add", "--offline"});
    require(off_visa.status == 0 && off_visa.out == "Key enrolled (emv-visa-fdda).\n"
            && enumerations == 0 && piv_sessions == 0 && key_enrollments == 1 && last_key_add_flag,
            "Offline Visa fDDA --add enrollment failed");

    // Live Mastercard CDA tap-and-verify enrollment with --add --reader.
    expected_enrolled_key = pyloros::token::EnrolledKey{pyloros::token::Kind::emv_mastercard_cda, rsa_pub};
    std::size_t emv_step = 0;
    const auto base_mc = emv_fixture::replies(Profile::mastercard_cda);
    piv_responder = [&](std::span<const std::uint8_t> command) -> std::vector<std::uint8_t> {
        if (std::ranges::equal(command, select_cmd)) {
            emv_step = 0;
            return {0x6a, 0x82};
        }
        if (emv_step < base_mc.size() - 1) {
            return base_mc[emv_step++];
        }
        const auto un = command.subspan(command.size() - 5, 4);
        std::vector<std::uint8_t> dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const auto sig = sign_emv_dynamic(0x05, dyn, {un.begin(), un.end()});
        return emv_fixture::ok(emv_fixture::tlv(
            "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                     emv_fixture::tlv("9F4B", sig)})));
    };
    const auto live_mc = run({"enroll-key", "test-user", "emv-mastercard-cda", rsa_path, "--add", "--reader", picc});
    require(live_mc.status == 0 && live_mc.out == "Key enrolled (emv-mastercard-cda).\n"
            && piv_sessions == 1 && key_enrollments == 1 && last_key_add_flag,
            "Live Mastercard CDA enrollment failed");

    // Live token-kind mismatch (Mastercard tapped while enrolling a PIV key) must fail without enrolling.
    expected_enrolled_key = pyloros::token::EnrolledKey{pyloros::token::Kind::piv_p256, expected_piv_key};
    const auto kind_mismatch = run({"enroll-key", "test-user", "piv-p256", key_path});
    require(kind_mismatch.status == 1 && piv_sessions == 1 && key_enrollments == 0,
            "Mismatched card type during live enroll-key was accepted");
}
#endif

} // namespace

// Link the command handler against a simulated PC/SC backend.
namespace pyloros {

int run_doctor_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++doctor_calls;
    if (!args.empty() && args.front() == "--bad") {
        err << "Usage:\n" << doctor_usage;
        return 2;
    }
    out << "doctor-stub:" << (args.empty() ? "default" : args.front()) << '\n';
    return 0;
}

int run_piv_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++piv_cli_calls;
    if (args.empty()) {
        err << "Usage:\n" << piv_usage;
        return 2;
    }
    out << "piv-stub:" << args.front() << '\n';
    return 0;
}

int run_pki_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++pki_cli_calls;
    if (args.empty()) {
        err << "Usage:\n" << pki_usage;
        return 2;
    }
    out << "pki-stub:" << args.front() << '\n';
    return 0;
}

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++proxy_calls;
    if (args.empty()) {
        err << "Usage:\n" << proxy_usage;
        return 2;
    }
    out << "proxy-stub:" << args.front() << '\n';
    return 0;
}

int run_remote_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++remote_calls;
    if (args.empty()) {
        err << "Usage:\n" << remote_usage;
        return 2;
    }
    out << "remote-stub:" << args.front() << '\n';
    return 0;
}

#ifdef __linux__
int run_deadline_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++deadline_calls;
    if (args.empty()) {
        err << "Usage:\n" << deadline_usage;
        return 2;
    }
    out << "deadline-stub:" << args.front() << '\n';
    return 0;
}

int run_hello_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++hello_calls;
    if (args.empty()) {
        err << "Usage:\n" << hello_usage;
        return 2;
    }
    out << "hello-stub:" << args.front() << '\n';
    return 0;
}

int run_list_keys_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++list_keys_calls;
    if (args.empty()) {
        err << "Usage:\n" << list_keys_usage;
        return 2;
    }
    out << "list-keys-stub:" << args.front() << '\n';
    return 0;
}

int run_revoke_key_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ++revoke_key_calls;
    if (args.size() != 2) {
        err << "Usage:\n" << revoke_key_usage;
        return 2;
    }
    out << "revoke-key-stub:" << args[0] << ':' << args[1] << '\n';
    return 0;
}
#endif

std::vector<std::string> list_readers()
{
    ++enumerations;
    return available;
}

std::vector<std::uint8_t> read_uid_response(const std::string& reader)
{
    ++reads;
    if (reader != picc && reader != compatible) {
        throw std::logic_error("Unexpected reader");
    }
    if (disconnected) {
        throw std::runtime_error("Card disconnected");
    }
    return response;
}

#ifdef __linux__
std::vector<std::uint8_t> read_uid_response(const std::string& reader, const UidInspection& inspect)
{
    require(reader == picc, "Only the ACS reader supports enrollment inspection");
    ++enrollment_sessions;
    const auto uid = read_uid_response(reader);
    inspect(uid, [](std::span<const std::uint8_t> command) {
        constexpr std::array<std::uint8_t, 5> get_picc_data{0xff, 0xca, 0x00, 0x02, 0x00};
        require(reads == 1 && picc_data_reads == 0 && std::ranges::equal(command, get_picc_data),
                "Expected at most one Get PICC Data in the same card session");
        ++picc_data_reads;
        return picc_data;
    });
    return uid;
}
#endif

void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use)
{
#ifdef __linux__
    if (piv_responder) {
        ++piv_sessions;
        require(reader == picc, "Unexpected PIV reader");
        use(piv_responder);
        return;
    }
#endif
    ++emv_sessions;
    require(reader == picc, "Unexpected EMV reader");
    const auto responses = emv_fixture::replies(card_profile);
    std::size_t next = 0;
    use([&](std::span<const std::uint8_t>) { return responses.at(next++); });
}

#ifdef __linux__
void enroll_binding(std::string_view user, std::span<const std::uint8_t> uid)
{
    ++enrollments;
    require(user == "test-user" && uid.size() == response.size() - 2
            && std::equal(uid.begin(), uid.end(), response.begin()), "Enrollment arguments");
    if (already_enrolled) {
        throw std::runtime_error("Binding already exists");
    }
}

void enroll_piv_binding(std::string_view user, std::span<const std::uint8_t> public_key)
{
    ++piv_enrollments;
    require(user == "test-user" && std::ranges::equal(public_key, expected_piv_key),
            "PIV enrollment arguments");
    if (already_enrolled) {
        throw std::runtime_error("Binding already exists");
    }
}

void enroll_key_binding(std::string_view user, const token::EnrolledKey& key, bool add_to_existing)
{
    ++key_enrollments;
    last_key_add_flag = add_to_existing;
    require(user == "test-user" && key.kind == expected_enrolled_key.kind
                && key.public_key == expected_enrolled_key.public_key,
            "Multi-key enrollment arguments");
    if (already_enrolled) {
        throw std::runtime_error("Binding already exists");
    }
}
#endif

} // namespace pyloros

int main()
{
    try {
        expect_usage_error({});
        expect_usage_error({"readers", "extra"});
        expect_usage_error({"uid", "--reader"});
        expect_usage_error({"uid", "--reader", ""});
        expect_usage_error({"uid", "--unknown", picc});
        require(run({"readers"}).out == "No PC/SC readers found.\n", "Empty reader list");
        require(run({"uid"}).status == 1 && reads == 0, "No readers");

        available = {sam, picc};
        expect_usage_error({"uid", "--reader", picc, "extra"});
        const auto listed = run({"readers"});
        require(listed.status == 0 && listed.out == sam + "\n" + picc + "\n" && reads == 0,
                "Listing must not read a card");
        require(run({"uid", "--reader", sam}).status == 1 && reads == 0, "SAM slot");

        response = {0xaa, 0xbb, 0xcc, 0xdd, 0x90, 0x00};
        const auto uid = run({"uid", "--reader", picc});
        require(uid.status == 0 && uid.out == "UID read successfully (4 bytes).\n"
                && uid.err.empty() && reads == 1, "Single redacted UID read");
#ifdef __linux__
        const auto enrollment = run({"enroll", "test-user", "--reader", picc});
        require(enrollment.status == 0 && enrollment.out == "Card enrolled.\n"
                && reads == 1 && picc_data_reads == 0 && enrollments == 1, "Single enrollment");
        expect_usage_error({"enroll"});
        expect_usage_error({"enroll", "--reader", picc});
        expect_usage_error({"enroll", "-x"});
        constexpr std::string_view account_error =
            "pylorosctl: Invalid account name. Use 1 to 32 ASCII letters, digits, "
            "underscores, dots or hyphens. Start with a letter, digit or underscore.\n";
        const std::string oversized_account(33, 'a');
        for (const auto invalid : std::initializer_list<std::string_view>{"", "two words",
                                                                          ".hidden", oversized_account}) {
            const auto result = run({"enroll", invalid, "--reader", picc});
            require(result.status == 2 && result.out.empty() && result.err == account_error
                    && enumerations == 0 && reads == 0 && enrollments == 0,
                    "Invalid account name must be reported before accessing the reader");
        }
        test_random_uid_enrollment();
        already_enrolled = true;
        const auto conflict = run({"enroll", "test-user"});
        require(conflict.status == 1 && conflict.out.empty() && conflict.err == "pylorosctl: Binding already exists\n"
                && reads == 1 && enrollments == 1, "Conflicting enrollment must fail without retrying");
#endif

        response.back() = 0x01;
#ifdef __linux__
        require(run({"enroll", "test-user"}).status == 1 && enrollments == 0, "Invalid UID enrolled");
#endif
        const auto failed = run({"uid"});
        require(failed.status == 1 && failed.out.empty() && !failed.err.empty() && reads == 1,
                "Failed card status");
        disconnected = true;
        require(run({"uid"}).status == 1 && reads == 1, "Disconnected reader");
        test_emv();
        test_command_help();
        test_file_error_reason();
        const auto help = run({"--help"});
        require(help.status == 0 && help.out.find("doctor") != std::string::npos
                    && help.out.find("serve-proxy") != std::string::npos
                    && help.out.find("remote check-config") != std::string::npos
                    && help.out.find("pki init-ca") != std::string::npos
                    && help.out.find("--version") != std::string::npos
                    && help.out.find("piv export-key") != std::string::npos && help.err.empty(),
                "--help output missing doctor, serve-proxy, remote, pki, --version or piv usage");
        const auto doc_bad = run({"doctor", "--bad"});
        require(doc_bad.status == 2 && doctor_calls == 1 && doc_bad.err.starts_with("Usage:\n"),
                "doctor dispatch did not forward bad args");
        const auto doc_ok = run({"doctor"});
        require(doc_ok.status == 0 && doctor_calls == 1 && doc_ok.out == "doctor-stub:default\n",
                "doctor dispatch did not forward empty args");
        for (const std::string_view flag : {"--version", "-V"}) {
            const auto ver = run({flag});
            require(ver.status == 0 && ver.out == std::string("pylorosctl ") + PYLOROS_VERSION + "\n"
                        && ver.err.empty(),
                    "--version/-V output mismatch");
        }
        const auto piv_bad = run({"piv"});
        require(piv_bad.status == 2 && piv_cli_calls == 1 && piv_bad.err.starts_with("Usage:\n"),
                "piv dispatch did not forward empty args");
        const auto piv_ok = run({"piv", "export-key"});
        require(piv_ok.status == 0 && piv_cli_calls == 1 && piv_ok.out == "piv-stub:export-key\n",
                "piv dispatch did not forward arguments");
        const auto pki_bad = run({"pki"});
        require(pki_bad.status == 2 && pki_cli_calls == 1 && pki_bad.err.starts_with("Usage:\n"),
                "pki dispatch did not forward empty args");
        const auto pki_ok = run({"pki", "init-ca"});
        require(pki_ok.status == 0 && pki_cli_calls == 1 && pki_ok.out == "pki-stub:init-ca\n",
                "pki dispatch did not forward arguments");
        const auto proxy_bad = run({"serve-proxy"});
        require(proxy_bad.status == 2 && proxy_calls == 1 && proxy_bad.err.starts_with("Usage:\n"),
                "serve-proxy dispatch did not forward empty args");
        const auto proxy_ok = run({"serve-proxy", "--check-config"});
        require(proxy_ok.status == 0 && proxy_calls == 1 && proxy_ok.out == "proxy-stub:--check-config\n",
                "serve-proxy dispatch did not forward arguments");
        const auto remote_bad = run({"remote"});
        require(remote_bad.status == 2 && remote_calls == 1 && remote_bad.err.starts_with("Usage:\n"),
                "remote dispatch did not forward empty args");
        const auto remote_ok = run({"remote", "check-config"});
        require(remote_ok.status == 0 && remote_calls == 1 && remote_ok.out == "remote-stub:check-config\n",
                "remote dispatch did not forward arguments");
#ifdef __linux__
        require(help.out.find("serve-deadline") != std::string::npos,
                "--help output missing serve-deadline usage on Linux");
        const auto deadline_bad = run({"serve-deadline"});
        require(deadline_bad.status == 2 && deadline_calls == 1 && deadline_bad.err.starts_with("Usage:\n"),
                "serve-deadline dispatch did not forward empty args");
        const auto deadline_ok = run({"serve-deadline", "--check-config"});
        require(deadline_ok.status == 0 && deadline_calls == 1 && deadline_ok.out == "deadline-stub:--check-config\n",
                "serve-deadline dispatch did not forward arguments");
        require(help.out.find("list-keys") != std::string::npos
                    && help.out.find("revoke-key") != std::string::npos,
                "--help output missing list-keys or revoke-key usage on Linux");
        const auto list_bad = run({"list-keys"});
        require(list_bad.status == 2 && list_keys_calls == 1 && list_bad.err.starts_with("Usage:\n"),
                "list-keys dispatch did not forward empty args");
        const auto list_ok = run({"list-keys", "alice"});
        require(list_ok.status == 0 && list_keys_calls == 1 && list_ok.out == "list-keys-stub:alice\n",
                "list-keys dispatch did not forward arguments");
        const auto revoke_bad = run({"revoke-key"});
        require(revoke_bad.status == 2 && revoke_key_calls == 1 && revoke_bad.err.starts_with("Usage:\n"),
                "revoke-key dispatch did not forward empty args");
        const auto revoke_ok = run({"revoke-key", "alice", "--all"});
        require(revoke_ok.status == 0 && revoke_key_calls == 1 && revoke_ok.out == "revoke-key-stub:alice:--all\n",
                "revoke-key dispatch did not forward arguments");
        require(help.out.find("hello enroll") != std::string::npos,
                "--help output missing hello usage on Linux");
        const auto hello_bad = run({"hello"});
        require(hello_bad.status == 2 && hello_calls == 1 && hello_bad.err.starts_with("Usage:\n"),
                "hello dispatch did not forward empty args");
        const auto hello_ok = run({"hello", "list"});
        require(hello_ok.status == 0 && hello_calls == 1 && hello_ok.out == "hello-stub:list\n",
                "hello dispatch did not forward arguments");
        test_piv_enrollment();
#endif
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
