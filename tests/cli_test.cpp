#include "cli.hpp"
#include "emv_cli.hpp"
#include "emv_fixture.hpp"
#include "emv_vectors.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#endif

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>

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
#ifdef __linux__
unsigned int enrollments{};
unsigned int enrollment_sessions{};
unsigned int picc_data_reads{};
bool already_enrolled{};
std::vector<std::uint8_t> picc_data;
#endif

struct Result {
    int status;
    std::string out;
    std::string err;
};

Result run(std::initializer_list<std::string_view> args)
{
    enumerations = reads = emv_sessions = 0;
#ifdef __linux__
    enrollments = enrollment_sessions = picc_data_reads = 0;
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
#endif

} // namespace

// Link the command handler against a simulated PC/SC backend.
namespace pyloros {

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
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
