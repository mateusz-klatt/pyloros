#include "cli.hpp"
#include "pyloros/pcsc.hpp"
#ifdef __linux__
#include "bindings.hpp"
#endif

#include <algorithm>
#include <initializer_list>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {

const std::string picc = "ACS ACR1252 1S CL Reader PICC 0";
const std::string sam = "ACS ACR1252 1S CL Reader SAM 0";
std::vector<std::string> available;
std::vector<std::uint8_t> response;
unsigned int enumerations{};
unsigned int reads{};
bool disconnected{};
#ifdef __linux__
unsigned int enrollments{};
bool already_enrolled{};
#endif

struct Result {
    int status;
    std::string out;
    std::string err;
};

Result run(std::initializer_list<std::string_view> args)
{
    enumerations = reads = 0;
#ifdef __linux__
    enrollments = 0;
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
            && enumerations == 0 && reads == 0, "Invalid command must show usage before reader access");
}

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
    if (reader != picc) {
        throw std::logic_error("Unexpected reader");
    }
    if (disconnected) {
        throw std::runtime_error("Card disconnected");
    }
    return response;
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
                && reads == 1 && enrollments == 1, "Single enrollment");
        expect_usage_error({"enroll"});
        constexpr std::string_view account_error =
            "pylorosctl: Invalid account name. Use 1 to 32 ASCII letters, digits, "
            "underscores, dots or hyphens. Start with a letter, digit or underscore.\n";
        const std::string oversized_account(33, 'a');
        for (const auto invalid : std::initializer_list<std::string_view>{"", "--reader", "two words",
                                                                          ".hidden", oversized_account}) {
            const auto result = run({"enroll", invalid, "--reader", picc});
            require(result.status == 2 && result.out.empty() && result.err == account_error
                    && enumerations == 0 && reads == 0 && enrollments == 0,
                    "Invalid account name must be reported before accessing the reader");
        }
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
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
