#include "../src/account_name.hpp"
#include "pyloros/operation.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using pyloros::operation::Bytes;
using pyloros::operation::Challenge;
using pyloros::operation::PamOperation;
using pyloros::operation::bind_challenge;
using pyloros::operation::decode;
using pyloros::operation::digest;
using pyloros::operation::encode;

constexpr std::string_view cut_off = "The operation is cut off";
constexpr std::string_view invalid_account = "The operation has an invalid account name";
constexpr std::string_view missing_value = "The operation has no service or no account";
constexpr std::string_view not_canonical = "The operation is not in its only valid form";
constexpr std::string_view too_long = "A value of the operation is too long";
constexpr std::string_view unknown_field = "The operation has an unknown field";
constexpr std::string_view unknown_kind = "Unknown kind of operation";
constexpr std::string_view wrong_character = "A value of the operation has a character that is not allowed";

void check(bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void check_refused(const std::function<void()>& action, std::string_view expected, const std::string& name)
{
    try {
        action();
    } catch (const std::runtime_error& error) {
        check(error.what() == expected, name + " was refused with: " + error.what());
        return;
    }
    throw std::runtime_error(name + " was accepted");
}

std::string hex(std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    for (const auto byte : bytes) {
        text += digits[byte >> 4];
        text += digits[byte & 0x0f];
    }
    return text;
}

// The byte after a tag is the length of the text that follows.
Bytes description(std::initializer_list<std::pair<std::uint8_t, std::string_view>> fields)
{
    Bytes bytes{1, 1};
    for (const auto& [tag, text] : fields) {
        bytes.push_back(tag);
        bytes.push_back(static_cast<std::uint8_t>(text.size()));
        std::ranges::transform(text, std::back_inserter(bytes), [](char ch) { return static_cast<std::uint8_t>(ch); });
    }
    return bytes;
}

// The vectors of docs/operation-binding.md. The nonce is 00 01 02 ... 1f.
void test_vectors()
{
    struct Vector {
        PamOperation operation;
        std::string_view description;
        std::string_view digest;
        std::string_view challenge;
    };
    const std::array vectors{
        Vector{{"sudo", "alice", "alice", "/dev/pts/3"},
               "010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33",
               "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7",
               "9cd1abdc6f1a87e45c24b6f093212085f8618816b679aa79a18ae44519e600fc"},
        Vector{{"sshd", "root"},
               "01010104737368640204726f6f74",
               "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0",
               "85544f3f25c1b31299f81a3752ecdf8d94b17af73b6650a002cdf9a70a43096d"},
        Vector{{"su", "root", "alice"},
               "0101010273750204726f6f740305616c696365",
               "b7c0cc4cc745146ba94431f3c3fa831463d82e706fde992a3289c7599901d6c2",
               "28113a4dd8912afef0bacaa06838fad6c55f8c87e8efd1480c8252c26226e615"},
    };
    Challenge nonce{};
    for (std::uint8_t index = 0; index < nonce.size(); ++index) {
        nonce[index] = index;
    }
    for (const auto& vector : vectors) {
        const auto encoded = encode(vector.operation);
        const auto operation_digest = digest(encoded);
        const std::string name = "Vector " + vector.operation.service;
        check(hex(encoded) == vector.description, name + " has other bytes: " + hex(encoded));
        check(hex(operation_digest.bytes) == vector.digest, name + " has another digest");
        check(hex(bind_challenge(nonce, operation_digest)) == vector.challenge, name + " has another challenge");
        check(decode(encoded) == vector.operation, name + " does not survive decoding");
    }
}

void test_limits()
{
    struct Limit {
        const char* name;
        std::string PamOperation::*value;
        std::size_t max_size;
    };
    const std::array limits{
        Limit{"service", &PamOperation::service, 64},
        Limit{"account", &PamOperation::account, 32},
        Limit{"requester", &PamOperation::requester, 64},
        Limit{"tty", &PamOperation::tty, 64},
    };
    for (const auto& limit : limits) {
        PamOperation operation{"sudo", "alice", "alice", "/dev/pts/3"};
        for (std::size_t size = 1; size <= limit.max_size; ++size) {
            operation.*limit.value = std::string(size, 'x');
            check(decode(encode(operation)) == operation, std::string("A valid length was refused for ") + limit.name);
        }
        operation.*limit.value = std::string(limit.max_size + 1, 'x');
        check_refused([&] { static_cast<void>(encode(operation)); }, too_long, std::string("A long ") + limit.name);
    }

    const PamOperation longest{std::string(64, 's'), std::string(32, 'a'), std::string(64, 'r'), std::string(64, 't')};
    check(encode(longest).size() == 234 && decode(encode(longest)) == longest, "The longest description has 234 bytes");
    check(encode({"s", "a"}).size() == 8, "The shortest description has 8 bytes");
    check(hex(digest(encode(longest)).bytes) == "86fe858127f2580ef5742ab88d8ba7019fc85b745655ca66f7a15227650150a8",
          "The longest description has another digest");
}

void test_values()
{
    // Every byte, in every field. The account has a stricter rule.
    constexpr std::string_view everywhere = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    constexpr std::string_view not_in_accounts = ":/@+";
    for (int code = 0; code <= 0xff; ++code) {
        const std::string value = std::string("a") + static_cast<char>(code);
        const std::string name = "Character " + std::to_string(code);
        const bool allowed = everywhere.find(value.back()) != std::string_view::npos;
        const bool allowed_except_account = not_in_accounts.find(value.back()) != std::string_view::npos;
        for (const auto& operation : {PamOperation{value, "root"}, PamOperation{"su", "root", value},
                                      PamOperation{"su", "root", "", value}}) {
            if (allowed || allowed_except_account) {
                check(decode(encode(operation)) == operation, name + " was refused");
            } else {
                check_refused([&] { static_cast<void>(encode(operation)); }, wrong_character, name);
            }
        }
        const PamOperation account{"su", value};
        if (allowed) {
            check(decode(encode(account)) == account, name + " was refused in an account");
        } else {
            check_refused([&] { static_cast<void>(encode(account)); },
                          allowed_except_account ? invalid_account : wrong_character, name + " in an account");
        }
    }
    for (const auto* account : {"-root", ".root"}) {
        check_refused([&] { static_cast<void>(encode({"su", account})); }, invalid_account, account);
    }
    check_refused([] { static_cast<void>(encode({"", "root"})); }, missing_value, "A missing service");
    check_refused([] { static_cast<void>(encode({"su", ""})); }, missing_value, "A missing account");
}

void test_account_names()
{
    for (const auto& name : {std::string("a"), std::string("_apt"), std::string("Backup-2.old"), std::string(32, 'a')}) {
        check(pyloros::detail::valid_account_name(name), "A valid account name was refused: " + name);
    }
    for (const auto& name : {std::string(), std::string(33, 'a'), std::string("-root"), std::string(".root"),
                             std::string("ro/ot"), std::string("ro ot")}) {
        check(!pyloros::detail::valid_account_name(name), "An invalid account name was accepted: " + name);
    }
}

// Every rule of the decoder, with one input that breaks it.
void test_decoder()
{
    struct Case {
        const char* name;
        Bytes input;
        std::string_view expected;
    };
    const std::string long_text(65, 'x');
    std::vector<Case> cases{
        {"Nothing", {}, unknown_kind},
        {"Only a version", {1}, unknown_kind},
        {"No fields", {1, 1}, missing_value},
        {"No service", description({{2, "root"}}), missing_value},
        {"No account", description({{1, "su"}}), missing_value},
        {"Field 0", description({{0, "x"}, {1, "su"}, {2, "root"}}), unknown_field},
        {"Field 5", description({{1, "su"}, {2, "root"}, {5, "192.0.2.1"}}), unknown_field},
        {"Field 255", description({{1, "su"}, {2, "root"}, {255, "x"}}), unknown_field},
        {"Another order", description({{2, "root"}, {1, "su"}}), not_canonical},
        {"The same field twice", description({{1, "su"}, {2, "root"}, {2, "root"}}), not_canonical},
        {"Another value for the same field", description({{1, "su"}, {1, "sudo"}, {2, "root"}}), not_canonical},
        {"An empty optional field", description({{1, "su"}, {2, "root"}, {3, ""}}), not_canonical},
        {"An empty account", description({{1, "su"}, {2, ""}}), missing_value},
        {"A long service", description({{1, long_text}, {2, "root"}}), too_long},
        {"A long account", description({{1, "su"}, {2, std::string_view(long_text).substr(0, 33)}}), too_long},
        {"A long requester", description({{1, "su"}, {2, "root"}, {3, long_text}}), too_long},
        {"A long terminal", description({{1, "su"}, {2, "root"}, {4, long_text}}), too_long},
        {"A space", description({{1, "su"}, {2, "root"}, {3, "a b"}}), wrong_character},
        {"A domain account", description({{1, "su"}, {2, "root"}, {3, "DOMAIN\\user"}}), wrong_character},
        {"An account with a slash", description({{1, "su"}, {2, "ro/ot"}}), invalid_account},
    };
    const Bytes valid = description({{1, "su"}, {2, "root"}, {3, "alice"}});
    auto broken = valid;
    broken[0] = 2;
    cases.emplace_back("Another version", broken, unknown_kind);
    broken = valid;
    broken[1] = 2;
    cases.emplace_back("Another kind", broken, unknown_kind);
    broken = valid;
    broken.push_back(4);
    cases.emplace_back("A tag without a length", broken, cut_off);
    broken.push_back(1);
    cases.emplace_back("A length without a value", broken, cut_off);
    broken = valid;
    broken.push_back(0);
    broken.push_back(0);
    cases.emplace_back("Zero bytes at the end", broken, unknown_field);
    for (const auto& item : cases) {
        check_refused([&] { static_cast<void>(decode(item.input)); }, item.expected, item.name);
    }

    // A description that stops early is only valid where a complete optional field ends.
    for (std::size_t size = 0; size < valid.size(); ++size) {
        const auto part = std::span(valid).first(size);
        if (size == valid.size() - 7) {
            check(decode(part) == PamOperation{"su", "root"}, "The description without the requester is valid");
            continue;
        }
        try {
            static_cast<void>(decode(part));
        } catch (const std::runtime_error&) {
            continue;
        }
        throw std::runtime_error("Accepted the first " + std::to_string(size) + " bytes");
    }
}

// The same nonce gives another challenge for every other operation, and the other way round.
void test_binding()
{
    const PamOperation base{"sudo", "alice", "alice", "/dev/pts/3"};
    const Challenge nonce{};
    Challenge other_nonce{};
    other_nonce.back() = 1;
    const auto bind = [&](const PamOperation& operation) { return bind_challenge(nonce, digest(encode(operation))); };
    std::vector<Challenge> seen{nonce, bind(base), bind_challenge(other_nonce, digest(encode(base)))};
    for (const auto& operation : {PamOperation{"su", "alice", "alice", "/dev/pts/3"},
                                  PamOperation{"sudo", "bob", "alice", "/dev/pts/3"},
                                  PamOperation{"sudo", "alice", "bob", "/dev/pts/3"},
                                  PamOperation{"sudo", "alice", "alice", "/dev/pts/4"},
                                  PamOperation{"sudo", "alice", "alice"},
                                  PamOperation{"sudo", "alice", "", "/dev/pts/3"},
                                  PamOperation{"sudo", "alice", "", "alice"}}) {
        seen.push_back(bind(operation));
    }
    std::ranges::sort(seen);
    check(std::ranges::adjacent_find(seen) == seen.end(), "Two different requests have the same challenge");
}

} // namespace

int main()
{
    try {
        test_vectors();
        test_limits();
        test_values();
        test_account_names();
        test_decoder();
        test_binding();
        std::cout << "Operation tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
