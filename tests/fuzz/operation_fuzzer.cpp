// The description of a login, which the reader proxy gets from a Linux host.
#include "fuzz.hpp"
#include "pyloros/operation.hpp"

#include <algorithm>

namespace {

namespace operation = pyloros::operation;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

// Characters that need no escaping on a console, in JSON or in a window.
bool is_plain(const std::string& text)
{
    constexpr std::string_view special = " \"'\\<>&%$`";
    return std::ranges::all_of(text, [special](char character) {
        return character > ' ' && character < 0x7f && special.find(character) == std::string_view::npos;
    });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const pyloros::fuzz::Input input{data, size};
    const auto decoded = accepted([input] { return operation::decode(input); });
    if (!decoded.has_value()) {
        return 0;
    }
    check(size >= 8 && size <= 234, "a description must keep its size limits");
    check(!decoded->service.empty() && !decoded->account.empty(), "the service and the account must be there");
    check(is_plain(decoded->service) && is_plain(decoded->account) && is_plain(decoded->requester)
              && is_plain(decoded->tty),
          "a value must be safe to show");
    check(std::ranges::equal(operation::encode(*decoded), input), "a description must have only one form");
    return 0;
}
