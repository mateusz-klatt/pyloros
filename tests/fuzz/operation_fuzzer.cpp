// The description of a login, which the reader proxy gets from a Linux host.
#include "account_name.hpp"
#include "fuzz.hpp"
#include "pyloros/operation.hpp"

#include <algorithm>

namespace {

namespace operation = pyloros::operation;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

// The rule of docs/operation-binding.md. None of these characters needs escaping on a console, in JSON or in a window.
bool is_allowed(const std::string& text)
{
    return text.size() <= 64
        && text.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/@+-")
               == std::string::npos;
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
    check(!decoded->service.empty() && pyloros::detail::valid_account_name(decoded->account),
          "the service and a valid account must be there");
    check(is_allowed(decoded->service) && is_allowed(decoded->requester) && is_allowed(decoded->tty),
          "a value must be short and safe to show");
    check(std::ranges::equal(operation::encode(*decoded), input), "a description must have only one form");
    return 0;
}
