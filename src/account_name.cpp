#include "account_name.hpp"

namespace pyloros::detail {

bool valid_account_name(std::string_view user)
{
    constexpr std::string_view allowed =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
    return !user.empty() && user.size() <= 32 && user.front() != '.' && user.front() != '-'
        && user.find_first_not_of(allowed) == std::string_view::npos;
}

} // namespace pyloros::detail
