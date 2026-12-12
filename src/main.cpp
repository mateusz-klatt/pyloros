#include "cli.hpp"

#include <iostream>
#include <vector>

int main(int argc, char** argv)
{
    const std::vector<std::string_view> args(argv + 1, argv + argc);
    return pyloros::run_cli(args, std::cout, std::cerr);
}
