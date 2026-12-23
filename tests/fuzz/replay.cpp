// Run a fuzz target once on every file of its corpus. This needs no fuzzer, so the
// ordinary tests do it on every platform.
#include "fuzz.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <vector>

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "Usage: replay <corpus directory>\n";
        return 2;
    }
    std::size_t files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(argv[1])) {
        std::ifstream input(entry.path(), std::ios::binary);
        const std::string content{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
        std::vector<std::uint8_t> bytes(content.size());
        std::ranges::transform(content, bytes.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
        static_cast<void>(LLVMFuzzerTestOneInput(bytes.data(), bytes.size()));
        ++files;
    }
    if (files == 0) {
        std::cerr << "The corpus is empty\n";
        return 1;
    }
    std::cout << files << " corpus files passed\n";
    return 0;
}
