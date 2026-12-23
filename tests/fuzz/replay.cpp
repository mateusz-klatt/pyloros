// Run a fuzz target once on one file, or on every file of a corpus. This needs no fuzzer,
// so the ordinary tests do it on every platform.
#include "fuzz.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <vector>

namespace {

void replay(const std::filesystem::path& path)
{
    // A broken rule ends the program, so the name must be visible before the target runs.
    std::cout << path.filename().string() << '\n' << std::flush;
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Cannot open the file");
    }
    const std::string content{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    std::vector<std::uint8_t> bytes(content.size());
    std::ranges::transform(content, bytes.begin(), [](char ch) { return static_cast<std::uint8_t>(ch); });
    static_cast<void>(LLVMFuzzerTestOneInput(bytes.data(), bytes.size()));
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "Usage: replay <corpus directory or file>\n";
        return 2;
    }
    const std::filesystem::path path{argv[1]};
    if (!std::filesystem::is_directory(path)) {
        replay(path);
        return 0;
    }
    std::size_t files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(path)) {
        replay(entry.path());
        ++files;
    }
    if (files == 0) {
        std::cerr << "The corpus is empty\n";
        return 1;
    }
    std::cout << files << " corpus files passed\n";
    return 0;
}
