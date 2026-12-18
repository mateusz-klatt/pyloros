// Runs serve-proxy --approval-mode jsonl in a child process with real anonymous pipes and checks
// that it always exits, with the right status, when its supervisor stops, goes away or stops
// reading. The child is this program started again, so that no PC/SC reader is needed.

#include "proxy_cli.hpp"
#include "pyloros/pki.hpp"
#include "windows_acl_test_helper.hpp"

#include <windows.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view reader_name = "ACS ACR1252 1S CL Reader PICC 0";
constexpr DWORD pipe_size = 4096;
constexpr DWORD exit_limit_ms = 20000;

void check(bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct HandleCloser {
    void operator()(HANDLE handle) const noexcept { ::CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, HandleCloser>;

struct Pipe {
    Handle read;
    Handle write;
};

Pipe make_pipe()
{
    HANDLE read = nullptr;
    HANDLE write = nullptr;
    check(::CreatePipe(&read, &write, nullptr, pipe_size) != 0, "CreatePipe failed");
    return {Handle(read), Handle(write)};
}

void write_all(HANDLE pipe, std::string_view text)
{
    DWORD written = 0;
    check(::WriteFile(pipe, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) != 0
              && written == text.size(),
          "Could not write to the pipe");
}

std::string read_line(HANDLE pipe)
{
    std::string line;
    for (char ch = '\0'; ch != '\n'; line.push_back(ch)) {
        DWORD count = 0;
        check(::ReadFile(pipe, &ch, 1, &count, nullptr) != 0 && count == 1, "The child closed its output");
    }
    return line;
}

struct TempDir {
    std::filesystem::path path = std::filesystem::temp_directory_path()
        / ("pyloros-proxy-process-test-" + std::to_string(std::random_device{}()));

    TempDir()
    {
        check(std::filesystem::create_directory(path), "Could not create the test directory");
        pyloros::test_support::restrict_windows_test_dir(path);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&&) = delete;
    TempDir& operator=(TempDir&&) = delete;
    ~TempDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }

    std::string write(std::string_view name, std::string_view contents) const
    {
        const auto file = path / name;
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << contents;
        out.close();
        return file.string();
    }
};

std::string write_config(const TempDir& dir)
{
    namespace pki = pyloros::pki;
    const auto ca = pki::generate_ca();
    const auto server = pki::issue_server_certificate(ca.cert_pem, ca.key_pem, "reader.home.internal");
    const auto client = pki::issue_client_certificate(ca.cert_pem, ca.key_pem, "workstation-1");
    return dir.write("proxy.conf",
                     "listen_host = 127.0.0.1\nlisten_port = 8443\n"
                     "expected_host_header = reader.home.internal:8443\n"
                     "ca_cert = " + dir.write("ca.pem", ca.cert_pem)
                         + "\nserver_cert = " + dir.write("server.pem", server.cert_pem)
                         + "\nserver_key = " + dir.write("server.key", server.key_pem)
                         + "\nallow_client = " + pyloros::remote_reader::fingerprint_hex(client.fingerprint)
                         + " workstation-1\n");
}

class Child {
public:
    Child(const std::string& config, HANDLE input, HANDLE output)
    {
        std::wstring program(32768, L'\0');
        const DWORD length = ::GetModuleFileNameW(nullptr, program.data(), static_cast<DWORD>(program.size()));
        check(length > 0 && length < program.size(), "Could not find the test program");
        program.resize(length);
        std::wstring command = L"\"" + program + L"\" --child \"" + std::filesystem::path(config).wstring() + L"\"";

        for (HANDLE handle : {input, output}) {
            check(::SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) != 0,
                  "Could not share a pipe with the child");
        }
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = input;
        startup.hStdOutput = output;
        startup.hStdError = ::GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION info{};
        check(::CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr,
                               &startup, &info) != 0,
              "Could not start the child");
        process_.reset(info.hProcess);
        const Handle thread(info.hThread);
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    Child(Child&&) = delete;
    Child& operator=(Child&&) = delete;
    ~Child()
    {
        if (::WaitForSingleObject(process_.get(), 0) != WAIT_OBJECT_0) {
            ::TerminateProcess(process_.get(), 99);
            ::WaitForSingleObject(process_.get(), exit_limit_ms);
        }
    }

    void expect_exit(DWORD expected, const std::string& name) const
    {
        check(::WaitForSingleObject(process_.get(), exit_limit_ms) == WAIT_OBJECT_0, name + ": the child did not exit");
        DWORD status = 0;
        check(::GetExitCodeProcess(process_.get(), &status) != 0, "Could not read the exit status");
        check(status == expected, name + ": exit status " + std::to_string(status));
    }

private:
    Handle process_;
};

int run_child(std::string_view config)
{
    pyloros::ProxyRuntime runtime;
    runtime.list_readers = [] { return std::vector<std::string>{std::string(reader_name)}; };
    runtime.override_listen_port = std::uint16_t{0};
    runtime.jsonl_write_timeout = std::chrono::milliseconds(500);
    // The same wiring as the pylorosctl program on Windows.
    runtime.command_in = std::shared_ptr<std::istream>(&std::cin, [](std::istream*) {});
    runtime.on_output_stalled = &std::_Exit;
    const std::array<std::string_view, 4> args{"--config", config, "--approval-mode", "jsonl"};
    return pyloros::run_proxy_cli(args, std::cout, std::cerr, std::move(runtime));
}

void run_tests(const std::string& config)
{
    // The supervisor's ends stay open unless a test closes them. The child's ends are closed
    // here after the start, as a supervisor does.
    const auto start = [&config](Pipe& input, Pipe& output) {
        auto child = std::make_unique<Child>(config, input.read.get(), output.write.get());
        input.read.reset();
        output.write.reset();
        return child;
    };
    const auto expect_ready = [](const Pipe& output) {
        check(read_line(output.read.get()).starts_with(R"({"type":"ready","listen":"127.0.0.1:)"),
              "The first line was not the ready event");
    };

    {
        Pipe input = make_pipe();
        Pipe output = make_pipe();
        const auto child = start(input, output);
        expect_ready(output);
        write_all(input.write.get(), "{\"type\":\"shutdown\"}\n");
        child->expect_exit(0, "shutdown with the input left open");
    }
    {
        Pipe input = make_pipe();
        Pipe output = make_pipe();
        const auto child = start(input, output);
        expect_ready(output);
        input.write.reset();
        child->expect_exit(0, "input closed");
    }
    {
        Pipe input = make_pipe();
        Pipe output = make_pipe();
        const auto child = start(input, output);
        expect_ready(output);
        write_all(input.write.get(), std::string(4097, 'x') + "\n\xff\xfe\n{\"type\":\"shutdown\"}\n");
        child->expect_exit(0, "shutdown after an oversized line and invalid UTF-8");
    }
    {
        Pipe input = make_pipe();
        Pipe output = make_pipe();
        write_all(output.write.get(), std::string(pipe_size, 'x'));
        const auto child = start(input, output);
        child->expect_exit(1, "output that nobody reads");
    }
    {
        Pipe input = make_pipe();
        Pipe output = make_pipe();
        output.read.reset();
        const auto child = start(input, output);
        child->expect_exit(1, "output closed by the reader");
    }
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--child") {
            return run_child(argv[2]);
        }
        const TempDir dir;
        run_tests(write_config(dir));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 3;
    }
}
