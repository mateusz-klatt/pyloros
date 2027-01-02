#include "proxy_cli.hpp"
#include "tls_credentials_guard.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/hello_protocol.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/remote_config.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <deque>
#include <iomanip>
#include <iostream>
#include <istream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <ostream>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace pyloros {

// Writes lines in order on its own thread. A blocked stream delays neither the
// caller nor shutdown: after the timeout the writer counts as failed.
class LineWriter {
public:
    LineWriter(std::ostream& out, std::chrono::milliseconds timeout, bool& stalled)
        : state_(std::make_shared<State>()), timeout_(timeout), stalled_(stalled),
          thread_(&LineWriter::run, state_, &out, timeout)
    {
    }
    LineWriter(const LineWriter&) = delete;
    LineWriter& operator=(const LineWriter&) = delete;
    LineWriter(LineWriter&&) = delete;
    LineWriter& operator=(LineWriter&&) = delete;

    ~LineWriter() noexcept
    {
        static_cast<void>(flush());
        bool blocked = false;
        {
            std::scoped_lock lock(state_->mutex);
            state_->stopping = true;
            blocked = !state_->lines.empty();
            state_->changed.notify_all();
        }
        if (blocked) {
            stalled_ = true;
            thread_.detach();
        } else {
            thread_.join();
        }
    }

    void post(std::string line)
    {
        std::scoped_lock lock(state_->mutex);
        if (!failed_unlocked()) {
            state_->lines.push_back({std::move(line), std::chrono::steady_clock::now()});
            state_->changed.notify_all();
        }
    }

    [[nodiscard]] bool failed() const
    {
        std::scoped_lock lock(state_->mutex);
        return failed_unlocked();
    }

    // Held during every write. It shares the writer's state, so it stays valid
    // while a detached writer thread is still blocked.
    [[nodiscard]] std::shared_ptr<std::mutex> output_mutex() const { return {state_, &state_->output_mutex}; }

    // Wait until every posted line is written. False when the stream failed or stalled.
    [[nodiscard]] bool flush()
    {
        std::unique_lock lock(state_->mutex);
        while (!state_->lines.empty() && !failed_unlocked()) {
            state_->changed.wait_until(lock, state_->lines.front().posted_at + timeout_);
        }
        return !failed_unlocked();
    }

private:
    struct Line {
        std::string text;
        std::chrono::steady_clock::time_point posted_at;
    };
    struct State {
        std::mutex mutex;
        std::mutex output_mutex;
        std::condition_variable changed;
        // The line being written stays at the front until the write returns.
        std::deque<Line> lines;
        bool stopping{false};
        bool write_failed{false};
    };

    bool failed_unlocked() const
    {
        return state_->write_failed
            || (!state_->lines.empty()
                && std::chrono::steady_clock::now() >= state_->lines.front().posted_at + timeout_);
    }

    static bool write(std::mutex& output_mutex, std::ostream& out, const std::string& text) noexcept
    {
        try {
            std::scoped_lock lock(output_mutex);
            out << text;
            out.flush();
            return static_cast<bool>(out);
        } catch (...) {
            return false;
        }
    }

    static void run(std::shared_ptr<State> state,
                    std::ostream* out,
                    std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(state->mutex);
        for (;;) {
            state->changed.wait(lock, [&state] { return state->stopping || !state->lines.empty(); });
            if (state->stopping) {
                return;
            }
            const std::string text = state->lines.front().text;
            lock.unlock();
            const bool written = write(state->output_mutex, *out, text);
            lock.lock();
            const bool late = std::chrono::steady_clock::now() >= state->lines.front().posted_at + timeout;
            state->lines.pop_front();
            if (!written || late) {
                state->write_failed = true;
                state->lines.clear();
            }
            state->changed.notify_all();
        }
    }

    std::shared_ptr<State> state_;
    std::chrono::milliseconds timeout_;
    bool& stalled_;
    std::thread thread_;
};

namespace {

static_assert(std::atomic<std::sig_atomic_t>::is_always_lock_free);
std::atomic<std::sig_atomic_t> g_shutdown_requested{0};

void handle_shutdown_signal(int) noexcept
{
    g_shutdown_requested.store(1);
}

class SignalGuard {
public:
    using Handler = void (*)(int);

    SignalGuard() noexcept
        : previous_int_(std::signal(SIGINT, &handle_shutdown_signal)),
          previous_term_(std::signal(SIGTERM, &handle_shutdown_signal))
    {
    }
    SignalGuard(const SignalGuard&) = delete;
    SignalGuard& operator=(const SignalGuard&) = delete;
    SignalGuard(SignalGuard&&) = delete;
    SignalGuard& operator=(SignalGuard&&) = delete;
    ~SignalGuard() noexcept
    {
        std::signal(SIGINT, previous_int_);
        std::signal(SIGTERM, previous_term_);
    }

private:
    Handler previous_int_;
    Handler previous_term_;
};

inline constexpr std::size_t max_command_bytes = 4096;
inline constexpr std::size_t max_pending_commands = 64;

struct CommandStreamState {
    std::mutex mutex;
    std::deque<std::string> lines;
    bool stop_requested{false};
    bool exiting{false};
};

bool is_command_space(char ch) noexcept
{
    return ch == ' ' || ch == '\t' || ch == '\r';
}

std::string_view trim_ascii(std::string_view text) noexcept
{
    while (!text.empty() && is_command_space(text.front())) {
        text.remove_prefix(1);
    }
    while (!text.empty() && is_command_space(text.back())) {
        text.remove_suffix(1);
    }
    return text;
}

void lowercase_ascii(std::string_view input, std::string& out)
{
    out.resize(input.size());
    for (std::size_t i = 0; i < input.size(); ++i) {
        const char ch = input[i];
        out.data()[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
    }
}

bool is_quit_command(std::string_view trimmed)
{
    std::string lower;
    lowercase_ascii(trimmed, lower);
    return lower == "q" || lower == "quit";
}

void read_jsonl_command_stream(CommandStreamState& state, std::istream& input)
{
    std::string line;
    bool oversized = false;
    for (char ch; input.get(ch);) {
        if (ch != '\n') {
            if (line.size() == max_command_bytes) {
                oversized = true;
            } else {
                line.push_back(ch);
            }
            continue;
        }
        std::scoped_lock lock(state.mutex);
        if (state.stop_requested || state.lines.size() == max_pending_commands) {
            break;
        }
        if (!oversized) {
            state.lines.push_back(std::move(line));
        }
        line.clear();
        oversized = false;
    }
    std::scoped_lock lock(state.mutex);
    state.exiting = true;
}

void read_command_stream(std::shared_ptr<CommandStreamState> state,
                         std::shared_ptr<std::istream> input,
                         bool jsonl)
{
    if (jsonl) {
        read_jsonl_command_stream(*state, *input);
        return;
    }
    std::string line;
    while (std::getline(*input, line)) {
        const auto trimmed = trim_ascii(line);
        const bool quit = is_quit_command(trimmed);
        std::scoped_lock lock(state->mutex);
        if (state->stop_requested) {
            state->exiting = true;
            return;
        }
        state->lines.emplace_back(trimmed);
        if (quit) {
            state->exiting = true;
            return;
        }
    }
    std::scoped_lock lock(state->mutex);
    state->exiting = true;
}

class CommandReaderGuard {
public:
    CommandReaderGuard(std::shared_ptr<std::istream> input, bool jsonl)
        : state_(std::make_shared<CommandStreamState>()),
          thread_(&read_command_stream, state_, std::move(input), jsonl)
    {
    }
    CommandReaderGuard(const CommandReaderGuard&) = delete;
    CommandReaderGuard& operator=(const CommandReaderGuard&) = delete;
    CommandReaderGuard(CommandReaderGuard&&) = delete;
    CommandReaderGuard& operator=(CommandReaderGuard&&) = delete;
    ~CommandReaderGuard() noexcept
    {
        bool can_join = false;
        {
            std::scoped_lock lock(state_->mutex);
            state_->stop_requested = true;
            can_join = state_->exiting;
        }
        if (can_join) {
            thread_.join();
        } else {
            thread_.detach();
        }
    }

    bool pop_line(std::string& line_out)
    {
        std::scoped_lock lock(state_->mutex);
        if (state_->lines.empty()) {
            return false;
        }
        line_out = std::move(state_->lines.front());
        state_->lines.pop_front();
        return true;
    }

    bool closed() const
    {
        std::scoped_lock lock(state_->mutex);
        return state_->exiting;
    }

private:
    std::shared_ptr<CommandStreamState> state_;
    std::thread thread_;
};

#ifndef _WIN32
class PosixConsoleReader {
public:
    explicit PosixConsoleReader(bool jsonl) : jsonl_(jsonl) {}
    bool closed() const noexcept { return !open_; }

    bool pop_line(std::string& line)
    {
        if (pop_buffered_line(line)) {
            return true;
        }
        if (!open_) {
            return false;
        }

        // The parent shell may share the same open file description as stdin.
        // Check readiness without changing its file status flags.
        pollfd input{STDIN_FILENO, POLLIN, 0};
        if (::poll(&input, 1, 0) <= 0) {
            return false;
        }
        if ((input.revents & (POLLIN | POLLHUP)) == 0) {
            open_ = false;
            return false;
        }
        char bytes[256];
        const auto count = ::read(STDIN_FILENO, bytes, sizeof(bytes));
        if (count < 0) {
            open_ = false;
            return false;
        }
        if (count == 0) {
            open_ = false;
            line = std::move(buffer_);
            buffer_.clear();
            return !jsonl_ && !discarding_line_ && !line.empty();
        }
        buffer_.append(bytes, static_cast<std::size_t>(count));
        return pop_buffered_line(line);
    }

private:
    bool pop_buffered_line(std::string& line)
    {
        const auto end = buffer_.find('\n');
        if (std::min(end, buffer_.size()) > max_command_bytes) {
            discarding_line_ = true;
        }
        if (end == std::string::npos) {
            if (discarding_line_) {
                buffer_.clear();
            }
            return false;
        }
        if (discarding_line_) {
            line.clear();
        } else {
            line = buffer_.substr(0, end);
        }
        buffer_.erase(0, end + 1);
        discarding_line_ = false;
        return true;
    }

    bool jsonl_;
    bool open_ = true;
    bool discarding_line_ = false;
    std::string buffer_;
};
#endif

bool handle_console_command(std::string_view trimmed,
                            remote_transport::ApprovalController& approval,
                            ProxyConsole& console)
{
    if (trimmed.empty()) {
        return false;
    }
    std::string lower;
    lowercase_ascii(trimmed, lower);
    if (lower == "q" || lower == "quit") {
        return true;
    }
    if (lower == "r" || lower == "reject") {
        std::optional<std::uint64_t> displayed_id;
        {
            std::scoped_lock lock(console.mutex);
            displayed_id = console.displayed_request_id;
        }
        if (displayed_id && approval.reject_request(*displayed_id)) {
            return false;
        }
        std::scoped_lock lock(console.mutex);
        console.out << (displayed_id ? "The displayed approval request is no longer active.\n"
                                     : "No active approval request to reject.\n");
        console.out.flush();
        return false;
    }
    std::scoped_lock lock(console.mutex);
    console.out << "Unknown command. Type 'r' + Enter to reject the displayed request, or 'q' + Enter to stop.\n";
    console.out.flush();
    return false;
}

bool handle_jsonl_command(std::string_view line,
                          remote_transport::ApprovalController& approval,
                          ProxyConsole& console)
{
    static const std::regex command_pattern(
        R"json(\{[ \t\r]*"type"[ \t\r]*:[ \t\r]*"(shutdown|reject|displayed)")json"
        R"json((?:[ \t\r]*,[ \t\r]*"id"[ \t\r]*:[ \t\r]*([1-9][0-9]{0,19}))?)json"
        R"json((?:[ \t\r]*,[ \t\r]*"op_digest"[ \t\r]*:[ \t\r]*"([^"]*)")?[ \t\r]*\})json");
    std::match_results<std::string_view::const_iterator> match;
    if (!std::regex_match(line.begin(), line.end(), match, command_pattern)) {
        return false;
    }
    const auto type = match[1].str();
    if (match[3].matched && type != "displayed") {
        return false;
    }
    if (type == "shutdown") {
        return !match[2].matched;
    }
    if (!match[2].matched) {
        return false;
    }
    std::uint64_t id = 0;
    const auto digits = match[2].str();
    if (std::from_chars(digits.data(), digits.data() + digits.size(), id).ec != std::errc{}) {
        return false;
    }

    // Reject first, then wake the reservation callback. Do not hold the
    // console mutex while calling into the reader.
    const bool rejected = type == "reject" && approval.reject_request(id);
    std::scoped_lock lock(console.mutex);
    if (rejected) {
        console.rejected_request_id = id;
        console.displayed_request_id.reset(); // A later `displayed` must not acknowledge it.
    } else if (type == "displayed" && console.displayed_request_id == id) {
        const auto digest = match[3].matched ? std::optional{match[3].str()} : std::nullopt;
        if (digest == console.displayed_operation_digest) {
            console.acknowledged_request_id = id;
        } else {
            // The reservation callback cancels before polling, outside the console lock.
            console.rejected_request_id = id;
            console.displayed_request_id.reset();
            console.diagnostics->post("operation display check failed\n");
        }
    }
    console.approval_ready.notify_all();
    return false;
}

void close_jsonl_commands(ProxyConsole& console, remote_transport::ApprovalController& approval)
{
    if (!console.jsonl) {
        return;
    }
    {
        std::scoped_lock lock(console.mutex);
        console.commands_closed = true;
        console.approval_ready.notify_all();
    }
    static_cast<void>(approval.reject_active());
}

class ServerStopGuard {
public:
    ServerStopGuard(remote_transport::RemoteReaderServer& server,
                    ProxyConsole& console,
                    remote_transport::ApprovalController& approval,
                    HelloPipeBroker* hello_broker = nullptr) noexcept
        : server_(server), console_(console), approval_(approval), hello_broker_(hello_broker)
    {
    }
    ServerStopGuard(const ServerStopGuard&) = delete;
    ServerStopGuard& operator=(const ServerStopGuard&) = delete;
    ServerStopGuard(ServerStopGuard&&) = delete;
    ServerStopGuard& operator=(ServerStopGuard&&) = delete;

    ~ServerStopGuard() noexcept
    {
        close_jsonl_commands(console_, approval_);
        if (hello_broker_ != nullptr) {
            hello_broker_->stop();
        }
        server_.stop();
    }

private:
    remote_transport::RemoteReaderServer& server_;
    ProxyConsole& console_;
    remote_transport::ApprovalController& approval_;
    HelloPipeBroker* hello_broker_{nullptr};
};

template<class PopLine, class Closed>
void wait_for_console_commands(remote_transport::ApprovalController& approval,
                               ProxyConsole& console,
                               const PopLine& pop_line,
                               const Closed& closed)
{
    while (g_shutdown_requested.load() == 0) {
        std::string line;
        const bool got_line = pop_line(line);
        if (console.jsonl && (closed() || console.output->failed())) {
            break;
        }
        if (got_line) {
            const bool stop = console.jsonl ? handle_jsonl_command(trim_ascii(line), approval, console)
                                            : handle_console_command(trim_ascii(line), approval, console);
            if (stop) {
                break;
            }
            continue;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void write_profile_context(std::ostream& out,
                           remote_reader::ProtocolVersion protocol,
                           remote_reader::TokenKindMask allowed_token_kinds)
{
    if (protocol == remote_reader::ProtocolVersion::v5) {
        out << " [protocol v5, method hello]";
        return;
    }
    if (protocol == remote_reader::ProtocolVersion::v6) {
        out << " [protocol v6, method hello-tpm]";
        return;
    }
    // Render only the validated effective mask, never the incoming header text.
    out << " [protocol v" << static_cast<int>(protocol) << ", profiles "
        << (allowed_token_kinds == 0 ? "none" : remote_reader::format_token_kinds_header(allowed_token_kinds))
        << ']';
}

struct RejectionLog {
    struct Entry {
        presentation::TimePoint next_log_at{presentation::TimePoint::min()};
        std::size_t suppressed{0};
    };

    const presentation::Clock& clock;
    // Hosts are configured aliases or the single empty key for unenrolled clients.
    std::map<std::pair<std::string, int>, Entry> entries{};

    // Called with the console locked. Each host and status has its own reporting window.
    // Returns the number of entries suppressed since the last report, or nothing when
    // this one must be suppressed as well.
    std::optional<std::size_t> report(const std::string& authorized_host, int status)
    {
        auto& entry = entries[{authorized_host, status}];
        const auto now = clock();
        if (now < entry.next_log_at) {
            ++entry.suppressed;
            return std::nullopt;
        }
        return std::exchange(entry, {now + std::chrono::seconds(5), 0}).suppressed;
    }

    void write(std::ostream& out, const std::string& authorized_host, int status, std::string_view reason,
               remote_reader::ProtocolVersion protocol, remote_reader::TokenKindMask allowed_token_kinds)
    {
        const auto suppressed = report(authorized_host, status);
        if (!suppressed.has_value()) {
            return;
        }
        const std::string_view host = authorized_host.empty() ? "unidentified client" : std::string_view(authorized_host);
        if (status == 409) {
            out << "Busy: refused request from [" << host << "] (reader reserved or in the 2 s pause)";
        } else {
            out << "Rejected before reservation: [" << host << "] HTTP " << status << " (" << reason << ')';
        }
        // A rejection before parsing the request has no protocol or profile information.
        if (protocol != remote_reader::ProtocolVersion::v2
            || (allowed_token_kinds != 0 && allowed_token_kinds != remote_reader::token_kind_mask_all)) {
            write_profile_context(out, protocol, allowed_token_kinds);
        }
        if (*suppressed > 0) {
            out << " (" << *suppressed << " suppressed)";
        }
        out << ".\n";
        out.flush();
    }
};

std::string_view failure_category_label(pilot_reader::FailureCategory category) noexcept
{
    switch (category) {
    case pilot_reader::FailureCategory::reader_unavailable:
        return "reader unavailable";
    case pilot_reader::FailureCategory::card_busy:
        return "card busy in another program";
    case pilot_reader::FailureCategory::card_removed:
        return "card removed during exchange";
    case pilot_reader::FailureCategory::card_reset:
        return "card reset by another program";
    case pilot_reader::FailureCategory::card_exchange_error:
        return "card exchange error";
    case pilot_reader::FailureCategory::token_error:
        return "token returned an error";
    case pilot_reader::FailureCategory::unsupported_token:
        return "unsupported token";
    case pilot_reader::FailureCategory::profile_denied:
        return "token profile denied";
    default:
        return {};
    }
}

std::string pcsc_status_text(std::uint32_t status)
{
    std::ostringstream text;
    text << "0x" << std::hex << std::setw(8) << std::setfill('0') << status;
    return std::move(text).str();
}

void write_failure_reason(std::ostream& out,
                          pilot_reader::FailureCategory category,
                          std::optional<std::uint32_t> pcsc_status)
{
    const auto label = failure_category_label(category);
    if (label.empty()) {
        return;
    }
    out << " (" << label;
    if (pcsc_status.has_value()) {
        out << ", PC/SC " << pcsc_status_text(*pcsc_status);
    }
    out << ')';
}

void write_operation_context(std::ostream& out, const remote_transport::ApprovalEvent& event)
{
    if (event.protocol != remote_reader::ProtocolVersion::v4) {
        out << " [operation not stated]";
        return;
    }
    const auto& op = event.operation.value();
    out << " [service " << op.service << ", account " << op.account;
    if (!op.requester.empty()) {
        out << ", requester " << op.requester;
    }
    if (!op.tty.empty()) {
        out << ", tty " << op.tty;
    }
    out << ']';
}

bool write_approval_event(const remote_transport::ApprovalEvent& event,
                          ProxyConsole& console,
                          RejectionLog& rejections)
{
    using remote_transport::ApprovalEventKind;
    std::scoped_lock lock(console.mutex);
    auto& out = console.out;
    const auto seconds = std::max<long long>(1, (event.remaining.count() + 999) / 1000);
    if (event.kind == ApprovalEventKind::tap_again) {
        out << "Tap again: [" << event.authorized_client_host << "] code " << event.comparison_code;
        write_failure_reason(out, event.failure_category, event.pcsc_status);
        out << " - lift the token, then hold it on the reader (" << seconds << "s left).\n";
        out.flush();
        return static_cast<bool>(out);
    }
    if (event.kind == ApprovalEventKind::requested) {
        out << "Approval requested: [" << event.authorized_client_host << "] code "
            << event.comparison_code << " (" << seconds << "s)";
        write_profile_context(out, event.protocol, event.allowed_token_kinds);
        write_operation_context(out, event);
        out << " - tap token to approve, or type 'r' + Enter to reject.\n";
        out.flush();
        if (out) {
            console.displayed_request_id = event.request_id;
        }
        return static_cast<bool>(out);
    }
    if (event.kind == ApprovalEventKind::busy) {
        rejections.write(out, event.authorized_client_host, 409, {}, event.protocol, event.allowed_token_kinds);
        return static_cast<bool>(out);
    }
    if (console.displayed_request_id == event.request_id) {
        console.displayed_request_id.reset();
    }
    if (event.kind == ApprovalEventKind::approved) {
        out << "Approved: [" << event.authorized_client_host << "] code " << event.comparison_code;
    } else if (event.kind == ApprovalEventKind::rejected) {
        out << "Rejected: [" << event.authorized_client_host << "] code " << event.comparison_code;
    } else if (event.kind == ApprovalEventKind::expired) {
        out << "Expired: [" << event.authorized_client_host << "] code " << event.comparison_code;
    } else {
        out << "Failed: [" << event.authorized_client_host << "] code "
            << event.comparison_code;
        write_failure_reason(out, event.failure_category, event.pcsc_status);
    }
    if (event.protocol != remote_reader::ProtocolVersion::v2
        || event.allowed_token_kinds != remote_reader::token_kind_mask_all) {
        write_profile_context(out, event.protocol, event.allowed_token_kinds);
    }
    out << ".\n";
    out.flush();
    return static_cast<bool>(out);
}

std::string_view event_name(remote_transport::ApprovalEventKind kind)
{
    using enum remote_transport::ApprovalEventKind;
    switch (kind) {
    case requested: return "requested";
    case approved:  return "approved";
    case rejected:  return "rejected";
    case busy:      return "busy";
    case expired:   return "expired";
    case tap_again: return "tap_again";
    default:        return "failed";
    }
}

void write_pam_op_json(std::ostream& out, const operation::PamOperation& op, const std::string& digest)
{
    out << ",\"op\":{\"kind\":\"pam\",\"service\":" << std::quoted(op.service);
    out << ",\"account\":" << std::quoted(op.account);
    if (!op.requester.empty()) {
        out << ",\"requester\":" << std::quoted(op.requester);
    }
    if (!op.tty.empty()) {
        out << ",\"tty\":" << std::quoted(op.tty);
    }
    out << "},\"op_digest\":" << std::quoted(digest);
}

std::optional<std::string> write_jsonl_operation(std::ostream& out, const remote_transport::ApprovalEvent& event)
{
    out << ",\"protocol\":" << std::to_string(static_cast<int>(event.protocol));
    if (event.protocol == remote_reader::ProtocolVersion::v5
        || event.protocol == remote_reader::ProtocolVersion::v6) {
        out << (event.protocol == remote_reader::ProtocolVersion::v6
                    ? ",\"method\":\"hello-tpm\""
                    : ",\"method\":\"hello\"");
        if (event.hello_purpose == hello_protocol::HelloPurpose::enroll) {
            const auto digest = remote_reader::fingerprint_hex(
                operation::digest(hello::encode_enrollment_operation(event.enroll_account)).bytes);
            out << ",\"purpose\":\"enroll\",\"op\":{\"kind\":\"enroll\",\"account\":"
                << std::quoted(event.enroll_account) << "},\"op_digest\":" << std::quoted(digest);
            return digest;
        }
        const auto& op = event.operation.value();
        const auto digest = remote_reader::fingerprint_hex(operation::digest(operation::encode(op)).bytes);
        out << ",\"purpose\":\"auth\"";
        write_pam_op_json(out, op, digest);
        return digest;
    }
    if (event.protocol != remote_reader::ProtocolVersion::v4) {
        return std::nullopt;
    }
    const auto& op = event.operation.value();
    const auto digest = remote_reader::fingerprint_hex(operation::digest(operation::encode(op)).bytes);
    write_pam_op_json(out, op, digest);
    return digest;
}

bool write_jsonl_approval_event(const remote_transport::ApprovalEvent& event,
                                ProxyConsole& console,
                                RejectionLog& rejections)
{
    using enum remote_transport::ApprovalEventKind;
    std::unique_lock lock(console.mutex);
    if (console.commands_closed) {
        return false;
    }
    if (event.kind == tap_again && console.events == JsonlEvents::basic) {
        // Pyloros.Tray up to 1.3.2 stops the proxy on an event it does not know. Without
        // one it keeps showing the request, and that is right: the request still waits.
        return true;
    }

    if (event.kind == busy && !rejections.report(event.authorized_client_host, 409).has_value()) {
        return true;
    }

    std::ostringstream out;
    out << "{\"type\":" << std::quoted(event_name(event.kind))
        << ",\"client\":" << std::quoted(event.authorized_client_host);
    if (event.kind != busy) {
        out << ",\"id\":" << std::to_string(event.request_id);
    }
    if (event.kind == requested) {
        out << ",\"code\":" << std::quoted(event.comparison_code);
    }
    if (event.kind == requested || event.kind == tap_again) {
        out << ",\"remaining_ms\":" << std::to_string(event.remaining.count());
    }
    if (event.kind == requested
        && (console.events == JsonlEvents::operation || console.events == JsonlEvents::hello)) {
        console.displayed_operation_digest = write_jsonl_operation(out, event);
    }
    if ((event.kind == failed || event.kind == tap_again)
        && event.failure_category != pilot_reader::FailureCategory::none) {
        out << ",\"reason\":" << std::quoted(failure_category_label(event.failure_category));
        if (event.pcsc_status.has_value()) {
            out << ",\"pcsc\":" << std::quoted(pcsc_status_text(*event.pcsc_status));
        }
    } else if (event.kind == failed && !event.hello_failure_reason.empty()) {
        out << ",\"reason\":" << std::quoted(event.hello_failure_reason);
    }
    out << "}\n";
    if (event.kind != requested) {
        console.output->post(std::move(out).str());
        return true;
    }

    console.displayed_request_id = event.request_id;
    console.output->post(std::move(out).str());
    const auto answered = [&] {
        return console.commands_closed
            || console.rejected_request_id == event.request_id
            || console.acknowledged_request_id == event.request_id;
    };
    bool disconnected = false;
    while (!disconnected) {
        const auto now = std::chrono::steady_clock::now();
        const auto slice = std::min(event.deadline, now + std::chrono::milliseconds(100));
        if (now >= event.deadline || console.approval_ready.wait_until(lock, slice, answered)) {
            break;
        }
        lock.unlock();
        disconnected = event.check_disconnected();
        lock.lock();
    }
    const bool was_rejected = console.rejected_request_id == event.request_id;
    console.displayed_request_id.reset();
    console.displayed_operation_digest.reset();
    console.acknowledged_request_id.reset();
    // Otherwise the loop ended with an acknowledgement, the real deadline or a lost client.
    // The reader checks the last two itself and ends the attempt before it can poll.
    return !console.commands_closed && !was_rejected;
}

struct ConsoleApprovalObserver {
    ProxyConsole& console;
    RejectionLog& rejections;
    remote_transport::ApprovalController* const& approval;

    void operator()(const remote_transport::ApprovalEvent& event) const
    {
        bool reported = false;
        try {
            reported = console.jsonl ? write_jsonl_approval_event(event, console, rejections)
                                     : write_approval_event(event, console, rejections);
        } catch (...) {
            // Console I/O errors must not replace the authentication response.
        }
        if (!reported && event.kind == remote_transport::ApprovalEventKind::requested) {
            // Cancel before polling for a tap, after the console lock has been released.
            static_cast<void>(approval->reject_request(event.request_id));
        }
    }
};

std::uint32_t clamp_remaining_ms_u32(presentation::TimePoint deadline) noexcept
{
    const auto ms = static_cast<long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count());
    constexpr auto max_u32 = static_cast<long long>(hello::max_pipe_remaining_ms);
    return static_cast<std::uint32_t>(std::clamp<long long>(ms, 1, max_u32));
}

void try_send_pipe_cancel(HelloPipeBroker& broker,
                          std::uint64_t request_id,
                          hello::PipeCancelReason reason) noexcept
{
    try {
        broker.write_frame(hello::PipeFrame{request_id, hello::PipeCancel{reason}});
    } catch (...) {
        // Pipe may already be closed when Tray exited (L3).
    }
}

remote_transport::HelloSlotOutcome abort_hello_wait(
    HelloPipeBroker& broker,
    const remote_transport::HelloSlotSession& session)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    if (session.rejected->load()) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        return HelloSlotOutcome{HelloProxyResponse{403, "Forbidden"}, ApprovalEventKind::rejected, {}};
    }
    if (session.check_disconnected()) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::client_disconnected);
        return HelloSlotOutcome{
            HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "client disconnected"};
    }
    if (std::chrono::steady_clock::now() >= session.deadline) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::deadline_expired);
        return HelloSlotOutcome{HelloProxyResponse{504, "Gateway Timeout"}, ApprovalEventKind::expired, {}};
    }
    return HelloSlotOutcome{
        HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello channel closed"};
}

remote_transport::HelloSlotOutcome map_hello_pipe_failure(hello::PipeResultStatus status)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    if (status == hello::PipeResultStatus::user_cancelled
        || status == hello::PipeResultStatus::session_locked) {
        return HelloSlotOutcome{HelloProxyResponse{403, "Forbidden"}, ApprovalEventKind::rejected, {}};
    }
    if (status == hello::PipeResultStatus::timeout) {
        return HelloSlotOutcome{HelloProxyResponse{504, "Gateway Timeout"}, ApprovalEventKind::expired, {}};
    }
    if (status == hello::PipeResultStatus::no_credential_or_unsupported) {
        return HelloSlotOutcome{
            HelloProxyResponse{503, "Service Unavailable"},
            ApprovalEventKind::failed,
            "Windows Hello unavailable"};
    }
    return HelloSlotOutcome{
        HelloProxyResponse{502, "Bad Gateway"},
        ApprovalEventKind::failed,
        "Windows Hello exchange failed"};
}

struct RequestedPipeAssertion {
    std::optional<hello::PipeAssertionResult> assertion;
    remote_transport::HelloSlotOutcome failure;
};

RequestedPipeAssertion request_pipe_assertion(
    HelloPipeBroker& broker,
    const remote_transport::HelloSlotSession& session,
    const std::function<bool()>& should_abort,
    const hello::Digest& challenge_w,
    const hello::Bytes& credential_id)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    hello::PipeGetAssertion req;
    req.remaining_ms = clamp_remaining_ms_u32(session.deadline);
    req.challenge_w = challenge_w;
    req.rp_id = std::string(hello::default_rp_id);
    req.origin = std::string(hello::default_origin);
    req.credential_id = credential_id;
    broker.write_frame(hello::PipeFrame{session.request_id, std::move(req)});

    const auto frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
    if (!frame.has_value()) {
        return {std::nullopt, abort_hello_wait(broker, session)};
    }
    const auto* assertion = std::get_if<hello::PipeAssertionResult>(&frame->payload);
    if (assertion == nullptr) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        HelloSlotOutcome err_out{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello protocol error"};
        return {std::nullopt, std::move(err_out)};
    }
    if (assertion->status != hello::PipeResultStatus::ok) {
        return {std::nullopt, map_hello_pipe_failure(assertion->status)};
    }
    RequestedPipeAssertion ok_out;
    ok_out.assertion = *assertion;
    return ok_out;
}

remote_transport::HelloSlotOutcome execute_hello_auth_ceremony(
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx,
    const remote_transport::HelloSlotSession& session,
    const std::function<bool()>& should_abort)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    const auto bound_c = operation::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
    const auto exporter_e = ctx.derive_exporter(bound_c);
    const auto challenge_w = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter_e);

    auto [assertion, failure] = request_pipe_assertion(
        broker, session, should_abort, challenge_w, ctx.request.credential_id);
    if (!assertion.has_value()) {
        return std::move(failure);
    }

    auto wire = hello::encode_wire_assertion_proof(hello::WireAssertionProof{
        assertion->credential_id,
        assertion->user_handle,
        assertion->authenticator_data,
        assertion->signature,
    });
    return HelloSlotOutcome{
        HelloProxyResponse{200, "OK", hello_protocol::HelloResponseStage::asserted, std::move(wire)},
        ApprovalEventKind::approved,
        {},
    };
}

remote_transport::HelloSlotOutcome execute_hello_enroll_ceremony(
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx,
    const remote_transport::HelloSlotSession& session,
    const std::function<bool()>& should_abort)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    const auto bound_c1 = operation::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
    const auto exporter_e1 = ctx.derive_exporter(bound_c1);
    const auto challenge_w1 = hello::derive_challenge(hello::Ceremony::create, bound_c1, exporter_e1);

    hello::PipeMakeCredential make_req;
    make_req.remaining_ms = clamp_remaining_ms_u32(session.deadline);
    make_req.challenge_w = challenge_w1;
    make_req.rp_id = std::string(hello::default_rp_id);
    make_req.origin = std::string(hello::default_origin);
    make_req.user_handle = ctx.request.user_handle;
    make_req.account = ctx.request.enroll_account;
    broker.write_frame(hello::PipeFrame{session.request_id, std::move(make_req)});

    const auto reg_frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
    if (!reg_frame.has_value()) {
        return abort_hello_wait(broker, session);
    }
    const auto* cred_res = std::get_if<hello::PipeCredentialResult>(&reg_frame->payload);
    if (cred_res == nullptr) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        return HelloSlotOutcome{
            HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello protocol error"};
    }
    if (cred_res->status != hello::PipeResultStatus::ok) {
        return map_hello_pipe_failure(cred_res->status);
    }

    const auto verified_reg = hello::parse_registration_authenticator_data(
        cred_res->authenticator_data, hello::default_rp_id);

    const auto confirm_req = ctx.exchange_enrollment_confirm(cred_res->authenticator_data);
    if (!confirm_req.has_value() || confirm_req->credential_id != verified_reg.credential_id) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::client_disconnected);
        return HelloSlotOutcome{
            HelloProxyResponse{400, "Bad Request"},
            ApprovalEventKind::failed,
            "enrollment confirmation failed"};
    }

    const auto bound_c2 = operation::bind_challenge(confirm_req->nonce, confirm_req->operation_digest);
    const auto exporter_e2 = ctx.derive_exporter(bound_c2);
    const auto challenge_w2 = hello::derive_challenge(hello::Ceremony::get, bound_c2, exporter_e2);

    auto [assertion, failure] = request_pipe_assertion(
        broker, session, should_abort, challenge_w2, verified_reg.credential_id);
    if (!assertion.has_value()) {
        return std::move(failure);
    }
    if (assertion->credential_id != verified_reg.credential_id) {
        return HelloSlotOutcome{
            HelloProxyResponse{502, "Bad Gateway"},
            ApprovalEventKind::failed,
            "Windows Hello credential mismatch"};
    }

    auto wire = hello::encode_wire_assertion_proof(hello::WireAssertionProof{
        assertion->credential_id,
        assertion->user_handle,
        assertion->authenticator_data,
        assertion->signature,
    });
    return HelloSlotOutcome{
        HelloProxyResponse{200, "OK", hello_protocol::HelloResponseStage::confirmed, std::move(wire)},
        ApprovalEventKind::approved,
        {},
    };
}

remote_transport::HelloSlotOutcome execute_hello_tpm_auth_ceremony(
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx,
    const remote_transport::HelloSlotSession& session,
    const std::function<bool()>& should_abort)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    const auto bound_c = operation::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
    const auto exporter_e = ctx.derive_exporter(bound_c);
    const auto challenge_w = hello::derive_challenge(hello::Ceremony::get, bound_c, exporter_e);
    const auto tpm_challenge = hello::derive_tpm_challenge(hello::TpmChallengePurpose::approve, bound_c, exporter_e);

    hello::PipeTpmGetAssertion req;
    req.remaining_ms = clamp_remaining_ms_u32(session.deadline);
    req.challenge_w = challenge_w;
    req.tpm_challenge = tpm_challenge;
    req.rp_id = std::string(hello::default_rp_id);
    req.origin = std::string(hello::default_origin);
    req.credential_id = ctx.request.credential_id;
    broker.write_frame(hello::PipeFrame{session.request_id, std::move(req)});

    const auto frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
    if (!frame.has_value()) {
        return abort_hello_wait(broker, session);
    }
    const auto* assertion = std::get_if<hello::PipeTpmAssertionResult>(&frame->payload);
    if (assertion == nullptr) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        HelloSlotOutcome err_out{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello protocol error"};
        return err_out;
    }
    if (assertion->status != hello::PipeResultStatus::ok) {
        return map_hello_pipe_failure(assertion->status);
    }

    auto wire = hello::encode_wire_tpm_assertion_proof(hello::WireTpmAssertionProof{
        hello::WireAssertionProof{
            assertion->credential_id,
            assertion->user_handle,
            assertion->authenticator_data,
            assertion->hello_signature,
        },
        assertion->tpm_signature,
    });
    HelloSlotOutcome ok_out{HelloProxyResponse{200, "OK", hello_protocol::HelloResponseStage::asserted, std::move(wire)}, ApprovalEventKind::approved, {}};
    return ok_out;
}

remote_transport::HelloSlotOutcome execute_hello_tpm_enroll_ceremony(
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx,
    const remote_transport::HelloSlotSession& session,
    const std::function<bool()>& should_abort)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    const auto bound_c1 = operation::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
    const auto exporter_e1 = ctx.derive_exporter(bound_c1);
    const auto challenge_w1 = hello::derive_challenge(hello::Ceremony::create, bound_c1, exporter_e1);
    const auto certify_challenge = hello::derive_tpm_challenge(
        hello::TpmChallengePurpose::certify, bound_c1, exporter_e1);

    hello::PipeTpmMakeCredential make_req;
    make_req.remaining_ms = clamp_remaining_ms_u32(session.deadline);
    make_req.challenge_w = challenge_w1;
    make_req.certify_challenge = certify_challenge;
    make_req.rp_id = std::string(hello::default_rp_id);
    make_req.origin = std::string(hello::default_origin);
    make_req.user_handle = ctx.request.user_handle;
    make_req.account = ctx.request.enroll_account;
    broker.write_frame(hello::PipeFrame{session.request_id, std::move(make_req)});

    const auto reg_frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
    if (!reg_frame.has_value()) {
        return abort_hello_wait(broker, session);
    }
    const auto* cred_res = std::get_if<hello::PipeTpmCredentialResult>(&reg_frame->payload);
    if (cred_res == nullptr) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        HelloSlotOutcome err_out{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello protocol error"};
        return err_out;
    }
    if (cred_res->status != hello::PipeResultStatus::ok) {
        return map_hello_pipe_failure(cred_res->status);
    }

    const auto verified_reg = hello::parse_registration_authenticator_data(
        cred_res->authenticator_data, hello::default_rp_id);
    const auto offer = hello::encode_wire_tpm_attestation_offer(hello::WireTpmAttestationOffer{
        cred_res->authenticator_data,
        cred_res->endorsement_spki_der,
        cred_res->endorsement_certificates,
        cred_res->attestation_public_area,
        cred_res->tpm_public_area,
        cred_res->tpm_certify_info,
        cred_res->tpm_certify_signature,
    });

    const auto activate_req = ctx.exchange_tpm_activation(offer);
    if (!activate_req.has_value() || activate_req->credential_id != verified_reg.credential_id) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::client_disconnected);
        HelloSlotOutcome bad_act{HelloProxyResponse{400, "Bad Request"}, ApprovalEventKind::failed, "enrollment activation failed"};
        return bad_act;
    }

    const auto bound_c2 = operation::bind_challenge(activate_req->nonce, activate_req->operation_digest);
    const auto exporter_e2 = ctx.derive_exporter(bound_c2);
    const auto challenge_w2 = hello::derive_challenge(hello::Ceremony::get, bound_c2, exporter_e2);
    const auto tpm_confirm_challenge = hello::derive_tpm_challenge(
        hello::TpmChallengePurpose::enroll_confirm, bound_c2, exporter_e2);

    hello::PipeTpmActivateConfirm act_cmd;
    act_cmd.remaining_ms = clamp_remaining_ms_u32(session.deadline);
    act_cmd.activation_blob = activate_req->activation_blob;
    act_cmd.challenge_w = challenge_w2;
    act_cmd.tpm_confirm_challenge = tpm_confirm_challenge;
    act_cmd.rp_id = std::string(hello::default_rp_id);
    act_cmd.origin = std::string(hello::default_origin);
    act_cmd.credential_id = verified_reg.credential_id;
    broker.write_frame(hello::PipeFrame{session.request_id, std::move(act_cmd)});

    auto act_frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
    if (!act_frame.has_value()) {
        return abort_hello_wait(broker, session);
    }
    auto* act_res = std::get_if<hello::PipeTpmActivateResult>(&act_frame->payload);
    if (act_res == nullptr) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        HelloSlotOutcome err_out{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello protocol error"};
        return err_out;
    }
    if (act_res->status != hello::PipeResultStatus::ok) {
        return map_hello_pipe_failure(act_res->status);
    }
    if (act_res->credential_id != verified_reg.credential_id) {
        OPENSSL_cleanse(act_res->activated_secret.data(), act_res->activated_secret.size());
        HelloSlotOutcome mismatch{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello credential mismatch"};
        return mismatch;
    }

    hello::WireTpmActivationConfirmation confirmation{
        act_res->activated_secret,
        hello::WireAssertionProof{
            act_res->credential_id,
            act_res->user_handle,
            act_res->authenticator_data,
            act_res->hello_signature,
        },
        act_res->tpm_signature,
    };
    OPENSSL_cleanse(act_res->activated_secret.data(), act_res->activated_secret.size());
    auto wire = hello::encode_wire_tpm_activation_confirmation(confirmation);
    OPENSSL_cleanse(confirmation.activated_secret.data(), confirmation.activated_secret.size());
    HelloSlotOutcome ok_out{HelloProxyResponse{200, "OK", hello_protocol::HelloResponseStage::confirmed, std::move(wire)}, ApprovalEventKind::approved, {}};
    return ok_out;
}

remote_transport::HelloSlotOutcome execute_hello_ceremony(
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx,
    const remote_transport::HelloSlotSession& session)
{
    using remote_transport::ApprovalEventKind;
    using remote_transport::HelloProxyResponse;
    using remote_transport::HelloSlotOutcome;

    struct BrokerRequestGuard {
        HelloPipeBroker& broker;
        std::uint64_t id;
        ~BrokerRequestGuard() noexcept { broker.end_request(id); }
    };

    broker.begin_request(session.request_id);
    const BrokerRequestGuard request_guard{broker, session.request_id};

    const auto should_abort = [&session]() {
        return session.rejected->load() || session.check_disconnected();
    };

    try {
        const auto approve_frame = broker.wait_for_frame(session.request_id, session.deadline, should_abort);
        if (!approve_frame.has_value()) {
            return abort_hello_wait(broker, session);
        }
        const auto* approve = std::get_if<hello::PipeApprove>(&approve_frame->payload);
        if (approve == nullptr
            || CRYPTO_memcmp(approve->displayed_operation_digest.data(),
                             ctx.request.operation_digest.bytes.data(),
                             approve->displayed_operation_digest.size()) != 0) {
            try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
            return HelloSlotOutcome{HelloProxyResponse{403, "Forbidden"}, ApprovalEventKind::rejected, {}};
        }

        if (ctx.request.protocol == remote_reader::ProtocolVersion::v6) {
            if (ctx.request.purpose == hello_protocol::HelloPurpose::enroll) {
                return execute_hello_tpm_enroll_ceremony(broker, ctx, session, should_abort);
            }
            return execute_hello_tpm_auth_ceremony(broker, ctx, session, should_abort);
        }
        if (ctx.request.purpose == hello_protocol::HelloPurpose::enroll) {
            return execute_hello_enroll_ceremony(broker, ctx, session, should_abort);
        }
        return execute_hello_auth_ceremony(broker, ctx, session, should_abort);
    } catch (...) {
        try_send_pipe_cancel(broker, session.request_id, hello::PipeCancelReason::rejected);
        HelloSlotOutcome ex_out{HelloProxyResponse{502, "Bad Gateway"}, ApprovalEventKind::failed, "Windows Hello exchange failed"};
        return ex_out;
    }
}

remote_transport::HelloProxyResponse handle_proxy_hello_request(
    remote_transport::ApprovalController& approval,
    HelloPipeBroker& broker,
    const remote_transport::HelloTransportContext& ctx)
{
    const auto run_slot =
        [&broker, &ctx](const remote_transport::HelloSlotSession& session) {
            return execute_hello_ceremony(broker, ctx, session);
        };
    return approval.handle_hello_request(ctx, run_slot);
}

struct ProxyOptions {
    std::string config_path;
    std::optional<std::string> reader;
    bool check_config{false};
    std::optional<bool> jsonl;
    std::optional<JsonlEvents> events;
    std::optional<std::string> hello_in;
    std::optional<std::string> hello_out;
    bool hello_tpm{false};
};

int proxy_help(std::ostream& err)
{
    err << "Usage:\n" << proxy_usage;
    return 2;
}

#ifdef _WIN32
constexpr std::string_view hello_in_flag{"--hello-in-handle"};
constexpr std::string_view hello_out_flag{"--hello-out-handle"};
#else
constexpr std::string_view hello_in_flag{"--hello-in-fd"};
constexpr std::string_view hello_out_flag{"--hello-out-fd"};
#endif

bool parse_proxy_options(std::span<const std::string_view> args,
                         ProxyOptions& options,
                         bool has_injected_hello_pipe)
{
    while (!args.empty()) {
        const auto flag = args.front();
        if (flag == "--config") {
            if (!options.config_path.empty() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.config_path = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--reader") {
            if (options.reader.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.reader = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--approval-mode") {
            if (options.jsonl.has_value() || args.size() < 2 || (args[1] != "console" && args[1] != "jsonl")) {
                return false;
            }
            options.jsonl = args[1] == "jsonl";
            args = args.subspan(2);
        } else if (flag == "--jsonl-events") {
            if (options.events.has_value() || args.size() < 2) {
                return false;
            }
            if (args[1] == "1") {
                options.events = JsonlEvents::basic;
            } else if (args[1] == "2") {
                options.events = JsonlEvents::tap_again;
            } else if (args[1] == "3") {
                options.events = JsonlEvents::operation;
            } else if (args[1] == "4") {
                options.events = JsonlEvents::hello;
            } else {
                return false;
            }
            args = args.subspan(2);
        } else if (flag == hello_in_flag) {
            if (options.hello_in.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.hello_in = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == hello_out_flag) {
            if (options.hello_out.has_value() || args.size() < 2 || args[1].empty()) {
                return false;
            }
            options.hello_out = std::string(args[1]);
            args = args.subspan(2);
        } else if (flag == "--hello-tpm") {
            if (options.hello_tpm) {
                return false;
            }
            options.hello_tpm = true;
            args = args.subspan(1);
        } else if (flag == "--check-config") {
            if (options.check_config) {
                return false;
            }
            options.check_config = true;
            args = args.subspan(1);
        } else {
            return false;
        }
    }
    const bool jsonl = options.jsonl.value_or(false);
    if (options.hello_in.has_value() != options.hello_out.has_value()) {
        return false;
    }
    const bool has_cli_hello_pipe = options.hello_in.has_value();
    if (has_cli_hello_pipe && has_injected_hello_pipe) {
        return false;
    }
    const bool has_hello_pipe = has_cli_hello_pipe || has_injected_hello_pipe;
    const bool is_hello_events = (options.events == JsonlEvents::hello);
    if (has_hello_pipe != is_hello_events || (options.hello_tpm && !is_hello_events)) {
        return false;
    }
    return !options.config_path.empty() && !(options.check_config && jsonl)
        && !(options.events.has_value() && !jsonl);
}

void populate_server_config(const remote_config::ProxyConfig& config,
                            std::optional<std::uint16_t> override_listen_port,
                            remote_transport::ServerConfig& out)
{
    out.listen_host = config.listen_host;
    out.listen_port = override_listen_port.value_or(config.listen_port);
    out.expected_host_header = config.expected_host_header;
    out.allowed_token_kinds = config.allowed_token_kinds;
    out.max_connections = config.max_connections;
    out.handshake_timeout = config.handshake_timeout;
    out.request_timeout = config.request_timeout;
    out.require_operation = config.require_operation;
}

std::optional<std::string> choose_proxy_reader(
    const ProxyRuntime& runtime,
    const std::optional<std::string>& requested_reader,
    bool allow_readerless_for_hello)
{
    if (requested_reader.has_value() || !allow_readerless_for_hello) {
        return select_reader(runtime.list_readers(), requested_reader);
    }
    std::vector<std::string> readers;
    try {
        readers = runtime.list_readers();
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (readers.size() == 1) {
        return std::move(readers.front());
    }
    return std::nullopt;
}

} // namespace

void wait_for_proxy_shutdown(const remote_transport::RemoteReaderServer&,
                             remote_transport::ApprovalController& approval,
                             ProxyConsole& console,
                             std::shared_ptr<std::istream> command_in)
{
    std::optional<CommandReaderGuard> command_reader;
    if (command_in != nullptr) {
        command_reader.emplace(std::move(command_in), console.jsonl);
    }
    const auto pop = [&command_reader](std::string& line) {
        return command_reader.has_value() && command_reader->pop_line(line);
    };
    const auto closed = [&command_reader] {
        return !command_reader.has_value() || command_reader->closed();
    };
    wait_for_console_commands(approval, console, pop, closed);
}

#ifndef _WIN32
void wait_for_posix_proxy_console(const remote_transport::RemoteReaderServer&,
                                 remote_transport::ApprovalController& approval,
                                 ProxyConsole& console)
{
    PosixConsoleReader input(console.jsonl);
    wait_for_console_commands(approval, console,
                              [&input](std::string& line) { return input.pop_line(line); },
                              [&input] { return input.closed(); });
}
#endif

static int serve_proxy(std::span<const std::string_view> args,
                       std::ostream& out,
                       std::ostream& err,
                       ProxyRuntime& runtime,
                       bool& stalled)
{
    ProxyOptions options;
    if (!parse_proxy_options(args, options, runtime.hello_pipe.has_value())) {
        return proxy_help(err);
    }

    std::optional<HelloPipeEndpoints> resolved_hello_pipe = std::move(runtime.hello_pipe);
    if (options.hello_in.has_value()) {
#ifdef _WIN32
        resolved_hello_pipe = open_hello_pipe_handles(*options.hello_in, *options.hello_out);
#else
        resolved_hello_pipe = open_hello_pipe_fds(*options.hello_in, *options.hello_out);
#endif
    }

    const auto config = remote_config::load_proxy_config(options.config_path);
    auto credentials = remote_config::load_tls_credentials(
        config.ca_cert_path, config.server_cert_path, config.server_key_path,
        remote_config::KeyFilePolicy::owner_or_group_read);
    const detail::TlsCredentialsGuard wipe_key{credentials};
    remote_reader::ClientAllowlist allowlist;
    remote_config::populate_client_allowlist(config, allowlist);

    const std::optional<std::string> requested_reader =
        options.reader.has_value() ? options.reader : config.reader;
    if (options.check_config) {
        out << "Proxy configuration OK (" << config.allowed_clients.size()
            << " allowed client(s), listen " << config.listen_host << ':' << config.listen_port << ").\n";
        return 0;
    }

    const bool use_jsonl = options.jsonl.value_or(false);
    const JsonlEvents jsonl_events = options.events.value_or(JsonlEvents::basic);
    if (config.require_operation && use_jsonl
        && jsonl_events != JsonlEvents::operation && jsonl_events != JsonlEvents::hello) {
        throw std::runtime_error(
            "require_operation = yes in JSONL mode requires --jsonl-events 3 or 4");
    }

    const auto selected_reader = choose_proxy_reader(
        runtime, requested_reader, remote_config::any_windows_hello_allowed(config));
    runtime.pilot_deps.poll_slice = config.poll_slice;
    std::optional<pilot_reader::PilotReader> pilot;
    if (selected_reader.has_value()) {
        pilot.emplace(*selected_reader, std::move(runtime.pilot_deps));
    }

    ProxyConsole console{out};
    console.jsonl = use_jsonl;
    console.events = jsonl_events;
    std::optional<LineWriter> events;
    std::optional<LineWriter> diagnostics;
    if (console.jsonl) {
        events.emplace(out, runtime.jsonl_write_timeout, stalled);
        diagnostics.emplace(err, runtime.jsonl_write_timeout, stalled);
        console.output = &*events;
        console.diagnostics = &*diagnostics;
        console.output_mutex = events->output_mutex();
    }
    RejectionLog rejections{runtime.rejection_log_clock};
    const remote_transport::ApprovalControllerOptions approval_options{.refresh_baseline_after_prompt = console.jsonl};
    using remote_transport::ApprovalController;
    std::optional<ApprovalController> approval_holder;
    ApprovalController* approval_ptr = nullptr;
    if (pilot.has_value()) {
        approval_holder.emplace(
            *pilot, ConsoleApprovalObserver{console, rejections, approval_ptr}, approval_options);
    } else {
        approval_holder.emplace(
            ConsoleApprovalObserver{console, rejections, approval_ptr}, approval_options);
    }
    approval_ptr = &*approval_holder;
    auto& approval = *approval_holder;

    std::optional<HelloPipeBroker> hello_broker;
    if (resolved_hello_pipe.has_value()) {
        hello_broker.emplace(std::move(*resolved_hello_pipe));
    }

    remote_transport::ServerConfig server_config;
    populate_server_config(config, runtime.override_listen_port, server_config);
    server_config.supports_operation_binding =
        !console.jsonl || console.events == JsonlEvents::operation || console.events == JsonlEvents::hello;
    if (hello_broker.has_value()) {
        server_config.supports_windows_hello = true;
        server_config.supports_windows_hello_tpm = options.hello_tpm;
        HelloPipeBroker* const broker_ptr = &*hello_broker;
        const auto hello_handler =
            [&approval, broker_ptr](const remote_transport::HelloTransportContext& ctx) {
                return handle_proxy_hello_request(approval, *broker_ptr, ctx);
            };
        server_config.hello_handler = hello_handler;
    }
    const auto log_rejection = [&console, &rejections, &diagnostics](
                                   const remote_transport::PreReservationRejection& rejection) {
        std::scoped_lock lock(console.mutex);
        std::ostringstream line;
        rejections.write(console.jsonl ? line : console.out, rejection.authorized_client_host,
                         rejection.http_status, rejection.reason, rejection.protocol,
                         rejection.allowed_token_kinds);
        if (console.jsonl && line.tellp() > 0) {
            diagnostics->post(std::move(line).str());
        }
    };
    server_config.on_pre_reservation_rejection = log_rejection;
    auto handler = remote_transport::make_approval_handler(approval);
    server_config.credentials = std::move(credentials);
    remote_transport::RemoteReaderServer server(
        std::move(server_config), allowlist, remote_transport::with_approval, std::move(handler));

    int status = 0;
    g_shutdown_requested.store(0);
    const SignalGuard signal_guard;
    {
        const ServerStopGuard stop_guard(
            server, console, approval, hello_broker.has_value() ? &*hello_broker : nullptr);
        {
            std::scoped_lock lock(console.mutex);
            server.start();
            if (console.jsonl) {
                const auto listen = config.listen_host + ':' + std::to_string(server.bound_port());
                std::ostringstream ready;
                ready << "{\"type\":\"ready\",\"listen\":" << std::quoted(listen) << "}\n";
                events->post(std::move(ready).str());
            } else if (selected_reader.has_value()) {
                out << "Listening on " << config.listen_host << ':' << server.bound_port()
                    << " for reader '" << *selected_reader << "' (" << config.allowed_clients.size()
                    << " allowed client(s)).\n";
                out.flush();
            } else {
                out << "Listening on " << config.listen_host << ':' << server.bound_port()
                    << " without a card reader (" << config.allowed_clients.size()
                    << " allowed client(s)).\n";
                out.flush();
            }
        }
        if (console.jsonl && !events->flush()) {
            status = 1;
        } else if (runtime.wait_until_stop) {
            runtime.wait_until_stop(server, approval, console);
        } else {
            wait_for_proxy_shutdown(server, approval, console, std::move(runtime.command_in));
        }
    }
    if (console.jsonl) {
        status = events->flush() ? 0 : 1;
        events.reset();
        diagnostics.reset();
    } else {
        std::scoped_lock lock(console.mutex);
        out << "Proxy stopped.\n";
    }
    return status;
}

int run_proxy_cli(std::span<const std::string_view> args,
                  std::ostream& out,
                  std::ostream& err,
                  ProxyRuntime runtime)
{
    bool stalled = false;
    const int status = serve_proxy(args, out, err, runtime, stalled);
    if (stalled && runtime.on_output_stalled) {
        runtime.on_output_stalled(status);
    }
    return status;
}

int run_proxy_cli(std::span<const std::string_view> args, std::ostream& out, std::ostream& err)
{
    ProxyRuntime runtime;
#ifdef _WIN32
    runtime.command_in = std::shared_ptr<std::istream>(&std::cin, [](std::istream*) {});
#else
    // Check before loading the configuration or opening the listener. If stdin
    // was closed, either operation may otherwise reuse descriptor zero.
    if (::fcntl(STDIN_FILENO, F_GETFD) >= 0) {
        runtime.wait_until_stop = wait_for_posix_proxy_console;
    }
#endif
    // A normal exit flushes the standard streams and would block on the same pipe.
    runtime.on_output_stalled = &std::_Exit;
    return run_proxy_cli(args, out, err, std::move(runtime));
}

} // namespace pyloros
