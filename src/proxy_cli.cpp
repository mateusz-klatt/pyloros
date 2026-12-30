#include "proxy_cli.hpp"
#include "tls_credentials_guard.hpp"

#include "pyloros/diagnostics.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/remote_config.hpp"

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
        out[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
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
                    remote_transport::ApprovalController& approval) noexcept
        : server_(server), console_(console), approval_(approval) {}
    ServerStopGuard(const ServerStopGuard&) = delete;
    ServerStopGuard& operator=(const ServerStopGuard&) = delete;
    ServerStopGuard(ServerStopGuard&&) = delete;
    ServerStopGuard& operator=(ServerStopGuard&&) = delete;

    ~ServerStopGuard() noexcept
    {
        close_jsonl_commands(console_, approval_);
        server_.stop();
    }

private:
    remote_transport::RemoteReaderServer& server_;
    ProxyConsole& console_;
    remote_transport::ApprovalController& approval_;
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

std::optional<std::string> write_jsonl_operation(std::ostream& out, const remote_transport::ApprovalEvent& event)
{
    out << ",\"protocol\":" << std::to_string(static_cast<int>(event.protocol));
    if (event.protocol != remote_reader::ProtocolVersion::v4) {
        return std::nullopt;
    }
    const auto& op = event.operation.value();
    const auto digest = remote_reader::fingerprint_hex(operation::digest(operation::encode(op)).bytes);
    out << ",\"op\":{\"kind\":\"pam\",\"service\":" << std::quoted(op.service);
    out << ",\"account\":" << std::quoted(op.account);
    if (!op.requester.empty()) {
        out << ",\"requester\":" << std::quoted(op.requester);
    }
    if (!op.tty.empty()) {
        out << ",\"tty\":" << std::quoted(op.tty);
    }
    out << "},\"op_digest\":" << std::quoted(digest);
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
    if (event.kind == requested && console.events == JsonlEvents::operation) {
        console.displayed_operation_digest = write_jsonl_operation(out, event);
    }
    if ((event.kind == failed || event.kind == tap_again)
        && event.failure_category != pilot_reader::FailureCategory::none) {
        out << ",\"reason\":" << std::quoted(failure_category_label(event.failure_category));
        if (event.pcsc_status.has_value()) {
            out << ",\"pcsc\":" << std::quoted(pcsc_status_text(*event.pcsc_status));
        }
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
    remote_transport::ApprovalController& approval;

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
            static_cast<void>(approval.reject_request(event.request_id));
        }
    }
};

struct ProxyOptions {
    std::string config_path;
    std::optional<std::string> reader;
    bool check_config{false};
    std::optional<bool> jsonl;
    std::optional<JsonlEvents> events;
};

int proxy_help(std::ostream& err)
{
    err << "Usage:\n" << proxy_usage;
    return 2;
}

bool parse_proxy_options(std::span<const std::string_view> args, ProxyOptions& options)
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
            } else {
                return false;
            }
            args = args.subspan(2);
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
    if (!parse_proxy_options(args, options)) {
        return proxy_help(err);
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

    const auto selected_reader = select_reader(runtime.list_readers(), requested_reader);
    runtime.pilot_deps.poll_slice = config.poll_slice;
    pilot_reader::PilotReader pilot(selected_reader, std::move(runtime.pilot_deps));

    ProxyConsole console{out};
    console.jsonl = options.jsonl.value_or(false);
    console.events = options.events.value_or(JsonlEvents::basic);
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
    ApprovalController approval(pilot, ConsoleApprovalObserver{console, rejections, approval}, approval_options);

    remote_transport::ServerConfig server_config;
    populate_server_config(config, runtime.override_listen_port, server_config);
    server_config.supports_operation_binding = !console.jsonl || console.events == JsonlEvents::operation;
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
        const ServerStopGuard stop_guard(server, console, approval);
        {
            std::scoped_lock lock(console.mutex);
            server.start();
            if (console.jsonl) {
                const auto listen = config.listen_host + ':' + std::to_string(server.bound_port());
                std::ostringstream ready;
                ready << "{\"type\":\"ready\",\"listen\":" << std::quoted(listen) << "}\n";
                events->post(std::move(ready).str());
            } else {
                out << "Listening on " << config.listen_host << ':' << server.bound_port()
                    << " for reader '" << selected_reader << "' (" << config.allowed_clients.size()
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
