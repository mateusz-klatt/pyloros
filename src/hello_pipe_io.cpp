#include "hello_pipe_io.hpp"

#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace pyloros {
namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool read_exact(const HelloPipeReadFn& read_fn, std::span<std::uint8_t> dst)
{
    std::size_t done = 0;
    while (done < dst.size()) {
        const auto count = read_fn(dst.data() + done, dst.size() - done);
        if (count == 0) {
            require(done == 0, "Truncated frame on Windows Hello local pipe");
            return false;
        }
        require(count <= dst.size() - done, "Pipe reader exceeded requested byte count");
        done += count;
    }
    return true;
}

bool is_tray_to_proxy_frame(const hello::PipePayload& payload) noexcept
{
    return std::holds_alternative<hello::PipeApprove>(payload)
        || std::holds_alternative<hello::PipeAssertionResult>(payload)
        || std::holds_alternative<hello::PipeCredentialResult>(payload);
}

#ifdef _WIN32
struct SharedWinPipe {
    HANDLE in_handle{INVALID_HANDLE_VALUE};
    HANDLE out_handle{INVALID_HANDLE_VALUE};
    HANDLE stop_event{nullptr};
    std::mutex close_mutex;

    ~SharedWinPipe()
    {
        close_both();
        ::CloseHandle(in_handle);
        ::CloseHandle(stop_event);
    }

    void close_both() noexcept
    {
        std::scoped_lock lock(close_mutex);
        static_cast<void>(::SetEvent(stop_event));
        if (out_handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(out_handle);
            out_handle = INVALID_HANDLE_VALUE;
        }
    }
};

HANDLE parse_validated_win_pipe_handle(std::string_view text)
{
    require(!text.empty(), "Empty Windows Hello pipe handle value");
    std::uint64_t raw = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), raw, 10);
    require(ec == std::errc{}, "Invalid Windows Hello pipe handle integer");
    require(ptr == text.data() + text.size(), "Trailing characters in Windows Hello pipe handle");
    require(raw > 0, "Zero Windows Hello pipe handle");
    const HANDLE handle = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(raw));
    require(::GetFileType(handle) == FILE_TYPE_PIPE,
            "Windows Hello pipe handle does not refer to an anonymous pipe");
    require(::SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0,
            "Could not clear HANDLE_FLAG_INHERIT on Windows Hello pipe handle");
    return handle;
}
#else
struct SharedPosixPipe {
    int in_fd{-1};
    int out_fd{-1};
    int stop_r{-1};
    int stop_w{-1};
    std::mutex close_mutex;

    ~SharedPosixPipe()
    {
        close_both();
        ::close(in_fd);
        ::close(stop_r);
    }

    void close_both() noexcept
    {
        std::scoped_lock lock(close_mutex);
        if (stop_w >= 0) {
            ::close(stop_w);
            stop_w = -1;
        }
        if (out_fd >= 0) {
            ::close(out_fd);
            out_fd = -1;
        }
    }
};

void set_fd_cloexec(int fd)
{
    const int flags = ::fcntl(fd, F_GETFD, 0);
    require(flags >= 0, "Could not inspect Windows Hello pipe descriptor flags");
    require(::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0,
            "Could not set FD_CLOEXEC on Windows Hello pipe descriptor");
}

int parse_validated_posix_pipe_fd(std::string_view text)
{
    require(!text.empty(), "Empty Windows Hello pipe descriptor");
    int fd = -1;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), fd, 10);
    require(ec == std::errc{}, "Invalid Windows Hello pipe descriptor");
    require(ptr == text.data() + text.size(), "Trailing characters in Windows Hello pipe descriptor");
    require(fd > STDERR_FILENO, "Windows Hello pipe descriptor must not alias stdio");
    struct stat st{};
    require(::fstat(fd, &st) == 0, "Windows Hello pipe descriptor is not open");
    require(S_ISFIFO(st.st_mode), "Windows Hello pipe descriptor does not refer to a pipe");
    set_fd_cloexec(fd);
    return fd;
}
#endif

} // namespace

#ifdef _WIN32
HelloPipeEndpoints open_hello_pipe_handles(std::string_view in_handle_text,
                                           std::string_view out_handle_text)
{
    require(in_handle_text != out_handle_text, "Windows Hello input and output handles must be distinct");
    const HANDLE in_h = parse_validated_win_pipe_handle(in_handle_text);
    const HANDLE out_h = parse_validated_win_pipe_handle(out_handle_text);
    const HANDLE stop_ev = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    require(stop_ev != nullptr, "Could not create Windows Hello pipe stop event");
    auto shared = std::make_shared<SharedWinPipe>();
    shared->in_handle = in_h;
    shared->out_handle = out_h;
    shared->stop_event = stop_ev;

    HelloPipeEndpoints endpoints;
    endpoints.read = [shared](std::uint8_t* dst, std::size_t max_bytes) -> std::size_t {
        const DWORD chunk = static_cast<DWORD>((std::min<std::size_t>)(max_bytes, 65536));
        for (;;) {
            DWORD avail = 0;
            if (::PeekNamedPipe(shared->in_handle, nullptr, 0, nullptr, &avail, nullptr) == 0) {
                return 0;
            }
            if (avail > 0) {
                DWORD got = 0;
                static_cast<void>(::ReadFile(shared->in_handle, dst, (std::min)(chunk, avail), &got, nullptr));
                return static_cast<std::size_t>(got);
            }
            if (::WaitForSingleObject(shared->stop_event, 15) == WAIT_OBJECT_0) {
                return 0;
            }
        }
    };
    endpoints.write = [shared](std::span<const std::uint8_t> src) {
        std::size_t written = 0;
        while (written < src.size()) {
            const DWORD chunk = static_cast<DWORD>((std::min<std::size_t>)(src.size() - written, 65536));
            HANDLE out_snapshot = INVALID_HANDLE_VALUE;
            {
                std::scoped_lock lock(shared->close_mutex);
                out_snapshot = shared->out_handle;
            }
            DWORD sent = 0;
            require(::WriteFile(out_snapshot, src.data() + written, chunk, &sent, nullptr) != 0,
                    "Windows Hello output pipe write failed");
            written += static_cast<std::size_t>(sent);
        }
    };
    endpoints.close = [shared]() { shared->close_both(); };
    return endpoints;
}
#else
HelloPipeEndpoints open_hello_pipe_fds(std::string_view in_fd_text, std::string_view out_fd_text)
{
    require(in_fd_text != out_fd_text, "Windows Hello input and output descriptors must be distinct");
    const int in_fd = parse_validated_posix_pipe_fd(in_fd_text);
    const int out_fd = parse_validated_posix_pipe_fd(out_fd_text);
    std::array<int, 2> stop_pipe{-1, -1};
    require(::pipe(stop_pipe.data()) == 0, "Could not create Windows Hello pipe stop channel");
    auto shared = std::make_shared<SharedPosixPipe>();
    shared->stop_r = stop_pipe[0];
    shared->stop_w = stop_pipe[1];
    set_fd_cloexec(shared->stop_r);
    set_fd_cloexec(shared->stop_w);
    shared->in_fd = in_fd;
    shared->out_fd = out_fd;

    HelloPipeEndpoints endpoints;
    endpoints.read = [shared](std::uint8_t* dst, std::size_t max_bytes) -> std::size_t {
        std::array<pollfd, 2> pfds{{{shared->in_fd, POLLIN, 0}, {shared->stop_r, POLLIN, 0}}};
        static_cast<void>(::poll(pfds.data(), pfds.size(), -1));
        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            return 0;
        }
        const ssize_t got = ::read(shared->in_fd, dst, max_bytes);
        return got > 0 ? static_cast<std::size_t>(got) : 0;
    };
    endpoints.write = [shared](std::span<const std::uint8_t> src) {
        std::size_t written = 0;
        while (written < src.size()) {
            int out_fd_snapshot = -1;
            {
                std::scoped_lock lock(shared->close_mutex);
                out_fd_snapshot = shared->out_fd;
            }
            const ssize_t sent = ::write(out_fd_snapshot, src.data() + written, src.size() - written);
            require(sent > 0, "Windows Hello output pipe write failed");
            written += static_cast<std::size_t>(sent);
        }
    };
    endpoints.close = [shared]() { shared->close_both(); };
    return endpoints;
}
#endif

HelloPipeBroker::HelloPipeBroker(HelloPipeEndpoints endpoints)
    : state_(std::make_shared<State>())
{
    require(static_cast<bool>(endpoints.read), "Missing Windows Hello pipe reader");
    require(static_cast<bool>(endpoints.write), "Missing Windows Hello pipe writer");
    state_->endpoints = std::move(endpoints);
    reader_thread_ = std::thread(&HelloPipeBroker::reader_loop, state_);
}

HelloPipeBroker::~HelloPipeBroker()
{
    stop();
    reader_thread_.join();
}

bool HelloPipeBroker::closed() const
{
    std::scoped_lock lock(state_->mutex);
    return state_->stopping || state_->eof_or_error;
}

void HelloPipeBroker::stop() noexcept
{
    HelloPipeCloseFn close_fn;
    {
        std::scoped_lock lock(state_->mutex);
        if (state_->stopping) {
            return;
        }
        state_->stopping = true;
        close_fn = state_->endpoints.close;
        state_->cv.notify_all();
    }
    if (close_fn) {
        try {
            close_fn();
        } catch (...) {
            // Closing pipes during shutdown is best-effort.
        }
    }
}

void HelloPipeBroker::write_frame(const hello::PipeFrame& frame)
{
    const auto bytes = hello::encode_pipe_frame(frame);
    {
        std::scoped_lock lock(state_->mutex);
        require(!state_->eof_or_error, "Windows Hello local pipe is closed");
        require(!state_->stopping, "Windows Hello local pipe is stopping");
    }
    std::scoped_lock write_lock(state_->write_mutex);
    state_->endpoints.write(bytes);
}

void HelloPipeBroker::begin_request(std::uint64_t active_request_id)
{
    require(active_request_id != 0, "Active request ID must be non-zero");
    std::scoped_lock lock(state_->mutex);
    state_->active_request_id = active_request_id;
    std::erase_if(state_->inbound, [active_request_id](const hello::PipeFrame& queued) {
        return queued.request_id != active_request_id;
    });
}

void HelloPipeBroker::end_request(std::uint64_t active_request_id) noexcept
{
    std::scoped_lock lock(state_->mutex);
    if (state_->active_request_id == active_request_id) {
        state_->active_request_id = 0;
        state_->inbound.clear();
    }
}

std::optional<hello::PipeFrame> HelloPipeBroker::wait_for_frame(
    std::uint64_t request_id,
    std::chrono::steady_clock::time_point deadline,
    const std::function<bool()>& abort_pred)
{
    std::unique_lock lock(state_->mutex);
    for (;;) {
        while (!state_->inbound.empty()) {
            auto next = std::move(state_->inbound.front());
            state_->inbound.pop_front();
            if (next.request_id == request_id) {
                return next;
            }
        }
        if (state_->stopping || state_->eof_or_error) {
            return std::nullopt;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return std::nullopt;
        }
        lock.unlock();
        const bool aborted = abort_pred && abort_pred();
        lock.lock();
        if (aborted) {
            return std::nullopt;
        }
        const auto slice = (std::min)(deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(25));
        state_->cv.wait_until(lock, slice);
    }
}

void HelloPipeBroker::reader_loop(std::shared_ptr<State> state)
{
    try {
        std::array<std::uint8_t, 4> len_buf{};
        for (;;) {
            if (!read_exact(state->endpoints.read, len_buf)) {
                break;
            }
            const std::size_t frame_len = static_cast<std::size_t>(len_buf[0])
                | (static_cast<std::size_t>(len_buf[1]) << 8U)
                | (static_cast<std::size_t>(len_buf[2]) << 16U)
                | (static_cast<std::size_t>(len_buf[3]) << 24U);
            require(frame_len >= hello::min_pipe_frame_size, "Pipe frame below minimum length");
            require(frame_len <= hello::max_pipe_frame_size, "Pipe frame exceeds maximum length");

            std::vector<std::uint8_t> body(frame_len);
            require(read_exact(state->endpoints.read, body), "Truncated pipe frame body");
            auto frame = hello::decode_pipe_frame_body(body);
            require(is_tray_to_proxy_frame(frame.payload),
                    "Unexpected proxy-originated frame received from Tray");

            std::scoped_lock lock(state->mutex);
            if (state->stopping) {
                break;
            }
            if (state->active_request_id == 0 || frame.request_id == state->active_request_id) {
                if (state->inbound.size() >= 8) {
                    state->inbound.pop_front();
                }
                state->inbound.push_back(std::move(frame));
                state->cv.notify_all();
            }
        }
    } catch (...) {
        // Any malformed frame or broken pipe closes the Hello channel fail-closed (L1-L3).
    }
    std::scoped_lock lock(state->mutex);
    state->eof_or_error = true;
    state->inbound.clear();
    state->cv.notify_all();
}

} // namespace pyloros
