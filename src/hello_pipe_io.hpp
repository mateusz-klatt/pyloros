#pragma once

#include "pyloros/hello.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <thread>

namespace pyloros {

// Blocking raw byte reader/writer over an inherited OS pipe (or in-process test channel).
// ReadFn returns 0 on EOF, >0 on bytes read, and throws on fatal I/O errors.
using HelloPipeReadFn = std::function<std::size_t(std::uint8_t* dst, std::size_t max_bytes)>;
using HelloPipeWriteFn = std::function<void(std::span<const std::uint8_t> src)>;
using HelloPipeCloseFn = std::function<void()>;

struct HelloPipeEndpoints {
    HelloPipeReadFn read;
    HelloPipeWriteFn write;
    HelloPipeCloseFn close;
};

#ifdef _WIN32
[[nodiscard]] HelloPipeEndpoints open_hello_pipe_handles(std::string_view in_handle_text,
                                                         std::string_view out_handle_text);
#else
[[nodiscard]] HelloPipeEndpoints open_hello_pipe_fds(std::string_view in_fd_text,
                                                     std::string_view out_fd_text);
#endif

// Thread-safe framed binary channel between serve-proxy and Pyloros.Tray (L1-L3, U2, U4).
// Reads incoming Tray frames (0x01, 0x03, 0x05) on a background reader thread and lets the
// active request wait with deadline/cancellation/disconnect polling without blocking on a
// hung pipe.
class HelloPipeBroker {
public:
    explicit HelloPipeBroker(HelloPipeEndpoints endpoints);
    ~HelloPipeBroker();

    HelloPipeBroker(const HelloPipeBroker&) = delete;
    HelloPipeBroker& operator=(const HelloPipeBroker&) = delete;

    [[nodiscard]] bool closed() const;
    void stop() noexcept;

    void write_frame(const hello::PipeFrame& frame);

    // Discard any stale queued frames that do not belong to active_request_id.
    void begin_request(std::uint64_t active_request_id);
    void end_request(std::uint64_t active_request_id) noexcept;

    // Wait for the next frame matching request_id until deadline, abort_pred() == true, or pipe EOF.
    [[nodiscard]] std::optional<hello::PipeFrame> wait_for_frame(
        std::uint64_t request_id,
        std::chrono::steady_clock::time_point deadline,
        const std::function<bool()>& abort_pred);

private:
    struct State {
        HelloPipeEndpoints endpoints;
        mutable std::mutex mutex;
        std::mutex write_mutex;
        std::condition_variable cv;
        std::deque<hello::PipeFrame> inbound;
        std::uint64_t active_request_id{0};
        bool eof_or_error{false};
        bool stopping{false};
    };

    static void reader_loop(std::shared_ptr<State> state);

    std::shared_ptr<State> state_;
    std::thread reader_thread_;
};

} // namespace pyloros
