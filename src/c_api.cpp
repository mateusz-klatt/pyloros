#include "c_api_internal.hpp"

#include "pyloros/piv.hpp"
#include "pyloros/token.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pyloros::c_api::detail {

namespace {

using remote_reader::TokenKindMask;

struct IndexedKey {
    std::uint32_t original_index{0};
    token::EnrolledKey key;
};

struct BufferedResponse {
    piv::Bytes raw_response;
    bool has_trailing_data{false};
};

class CancelPipe {
public:
    CancelPipe() noexcept = default;
    ~CancelPipe()
    {
        close_all();
    }

    CancelPipe(const CancelPipe&) = delete;
    CancelPipe& operator=(const CancelPipe&) = delete;
    CancelPipe(CancelPipe&&) = delete;
    CancelPipe& operator=(CancelPipe&&) = delete;

    [[nodiscard]] bool open(bool force_fail) noexcept
    {
        int fds[2]{-1, -1};
        const int rc = force_fail ? -1 : ::pipe2(fds, O_NONBLOCK | O_CLOEXEC);
        if (rc != 0) {
            return false;
        }
        read_fd_ = fds[0];
        write_fd_ = fds[1];
        return true;
    }

    void signal() noexcept
    {
        constexpr char wake = 'x';
        const ssize_t written = ::write(write_fd_, &wake, 1);
        static_cast<void>(written);
    }

    [[nodiscard]] int read_fd() const noexcept
    {
        return read_fd_;
    }

private:
    void close_all() noexcept
    {
        if (read_fd_ >= 0) {
            ::close(read_fd_);
            read_fd_ = -1;
        }
        if (write_fd_ >= 0) {
            ::close(write_fd_);
            write_fd_ = -1;
        }
    }

    int read_fd_{-1};
    int write_fd_{-1};
};

class OpaqueHandleTable {
public:
    explicit OpaqueHandleTable(std::uint64_t type_tag) noexcept
        : type_tag_(type_tag)
    {
    }

    void configure_for_tests(std::size_t max_slots, std::uint64_t max_generation)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        slots_.clear();
        free_slots_.clear();
        max_slots_ = max_slots;
        max_generation_ = max_generation;
    }

    [[nodiscard]] std::uintptr_t insert(std::shared_ptr<void> object)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::size_t idx = 0;
        if (!free_slots_.empty()) {
            idx = free_slots_.back();
            free_slots_.pop_back();
            slots_[idx].active = true;
            slots_[idx].object = std::move(object);
        } else {
            if (slots_.size() >= max_slots_) {
                return 0;
            }
            idx = slots_.size();
            slots_.push_back(Slot{1U, true, std::move(object)});
        }
        return encode(slots_[idx].generation, idx);
    }

    [[nodiscard]] std::shared_ptr<void> lookup(std::uintptr_t handle) const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto idx = decode_valid_index_locked(handle);
        if (!idx.has_value()) {
            return {};
        }
        return slots_[*idx].object;
    }

    [[nodiscard]] std::shared_ptr<void> take(std::uintptr_t handle) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto idx = decode_valid_index_locked(handle);
        if (!idx.has_value()) {
            return {};
        }
        auto& slot = slots_[*idx];
        slot.active = false;
        auto removed = std::move(slot.object);
        if (slot.generation < max_generation_) {
            ++slot.generation;
            free_slots_.push_back(*idx);
        }
        return removed;
    }

private:
    struct Slot {
        std::uint64_t generation{1};
        bool active{false};
        std::shared_ptr<void> object;
    };

    static constexpr unsigned tag_shift = 62;
    static constexpr unsigned gen_shift = 16;
    static constexpr std::uint64_t index_mask = 0xFFFFU;
    static constexpr std::uint64_t gen_mask = (UINT64_C(1) << 46) - 1U;

    [[nodiscard]] std::uintptr_t encode(std::uint64_t generation, std::size_t idx) const noexcept
    {
        const std::uint64_t raw =
            (type_tag_ << tag_shift) | ((generation & gen_mask) << gen_shift) | (idx & index_mask);
        return static_cast<std::uintptr_t>(raw);
    }

    [[nodiscard]] std::optional<std::size_t> decode_valid_index_locked(std::uintptr_t handle) const noexcept
    {
        const auto raw = static_cast<std::uint64_t>(handle);
        const std::uint64_t tag = raw >> tag_shift;
        if (tag != type_tag_) {
            return std::nullopt;
        }
        const auto idx = static_cast<std::size_t>(raw & index_mask);
        const std::uint64_t gen = (raw >> gen_shift) & gen_mask;
        if (idx >= slots_.size()) {
            return std::nullopt;
        }
        const auto& slot = slots_[idx];
        if (!slot.active || slot.generation != gen) {
            return std::nullopt;
        }
        return idx;
    }

    std::uint64_t type_tag_;
    mutable std::mutex mutex_;
    std::vector<Slot> slots_;
    std::vector<std::size_t> free_slots_;
    std::size_t max_slots_{max_handle_slots};
    std::uint64_t max_generation_{max_handle_generation};
};

struct ClientState {
    remote_config::ClientConfig config;
    remote_reader::detail::SslCtxPtr ssl_ctx{nullptr, SSL_CTX_free};

    mutable std::mutex drain_mutex;
    std::condition_variable drain_cv;
    bool closed{false};
    std::size_t in_flight_attempts{0};
};

struct RuntimeState {
    OpaqueHandleTable clients{1U};
    OpaqueHandleTable attempts{2U};

    mutable std::mutex pool_mutex;
    std::size_t active_workers{0};
    std::size_t max_workers{default_max_workers};
    bool fail_pipe_creation{false};
    ClockFn clock;
    TransportRunner transport;
    std::atomic<std::uint64_t> next_prompt_id{1};

    [[nodiscard]] TransportRunner transport_runner() const
    {
        std::lock_guard<std::mutex> lock(pool_mutex);
        return transport ? transport : TransportRunner{run_mtls_v3_transport};
    }

    [[nodiscard]] ClockFn clock_snapshot() const
    {
        std::lock_guard<std::mutex> lock(pool_mutex);
        return clock;
    }

    [[nodiscard]] bool should_fail_pipe() const noexcept
    {
        std::lock_guard<std::mutex> lock(pool_mutex);
        return fail_pipe_creation;
    }
};

RuntimeState& runtime() noexcept
{
    static RuntimeState state;
    return state;
}

bool is_terminal_state(pyloros_state_t state) noexcept
{
    return state != PYLOROS_PENDING && state != PYLOROS_PROMPT;
}

std::optional<token::Kind> profile_bit_to_kind(std::uint32_t profile) noexcept
{
    switch (profile) {
    case PYLOROS_PROFILE_PIV_P256:
        return token::Kind::piv_p256;
    case PYLOROS_PROFILE_MASTERCARD_CDA:
        return token::Kind::emv_mastercard_cda;
    case PYLOROS_PROFILE_VISA_FDDA:
        return token::Kind::emv_visa_fdda;
    default:
        return std::nullopt;
    }
}

bool verify_single_key(const token::EnrolledKey& key,
                       const token::Challenge& challenge,
                       const token::Proof& proof) noexcept
{
    if (key.kind != proof.kind) {
        return false;
    }
    try {
        token::verify_proof(key, challenge, proof);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

int extract_http_status(const piv::Bytes& raw_response) noexcept
{
    const std::string_view text(
        static_cast<const char*>(static_cast<const void*>(raw_response.data())), raw_response.size());
    const auto line_end = text.find("\r\n");
    if (line_end == std::string_view::npos) {
        return -1;
    }
    try {
        return remote_reader::detail::parse_http_status_code(text.substr(0, line_end));
    } catch (const std::exception&) {
        return -1;
    }
}

pyloros_state_t map_error_response_state(const remote_reader::ParsedErrorResponse& parsed, bool saw_reservation) noexcept
{
    if (parsed.status_code == 403) {
        return saw_reservation ? PYLOROS_REJECTED : PYLOROS_HOST_DENIED;
    }
    if (parsed.status_code == 422) {
        return remote_reader::is_v3_profile_denied_response(parsed)
            ? PYLOROS_PROFILE_DENIED
            : PYLOROS_REMOTE_ERROR;
    }
    if (parsed.status_code == 409) {
        return PYLOROS_BUSY;
    }
    if (parsed.status_code == 426) {
        return PYLOROS_PROTOCOL_MISMATCH;
    }
    if (parsed.status_code == 502) {
        return PYLOROS_SIGNING_FAILED;
    }
    if (parsed.status_code == 503) {
        return PYLOROS_UNAVAILABLE;
    }
    if (parsed.status_code == 504) {
        return PYLOROS_TIMEOUT;
    }
    return PYLOROS_REMOTE_ERROR;
}

class AttemptState final : public AttemptSink {
public:
    AttemptState(std::shared_ptr<ClientState> client,
                 std::string target_account,
                 std::vector<IndexedKey> eligible_keys,
                 std::vector<token::EnrolledKey> enrolled_keys,
                 TokenKindMask effective_profiles,
                 token::Challenge challenge,
                 std::chrono::milliseconds budget,
                 ClockFn clock_fn)
        : client_(std::move(client)),
          expected_server_dns_(client_->config.server_dns_name),
          eligible_keys_(std::move(eligible_keys)),
          effective_profiles_(effective_profiles),
          clock_fn_(std::move(clock_fn)),
          deadline_(current_time() + budget),
          pending_attempt_(expected_server_dns_,
                           std::move(target_account),
                           std::move(enrolled_keys),
                           challenge,
                           budget,
                           [this] { return current_time(); })
    {
    }

    [[nodiscard]] bool init_cancel_pipe(bool force_fail) noexcept
    {
        return cancel_pipe_.open(force_fail);
    }

    [[nodiscard]] AttemptTransportRequest make_transport_request() const
    {
        return AttemptTransportRequest{
            client_->config.connect_host,
            client_->config.port,
            client_->config.server_dns_name,
            client_->config.host_header,
            client_->ssl_ctx.get(),
            pending_attempt_.challenge(),
            effective_profiles_,
        };
    }

    [[nodiscard]] std::shared_ptr<ClientState> client() const noexcept
    {
        return client_;
    }

    bool on_reservation(std::string server_dns,
                        std::string comparison_code,
                        std::chrono::milliseconds proxy_remaining) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return false;
        }
        if (saw_reservation_ || !is_valid_prompt_dns(server_dns) || !is_valid_comparison_code(comparison_code)) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return false;
        }
        saw_reservation_ = true;
        const auto shortened = current_time() + proxy_remaining;
        deadline_ = (std::min)(deadline_, shortened);
        prompt_server_dns_ = std::move(server_dns);
        prompt_code_ = std::move(comparison_code);
        prompt_id_ = runtime().next_prompt_id.fetch_add(1U, std::memory_order_relaxed);
        state_ = PYLOROS_PROMPT;
        return true;
    }

    void on_http_response(piv::Bytes raw_response, bool has_trailing_data) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return;
        }
        const int status = extract_http_status(raw_response);
        if (status == 200) {
            handle_ok_response_locked(std::move(raw_response), has_trailing_data);
            return;
        }
        if (status < 400 || status > 599 || has_trailing_data) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return;
        }
        handle_error_response_locked(raw_response);
    }

    void on_transport_error(pyloros_state_t terminal_state) noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return;
        }
        finish_locked(terminal_state);
    }

    bool is_cancelled_or_resolved() const noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return is_terminal_state(state_) || current_time() >= deadline_;
    }

    TimePoint deadline() const noexcept override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return deadline_;
    }

    TimePoint now() const noexcept override
    {
        return current_time();
    }

    int cancel_read_fd() const noexcept override
    {
        return cancel_pipe_.read_fd();
    }

    void poll(pyloros_result_v1& out_result) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        out_result.state = state_;
        if (state_ == PYLOROS_VERIFIED) {
            out_result.key_index = matched_key_index_;
            out_result.profile = matched_profile_;
            out_result.flags = result_flags_;
        } else {
            out_result.key_index = PYLOROS_NO_KEY;
            out_result.profile = 0U;
            out_result.flags = 0U;
        }
        out_result.reserved = 0U;
    }

    [[nodiscard]] pyloros_rc_t get_prompt(pyloros_prompt_v1& out_prompt) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return PYLOROS_E_RESOLVED;
        }
        if (state_ != PYLOROS_PROMPT) {
            return PYLOROS_E_NO_PROMPT;
        }
        prompt_fetched_ = true;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            (std::max)(TimePoint::duration::zero(), deadline_ - current_time()));
        out_prompt.remaining_ms = static_cast<std::uint32_t>(remaining.count());
        out_prompt.prompt_id = prompt_id_;
        out_prompt.host_size = static_cast<std::uint32_t>(prompt_server_dns_.size());
        out_prompt.code_size = static_cast<std::uint32_t>(prompt_code_.size());
        std::memset(out_prompt.server_dns, 0, sizeof(out_prompt.server_dns));
        std::memset(out_prompt.comparison_code, 0, sizeof(out_prompt.comparison_code));
        std::memcpy(out_prompt.server_dns, prompt_server_dns_.data(), prompt_server_dns_.size());
        std::memcpy(out_prompt.comparison_code, prompt_code_.data(), prompt_code_.size());
        out_prompt.reserved = 0U;
        return PYLOROS_OK;
    }

    [[nodiscard]] pyloros_rc_t ack_prompt(std::uint64_t prompt_id) noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return PYLOROS_E_RESOLVED;
        }
        if (state_ != PYLOROS_PROMPT || !prompt_fetched_) {
            return PYLOROS_E_NO_PROMPT;
        }
        if (prompt_id == 0U || prompt_id != prompt_id_) {
            return PYLOROS_E_PROMPT_ID;
        }
        prompt_acknowledged_ = true;
        state_ = PYLOROS_PENDING;
        if (buffered_response_.has_value()) {
            auto saved = std::move(*buffered_response_);
            buffered_response_.reset();
            evaluate_proof_locked(saved.raw_response, saved.has_trailing_data);
        }
        return PYLOROS_OK;
    }

    [[nodiscard]] pyloros_rc_t cancel() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        check_expiry_locked();
        if (is_terminal_state(state_)) {
            return PYLOROS_E_RESOLVED;
        }
        finish_locked(PYLOROS_CANCELLED);
        return PYLOROS_OK;
    }

    void cancel_on_release() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!is_terminal_state(state_)) {
            finish_locked(PYLOROS_CANCELLED);
        }
    }

private:
    [[nodiscard]] TimePoint current_time() const noexcept
    {
        return clock_fn_ ? clock_fn_() : std::chrono::steady_clock::now();
    }

    void check_expiry_locked() noexcept
    {
        if (!is_terminal_state(state_) && current_time() >= deadline_) {
            finish_locked(state_ == PYLOROS_PROMPT ? PYLOROS_PROMPT_NOT_SHOWN : PYLOROS_TIMEOUT);
        }
    }

    void finish_locked(pyloros_state_t terminal) noexcept
    {
        state_ = terminal;
        matched_key_index_ = PYLOROS_NO_KEY;
        matched_profile_ = 0U;
        result_flags_ = 0U;
        buffered_response_.reset();
        pending_attempt_.abort();
        cancel_pipe_.signal();
    }

    void handle_error_response_locked(const piv::Bytes& raw_response) noexcept
    {
        try {
            const auto parsed = remote_reader::parse_error_response(raw_response);
            finish_locked(map_error_response_state(parsed, saw_reservation_));
        } catch (const std::exception&) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
        }
    }

    void handle_ok_response_locked(piv::Bytes raw_response, bool has_trailing_data) noexcept
    {
        if (!saw_reservation_ || buffered_response_.has_value()) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return;
        }
        if (!prompt_acknowledged_) {
            early_response_ = true;
            buffered_response_ = BufferedResponse{std::move(raw_response), has_trailing_data};
            return;
        }
        evaluate_proof_locked(raw_response, has_trailing_data);
    }

    void evaluate_proof_locked(const piv::Bytes& raw_response, bool has_trailing_data) noexcept
    {
        if (has_trailing_data) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return;
        }
        token::Proof proof;
        try {
            proof = remote_reader::parse_proof_response_v3(raw_response);
        } catch (const std::exception&) {
            finish_locked(PYLOROS_PROTOCOL_ERROR);
            return;
        }
        const auto proof_bit = remote_reader::token_kind_bit(proof.kind);
        if ((proof_bit & effective_profiles_) == 0U) {
            finish_locked(PYLOROS_PROFILE_DENIED);
            return;
        }
        if (!pending_attempt_.verify(proof, expected_server_dns_)) {
            finish_locked(PYLOROS_NOT_VERIFIED);
            return;
        }
        std::uint32_t matched_index = PYLOROS_NO_KEY;
        for (const auto& entry : eligible_keys_) {
            if (matched_index == PYLOROS_NO_KEY
                && verify_single_key(entry.key, pending_attempt_.challenge(), proof)) {
                matched_index = entry.original_index;
            }
        }
        state_ = PYLOROS_VERIFIED;
        matched_key_index_ = matched_index;
        matched_profile_ = proof_bit;
        result_flags_ = early_response_ ? PYLOROS_RESULT_RESPONSE_BEFORE_ACK : 0U;
        buffered_response_.reset();
        cancel_pipe_.signal();
    }

    std::shared_ptr<ClientState> client_;
    std::string expected_server_dns_;
    std::vector<IndexedKey> eligible_keys_;
    TokenKindMask effective_profiles_;
    ClockFn clock_fn_;

    mutable std::mutex mutex_;
    TimePoint deadline_;
    remote_reader::PendingAttempt pending_attempt_;
    CancelPipe cancel_pipe_;

    pyloros_state_t state_{PYLOROS_PENDING};
    bool saw_reservation_{false};
    bool prompt_fetched_{false};
    bool prompt_acknowledged_{false};
    bool early_response_{false};
    std::uint64_t prompt_id_{0};
    std::string prompt_server_dns_;
    std::string prompt_code_;
    std::optional<BufferedResponse> buffered_response_;

    std::uint32_t matched_key_index_{PYLOROS_NO_KEY};
    std::uint32_t matched_profile_{0};
    std::uint32_t result_flags_{0};
};

void release_worker_slot(const std::shared_ptr<ClientState>& client) noexcept
{
    {
        std::lock_guard<std::mutex> lock(client->drain_mutex);
        --client->in_flight_attempts;
    }
    client->drain_cv.notify_all();

    std::lock_guard<std::mutex> pool_lock(runtime().pool_mutex);
    --runtime().active_workers;
}

class WorkerSlotGuard {
public:
    explicit WorkerSlotGuard(std::shared_ptr<ClientState> client) noexcept
        : client_(std::move(client))
    {
    }

    ~WorkerSlotGuard()
    {
        if (armed_) {
            release_worker_slot(client_);
        }
    }

    WorkerSlotGuard(const WorkerSlotGuard&) = delete;
    WorkerSlotGuard& operator=(const WorkerSlotGuard&) = delete;
    WorkerSlotGuard(WorkerSlotGuard&&) = delete;
    WorkerSlotGuard& operator=(WorkerSlotGuard&&) = delete;

    void disarm() noexcept
    {
        armed_ = false;
    }

private:
    std::shared_ptr<ClientState> client_;
    bool armed_{true};
};

pyloros_rc_t validate_start_header_and_account(const pyloros_start_v1* input) noexcept
{
    if (input == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->struct_size != sizeof(pyloros_start_v1)) {
        return PYLOROS_E_ABI;
    }
    if (input->account_utf8.reserved != 0U || input->account_utf8.data == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->account_utf8.size == 0U || input->account_utf8.size > max_account_bytes) {
        return PYLOROS_E_ARGUMENT;
    }
    if (!is_valid_utf8_no_nul(input->account_utf8.data, input->account_utf8.size)) {
        return PYLOROS_E_ARGUMENT;
    }
    if (input->timeout_ms != 0U
        && (input->timeout_ms < min_attempt_timeout_ms || input->timeout_ms > max_attempt_timeout_ms)) {
        return PYLOROS_E_ARGUMENT;
    }
    return PYLOROS_OK;
}

pyloros_rc_t parse_single_key(const pyloros_key_v1& raw_key,
                              std::unordered_set<std::string>& seen_canonical,
                              token::EnrolledKey& out_key) noexcept
{
    if (raw_key.reserved != 0U || raw_key.public_key_pem.reserved != 0U || raw_key.public_key_pem.data == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto kind = profile_bit_to_kind(raw_key.profile);
    if (!kind.has_value()) {
        return PYLOROS_E_KEY;
    }
    if (raw_key.public_key_pem.size == 0U || raw_key.public_key_pem.size > remote_reader::max_pem_size) {
        return PYLOROS_E_KEY;
    }
    const std::string_view pem(
        static_cast<const char*>(static_cast<const void*>(raw_key.public_key_pem.data)),
        raw_key.public_key_pem.size);
    if (pem.find('\0') != std::string_view::npos) {
        return PYLOROS_E_KEY;
    }
    try {
        out_key = token::parse_public_key_pem(*kind, pem);
        std::string canonical(token::kind_name(*kind));
        canonical.push_back('\n');
        canonical.append(token::write_public_key_pem(out_key));
        if (!seen_canonical.insert(std::move(canonical)).second) {
            return PYLOROS_E_KEY;
        }
        return PYLOROS_OK;
    } catch (const std::exception&) {
        return PYLOROS_E_KEY;
    }
}

pyloros_rc_t validate_and_select_keys(const pyloros_start_v1& input,
                                      std::vector<IndexedKey>& out_eligible,
                                      std::vector<token::EnrolledKey>& out_enrolled,
                                      TokenKindMask& out_effective_mask)
{
    if (input.key_count == 0U || input.key_count > remote_reader::max_enrolled_keys) {
        return PYLOROS_E_KEY;
    }
    if (input.keys == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }

    std::vector<IndexedKey> parsed_all;
    parsed_all.reserve(input.key_count);
    std::unordered_set<std::string> seen_canonical;
    TokenKindMask enrolled_mask = 0U;

    for (std::uint32_t i = 0; i < input.key_count; ++i) {
        token::EnrolledKey parsed;
        const auto key_rc = parse_single_key(input.keys[i], seen_canonical, parsed);
        if (key_rc != PYLOROS_OK) {
            return key_rc;
        }
        enrolled_mask |= input.keys[i].profile;
        parsed_all.push_back(IndexedKey{i, std::move(parsed)});
    }

    if (input.allowed_profiles == 0U
        || (input.allowed_profiles & ~remote_reader::token_kind_mask_all) != 0U) {
        return PYLOROS_E_POLICY;
    }

    out_effective_mask = input.allowed_profiles & enrolled_mask;
    if (out_effective_mask == 0U) {
        return PYLOROS_E_POLICY;
    }

    out_eligible.clear();
    out_enrolled.clear();
    for (auto& entry : parsed_all) {
        if ((remote_reader::token_kind_bit(entry.key.kind) & out_effective_mask) != 0U) {
            out_enrolled.push_back(entry.key);
            out_eligible.push_back(std::move(entry));
        }
    }
    return PYLOROS_OK;
}

pyloros_rc_t admit_worker_slot(const std::shared_ptr<ClientState>& client) noexcept
{
    std::scoped_lock lock(client->drain_mutex, runtime().pool_mutex);
    if (client->closed) {
        return PYLOROS_E_CLOSED;
    }
    if (runtime().active_workers >= runtime().max_workers) {
        return PYLOROS_E_CAPACITY;
    }
    ++client->in_flight_attempts;
    ++runtime().active_workers;
    return PYLOROS_OK;
}

std::shared_ptr<ClientState> lookup_client(pyloros_client_t handle) noexcept
{
    return std::static_pointer_cast<ClientState>(runtime().clients.lookup(handle));
}

std::shared_ptr<AttemptState> lookup_attempt(pyloros_attempt_t handle) noexcept
{
    return std::static_pointer_cast<AttemptState>(runtime().attempts.lookup(handle));
}

void run_attempt_worker(const std::shared_ptr<AttemptState>& attempt,
                        AttemptTransportRequest request,
                        const TransportRunner& runner) noexcept
{
    WorkerSlotGuard slot_guard(attempt->client());
    try {
        runner(request, *attempt);
    } catch (const std::exception&) {
        attempt->on_transport_error(PYLOROS_INTERNAL_ERROR);
    }
}

pyloros_rc_t insert_client_state(std::shared_ptr<ClientState> client, pyloros_client_t* out_client) noexcept
{
    const auto handle = runtime().clients.insert(std::move(client));
    if (handle == 0U) {
        return PYLOROS_E_CAPACITY;
    }
    *out_client = handle;
    return PYLOROS_OK;
}

} // namespace

void set_runtime_overrides_for_tests(RuntimeOverrides overrides)
{
    {
        std::lock_guard<std::mutex> lock(runtime().pool_mutex);
        runtime().clock = std::move(overrides.clock);
        runtime().transport = std::move(overrides.transport);
        runtime().max_workers = overrides.max_workers;
        runtime().fail_pipe_creation = overrides.fail_pipe_creation;
    }
    runtime().clients.configure_for_tests(overrides.max_client_handles, overrides.max_handle_gen);
    runtime().attempts.configure_for_tests(overrides.max_attempt_handles, overrides.max_handle_gen);
}

void reset_runtime_overrides_for_tests()
{
    set_runtime_overrides_for_tests(RuntimeOverrides{});
}

std::size_t active_worker_count_for_tests() noexcept
{
    std::lock_guard<std::mutex> lock(runtime().pool_mutex);
    return runtime().active_workers;
}

pyloros_rc_t open_test_client_for_tests(const remote_config::ClientConfig& config,
                                        remote_reader::detail::SslCtxPtr ssl_ctx,
                                        pyloros_client_t* out_client) noexcept
{
    *out_client = 0;
    auto client = std::make_shared<ClientState>();
    client->config = config;
    client->ssl_ctx = std::move(ssl_ctx);
    return insert_client_state(std::move(client), out_client);
}

} // namespace pyloros::c_api::detail

extern "C" {

PYLOROS_API uint32_t PYLOROS_CALL pyloros_abi_version(void) PYLOROS_NOTHROW
{
    return PYLOROS_ABI_V1_0;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_open_remote(
    const uint8_t* config_path_utf8, uint32_t path_size, pyloros_client_t* out_client) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    if (out_client == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    *out_client = 0;
    if (config_path_utf8 == nullptr || path_size == 0U || path_size > max_config_path_bytes
        || !is_valid_utf8_no_nul(config_path_utf8, path_size)) {
        return PYLOROS_E_ARGUMENT;
    }
    const std::string_view path_view(
        static_cast<const char*>(static_cast<const void*>(config_path_utf8)), path_size);
    if (path_view.front() != '/') {
        return PYLOROS_E_ARGUMENT;
    }

    pyloros::remote_reader::TlsCredentials creds;
    try {
        const std::filesystem::path config_path(path_view);
        auto config = pyloros::remote_config::load_client_config(config_path);
        pyloros::remote_config::require_absolute_client_paths(config);
        creds = pyloros::remote_config::load_tls_credentials(
            config.ca_cert_path, config.client_cert_path, config.client_key_path,
            pyloros::remote_config::KeyFilePolicy::owner_only);
        auto ssl_ctx = pyloros::remote_reader::detail::create_mtls_context(creds, false);
        pyloros::remote_reader::cleanse_credentials(creds);

        auto client = std::make_shared<ClientState>();
        client->config = std::move(config);
        client->ssl_ctx = std::move(ssl_ctx);
        return insert_client_state(std::move(client), out_client);
    } catch (const std::exception&) {
        pyloros::remote_reader::cleanse_credentials(creds);
        return PYLOROS_E_CONFIG;
    }
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_start(
    pyloros_client_t client_handle,
    const pyloros_start_v1* input,
    pyloros_attempt_t* out_attempt) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    if (out_attempt == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    *out_attempt = 0;

    const auto client = lookup_client(client_handle);
    if (!client) {
        return PYLOROS_E_HANDLE;
    }

    const auto header_rc = validate_start_header_and_account(input);
    if (header_rc != PYLOROS_OK) {
        return header_rc;
    }

    std::vector<IndexedKey> eligible_keys;
    std::vector<pyloros::token::EnrolledKey> enrolled_keys;
    pyloros::remote_reader::TokenKindMask effective_profiles = 0U;
    const auto keys_rc = validate_and_select_keys(*input, eligible_keys, enrolled_keys, effective_profiles);
    if (keys_rc != PYLOROS_OK) {
        return keys_rc;
    }

    const auto admit_rc = admit_worker_slot(client);
    if (admit_rc != PYLOROS_OK) {
        return admit_rc;
    }
    WorkerSlotGuard slot_guard(client);

    const auto requested = input->timeout_ms == 0U
        ? client->config.timeout
        : std::chrono::milliseconds(input->timeout_ms);
    const auto budget = (std::min)(client->config.timeout, requested);

    std::string target_account(
        static_cast<const char*>(static_cast<const void*>(input->account_utf8.data)),
        input->account_utf8.size);
    const auto challenge = pyloros::piv::generate_challenge();

    auto attempt = std::make_shared<AttemptState>(
        client, std::move(target_account), std::move(eligible_keys), std::move(enrolled_keys),
        effective_profiles, challenge, budget, runtime().clock_snapshot());
    if (!attempt->init_cancel_pipe(runtime().should_fail_pipe())) {
        return PYLOROS_E_INTERNAL;
    }

    const auto attempt_handle = runtime().attempts.insert(attempt);
    if (attempt_handle == 0U) {
        return PYLOROS_E_CAPACITY;
    }

    pin_library_once();
    auto request = attempt->make_transport_request();
    auto runner = runtime().transport_runner();
    std::thread worker(run_attempt_worker, attempt, std::move(request), std::move(runner));
    worker.detach();
    slot_guard.disarm();

    *out_attempt = attempt_handle;
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(
    pyloros_attempt_t attempt_handle, pyloros_result_v1* out_result) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    if (out_result == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (out_result->struct_size != sizeof(pyloros_result_v1)) {
        return PYLOROS_E_ABI;
    }
    if (out_result->reserved != 0U) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    attempt->poll(*out_result);
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_get_prompt(
    pyloros_attempt_t attempt_handle, pyloros_prompt_v1* out_prompt) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    if (out_prompt == nullptr) {
        return PYLOROS_E_ARGUMENT;
    }
    if (out_prompt->struct_size != sizeof(pyloros_prompt_v1)) {
        return PYLOROS_E_ABI;
    }
    if (out_prompt->reserved != 0U) {
        return PYLOROS_E_ARGUMENT;
    }
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->get_prompt(*out_prompt);
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_ack_prompt(
    pyloros_attempt_t attempt_handle, uint64_t prompt_id) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->ack_prompt(prompt_id);
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(pyloros_attempt_t attempt_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const auto attempt = lookup_attempt(attempt_handle);
    if (!attempt) {
        return PYLOROS_E_HANDLE;
    }
    return attempt->cancel();
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_attempt_release(pyloros_attempt_t attempt_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const auto removed = std::static_pointer_cast<AttemptState>(runtime().attempts.take(attempt_handle));
    if (!removed) {
        return PYLOROS_E_HANDLE;
    }
    removed->cancel_on_release();
    return PYLOROS_OK;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_close(
    pyloros_client_t client_handle, uint32_t max_wait_ms) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const auto client = lookup_client(client_handle);
    if (!client) {
        return PYLOROS_E_HANDLE;
    }
    std::unique_lock<std::mutex> lock(client->drain_mutex);
    client->closed = true;
    if (client->in_flight_attempts == 0U) {
        return PYLOROS_OK;
    }
    if (max_wait_ms == 0U) {
        return PYLOROS_E_DRAIN_TIMEOUT;
    }
    const bool drained = client->drain_cv.wait_for(
        lock, std::chrono::milliseconds(max_wait_ms),
        [&] { return client->in_flight_attempts == 0U; });
    return drained ? PYLOROS_OK : PYLOROS_E_DRAIN_TIMEOUT;
}

PYLOROS_API pyloros_rc_t PYLOROS_CALL pyloros_client_release(pyloros_client_t client_handle) PYLOROS_NOTHROW
{
    using namespace pyloros::c_api::detail;
    const auto removed = std::static_pointer_cast<ClientState>(runtime().clients.take(client_handle));
    if (!removed) {
        return PYLOROS_E_HANDLE;
    }
    return PYLOROS_OK;
}

} // extern "C"
