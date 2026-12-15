#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace pyloros {

enum class PcscErrorCategory {
    other,
    card_busy,
    card_removed,
    card_reset,
    reader_unavailable,
};

class PcscError : public std::runtime_error {
public:
    PcscError(std::uint32_t status_code, PcscErrorCategory category, const std::string& message)
        : std::runtime_error(message), status_code_(status_code), category_(category)
    {
    }

    [[nodiscard]] std::uint32_t status_code() const noexcept { return status_code_; }
    [[nodiscard]] PcscErrorCategory category() const noexcept { return category_; }

private:
    std::uint32_t status_code_;
    PcscErrorCategory category_;
};

enum class ReaderCardState {
    empty,
    present_usable,
    present_mute,
    unavailable,
    unchanged,
};

struct ReaderObservation {
    ReaderCardState state{ReaderCardState::unavailable};
    bool timed_out{false};
};

// Bounded upper limit for one SCardGetStatusChange wait (strictly below PC/SC INFINITE).
inline constexpr std::chrono::milliseconds max_reader_status_timeout{3600000};

std::vector<std::string> list_readers();

// Returns the complete Get UID response, including the two status bytes.
std::vector<std::uint8_t> read_uid_response(const std::string& reader);

using ApduExchange = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)>;
using UidInspection = std::function<void(std::span<const std::uint8_t>, const ApduExchange&)>;
using ReaderStatusPoll = std::function<ReaderObservation(std::chrono::milliseconds)>;

// Inspect the Get UID response while the same shared connection remains open.
std::vector<std::uint8_t> read_uid_response(const std::string& reader, const UidInspection& inspect);

// Keep one exclusive connection open for an application-level exchange.
void with_card(const std::string& reader, const std::function<void(const ApduExchange&)>& use);

// Keep one PC/SC context open to observe bounded status transitions for a reader.
void watch_reader_status(const std::string& reader,
                         const std::function<void(const ReaderStatusPoll&)>& observe);

} // namespace pyloros
