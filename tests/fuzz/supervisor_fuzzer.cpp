// Packets on the socket of the deadline supervisor. Every local user can connect to it.
#include "fuzz.hpp"
#include "deadline_supervisor.hpp"

namespace {

namespace deadline = pyloros::deadline;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

void fuzz_request(const std::string& raw)
{
    const auto request = accepted([&raw] { return deadline::decode_request(raw); });
    if (!request.has_value()) {
        return;
    }
    const auto again = deadline::decode_request(deadline::encode_request(*request));
    check(again.attempt_id == request->attempt_id && again.account == request->account
              && again.deadline_ms == request->deadline_ms,
          "a request must stay the same when it is written and read again");
}

void fuzz_reply(const std::string& raw)
{
    const auto packet = accepted([&raw] { return deadline::decode_packet(raw, "attempt-1", "alice"); });
    const auto reply = accepted([&raw] { return deadline::decode_reply(raw, "attempt-1", "alice"); });
    check(reply.has_value() == (packet.has_value() && packet->has_value()),
          "only a packet with a result is a reply");
    if (packet.has_value()) {
        check(!accepted([&raw] { return deadline::decode_packet(raw, "attempt-2", "alice"); }).has_value(),
              "a packet must belong to one attempt only");
        check(!accepted([&raw] { return deadline::decode_packet(raw, "attempt-1", "bob"); }).has_value(),
              "a packet must belong to one account only");
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const auto raw = pyloros::fuzz::to_text({data, size});
    fuzz_request(raw);
    fuzz_reply(raw);
    return 0;
}
