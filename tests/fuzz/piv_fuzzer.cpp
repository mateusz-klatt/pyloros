// Answers of a PIV token. Anybody can hold a token of their own making to the reader.
#include "fuzz.hpp"
#include "pyloros/piv.hpp"

#include <algorithm>

namespace {

namespace piv = pyloros::piv;
using pyloros::fuzz::Input;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

// A token that answers with parts of the fuzzed data: one length byte, then the answer.
class FakeToken {
public:
    explicit FakeToken(Input script) : script_(script) {}

    piv::Bytes answer()
    {
        if (script_.empty()) {
            throw std::runtime_error("The token left the reader");
        }
        const auto length = std::min<std::size_t>(script_.front(), script_.size() - 1);
        const auto reply = script_.subspan(1, length);
        script_ = script_.subspan(1 + length);
        return {reply.begin(), reply.end()};
    }

private:
    Input script_;
};

void check_key(const std::optional<piv::P256PublicKey>& key)
{
    check(!key.has_value() || piv::read_public_key_bytes(*key) == *key, "a key from a token must be a valid key");
}

void check_signature(const std::optional<piv::Bytes>& signature)
{
    check(!signature.has_value() || (!signature->empty() && signature->size() <= 72),
          "a signature from a token must not be empty or too long");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const Input input{data, size};
    check_signature(accepted([input] { return piv::parse_authenticate_response(input); }));
    check_key(accepted([input] { return piv::parse_card_auth_cert_response(input); }));
    check_key(accepted([input] { return piv::parse_slot_metadata_response(input); }));

    const auto key = accepted([input] { return piv::read_public_key_pem(pyloros::fuzz::to_text(input)); });
    if (key.has_value()) {
        check(piv::read_public_key_pem(piv::write_public_key_pem(*key)) == *key,
              "a key must stay the same when it is written and read again");
    }

    FakeToken signing{input};
    check_signature(accepted([&signing] {
        return piv::sign_challenge([&signing](Input) { return signing.answer(); }, piv::Challenge{});
    }));
    FakeToken exporting{input};
    check_key(accepted([&exporting] {
        return piv::export_public_key([&exporting](Input) { return exporting.answer(); });
    }));
    return 0;
}
