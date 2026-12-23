#include "emv_fixture.hpp"
#include "pyloros/pilot_reader.hpp"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;
using pyloros::ApduExchange;
using pyloros::ReaderCardState;
using pyloros::ReaderObservation;
using pyloros::ReaderStatusPoll;
using pyloros::emv::Profile;
using pyloros::pilot_reader::Dependencies;
using pyloros::pilot_reader::PilotReader;
using pyloros::pilot_reader::SignRequest;
using pyloros::presentation::Outcome;
using pyloros::presentation::TimePoint;
using pyloros::token::Bytes;
using pyloros::token::Challenge;
using pyloros::token::EnrolledKey;
using pyloros::token::Kind;

constexpr std::string_view kReader = "ACS ACR1252 Dual Reader PICC 00 00";

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Exception, typename Operation>
void expect_throws(Operation operation, const char* message)
{
    try {
        operation();
    } catch (const Exception&) {
        return;
    }
    throw std::runtime_error(message);
}

class FakeClock {
public:
    explicit FakeClock(std::chrono::milliseconds initial = 100'000ms)
        : now_(TimePoint{initial})
    {
    }

    TimePoint operator()() const
    {
        std::scoped_lock lock(mutex_);
        return now_;
    }

    TimePoint advance(std::chrono::milliseconds delta)
    {
        std::scoped_lock lock(mutex_);
        now_ += delta;
        return now_;
    }

    void set(std::chrono::milliseconds offset)
    {
        std::scoped_lock lock(mutex_);
        now_ = TimePoint{offset};
    }

    [[nodiscard]] pyloros::presentation::Clock callable()
    {
        return [this] { return (*this)(); };
    }

private:
    mutable std::mutex mutex_;
    TimePoint now_;
};

PkeyPtr make_p256_key()
{
    PkeyPtr key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    require(key != nullptr, "Failed to generate test P-256 key");
    return key;
}

std::string to_pem(EVP_PKEY* key)
{
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), key) == 1, "Failed to write P-256 PEM");
    const char* data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    require(size > 0, "Empty P-256 PEM");
    return {data, static_cast<std::size_t>(size)};
}

Bytes sign_p256_digest(EVP_PKEY* key, std::span<const std::uint8_t> digest)
{
    CtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr), &EVP_PKEY_CTX_free);
    require(ctx != nullptr && EVP_PKEY_sign_init(ctx.get()) == 1
                && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
            "Failed to initialize P-256 signer");
    std::size_t len = 0;
    require(EVP_PKEY_sign(ctx.get(), nullptr, &len, digest.data(), digest.size()) == 1,
            "Failed to size P-256 signature");
    Bytes sig(len);
    require(EVP_PKEY_sign(ctx.get(), sig.data(), &len, digest.data(), digest.size()) == 1,
            "Failed to sign P-256 digest");
    sig.resize(len);
    return sig;
}

Bytes wrap_piv_sig(std::span<const std::uint8_t> sig)
{
    Bytes reply{0x7c, static_cast<std::uint8_t>(sig.size() + 2), 0x82, static_cast<std::uint8_t>(sig.size())};
    reply.insert(reply.end(), sig.begin(), sig.end());
    reply.push_back(0x90);
    reply.push_back(0x00);
    return reply;
}

class SyntheticEmvCard {
public:
    SyntheticEmvCard() : rsa_key_(EVP_RSA_gen(1024), &EVP_PKEY_free)
    {
        require(rsa_key_ != nullptr, "Failed to generate synthetic EMV RSA key");
        BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
        require(bio != nullptr && PEM_write_bio_PUBKEY(bio.get(), rsa_key_.get()) == 1,
                "Failed to serialize synthetic EMV RSA PEM");
        const char* data = nullptr;
        const auto size = BIO_get_mem_data(bio.get(), &data);
        require(size > 0, "Empty synthetic EMV RSA PEM");
        public_key_ = pyloros::emv::read_public_key({data, static_cast<std::size_t>(size)});
    }

    [[nodiscard]] const pyloros::emv::RsaPublicKey& public_key() const noexcept { return public_key_; }

    [[nodiscard]] std::vector<Bytes> mastercard_replies(const pyloros::emv::Challenge& un) const
    {
        Bytes dyn{0x04, 0x11, 0x22, 0x33, 0x44, 0x80};
        dyn.insert(dyn.end(), 28, 0x55);
        const Bytes context(un.begin(), un.end());
        const auto sig = build_dynamic_signature(0x05, dyn, context);

        auto replies = emv_fixture::replies(Profile::mastercard_cda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "77", emv_fixture::join({emv_fixture::hex(emv_vectors::cda_response_without_sdad),
                                     emv_fixture::tlv("9F4B", sig)})));
        return replies;
    }

    [[nodiscard]] std::vector<Bytes> visa_replies(const pyloros::emv::Challenge& un) const
    {
        const Bytes card_auth_data{0x01, 0x02, 0x03, 0x04, 0x05};
        Bytes context(un.begin(), un.end());
        context.insert(context.end(), {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x85});
        context.insert(context.end(), card_auth_data.begin(), card_auth_data.end());
        const Bytes dyn{0x04, 0xaa, 0xbb, 0xcc, 0xdd};
        const auto sig = build_dynamic_signature(0x95, dyn, context);

        auto replies = emv_fixture::replies(Profile::visa_fdda);
        replies.back() = emv_fixture::ok(emv_fixture::tlv(
            "70", emv_fixture::join({emv_fixture::tlv("9F4B", sig),
                                     emv_fixture::tlv("9F69", card_auth_data)})));
        return replies;
    }

private:
    Bytes raw_rsa_sign(std::span<const std::uint8_t> block) const
    {
        BIGNUM* raw_n = nullptr;
        BIGNUM* raw_d = nullptr;
        require(EVP_PKEY_get_bn_param(rsa_key_.get(), "n", &raw_n) == 1, "Missing RSA n");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> n(raw_n, &BN_free);
        require(EVP_PKEY_get_bn_param(rsa_key_.get(), "d", &raw_d) == 1, "Missing RSA d");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> d(raw_d, &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> m(
            BN_bin2bn(block.data(), static_cast<int>(block.size()), nullptr), &BN_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> sig_bn(BN_new(), &BN_free);
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), &BN_CTX_free);
        require(m != nullptr && sig_bn != nullptr && ctx != nullptr
                    && BN_mod_exp(sig_bn.get(), m.get(), d.get(), n.get(), ctx.get()) == 1,
                "Raw RSA signing failed");
        Bytes sig(public_key_.modulus.size());
        require(BN_bn2binpad(sig_bn.get(), sig.data(), static_cast<int>(sig.size()))
                    == static_cast<int>(sig.size()),
                "Raw RSA serialization failed");
        return sig;
    }

    Bytes build_dynamic_signature(std::uint8_t format, const Bytes& dynamic_data,
                                  const Bytes& context_tail) const
    {
        const std::size_t mod_len = public_key_.modulus.size();
        const std::size_t pad_body_len = mod_len - 21;
        Bytes block(mod_len, 0xbb);
        block[0] = 0x6a;
        block[1] = format;
        block[2] = 0x01;
        block[3] = static_cast<std::uint8_t>(dynamic_data.size());
        std::ranges::copy(dynamic_data, block.begin() + 4);

        Bytes to_hash(block.begin() + 1, block.begin() + static_cast<std::ptrdiff_t>(pad_body_len));
        to_hash.insert(to_hash.end(), context_tail.begin(), context_tail.end());
        std::array<std::uint8_t, 20> sha1{};
        require(EVP_Q_digest(nullptr, "SHA1", nullptr, to_hash.data(), to_hash.size(), sha1.data(), nullptr) == 1,
                "SHA-1 failed");
        std::ranges::copy(sha1, block.begin() + static_cast<std::ptrdiff_t>(pad_body_len));
        block.back() = 0xbc;
        return raw_rsa_sign(block);
    }

    PkeyPtr rsa_key_{nullptr, &EVP_PKEY_free};
    pyloros::emv::RsaPublicKey public_key_;
};

ApduExchange make_piv_exchange(EVP_PKEY* key)
{
    const auto select_piv = pyloros::piv::build_select_command();
    return [key, select_piv](std::span<const std::uint8_t> cmd) -> Bytes {
        if (std::ranges::equal(cmd, select_piv)) {
            return {0x61, 0x00, 0x90, 0x00};
        }
        require(cmd.size() == 44, "Unexpected PIV authenticate APDU length");
        return wrap_piv_sig(sign_p256_digest(key, cmd.subspan(11, 32)));
    };
}

ApduExchange make_emv_exchange(std::vector<Bytes> replies)
{
    const auto select_piv = pyloros::piv::build_select_command();
    auto index = std::make_shared<std::size_t>(0);
    return [select_piv, replies = std::move(replies), index](std::span<const std::uint8_t> cmd) -> Bytes {
        if (std::ranges::equal(cmd, select_piv)) {
            return {0x6a, 0x82};
        }
        require(*index < replies.size(), "Unexpected extra EMV APDU");
        return replies[(*index)++];
    };
}

SignRequest make_request(std::string id, TimePoint deadline, bool connected = true)
{
    return SignRequest{
        std::move(id),
        pyloros::piv::generate_challenge(),
        deadline,
        connected,
    };
}

void test_constructor_and_request_validation()
{
    expect_throws<std::invalid_argument>(
        [] { PilotReader reader(""); },
        "Empty reader name must throw");
    expect_throws<std::invalid_argument>(
        [] { PilotReader reader(std::string("Reader\0Name", 11)); },
        "NUL reader name must throw");
    expect_throws<std::invalid_argument>(
        [] {
            Dependencies deps;
            deps.poll_slice = 0ms;
            PilotReader reader(std::string(kReader), std::move(deps));
        },
        "Zero poll slice must throw");
    expect_throws<std::invalid_argument>(
        [] {
            Dependencies deps;
            deps.poll_slice = pyloros::max_reader_status_timeout + 1ms;
            PilotReader reader(std::string(kReader), std::move(deps));
        },
        "Oversized poll slice must throw");

    // Default dependencies construct cleanly and evaluate steady_clock::now() without touching PC/SC.
    PilotReader default_reader{std::string(kReader)};
    require(default_reader.reader_name() == kReader, "Reader name mismatch");
    require(!default_reader.owner().has_value(), "Idle owner must be empty");
    require(default_reader.reader_available(), "Fresh reader must be available");
    require(default_reader.discarded_result_count() == 0, "Fresh discarded count must be 0");
    require(!default_reader.disconnect("missing"), "Idle disconnect must return false");
    require(default_reader.confirm_backend_recovery(), "Idle recovery confirmation must return true");

    const auto invalid = default_reader.sign_fresh_presentation(make_request("", TimePoint{}));
    require(invalid.outcome == Outcome::invalid && !invalid.proof.has_value(), "Empty ID must fail invalid");

    const auto disconnected = default_reader.sign_fresh_presentation(make_request("disc-0", TimePoint{}, false));
    require(disconnected.outcome == Outcome::disconnected, "Disconnected request must fail disconnected");

    const auto expired = default_reader.sign_fresh_presentation(make_request("exp-0", TimePoint{}));
    require(expired.outcome == Outcome::deadline, "Expired request must fail deadline");
}

void test_multi_token_interchangeable_fresh_presentations()
{
    const auto yubikey_evp = make_p256_key();
    const SyntheticEmvCard walletmor_mc;
    const SyntheticEmvCard old_visa;

    const std::vector<EnrolledKey> account_keys{
        pyloros::token::parse_public_key_pem(Kind::piv_p256, to_pem(yubikey_evp.get())),
        pyloros::token::parse_public_key_pem(Kind::emv_mastercard_cda,
                                             pyloros::emv::write_public_key(walletmor_mc.public_key())),
        pyloros::token::parse_public_key_pem(Kind::emv_visa_fdda,
                                             pyloros::emv::write_public_key(old_visa.public_key())),
    };

    FakeClock clock;
    std::deque<ReaderObservation> events;
    std::vector<std::chrono::milliseconds> recorded_timeouts;
    ApduExchange active_card;
    int card_sessions = 0;

    Dependencies deps;
    deps.clock = clock.callable();
    deps.poll_slice = 200ms;
    deps.watch_status = [&](const std::string& reader,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        require(reader == kReader, "Unexpected watched reader");
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            recorded_timeouts.push_back(timeout);
            require(!events.empty(), "Test ran out of reader events");
            const auto next = events.front();
            events.pop_front();
            clock.advance(timeout == 0ms ? 10ms : std::min(timeout, 100ms));
            return next;
        });
    };
    deps.with_card_session = [&](const std::string& reader,
                                 const std::function<void(const ApduExchange&)>& use) {
        require(reader == kReader, "Unexpected card session reader");
        ++card_sessions;
        use(active_card);
    };

    PilotReader pilot(std::string(kReader), std::move(deps));

    // 1. YubiKey PIV P-256: empty -> timeout -> unchanged -> empty -> present_usable.
    {
        auto req = make_request("tap-piv", clock() + 1000ms);
        req.allowed_token_kinds = pyloros::token::mask_piv_p256;
        active_card = make_piv_exchange(yubikey_evp.get());
        events = {
            {ReaderCardState::empty, false},
            {ReaderCardState::unchanged, true},
            {ReaderCardState::unchanged, false},
            {ReaderCardState::empty, false},
            {ReaderCardState::present_usable, false},
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && res.sign_calls == 1 && res.proof.has_value(),
                "PIV fresh tap did not succeed");
        require(res.proof->kind == Kind::piv_p256, "Expected PIV kind");
        require(pyloros::token::verify_any_key(account_keys, req.challenge, *res.proof),
                "PIV proof did not verify against multi-key account");
        require(recorded_timeouts.front() == 0ms && recorded_timeouts[1] == 200ms,
                "Poll timeout clamping mismatch");
        require(!pilot.owner().has_value(), "Owner must clear after PIV sign");
    }

    // 2. Walletmor / Mastercard CDA: already present -> repeated present -> empty -> present_usable.
    {
        auto req = make_request("tap-walletmor", clock() + 2000ms);
        req.allowed_token_kinds = pyloros::token::mask_emv_mastercard_cda;
        const auto emv_un = pyloros::token::derive_emv_challenge(req.challenge);
        active_card = make_emv_exchange(walletmor_mc.mastercard_replies(emv_un));
        events = {
            {ReaderCardState::present_usable, false},
            {ReaderCardState::present_usable, false},
            {ReaderCardState::unchanged, false},
            {ReaderCardState::empty, false},
            {ReaderCardState::present_usable, false},
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && res.sign_calls == 1 && res.proof.has_value(),
                "Walletmor Mastercard CDA fresh tap did not succeed");
        require(res.proof->kind == Kind::emv_mastercard_cda, "Expected Mastercard CDA kind");
        require(pyloros::token::verify_any_key(account_keys, req.challenge, *res.proof),
                "Mastercard CDA proof did not verify against multi-key account");
    }

    // 3. Old Visa fDDA: empty -> present_mute -> present_usable (must NOT sign!) -> empty -> present_usable.
    {
        auto req = make_request("tap-visa", clock() + 2000ms);
        req.allowed_token_kinds = pyloros::token::mask_emv_visa_fdda;
        const auto emv_un = pyloros::token::derive_emv_challenge(req.challenge);
        active_card = make_emv_exchange(old_visa.visa_replies(emv_un));
        events = {
            {ReaderCardState::empty, false},
            {ReaderCardState::present_mute, false},
            {ReaderCardState::present_usable, false},
            {ReaderCardState::empty, false},
            {ReaderCardState::present_usable, false},
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && res.sign_calls == 1 && res.proof.has_value(),
                "Visa fDDA fresh tap did not succeed");
        require(res.proof->kind == Kind::emv_visa_fdda && !res.proof->card_authentication_data.empty(),
                "Expected Visa fDDA kind with tag 9F69 card auth data");
        require(pyloros::token::verify_any_key(account_keys, req.challenge, *res.proof),
                "Visa fDDA proof did not verify against multi-key account");
    }

    require(card_sessions == 3, "Expected exactly 3 card sessions across 3 requests");
}

void test_baseline_and_unavailable_edges()
{
    FakeClock clock;
    ReaderObservation baseline_obs{ReaderCardState::unavailable, false};
    bool watcher_invokes_callback = true;
    bool watcher_throws_before_baseline = false;
    bool watcher_throws_after_baseline = false;
    bool watcher_throws_during_wait = false;
    bool watcher_throws_after_ready = false;
    bool disconnect_during_baseline = false;
    bool disconnect_after_ready = false;
    bool expire_after_ready = false;
    bool disappear_during_wait = false;
    PilotReader* pilot_ptr = nullptr;

    Dependencies deps;
    deps.clock = clock.callable();
    deps.poll_slice = 200ms;
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        if (watcher_throws_before_baseline) {
            throw std::runtime_error("SCARD_E_NO_SERVICE");
        }
        if (!watcher_invokes_callback) {
            return;
        }
        int polls = 0;
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            ++polls;
            if (polls == 1) {
                require(timeout == 0ms, "Baseline poll must use 0ms timeout");
                require(pilot_ptr->owner().has_value(), "Owner must be visible during baseline");
                require(!pilot_ptr->confirm_backend_recovery(), "Recovery must fail during baseline");
                require(!pilot_ptr->disconnect("wrong-id"), "Wrong ID disconnect must fail during baseline");
                const auto busy = pilot_ptr->sign_fresh_presentation(
                    make_request("busy-during-baseline", clock() + 1000ms));
                require(busy.outcome == Outcome::busy, "Concurrent request during baseline must be busy");
                if (disconnect_during_baseline) {
                    require(pilot_ptr->disconnect(*pilot_ptr->owner()), "Baseline disconnect must succeed");
                }
                return baseline_obs;
            }
            if (watcher_throws_during_wait) {
                throw std::runtime_error("PC/SC daemon restarted");
            }
            if (disappear_during_wait) {
                return {ReaderCardState::unavailable, false};
            }
            return {ReaderCardState::present_usable, false};
        });
        if (watcher_throws_after_baseline) {
            throw std::runtime_error("Context teardown error after baseline reject");
        }
        if (disconnect_after_ready) {
            require(pilot_ptr->disconnect(*pilot_ptr->owner()), "Post-ready disconnect must succeed");
        }
        if (expire_after_ready) {
            clock.advance(5000ms);
        }
        if (watcher_throws_after_ready) {
            throw std::runtime_error("Context teardown error after ready");
        }
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>&) {
        throw std::runtime_error("Unexpected card session");
    };

    PilotReader pilot(std::string(kReader), std::move(deps));
    pilot_ptr = &pilot;

    // 1. Baseline timed out -> unavailable.
    baseline_obs = {ReaderCardState::unchanged, true};
    require(pilot.sign_fresh_presentation(make_request("b-timeout", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Baseline timeout must return unavailable");

    // 2. Baseline unchanged -> unavailable.
    baseline_obs = {ReaderCardState::unchanged, false};
    require(pilot.sign_fresh_presentation(make_request("b-unchanged", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Baseline unchanged must return unavailable");

    // 3. Baseline unavailable + teardown throw -> unavailable.
    baseline_obs = {ReaderCardState::unavailable, false};
    watcher_throws_after_baseline = true;
    require(pilot.sign_fresh_presentation(make_request("b-unavail-throw", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Baseline unavailable + throw must return unavailable");
    watcher_throws_after_baseline = false;

    // 4. Disconnect during baseline observation -> disconnected.
    baseline_obs = {ReaderCardState::empty, false};
    disconnect_during_baseline = true;
    require(pilot.sign_fresh_presentation(make_request("b-disc", clock() + 500ms)).outcome
                == Outcome::disconnected,
            "Baseline disconnect must return disconnected");
    disconnect_during_baseline = false;

    // 5. Watcher throws before baseline -> unavailable & clears reserving state.
    watcher_throws_before_baseline = true;
    require(pilot.sign_fresh_presentation(make_request("b-throw-pre", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Pre-baseline watch throw must return unavailable");
    watcher_throws_before_baseline = false;
    require(!pilot.owner().has_value(), "Owner must clear after pre-baseline throw");

    // 6. Watcher returns without calling callback -> unavailable & clears reserving state.
    watcher_invokes_callback = false;
    require(pilot.sign_fresh_presentation(make_request("b-noop", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "No-op watcher must return unavailable");
    watcher_invokes_callback = true;
    require(!pilot.owner().has_value(), "Owner must clear after no-op watcher");

    // 7. Reader disappears mid-wait -> unavailable.
    disappear_during_wait = true;
    require(pilot.sign_fresh_presentation(make_request("w-disappear", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Mid-wait reader disappearance must return unavailable");
    disappear_during_wait = false;

    // 8. Watcher throws mid-wait while pending -> unavailable.
    watcher_throws_during_wait = true;
    require(pilot.sign_fresh_presentation(make_request("w-throw", clock() + 500ms)).outcome
                == Outcome::unavailable,
            "Mid-wait watch throw must return unavailable");
    watcher_throws_during_wait = false;

    // 9. Watcher throws on teardown AFTER ready_to_sign (while pending) -> signing_failed.
    watcher_throws_after_ready = true;
    const auto teardown_fail = pilot.sign_fresh_presentation(make_request("w-teardown-fail", clock() + 500ms));
    require(teardown_fail.outcome == Outcome::signing_failed && teardown_fail.sign_calls == 1,
            "Teardown throw after ready must fail signing cleanly");
    require(!pilot.owner().has_value(), "Owner must clear after teardown signing_failed");

    // 10. Watcher throws on teardown AFTER ready_to_sign AND disconnect -> disconnected + cleanup.
    disconnect_after_ready = true;
    const auto teardown_disc = pilot.sign_fresh_presentation(make_request("w-teardown-disc", clock() + 500ms));
    require(teardown_disc.outcome == Outcome::disconnected && teardown_disc.sign_calls == 1,
            "Teardown throw after disconnect must return disconnected");
    disconnect_after_ready = false;

    // 11. Watcher throws on teardown AFTER ready_to_sign AND deadline expiry -> deadline + cleanup.
    expire_after_ready = true;
    const auto teardown_exp = pilot.sign_fresh_presentation(make_request("w-teardown-exp", clock() + 500ms));
    require(teardown_exp.outcome == Outcome::deadline && teardown_exp.sign_calls == 1,
            "Teardown throw after deadline must return deadline");
    expire_after_ready = false;
    watcher_throws_after_ready = false;

    // 12. Disconnect right after watch_status_ returns ready_to_sign (before with_card_session_) -> skips card!
    disconnect_after_ready = true;
    const auto pre_sign_disc = pilot.sign_fresh_presentation(make_request("pre-sign-disc", clock() + 500ms));
    require(pre_sign_disc.outcome == Outcome::disconnected && pre_sign_disc.sign_calls == 1,
            "Disconnect before card connect must skip card session and return disconnected");
    disconnect_after_ready = false;
    require(!pilot.owner().has_value(), "Owner must clear after pre-sign disconnect");
}

void test_deadlines_disconnect_signing_failure_and_quarantine()
{
    FakeClock clock;
    const auto yubikey_evp = make_p256_key();
    enum class Mode {
        expire_via_loop_clock,
        expire_via_poll_timeout,
        disconnect_during_wait,
        throw_during_wait_after_disconnect,
        signing_throws,
        deadline_during_signing,
        disconnect_during_signing,
    };
    Mode mode = Mode::expire_via_loop_clock;
    int recovery_behavior = 0; // 0 = true, 1 = false, 2 = throw
    PilotReader* pilot_ptr = nullptr;
    std::vector<std::chrono::milliseconds> wait_timeouts;

    Dependencies deps;
    deps.clock = clock.callable();
    deps.poll_slice = 200ms;
    deps.check_backend_recovery = [&]() -> bool {
        if (recovery_behavior == 2) {
            throw std::runtime_error("Recovery probe failed");
        }
        return recovery_behavior == 0;
    };
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            ++polls;
            if (polls == 1) {
                return {ReaderCardState::present_mute, false};
            }
            wait_timeouts.push_back(timeout);
            require(!pilot_ptr->confirm_backend_recovery(), "Recovery must fail while request active");
            if (mode == Mode::expire_via_loop_clock) {
                clock.advance(timeout);
                return {ReaderCardState::unchanged, false};
            }
            if (mode == Mode::expire_via_poll_timeout) {
                clock.advance(1000ms);
                return {ReaderCardState::unchanged, true};
            }
            if (mode == Mode::disconnect_during_wait) {
                require(pilot_ptr->disconnect(*pilot_ptr->owner()), "Wait disconnect must succeed");
                return {ReaderCardState::empty, false};
            }
            if (mode == Mode::throw_during_wait_after_disconnect) {
                require(pilot_ptr->disconnect(*pilot_ptr->owner()), "Pre-throw disconnect must succeed");
                throw std::runtime_error("Wait canceled with error");
            }
            if (polls == 2) {
                return {ReaderCardState::empty, false};
            }
            return {ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        if (mode == Mode::signing_throws) {
            throw std::runtime_error("Card removed mid-APDU");
        }
        if (mode == Mode::deadline_during_signing) {
            clock.advance(5000ms);
        } else if (mode == Mode::disconnect_during_signing) {
            require(pilot_ptr->disconnect(*pilot_ptr->owner()), "Signing disconnect must succeed");
        }
        use(make_piv_exchange(yubikey_evp.get()));
    };

    PilotReader pilot(std::string(kReader), std::move(deps));
    pilot_ptr = &pilot;

    // 1. Deadline expires cleanly via remaining=0ms in wait loop (also tests remaining < poll_slice clamping).
    mode = Mode::expire_via_loop_clock;
    wait_timeouts.clear();
    const auto r1 = pilot.sign_fresh_presentation(make_request("exp-loop", clock() + 350ms));
    require(r1.outcome == Outcome::deadline && r1.sign_calls == 0 && !r1.proof.has_value(),
            "Loop deadline expiry failed");
    require(wait_timeouts.size() == 2 && wait_timeouts[0] == 200ms && wait_timeouts[1] == 150ms,
            "Expected 200ms then clamped 150ms poll timeout");
    require(pilot.reader_available(), "Recovered backend should keep reader available");

    // 2. Deadline expires during poll timeout -> backend probe returns false -> quarantined!
    mode = Mode::expire_via_poll_timeout;
    recovery_behavior = 1;
    const auto r2 = pilot.sign_fresh_presentation(make_request("exp-poll", clock() + 300ms));
    require(r2.outcome == Outcome::deadline && !pilot.reader_available(),
            "Unrecovered backend must quarantine reader");
    const auto blocked = pilot.sign_fresh_presentation(make_request("blocked-quarantine", clock() + 500ms));
    require(blocked.outcome == Outcome::unavailable, "Quarantined reader must return unavailable");
    require(pilot.confirm_backend_recovery() && pilot.reader_available(),
            "Recovery confirmation must clear quarantine");

    // 3. Disconnect during wait -> recovery probe throws -> fails closed into quarantine!
    mode = Mode::disconnect_during_wait;
    recovery_behavior = 2;
    const auto r3 = pilot.sign_fresh_presentation(make_request("disc-wait", clock() + 500ms));
    require(r3.outcome == Outcome::disconnected && !pilot.reader_available(),
            "Throwing recovery probe must fail closed into quarantine");
    require(pilot.confirm_backend_recovery(), "Clear quarantine after throwing probe");

    // 4. Watcher throws after disconnect during wait -> cleanup runs & returns disconnected.
    mode = Mode::throw_during_wait_after_disconnect;
    recovery_behavior = 0;
    const auto r4 = pilot.sign_fresh_presentation(make_request("disc-throw-wait", clock() + 500ms));
    require(r4.outcome == Outcome::disconnected && pilot.reader_available(),
            "Watch throw after disconnect must still return disconnected");

    // 5. Every exchange breaks off -> signing_failed after the last allowed presentation, reader stays free.
    mode = Mode::signing_throws;
    const auto r5 = pilot.sign_fresh_presentation(make_request("sign-fail", clock() + 1000ms));
    require(r5.outcome == Outcome::signing_failed && !r5.proof.has_value()
                && r5.sign_calls == pyloros::presentation::max_sign_calls,
            "APDU errors during signing must return signing_failed after the last presentation");
    require(pilot.reader_available() && !pilot.owner().has_value(), "Reader must be free after signing_failed");

    // 6. Deadline expires while signing -> late proof discarded, discarded_result_count increments, quarantined.
    mode = Mode::deadline_during_signing;
    recovery_behavior = 1;
    const auto r6 = pilot.sign_fresh_presentation(make_request("late-deadline", clock() + 1000ms));
    require(r6.outcome == Outcome::deadline && !r6.proof.has_value() && r6.sign_calls == 1,
            "Late signature after deadline must be discarded");
    require(pilot.discarded_result_count() == 1 && !pilot.reader_available(),
            "Discarded count or quarantine mismatch after late deadline");
    require(pilot.confirm_backend_recovery(), "Clear quarantine after late deadline");

    // 7. Client disconnects while signing -> late proof discarded, discarded_result_count == 2.
    mode = Mode::disconnect_during_signing;
    recovery_behavior = 0;
    const auto r7 = pilot.sign_fresh_presentation(make_request("late-disc", clock() + 1000ms));
    require(r7.outcome == Outcome::disconnected && !r7.proof.has_value() && r7.sign_calls == 1,
            "Late signature after disconnect must be discarded");
    require(pilot.discarded_result_count() == 2 && pilot.reader_available(),
            "Discarded count mismatch after late disconnect");

    // 8. Monotonic clock crosses deadline right after commit_reservation before wait poll -> expire_if_needed().
    int ticks = 0;
    const TimePoint base_time{200'000ms};
    const TimePoint tight_deadline = base_time + 10ms;
    Dependencies tick_deps;
    tick_deps.clock = [&]() -> TimePoint {
        ++ticks;
        // Calls 1 (begin_reservation) and 2 (coordinator_.reserve) stay before deadline; call 3 (next_poll_timeout) crosses it.
        return ticks <= 2 ? base_time : tight_deadline;
    };
    tick_deps.watch_status = [&](const std::string&,
                                 const std::function<void(const ReaderStatusPoll&)>& observe) {
        observe([](std::chrono::milliseconds timeout) -> ReaderObservation {
            require(timeout == 0ms, "Wait poll must not run once clock already crossed deadline");
            return {ReaderCardState::empty, false};
        });
    };
    tick_deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>&) {
        throw std::runtime_error("Card session must not run after pre-poll expiry");
    };
    PilotReader tick_pilot(std::string(kReader), std::move(tick_deps));
    const auto r8 = tick_pilot.sign_fresh_presentation(make_request("tick-exp", tight_deadline));
    require(r8.outcome == Outcome::deadline && r8.sign_calls == 0 && !r8.proof.has_value(),
            "Pre-poll clock expiry must return deadline via expire_if_needed");
    require(tick_pilot.reader_available() && !tick_pilot.owner().has_value(),
            "Reader must be released cleanly after pre-poll clock expiry");
}

void test_multithreaded_busy_rejection_and_owner_continuity()
{
    FakeClock clock;
    const SyntheticEmvCard walletmor_mc;
    const auto enrolled = pyloros::token::parse_public_key_pem(
        Kind::emv_mastercard_cda, pyloros::emv::write_public_key(walletmor_mc.public_key()));

    std::mutex sync_mutex;
    std::condition_variable sync_cv;
    bool first_waiting = false;
    bool allow_tap = false;

    const auto req1 = make_request("thread-owner", clock() + 5000ms);
    const auto emv_un = pyloros::token::derive_emv_challenge(req1.challenge);

    Dependencies deps;
    deps.clock = clock.callable();
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            if (polls == 1) {
                return {ReaderCardState::empty, false};
            }
            std::unique_lock lock(sync_mutex);
            first_waiting = true;
            sync_cv.notify_all();
            sync_cv.wait(lock, [&] { return allow_tap; });
            return {ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use(make_emv_exchange(walletmor_mc.mastercard_replies(emv_un)));
    };

    PilotReader pilot(std::string(kReader), std::move(deps));

    pyloros::pilot_reader::SignResult result1;
    std::thread owner_thread([&] { result1 = pilot.sign_fresh_presentation(req1); });

    {
        std::unique_lock lock(sync_mutex);
        sync_cv.wait(lock, [&] { return first_waiting; });
    }

    require(pilot.owner() == "thread-owner", "Expected thread-owner while waiting");
    const auto result2 = pilot.sign_fresh_presentation(make_request("thread-contender", clock() + 5000ms));
    require(result2.outcome == Outcome::busy && !result2.proof.has_value() && result2.sign_calls == 0,
            "Contending thread must receive busy immediately");

    {
        std::scoped_lock lock(sync_mutex);
        allow_tap = true;
    }
    sync_cv.notify_all();
    owner_thread.join();

    require(result1.outcome == Outcome::signed_ok && result1.proof.has_value(),
            "Owner thread did not complete signing after contending busy");
    require(pyloros::token::verify_any_key(std::span(&enrolled, 1), req1.challenge, *result1.proof),
            "Owner thread Walletmor proof failed verification");
    require(!pilot.owner().has_value(), "Owner must be cleared after completion");
}

void test_on_reserved_hook_and_immediate_cancel()
{
    FakeClock clock;
    const auto yubikey_evp = make_p256_key();
    ReaderCardState baseline_state = ReaderCardState::empty;
    int poll_count = 0;
    int card_sessions = 0;

    Dependencies deps;
    deps.clock = clock.callable();
    deps.watch_status = [&](const std::string&,
                            const std::function<void(const ReaderStatusPoll&)>& observe) {
        observe([&](std::chrono::milliseconds timeout) -> ReaderObservation {
            ++poll_count;
            if (poll_count == 1) {
                require(timeout == 0ms, "Expected baseline 0ms poll");
                return {baseline_state, false};
            }
            return {ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        ++card_sessions;
        use(make_piv_exchange(yubikey_evp.get()));
    };

    PilotReader pilot(std::string(kReader), std::move(deps));

    // 1. on_reserved runs once reserved and before tapping, then tap signs cleanly.
    int reserved_calls = 0;
    {
        poll_count = 0;
        auto req = make_request("hook-ok", clock() + 1000ms);
        req.on_reserved = [&] {
            ++reserved_calls;
            require(pilot.owner() == "hook-ok", "Reader must be owned inside on_reserved");
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && reserved_calls == 1 && card_sessions == 1,
                "on_reserved happy path failed");
    }

    // 2. Immediate disconnect inside on_reserved exits before entering wait poll and skips card session.
    {
        poll_count = 0;
        auto req = make_request("hook-cancel", clock() + 1000ms);
        req.on_reserved = [&] {
            ++reserved_calls;
            require(pilot.disconnect("hook-cancel"), "Disconnect inside on_reserved must succeed");
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::disconnected && poll_count == 1 && card_sessions == 1,
                "Immediate cancel inside on_reserved must skip wait poll and signing");
        require(!pilot.owner().has_value() && pilot.reader_available(),
                "Reader must be released cleanly after on_reserved cancel");
    }

    // 3a. check_disconnected returning false during wait, pre-sign, per-APDU, and post-exchange allows signing.
    {
        int check_calls = 0;
        poll_count = 0;
        auto req = make_request("hook-peer-alive", clock() + 1000ms);
        req.check_disconnected = [&] {
            ++check_calls;
            return false;
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && check_calls == 5 && card_sessions == 2,
                "check_disconnected false should allow wait, pre-sign, per-APDU, and post-exchange checks");
    }

    // 3b. Finding #5: check_disconnected flipping true after tap detection (before with_card_session) skips card!
    {
        int check_calls = 0;
        poll_count = 0;
        auto req = make_request("hook-peer-gone-pre-sign", clock() + 1000ms);
        req.check_disconnected = [&] {
            ++check_calls;
            return check_calls >= 2;
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::disconnected && check_calls == 2 && card_sessions == 2,
                "Pre-sign check_disconnected true must cancel before opening card session");
        require(!pilot.owner().has_value() && pilot.reader_available(),
                "Reader must be released cleanly after pre-sign disconnect");
    }

    // 3c. check_disconnected returning true during wait cancels cleanly.
    {
        int check_calls = 0;
        Dependencies disc_deps;
        disc_deps.clock = clock.callable();
        disc_deps.watch_status = [&](const std::string&,
                                     const std::function<void(const ReaderStatusPoll&)>& observe) {
            int polls = 0;
            observe([&](std::chrono::milliseconds) -> ReaderObservation {
                ++polls;
                if (polls == 1) {
                    return {ReaderCardState::empty, false};
                }
                return {ReaderCardState::unchanged, true};
            });
        };
        PilotReader disc_pilot(std::string(kReader), std::move(disc_deps));
        auto req = make_request("hook-peer-cancel", clock() + 1000ms);
        req.check_disconnected = [&] {
            ++check_calls;
            return check_calls >= 2;
        };
        const auto res = disc_pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::disconnected && check_calls == 2
                    && !disc_pilot.owner().has_value() && disc_pilot.reader_available(),
                "check_disconnected returning true must cancel and free reader");
    }

    // 4. Unavailable baseline never invokes on_reserved.
    {
        baseline_state = ReaderCardState::unavailable;
        poll_count = 0;
        auto req = make_request("hook-unavail", clock() + 1000ms);
        req.on_reserved = [&] { ++reserved_calls; };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::unavailable && reserved_calls == 2,
                "Unavailable baseline must not invoke on_reserved");
    }
}

// One request with several presentations. Each watch reports its own states, then nothing changes.
struct TapScript {
    FakeClock clock;
    PkeyPtr key = make_p256_key();
    std::vector<std::vector<ReaderCardState>> watches;
    // So many exchanges break off before one succeeds.
    unsigned int broken_sessions = 1;
    std::function<void(std::size_t watch, std::size_t poll)> before_poll;
    std::function<void()> on_tap_again;

    std::size_t watch_count = 0;
    unsigned int sessions = 0;
    unsigned int reservations = 0;
    std::vector<pyloros::pilot_reader::SignResult> reasons;
    SignRequest request = make_request("tap-again", clock() + 1000ms);
    PilotReader pilot{std::string(kReader), dependencies()};

    pyloros::pilot_reader::SignResult run()
    {
        request.on_reserved = [this] { ++reservations; };
        request.on_tap_again = [this](const pyloros::pilot_reader::SignResult& reason) {
            reasons.push_back(reason);
            if (on_tap_again) {
                on_tap_again();
            }
        };
        const auto result = pilot.sign_fresh_presentation(request);
        require(pilot.reader_available() && !pilot.owner().has_value(), "Reader must be free after the request");
        require(reservations == 1, "One request must reserve the reader once");
        return result;
    }

private:
    Dependencies dependencies()
    {
        Dependencies deps;
        deps.clock = clock.callable();
        deps.watch_status = [this](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
            const auto watch = watch_count++;
            std::size_t polls = 0;
            observe([&, this](std::chrono::milliseconds timeout) -> ReaderObservation {
                const auto poll = polls++;
                require((poll == 0) == (timeout == 0ms), "Only the first poll may ask for the current state");
                if (before_poll) {
                    before_poll(watch, poll);
                }
                if (watch < watches.size() && poll < watches[watch].size()) {
                    return {watches[watch][poll], false};
                }
                clock.advance(timeout);
                return {ReaderCardState::unchanged, true};
            });
        };
        deps.with_card_session = [this](const std::string&, const std::function<void(const ApduExchange&)>& use) {
            if (++sessions <= broken_sessions) {
                throw pyloros::PcscError(0x80100069U, pyloros::PcscErrorCategory::card_removed, "Card removed");
            }
            use(make_piv_exchange(key.get()));
        };
        return deps;
    }
};

void test_another_tap_in_the_same_request()
{
    using enum ReaderCardState;
    using pyloros::pilot_reader::FailureCategory;
    const std::vector<ReaderCardState> tap{empty, present_usable};
    const auto broke_off = [](const pyloros::pilot_reader::SignResult& result, unsigned int sign_calls) {
        return result.outcome == Outcome::signing_failed && !result.proof.has_value()
            && result.failure_category == FailureCategory::card_removed && result.pcsc_status == 0x80100069U
            && result.sign_calls == sign_calls;
    };

    // 1. The token left too early, was lifted and tapped again: the same request succeeds.
    {
        TapScript script;
        script.watches = {tap, {present_usable, empty, present_usable}};
        // A second request cannot take the reader while the first one waits for the next tap.
        script.on_tap_again = [&] {
            require(script.pilot.sign_fresh_presentation(make_request("other", script.clock() + 500ms)).outcome
                        == Outcome::busy,
                    "Request lost its reservation while it waited for another tap");
        };
        const auto result = script.run();
        require(result.outcome == Outcome::signed_ok && result.sign_calls == 2 && script.sessions == 2
                    && result.proof.has_value(),
                "Another tap in the same request did not succeed");
        const EnrolledKey enrolled{Kind::piv_p256, pyloros::piv::read_public_key_pem(to_pem(script.key.get()))};
        require(pyloros::token::verify_any_key(std::vector<EnrolledKey>{enrolled}, script.request.challenge,
                                               *result.proof),
                "Another tap signed a different challenge");
        require(script.reasons.size() == 1 && script.reasons[0].sign_calls == 1
                    && script.reasons[0].failure_category == FailureCategory::card_removed
                    && script.reasons[0].pcsc_status == 0x80100069U,
                "The reason of the failed tap was not reported");
    }

    // 2. The reader never reports that it is empty, so the token on it is not a new tap.
    {
        TapScript script;
        script.watches = {tap, {present_usable, present_usable}};
        require(broke_off(script.run(), 1) && script.sessions == 1, "A token that stayed was used again");
    }

    // 3. The limit counts all taps of the request.
    {
        TapScript script;
        script.watches = {tap, tap, tap, tap};
        script.broken_sessions = 4;
        require(broke_off(script.run(), 3) && script.sessions == 3 && script.reasons.size() == 2,
                "A request got more taps than allowed");
    }

    // 4. No other tap follows. The answer names the last failed exchange, not a missing token.
    {
        TapScript script;
        script.watches = {tap, {empty}};
        require(broke_off(script.run(), 1) && script.sessions == 1, "The deadline hid the failed exchange");
    }
    {
        TapScript script;
        script.watches = {tap, tap, {empty}};
        script.broken_sessions = 2;
        require(broke_off(script.run(), 2) && script.sessions == 2, "The deadline hid the second failed exchange");
    }

    // 5. The next tap comes at the deadline, which has not moved.
    {
        TapScript script;
        script.watches = {tap, tap};
        script.before_poll = [&](std::size_t watch, std::size_t poll) {
            if (watch == 1 && poll == 1) {
                script.clock.advance(1000ms);
            }
        };
        require(broke_off(script.run(), 1) && script.sessions == 1, "A tap at the deadline was accepted");
    }

    // 6. The client leaves while the request waits for the next tap.
    {
        TapScript script;
        script.watches = {tap, tap};
        script.before_poll = [&](std::size_t watch, std::size_t poll) {
            if (watch == 1 && poll == 1) {
                require(script.pilot.disconnect("tap-again"), "Disconnect while waiting for another tap failed");
            }
        };
        const auto result = script.run();
        require(result.outcome == Outcome::disconnected && result.failure_category == FailureCategory::none
                    && result.sign_calls == 1 && script.sessions == 1,
                "A tap after the client left was accepted");
    }
    // The proxy does not call disconnect(). It learns from check_disconnected that the client left.
    {
        TapScript script;
        script.watches = {tap, tap};
        bool client_left = false;
        script.request.check_disconnected = [&client_left] { return client_left; };
        script.on_tap_again = [&client_left] { client_left = true; };
        const auto result = script.run();
        require(result.outcome == Outcome::disconnected && result.sign_calls == 1 && script.sessions == 1,
                "The reader stayed reserved after the client had left");
    }

    // 7. The reader disappears, or cannot be watched any more.
    {
        TapScript script;
        script.watches = {tap, {empty, unavailable}};
        const auto result = script.run();
        require(result.outcome == Outcome::unavailable && result.sign_calls == 1 && !result.pcsc_status.has_value()
                    && result.failure_category == FailureCategory::reader_unavailable && script.sessions == 1,
                "A reader that disappeared was used again");
    }
    {
        TapScript script;
        script.watches = {tap, tap};
        script.before_poll = [](std::size_t watch, std::size_t) {
            if (watch == 1) {
                throw pyloros::PcscError(0x8010001dU, pyloros::PcscErrorCategory::reader_unavailable, "Service down");
            }
        };
        const auto result = script.run();
        require(result.outcome == Outcome::unavailable && result.sign_calls == 1
                    && result.pcsc_status == 0x8010001dU && script.sessions == 1,
                "A failed watch did not end the request");
    }

    // 8. The caller cannot tell the user to tap again.
    {
        TapScript script;
        script.watches = {tap, tap};
        script.on_tap_again = [] { throw std::runtime_error("Terminal closed"); };
        const auto result = script.run();
        require(result.outcome == Outcome::unavailable && script.sessions == 1 && script.watch_count == 1,
                "The reader was used after the message had failed");
    }
}

void test_failure_category_classification()
{
    using pyloros::PcscError;
    using pyloros::PcscErrorCategory;
    using pyloros::pilot_reader::FailureCategory;

    FakeClock clock;
    const auto piv_select = pyloros::piv::build_select_command();
    const auto make_pilot = [&](std::function<void(const std::string&,
                                                   const std::function<void(const pyloros::ApduExchange&)>&)> session,
                                std::function<void(const std::string&,
                                                   const std::function<void(const pyloros::ReaderStatusPoll&)>&)> watch = {}) {
        Dependencies deps;
        deps.clock = clock.callable();
        deps.watch_status = watch ? std::move(watch)
                                  : [&](const std::string&,
                                        const std::function<void(const pyloros::ReaderStatusPoll&)>& observe) {
                                        int polls = 0;
                                        observe([&](std::chrono::milliseconds) -> ReaderObservation {
                                            ++polls;
                                            return {polls == 1 ? ReaderCardState::empty
                                                               : ReaderCardState::present_usable,
                                                    false};
                                        });
                                    };
        deps.with_card_session = std::move(session);
        return PilotReader(std::string(kReader), std::move(deps));
    };

    // Only discovery commands may run for excluded profiles. In particular,
    // no GENERAL AUTHENTICATE, GPO or GENERATE AC may reach the card.
    const auto ppse_select = emv_fixture::hex("00A404000E325041592E5359532E444446303100");
    const auto check_denied = [&](std::uint32_t mask, const std::vector<Bytes>& discovery_replies) {
        std::size_t calls = 0;
        unsigned int reservations = 0;
        unsigned int sessions = 0;
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
            ++sessions;
            use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                const auto index = calls++;
                require(std::ranges::equal(cmd, index == 0 ? piv_select : ppse_select),
                        "Unexpected APDU for an excluded profile");
                return discovery_replies.at(index);
            });
        });
        auto req = make_request("denied", clock() + 1000ms);
        req.allowed_token_kinds = mask;
        req.on_reserved = [&] { ++reservations; };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::profile_denied
                    && !res.proof && !res.pcsc_status && !pilot.owner(),
                "Excluded profile must release the reader and report a policy failure");
        const auto expected_sessions = discovery_replies.empty() ? 0U : 1U;
        require(calls == discovery_replies.size() && reservations == expected_sessions && sessions == expected_sessions,
                "Policy denial performed unexpected card work");
    };
    check_denied(0U, {});
    check_denied(pyloros::token::mask_all | 8U, {});
    check_denied(pyloros::token::mask_emv_mastercard_cda, {{0x90, 0x00}});
    check_denied(pyloros::token::mask_emv_visa_fdda,
                 {{0x6a, 0x82}, emv_fixture::replies(Profile::mastercard_cda).front()});
    check_denied(pyloros::token::mask_emv_mastercard_cda,
                 {{0x6a, 0x82}, emv_fixture::replies(Profile::visa_fdda).front()});

    // 1. Typed PcscError maps every PC/SC category and preserves the hex status code.
    struct PcscCase {
        std::uint32_t status;
        PcscErrorCategory pcsc_cat;
        FailureCategory expected;
    };
    const std::array<PcscCase, 5> pcsc_cases{{
        {0x8010000bU, PcscErrorCategory::card_busy, FailureCategory::card_busy},
        {0x80100069U, PcscErrorCategory::card_removed, FailureCategory::card_removed},
        {0x80100068U, PcscErrorCategory::card_reset, FailureCategory::card_reset},
        {0x80100017U, PcscErrorCategory::reader_unavailable, FailureCategory::reader_unavailable},
        {0x8010002fU, PcscErrorCategory::other, FailureCategory::card_exchange_error},
    }};
    for (const auto& entry : pcsc_cases) {
        auto pilot = make_pilot([entry](const std::string&, const std::function<void(const pyloros::ApduExchange&)>&) {
            throw PcscError(entry.status, entry.pcsc_cat, "Synthetic PC/SC failure");
        });
        const auto res = pilot.sign_fresh_presentation(make_request("pcsc-cat", clock() + 1000ms));
        // Another tap cannot help when the reader itself is gone.
        const auto expected_calls = entry.expected == FailureCategory::reader_unavailable
            ? 1U : pyloros::presentation::max_sign_calls;
        require(res.outcome == Outcome::signing_failed && res.failure_category == entry.expected
                    && res.pcsc_status == entry.status && res.sign_calls == expected_calls,
                "PcscError signing classification mismatch");
    }

    // 2. PcscError thrown by watch_status preserves reader_unavailable + status code.
    {
        auto pilot = make_pilot(
            [](const std::string&, const std::function<void(const pyloros::ApduExchange&)>&) {},
            [](const std::string&, const std::function<void(const pyloros::ReaderStatusPoll&)>&) {
                throw PcscError(0x8010001dU, PcscErrorCategory::reader_unavailable, "PC/SC service down");
            });
        const auto res = pilot.sign_fresh_presentation(make_request("watch-pcsc", clock() + 1000ms));
        require(res.outcome == Outcome::unavailable
                    && res.failure_category == FailureCategory::reader_unavailable
                    && res.pcsc_status == 0x8010001dU,
                "Watch PcscError did not preserve reader_unavailable status");
    }

    // 3. Non-PcscError thrown during APDU exchange (after SELECT PIV) -> card_exchange_error.
    {
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (cmd.size() == piv_select.size() && std::equal(cmd.begin(), cmd.end(), piv_select.begin())) {
                    return {0x90, 0x00};
                }
                throw std::runtime_error("Oversized PC/SC response");
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("apdu-throw", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed
                    && res.failure_category == FailureCategory::card_exchange_error
                    && !res.pcsc_status.has_value(),
                "APDU exchange throw must map to card_exchange_error");
    }

    // 4. Card session returning without invoking callback -> default card_exchange_error.
    {
        auto pilot = make_pilot([](const std::string&, const std::function<void(const pyloros::ApduExchange&)>&) {});
        const auto res = pilot.sign_fresh_presentation(make_request("empty-session", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed
                    && res.failure_category == FailureCategory::card_exchange_error
                    && !res.pcsc_status.has_value(),
                "No-op card session must default to card_exchange_error");
    }

    // 5. Supported PIV app selected (90 00) then authenticate fails -> token_error.
    {
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                if (cmd.size() == piv_select.size() && std::equal(cmd.begin(), cmd.end(), piv_select.begin())) {
                    return {0x90, 0x00};
                }
                return {0x6a, 0x88};
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("piv-token-err", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::token_error
                    && !res.pcsc_status.has_value() && res.sign_calls == 1,
                "PIV signing error must map to token_error without another tap");
    }

    // 6. Supported EMV app advertised in PPSE: SELECT AID failure status differentiates token_error vs unsupported_token,
    //    and chained 61xx -> GET RESPONSE -> 90 00 completes selection before a later failure.
    const Bytes mc_ppse{0x6f, 0x13, 0xa5, 0x11, 0xbf, 0x0c, 0x0e, 0x61, 0x0c, 0x4f, 0x07,
                        0xa0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10, 0x87, 0x01, 0x01, 0x90, 0x00};
    {
        // 6a. SELECT AID rejected with 69 85 (conditions not satisfied) -> token_error.
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            int calls = 0;
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                if (calls == 1) {
                    return {0x6a, 0x82}; // SELECT PIV rejected
                }
                if (calls == 2) {
                    return mc_ppse; // SELECT PPSE advertises Mastercard AID
                }
                return {0x69, 0x85}; // SELECT AID rejected by token
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("emv-token-err-6985", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::token_error
                    && !res.pcsc_status.has_value(),
                "EMV SELECT AID 69 85 must map to token_error");
    }
    {
        // 6b. SELECT AID rejected with 6A 82 (application not found) -> unsupported_token.
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            int calls = 0;
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                if (calls == 1) {
                    return {0x6a, 0x82}; // SELECT PIV rejected
                }
                if (calls == 2) {
                    return mc_ppse; // SELECT PPSE advertises Mastercard AID
                }
                return {0x6a, 0x82}; // SELECT AID missing on card
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("emv-unsupported-6a82", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::unsupported_token
                    && !res.pcsc_status.has_value(),
                "EMV SELECT AID 6A 82 must map to unsupported_token");
    }
    {
        // 6c. SELECT AID returns truncated 1-byte reply -> token_error.
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            int calls = 0;
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                if (calls == 1) {
                    return {0x6a, 0x82};
                }
                if (calls == 2) {
                    return mc_ppse;
                }
                return {0x61};
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("emv-truncated-select", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::token_error
                    && !res.pcsc_status.has_value(),
                "EMV SELECT AID truncated reply must map to token_error");
    }
    {
        // 6d. Chained SELECT AID -> 61 02 -> GET RESPONSE -> 6F 00 90 00 -> GPO error -> token_error.
        int calls = 0;
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                if (calls == 1) {
                    return {0x6a, 0x82}; // SELECT PIV rejected
                }
                if (calls == 2) {
                    return mc_ppse; // SELECT PPSE
                }
                if (calls == 3) {
                    return {0x61, 0x02}; // SELECT AID more data available
                }
                if (calls == 4) {
                    return {0x6f, 0x00, 0x90, 0x00}; // GET RESPONSE completes SELECT AID
                }
                return {0x69, 0x85}; // Subsequent EMV command fails
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("emv-chained-token-err", clock() + 1000ms));
        require(calls == 5 && res.outcome == Outcome::signing_failed
                    && res.failure_category == FailureCategory::token_error && !res.pcsc_status.has_value(),
                "Chained EMV SELECT AID followed by command error must map to token_error");
    }
    {
        // 6e. Chained SELECT AID -> 61 02 -> GET RESPONSE -> 6A 82 -> unsupported_token.
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            int calls = 0;
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                if (calls == 1) {
                    return {0x6a, 0x82};
                }
                if (calls == 2) {
                    return mc_ppse;
                }
                if (calls == 3) {
                    return {0x61, 0x02};
                }
                return {0x6a, 0x82};
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("emv-chained-6a82", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::unsupported_token
                    && !res.pcsc_status.has_value(),
                "Chained EMV SELECT AID ending in 6A 82 must map to unsupported_token");
    }

    // 7. Unsupported tokens (neither PIV nor supported EMV app), including oversized (>258 B), truncated, & non-00 PIV replies.
    Bytes oversized_piv_reply(259, 0x00);
    oversized_piv_reply[257] = 0x90;
    oversized_piv_reply[258] = 0x00;
    const std::array<Bytes, 4> non_piv_replies{{Bytes{0x6a, 0x82}, Bytes{0x90, 0x01}, Bytes{0x90}, oversized_piv_reply}};
    for (const auto& first_reply : non_piv_replies) {
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>& use) {
            int calls = 0;
            use([&](std::span<const std::uint8_t>) -> Bytes {
                ++calls;
                return calls == 1 ? first_reply : Bytes{0x6a, 0x82};
            });
        });
        const auto res = pilot.sign_fresh_presentation(make_request("unsupported", clock() + 1000ms));
        require(res.outcome == Outcome::signing_failed && res.failure_category == FailureCategory::unsupported_token
                    && !res.pcsc_status.has_value(),
                "Token with neither PIV nor EMV PPSE must map to unsupported_token");
    }

    // 8. ExchangeStageTracker safely handles short (<2 B) and non-GET-RESPONSE commands without out-of-bounds reads.
    {
        pyloros::pilot_reader::detail::ExchangeStageTracker tracker;
        const auto echo_6a82 = [](std::span<const std::uint8_t>) -> Bytes { return {0x6a, 0x82}; };
        const auto echo_6102 = [](std::span<const std::uint8_t>) -> Bytes { return {0x61, 0x02}; };
        const auto echo_9000 = [](std::span<const std::uint8_t>) -> Bytes { return {0x90, 0x00}; };
        static_cast<void>(tracker.invoke(echo_6a82, piv_select));
        const std::array<std::uint8_t, 1> short_cmd{0x00};
        static_cast<void>(tracker.invoke(echo_9000, std::span<const std::uint8_t>{}));
        static_cast<void>(tracker.invoke(echo_9000, short_cmd));
        require(tracker.classify_exception() == FailureCategory::unsupported_token,
                "Short commands must not trigger EMV selection");

        const std::array<std::uint8_t, 6> select_aid{0x00, 0xa4, 0x04, 0x00, 0x00, 0x00};
        static_cast<void>(tracker.invoke(echo_6102, select_aid));
        static_cast<void>(tracker.invoke(echo_9000, short_cmd));
        const std::array<std::uint8_t, 2> non_get_response{0x80, 0xa8};
        static_cast<void>(tracker.invoke(echo_9000, non_get_response));
        require(tracker.classify_exception() == FailureCategory::unsupported_token,
                "Short or non-GET-RESPONSE commands during chained SELECT must not mark app selected");
    }

    // 9. PcscError during signing when deadline already expired -> deadline outcome clears failure_category/status.
    {
        auto pilot = make_pilot([&](const std::string&, const std::function<void(const pyloros::ApduExchange&)>&) {
            clock.advance(5000ms);
            throw PcscError(0x80100069U, PcscErrorCategory::card_removed, "Late removal after deadline");
        });
        const auto res = pilot.sign_fresh_presentation(make_request("late-pcsc-exp", clock() + 1000ms));
        require(res.outcome == Outcome::deadline && res.failure_category == FailureCategory::none
                    && !res.pcsc_status.has_value(),
                "Deadline outcome must clear signing failure_category and pcsc_status");
    }
}

void test_mid_exchange_abort_between_apdus()
{
    using pyloros::pilot_reader::FailureCategory;

    const auto yubikey_evp = make_p256_key();
    const SyntheticEmvCard mc;
    FakeClock clock;

    auto make_deps = [&](pyloros::pilot_reader::CardSession session) {
        Dependencies deps;
        deps.clock = clock.callable();
        deps.poll_slice = 50ms;
        deps.watch_status = [&](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
            int polls = 0;
            observe([&](std::chrono::milliseconds) -> ReaderObservation {
                ++polls;
                return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
            });
        };
        deps.with_card_session = std::move(session);
        return deps;
    };

    // 1. Healthy PIV exchange with check_disconnected wired and staying false succeeds.
    {
        int apdu_calls = 0;
        const auto piv_ex = make_piv_exchange(yubikey_evp.get());
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    return piv_ex(cmd);
                });
            }));
        auto req = make_request("piv-connected", clock() + 1000ms);
        req.check_disconnected = [] { return false; };
        const auto res = pilot.sign_fresh_presentation(req);
        require(res.outcome == Outcome::signed_ok && res.proof.has_value() && apdu_calls == 2,
                "Connected PIV exchange should complete both APDUs");
    }

    // 2. Multi-APDU EMV exchange aborted between APDU #1 and APDU #2 by operator disconnect().
    {
        int apdu_calls = 0;
        PilotReader* pilot_ptr = nullptr;
        auto req = make_request("emv-abort-disconnect", clock() + 1000ms);
        const auto emv_ex = make_emv_exchange(mc.mastercard_replies(pyloros::token::derive_emv_challenge(req.challenge)));
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    auto reply = emv_ex(cmd);
                    if (apdu_calls == 1) {
                        require(pilot_ptr->disconnect(req.request_id), "Expected active disconnect to succeed");
                    }
                    return reply;
                });
            }));
        pilot_ptr = &pilot;
        const auto res = pilot.sign_fresh_presentation(req);
        require(apdu_calls == 1 && res.outcome == Outcome::disconnected && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none && !res.pcsc_status.has_value()
                    && pilot.discarded_result_count() == 1,
                "Disconnect during APDU #1 must abort before APDU #2 without sending further EMV commands");
    }

    // 3. Multi-APDU EMV exchange aborted between APDU #1 and APDU #2 by deadline expiry.
    {
        int apdu_calls = 0;
        auto req = make_request("emv-abort-deadline", clock() + 1000ms);
        const auto emv_ex = make_emv_exchange(mc.mastercard_replies(pyloros::token::derive_emv_challenge(req.challenge)));
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    auto reply = emv_ex(cmd);
                    if (apdu_calls == 1) {
                        clock.advance(1500ms);
                    }
                    return reply;
                });
            }));
        const auto res = pilot.sign_fresh_presentation(req);
        require(apdu_calls == 1 && res.outcome == Outcome::deadline && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none && !res.pcsc_status.has_value(),
                "Deadline expiry during APDU #1 must abort before APDU #2");
    }

    // 4. Multi-APDU EMV exchange aborted between APDU #1 and APDU #2 by check_disconnected() flipping true.
    {
        int apdu_calls = 0;
        bool stopped = false;
        auto req = make_request("emv-abort-stop", clock() + 1000ms);
        req.check_disconnected = [&stopped] { return stopped; };
        const auto emv_ex = make_emv_exchange(mc.mastercard_replies(pyloros::token::derive_emv_challenge(req.challenge)));
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    auto reply = emv_ex(cmd);
                    if (apdu_calls == 1) {
                        stopped = true;
                    }
                    return reply;
                });
            }));
        const auto res = pilot.sign_fresh_presentation(req);
        require(apdu_calls == 1 && res.outcome == Outcome::disconnected && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none && !res.pcsc_status.has_value(),
                "check_disconnected flipping true during APDU #1 must abort before APDU #2");
    }

    // 5. check_disconnected() flipping true during the final APDU discards the late signature cleanly.
    {
        int apdu_calls = 0;
        bool stopped = false;
        const auto piv_ex = make_piv_exchange(yubikey_evp.get());
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    auto reply = piv_ex(cmd);
                    if (apdu_calls == 2) {
                        stopped = true;
                    }
                    return reply;
                });
            }));
        auto req = make_request("piv-late-disconnect", clock() + 1000ms);
        req.check_disconnected = [&stopped] { return stopped; };
        const auto res = pilot.sign_fresh_presentation(req);
        require(apdu_calls == 2 && res.outcome == Outcome::disconnected && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none && !res.pcsc_status.has_value()
                    && pilot.discarded_result_count() == 1,
                "Disconnect during the final APDU must discard the late signature");
    }

    // 6. Direct disconnect() or deadline expiry occurring DURING a false check_disconnected() probe
    //    must still prevent the next APDU from being admitted.
    for (const bool expire_deadline : {false, true}) {
        int apdu_calls = 0;
        PilotReader* pilot_ptr = nullptr;
        auto req = make_request(expire_deadline ? "emv-probe-deadline" : "emv-probe-disconnect",
                                clock() + 1000ms);
        req.check_disconnected = [&] {
            if (apdu_calls == 1) {
                if (expire_deadline) {
                    clock.advance(1500ms);
                } else {
                    require(pilot_ptr->disconnect(req.request_id),
                            "Expected disconnect during false probe to succeed");
                }
            }
            return false;
        };
        const auto emv_ex = make_emv_exchange(mc.mastercard_replies(pyloros::token::derive_emv_challenge(req.challenge)));
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    return emv_ex(cmd);
                });
            }));
        pilot_ptr = &pilot;
        const auto res = pilot.sign_fresh_presentation(req);
        const auto expected = expire_deadline ? Outcome::deadline : Outcome::disconnected;
        require(apdu_calls == 1 && res.outcome == expected && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none,
                "Cancellation during a false transport probe must still abort before APDU #2");
    }

    // 7. Flag-only cancellation set after the final transport probe returns false must still
    //    discard the late proof atomically under PilotReader::mutex_.
    {
        int apdu_calls = 0;
        std::atomic<bool> cancel_flag{false};
        const auto piv_ex = make_piv_exchange(yubikey_evp.get());
        PilotReader pilot(std::string(kReader), make_deps(
            [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
                use([&](std::span<const std::uint8_t> cmd) -> Bytes {
                    ++apdu_calls;
                    return piv_ex(cmd);
                });
            }));
        auto req = make_request("piv-post-probe-cancel-flag", clock() + 1000ms);
        req.cancel_flag = &cancel_flag;
        req.check_disconnected = [&] {
            if (apdu_calls == 2) {
                cancel_flag.store(true);
            }
            return false;
        };
        const auto res = pilot.sign_fresh_presentation(req);
        require(apdu_calls == 2 && res.outcome == Outcome::disconnected && !res.proof.has_value()
                    && res.failure_category == FailureCategory::none
                    && pilot.discarded_result_count() == 1,
                "cancel_flag set during final false transport probe must discard proof under reader lock");
    }
}

void test_predicate_throw_after_final_apdu()
{
    using pyloros::pilot_reader::FailureCategory;

    const auto yubikey_evp = make_p256_key();
    FakeClock clock;

    int apdu_calls = 0;
    bool throw_now = false;
    const auto piv_ex = make_piv_exchange(yubikey_evp.get());
    Dependencies deps;
    deps.clock = clock.callable();
    deps.poll_slice = 50ms;
    deps.watch_status = [](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int polls = 0;
        observe([&polls](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            return {polls == 1 ? ReaderCardState::empty : ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use([&](std::span<const std::uint8_t> cmd) -> Bytes {
            ++apdu_calls;
            auto reply = piv_ex(cmd);
            if (apdu_calls == 2) {
                throw_now = true;
            }
            return reply;
        });
    };
    PilotReader pilot(std::string(kReader), std::move(deps));

    auto req1 = make_request("piv-throwing-predicate", clock() + 1000ms);
    req1.check_disconnected = [&throw_now]() -> bool {
        if (throw_now) {
            throw std::runtime_error("socket poll error");
        }
        return false;
    };
    const auto res1 = pilot.sign_fresh_presentation(req1);
    require(res1.outcome == Outcome::disconnected && !res1.proof.has_value()
                && res1.failure_category == FailureCategory::none
                && pilot.discarded_result_count() == 1 && !pilot.owner().has_value(),
            "Throwing check_disconnected must fail closed and release reader ownership");

    throw_now = false;
    const auto res2 = pilot.sign_fresh_presentation(make_request("piv-after-throw", clock() + 1000ms));
    require(res2.outcome == Outcome::signed_ok && res2.proof.has_value(),
            "Reader must stay usable for subsequent requests after check_disconnected throws");
}

void run_cross_attempt_watcher_exception_case(bool let_b_commit_reservation, const std::string& id_b)
{
    const auto yubikey_evp = make_p256_key();
    FakeClock clock;

    std::mutex mu;
    std::condition_variable cv;
    int watch_call = 0;
    bool a_abandoned = false;
    bool b_in_position = false;
    bool release_b = false;
    PilotReader* pilot_ptr = nullptr;
    const auto piv_ex = make_piv_exchange(yubikey_evp.get());

    auto pause_b = [&] {
        std::unique_lock lock(mu);
        b_in_position = true;
        cv.notify_all();
        require(cv.wait_for(lock, 5s, [&] { return release_b; }), "Timed out waiting to release B");
    };

    Dependencies deps;
    deps.clock = clock.callable();
    deps.poll_slice = 50ms;
    deps.watch_status = [&](const std::string&, const std::function<void(const ReaderStatusPoll&)>& observe) {
        int my_call = 0;
        {
            std::scoped_lock lock(mu);
            my_call = ++watch_call;
        }
        if (my_call == 1) {
            observe([&](std::chrono::milliseconds) -> ReaderObservation {
                require(pilot_ptr->disconnect("attempt-a"), "Expected pre-commit disconnect of A");
                return {ReaderCardState::empty, false};
            });
            {
                std::unique_lock lock(mu);
                a_abandoned = true;
                cv.notify_all();
                require(cv.wait_for(lock, 5s, [&] { return b_in_position; }),
                        "Timed out waiting for attempt B");
            }
            throw std::runtime_error("late watcher teardown error on attempt A");
        }

        int polls = 0;
        observe([&](std::chrono::milliseconds) -> ReaderObservation {
            ++polls;
            if (polls == 1) {
                if (!let_b_commit_reservation) {
                    pause_b();
                }
                return {ReaderCardState::empty, false};
            }
            if (let_b_commit_reservation && polls == 2) {
                pause_b();
            }
            return {ReaderCardState::present_usable, false};
        });
    };
    deps.with_card_session = [&](const std::string&, const std::function<void(const ApduExchange&)>& use) {
        use(piv_ex);
    };
    PilotReader pilot(std::string(kReader), std::move(deps));
    pilot_ptr = &pilot;

    pyloros::pilot_reader::SignResult res_a;
    pyloros::pilot_reader::SignResult res_b;
    std::thread thread_a([&] {
        res_a = pilot.sign_fresh_presentation(make_request("attempt-a", clock() + 5000ms));
    });
    std::thread thread_b([&] {
        {
            std::unique_lock lock(mu);
            require(cv.wait_for(lock, 5s, [&] { return a_abandoned; }),
                    "Timed out waiting for attempt A to abandon");
        }
        res_b = pilot.sign_fresh_presentation(make_request(id_b, clock() + 5000ms));
    });

    thread_a.join();
    require(res_a.outcome == Outcome::unavailable && pilot.owner() == std::optional<std::string>{id_b},
            "Watcher exception from attempt A must not disturb attempt B ownership");
    {
        std::scoped_lock lock(mu);
        release_b = true;
    }
    cv.notify_all();
    thread_b.join();

    require(res_b.outcome == Outcome::signed_ok && res_b.proof.has_value() && !pilot.owner().has_value(),
            "Attempt B must complete signing unaffected by attempt A watcher failure");
}

void test_cross_attempt_watcher_exception()
{
    run_cross_attempt_watcher_exception_case(false, "attempt-b");
    run_cross_attempt_watcher_exception_case(true, "attempt-b");
    // Same caller-supplied request ID reused by a newer attempt must remain isolated too.
    run_cross_attempt_watcher_exception_case(false, "attempt-a");
    run_cross_attempt_watcher_exception_case(true, "attempt-a");
}

} // namespace

int main()
{
    test_constructor_and_request_validation();
    test_multi_token_interchangeable_fresh_presentations();
    test_baseline_and_unavailable_edges();
    test_deadlines_disconnect_signing_failure_and_quarantine();
    test_multithreaded_busy_rejection_and_owner_continuity();
    test_on_reserved_hook_and_immediate_cancel();
    test_failure_category_classification();
    test_another_tap_in_the_same_request();
    test_mid_exchange_abort_between_apdus();
    test_predicate_throw_after_final_apdu();
    test_cross_attempt_watcher_exception();
    std::cout << "Pilot reader tests passed.\n";
    return 0;
}
