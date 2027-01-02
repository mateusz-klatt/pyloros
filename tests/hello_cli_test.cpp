#include "hello_cli.hpp"

#include "bindings.hpp"
#include "hello_bindings.hpp"
#include "tpm_test_fixture.hpp"
#include "pyloros/hello.hpp"
#include "pyloros/operation.hpp"
#include "pyloros/piv.hpp"
#include "pyloros/pki.hpp"
#include "pyloros/remote_reader.hpp"
#include "pyloros/remote_transport.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
namespace hello = pyloros::hello;
namespace hp = pyloros::hello_protocol;
namespace op = pyloros::operation;
namespace pki = pyloros::pki;
namespace rr = pyloros::remote_reader;
namespace rt = pyloros::remote_transport;

template<typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

void check(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template<typename Fn>
void expect_throws(Fn&& fn, std::string_view needle, const char* message)
{
    try {
        static_cast<void>(fn());
    } catch (const std::exception& error) {
        check(std::string_view(error.what()).find(needle) != std::string_view::npos, message);
        return;
    }
    throw std::runtime_error(message);
}

struct TempDir {
    std::filesystem::path path = std::filesystem::temp_directory_path()
        / ("pyloros-hello-cli-test-" + std::to_string(std::random_device{}()));

    TempDir()
    {
        check(std::filesystem::create_directory(path), "Failed to create temporary test directory");
        check(::chmod(path.c_str(), 0700) == 0, "chmod 0700 failed");
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }

    std::string write(std::string_view name, std::string_view content, mode_t mode = 0600) const
    {
        const auto file = path / name;
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << content;
        out.close();
        check(::chmod(file.c_str(), mode) == 0, "chmod file failed");
        return file.string();
    }
};

struct CliResult {
    int status{0};
    std::string out;
    std::string err;
};

CliResult run_cli_span(std::span<const std::string_view> args, const pyloros::HelloCliRuntime& rt)
{
    std::ostringstream out;
    std::ostringstream err;
    const int status = pyloros::run_hello_cli(args, out, err, rt);
    return {status, out.str(), err.str()};
}

CliResult run_cli(std::initializer_list<std::string_view> args, const pyloros::HelloCliRuntime& rt)
{
    return run_cli_span(std::span(args.begin(), args.size()), rt);
}

struct SyntheticHelloKey {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> pkey{nullptr, EVP_PKEY_free};
    pyloros::piv::P256PublicKey public_key{};

    SyntheticHelloKey()
    {
        pkey.reset(EVP_EC_gen("prime256v1"));
        check(pkey != nullptr, "Failed to generate EC key");
        OpenSslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()), BIO_free);
        check(bio && PEM_write_bio_PUBKEY(bio.get(), pkey.get()) == 1, "Failed to write pubkey PEM");
        const char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        public_key = pyloros::piv::read_public_key_pem(
            std::string_view(data, static_cast<std::size_t>(len)));
    }

    hello::Bytes registration_auth_data(std::span<const std::uint8_t> cred_id) const
    {
        hello::Digest rp_hash{};
        unsigned int md_len = 0;
        EVP_Digest(hello::default_rp_id.data(), hello::default_rp_id.size(),
                   rp_hash.data(), &md_len, EVP_sha256(), nullptr);
        hello::Bytes auth;
        auth.insert(auth.end(), rp_hash.begin(), rp_hash.end());
        auth.push_back(hello::registration_flags);
        auth.insert(auth.end(), {0, 0, 0, 1});
        for (int i = 0; i < 16; ++i) {
            auth.push_back(0);
        }
        auth.push_back(static_cast<std::uint8_t>((cred_id.size() >> 8U) & 0xffU));
        auth.push_back(static_cast<std::uint8_t>(cred_id.size() & 0xffU));
        auth.insert(auth.end(), cred_id.begin(), cred_id.end());
        constexpr std::array<std::uint8_t, 10> prefix{
            0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
        constexpr std::array<std::uint8_t, 3> infix{0x22, 0x58, 0x20};
        auth.insert(auth.end(), prefix.begin(), prefix.end());
        auth.insert(auth.end(), public_key.begin() + 1, public_key.begin() + 33);
        auth.insert(auth.end(), infix.begin(), infix.end());
        auth.insert(auth.end(), public_key.begin() + 33, public_key.begin() + 65);
        return auth;
    }

    std::pair<hello::Bytes, hello::Bytes> sign_assertion(const hello::Digest& w) const
    {
        hello::Digest rp_hash{};
        unsigned int md_len = 0;
        EVP_Digest(hello::default_rp_id.data(), hello::default_rp_id.size(),
                   rp_hash.data(), &md_len, EVP_sha256(), nullptr);
        hello::Bytes auth_data(37, 0);
        std::ranges::copy(rp_hash, auth_data.begin());
        auth_data[32] = hello::assertion_flags;
        const std::string cd = hello::build_client_data_json(hello::Ceremony::get, w, hello::default_origin);
        hello::Digest ch{};
        EVP_Digest(cd.data(), cd.size(), ch.data(), &md_len, EVP_sha256(), nullptr);
        std::array<std::uint8_t, 69> msg{};
        std::ranges::copy(auth_data, msg.begin());
        std::ranges::copy(ch, msg.begin() + 37);
        OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get());
        std::size_t sig_len = 0;
        EVP_DigestSign(ctx.get(), nullptr, &sig_len, msg.data(), msg.size());
        hello::Bytes sig(sig_len);
        EVP_DigestSign(ctx.get(), sig.data(), &sig_len, msg.data(), msg.size());
        sig.resize(sig_len);
        return {std::move(auth_data), std::move(sig)};
    }
};

bool contains_case_insensitive(std::string_view haystack, std::string_view needle)
{
    std::string h(haystack);
    std::string n(needle);
    for (char& c : h) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    for (char& c : n) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return h.find(n) != std::string::npos;
}

} // namespace

int main()
{
    try {
        TempDir dir;
        const auto hello_store_dir = dir.path / "hello-bindings";
        const auto card_store_dir = dir.path / "card-bindings";
        check(std::filesystem::create_directory(card_store_dir), "create card_store_dir failed");
        check(::chmod(card_store_dir.c_str(), 0700) == 0, "chmod card_store_dir failed");

        const std::string hello_store_str = hello_store_dir.string();
        const std::string card_store_str = card_store_dir.string();
        const pyloros::detail::HelloBindingDirectory hello_store{
            hello_store_str.c_str(), ::geteuid(), ::getegid()};
        const pyloros::detail::BindingDirectory card_store{
            card_store_str.c_str(), ::geteuid(), ::getegid()};

        const SyntheticHelloKey key1;
        // E6: Enroll a card binding for alice and verify byte-for-byte immutability across Hello add/revoke!
        pyloros::detail::enroll_piv_binding(card_store, "alice", key1.public_key);
        const auto read_card_bytes = [&]() {
            std::ifstream in(card_store_dir / "alice", std::ios::binary);
            return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        };
        const std::string initial_card_bytes = read_card_bytes();
        check(!initial_card_bytes.empty(), "Expected non-empty card binding file");

        const auto ca = pki::generate_ca("Pyloros Hello CLI CA", 30);
        const auto srv = pki::issue_server_certificate(
            ca.cert_pem, ca.key_pem, "reader.home.internal", 30);
        const auto cli = pki::issue_client_certificate(
            ca.cert_pem, ca.key_pem, "workstation-1", 30);

        const auto ca_path = dir.write("ca.pem", ca.cert_pem, 0644);
        const auto cli_cert_path = dir.write("client.pem", cli.cert_pem, 0644);
        const auto cli_key_path = dir.write("client.key", cli.key_pem, 0600);

        rr::ClientAllowlist allow;
        allow.enroll(cli.fingerprint, "workstation-1", true);

        hello::Bytes issued_cred_id{0xde, 0xad, 0xbe, 0xef, 0x01};
        rt::ServerConfig srv_cfg;
        srv_cfg.listen_host = "127.0.0.1";
        srv_cfg.listen_port = 0;
        srv_cfg.expected_host_header = "reader.home.internal:8443";
        srv_cfg.credentials = {ca.cert_pem, srv.cert_pem, srv.key_pem};
        srv_cfg.supports_windows_hello = true;
        srv_cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
            check(ctx.on_reserved(15s), "102 write failed");
            const auto reg_auth = key1.registration_auth_data(issued_cred_id);
            const auto confirm = ctx.exchange_enrollment_confirm(reg_auth);
            if (!confirm.has_value()) {
                return rt::HelloProxyResponse{400, "Bad Request"};
            }
            const auto c2 = op::bind_challenge(confirm->nonce, confirm->operation_digest);
            const auto e2 = ctx.derive_exporter(c2);
            const auto w2 = hello::derive_challenge(hello::Ceremony::get, c2, e2);
            const auto [ad2, sig2] = key1.sign_assertion(w2);
            auto wire = hello::encode_wire_assertion_proof(
                hello::WireAssertionProof{issued_cred_id, ctx.request.user_handle, ad2, sig2});
            return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, std::move(wire)};
        };
        rt::RemoteReaderServer server(
            std::move(srv_cfg), allow, rt::with_approval,
            [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
        server.start();

        const auto make_conf = [&](std::string_view name, std::string_view policy, int timeout_ms) {
            return dir.write(
                name,
                "connect_host = 127.0.0.1\n"
                "port = " + std::to_string(server.bound_port()) + "\n"
                "server_dns_name = reader.home.internal\n"
                "host_header = reader.home.internal:8443\n"
                "ca_cert = " + ca_path + "\n"
                "client_cert = " + cli_cert_path + "\n"
                "client_key = " + cli_key_path + "\n"
                "timeout_ms = " + std::to_string(timeout_ms) + "\n"
                "windows_hello = " + std::string(policy) + "\n",
                0644);
        };
        const auto conf_off = make_conf("off.conf", "off", 45000);
        const auto conf_short = make_conf("short.conf", "optional", 15000);
        const auto conf_ok = make_conf("ok.conf", "required", 45000);

        uid_t fake_euid = 0;
        pyloros::HelloCliRuntime rt_store;
        rt_store.effective_uid = [&fake_euid] { return fake_euid; };
        rt_store.load_records = [&](std::string_view u) {
            return pyloros::detail::load_hello_records(hello_store, u);
        };
        rt_store.find_record = [&](std::string_view u, std::string_view s) {
            return pyloros::detail::find_hello_record(hello_store, u, s);
        };
        rt_store.enroll_record = [&](const pyloros::HelloKeyRecord& r) {
            return pyloros::detail::enroll_hello_record(hello_store, r, true);
        };
        rt_store.revoke_record = [&](std::string_view u, std::string_view s) {
            return pyloros::detail::revoke_hello_record(hello_store, u, s);
        };
        rt_store.revoke_all_records = [&](std::string_view u) {
            return pyloros::detail::revoke_all_hello_records(hello_store, u);
        };
        rt_store.load_trusted_eks = [&] {
            return pyloros::detail::load_trusted_endorsement_keys(hello_store);
        };
        rt_store.find_trusted_ek = [&](std::string_view s) {
            return pyloros::detail::find_trusted_endorsement_key(hello_store, s);
        };
        rt_store.trust_ek = [&](std::string_view s, const hello::Digest& d) {
            pyloros::detail::trust_endorsement_key(hello_store, s, d, true);
        };
        rt_store.untrust_ek = [&](std::string_view s) {
            return pyloros::detail::untrust_endorsement_key(hello_store, s);
        };

        // 1. Default overload smoke check (empty args returns usage error 2 without touching /etc).
        {
            std::ostringstream o;
            std::ostringstream e;
            check(pyloros::run_hello_cli({}, o, e) == 2 && e.str().starts_with("Usage:\n"),
                  "Default run_hello_cli empty args must return 2");
            expect_throws([] { static_cast<void>(pyloros::default_enroll_hello_record(pyloros::HelloKeyRecord{})); },
                          "account", "Invalid HelloKeyRecord accepted by default_enroll_hello_record");
            expect_throws([] { pyloros::default_trust_endorsement_key("reader.home.internal", hello::Digest{}); },
                          "zeros", "All-zero EK accepted by default_trust_endorsement_key");
        }

        // 2. Option parsing and account name validation.
        constexpr std::string_view hex64_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        constexpr std::string_view hex64_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (const auto& bad : std::vector<std::vector<std::string_view>>{
                 {},
                 {"unknown"},
                 {"enroll"},
                 {"enroll", "--config"},
                 {"enroll", "--config", ""},
                 {"enroll", "--config", conf_ok},
                 {"enroll", "--config", conf_ok, "--user", ""},
                 {"enroll", "--user"},
                 {"enroll", "--user", "alice"},
                 {"enroll", "--config", conf_ok, "--config", conf_ok, "--user", "alice"},
                 {"enroll", "--config", conf_ok, "--user", "alice", "--user", "bob"},
                 {"enroll", "--config", conf_ok, "--user", "alice", "--tpm", "--tpm"},
                 {"enroll", "--config", conf_ok, "--user", "alice", "--extra"},
                 {"trust-ek"},
                 {"trust-ek", "--server"},
                 {"trust-ek", "--server", ""},
                 {"trust-ek", "--server", "a.b"},
                 {"trust-ek", "--server", "a.b", "--server", "c.d", "--ek-sha256", hex64_a},
                 {"trust-ek", "--server", "a.b", "--ek-sha256"},
                 {"trust-ek", "--server", "a.b", "--ek-sha256", ""},
                 {"trust-ek", "--server", "a.b", "--ek-sha256", hex64_a, "--ek-sha256", hex64_b},
                 {"trust-ek", "--server", "a.b", "--ek-sha256", hex64_a, "--extra"},
                 {"untrust-ek"},
                 {"untrust-ek", "--server"},
                 {"untrust-ek", "--server", ""},
                 {"untrust-ek", "--bad", "a.b"},
                 {"list-eks", "--extra"},
                 {"list"},
                 {"list", "--user"},
                 {"list", "--user", ""},
                 {"list", "--bad", "alice"},
                 {"revoke"},
                 {"revoke", "--user"},
                 {"revoke", "--user", "", "--all"},
                 {"revoke", "--user", "alice"},
                 {"revoke", "--user", "alice", "--user", "bob", "--all"},
                 {"revoke", "--user", "alice", "--server"},
                 {"revoke", "--user", "alice", "--server", ""},
                 {"revoke", "--user", "alice", "--server", "a.b", "--server", "c.d"},
                 {"revoke", "--user", "alice", "--server", "a.b", "--all"},
                 {"revoke", "--user", "alice", "--all", "--server", "a.b"},
                 {"revoke", "--user", "alice", "--all", "--all"},
                 {"revoke", "--user", "alice", "--unknown"},
             }) {
            const auto r = run_cli_span(bad, rt_store);
            check(r.status == 2 && r.err.starts_with("Usage:\n"), "Expected usage error 2");
        }
        check(run_cli({"enroll", "--config", conf_ok, "--user", "bad name"}, rt_store).status == 2,
              "Invalid account name in enroll must return 2");
        check(run_cli({"list", "--user", "bad name"}, rt_store).status == 2,
              "Invalid account name in list must return 2");
        check(run_cli({"revoke", "--user", "bad name", "--all"}, rt_store).status == 2,
              "Invalid account name in revoke must return 2");

        // 3. R1: non-root rejected for enroll and revoke.
        fake_euid = 1000;
        expect_throws([&] { static_cast<void>(run_cli({"enroll", "--config", conf_ok, "--user", "alice"}, rt_store)); },
                      "root privileges", "Non-root enroll accepted (R1)");
        expect_throws([&] { static_cast<void>(run_cli({"revoke", "--user", "alice", "--all"}, rt_store)); },
                      "root privileges", "Non-root revoke accepted (R1)");
        fake_euid = 0;

        // 4. windows_hello = off rejected in enroll.
        expect_throws([&] { static_cast<void>(run_cli({"enroll", "--config", conf_off, "--user", "alice"}, rt_store)); },
                      "disabled in this remote configuration", "enroll accepted windows_hello = off");

        // 5. Empty list before enrollment.
        {
            const auto empty_list = run_cli({"list", "--user", "alice"}, rt_store);
            check(empty_list.status == 0
                      && empty_list.out == "No Windows Hello keys enrolled for 'alice'.\n",
                  "Empty hello list output mismatch");
        }

        // 6. Live enrollment with short timeout warning (U14) + E8 duplicate reader refusal + list (U8, D1).
        {
            const auto enr = run_cli({"enroll", "--user", "alice", "--config", conf_short}, rt_store);
            check(enr.status == 0
                      && enr.err.find("Warning: timeout_ms (15000) is below 40000 ms") != std::string::npos
                      && enr.out.find("Windows Hello registration code ") != std::string::npos
                      && enr.out.find("Windows Hello key enrolled for 'alice' on reader 'reader.home.internal' (generation 1).")
                             != std::string::npos,
                  "Live hello enroll with short timeout warning failed");

            // E8: second enrollment for same account + same reader DNS refused before contacting proxy!
            expect_throws(
                [&] { static_cast<void>(run_cli({"enroll", "--config", conf_ok, "--user", "alice"}, rt_store)); },
                "already enrolled", "Duplicate reader enrollment accepted (E8)");

            // E4: enrolling another account 'bob' when reader returns the SAME credential_id refused by store!
            expect_throws(
                [&] { static_cast<void>(run_cli({"enroll", "--config", conf_ok, "--user", "bob"}, rt_store)); },
                "credential ID", "Cross-account duplicate credential_id accepted (E4)");

            // hello list: U8 (no raw credential ID hex "deadbeef01") and D1 (no "tpm", "hardware-bound", "device-bound").
            const auto listed = run_cli({"list", "--user", "alice"}, rt_store);
            check(listed.status == 0 && listed.err.empty()
                      && listed.out.find("[1] reader.home.internal policy=hello-1.6 generation=1 server_spki_sha256=")
                             != std::string::npos
                      && !contains_case_insensitive(listed.out, "deadbeef01")
                      && !contains_case_insensitive(listed.out, "tpm")
                      && !contains_case_insensitive(listed.out, "hardware-bound")
                      && !contains_case_insensitive(listed.out, "device-bound"),
                  "hello list violated output format, U8, or D1");
        }

        // 7. Revoke --server (case-insensitive normalized DNS) + re-enroll without warning (conf_ok) + revoke --all!
        {
            const auto rev1 = run_cli({"revoke", "--user", "alice", "--server", "READER.HOME.INTERNAL"}, rt_store);
            check(rev1.status == 0
                      && rev1.out == "Revoked Windows Hello key for 'alice' on reader 'reader.home.internal'.\n",
                  "revoke --server output mismatch");
            expect_throws(
                [&] { static_cast<void>(run_cli({"revoke", "--user", "alice", "--server", "reader.home.internal"}, rt_store)); },
                "No Windows Hello key enrolled", "Second revoke --server succeeded");

            issued_cred_id = {0xca, 0xfe, 0x02};
            const auto enr2 = run_cli({"enroll", "--config", conf_ok, "--user", "alice"}, rt_store);
            check(enr2.status == 0 && enr2.err.empty()
                      && enr2.out.find("(generation 2)") != std::string::npos,
                  "Re-enrollment with 45000ms timeout should succeed without warning and increment generation");

            const auto rev_all = run_cli({"revoke", "--all", "--user", "alice"}, rt_store);
            check(rev_all.status == 0
                      && rev_all.out == "Revoked all Windows Hello keys (1) for 'alice'.\n",
                  "revoke --all output mismatch");
            expect_throws(
                [&] { static_cast<void>(run_cli({"revoke", "--user", "alice", "--all"}, rt_store)); },
                "No Windows Hello keys enrolled", "Second revoke --all succeeded");

            // E6: card binding file did not change by a single byte!
            check(read_card_bytes() == initial_card_bytes,
                  "E6: card binding file changed after Windows Hello enroll/revoke");
        }

        // 8. Every HTTP failure status message branch in enroll_failure_message (U11).
        for (const auto& [status, reserved, expected_msg] : std::vector<std::tuple<int, bool, const char*>>{
                 {403, false, "refused this host's client certificate"},
                 {403, true, "rejected at the reader"},
                 {409, false, "busy with another approval request"},
                 {422, false, "policy does not allow Windows Hello"},
                 {426, false, "does not support Windows Hello approval"},
                 {503, true, "unavailable on the reader host"},
                 {504, true, "Timed out waiting for Windows Hello"},
                 {502, true, "registration exchange failed"},
                 {200, true, "registration exchange failed"},
             }) {
            pyloros::HelloCliRuntime fail_rt = rt_store;
            fail_rt.request_enrollment = [status, reserved](const hp::HelloEnrollEndpoint&) {
                hp::HelloEnrollExchangeResult r;
                r.completed = false;
                r.http_status = status;
                r.reserved = reserved;
                return r;
            };
            expect_throws(
                [&] { static_cast<void>(run_cli({"enroll", "--config", conf_ok, "--user", "alice"}, fail_rt)); },
                expected_msg, "Unexpected HTTP failure message in hello enroll");
        }

        server.stop();

        // 9. 1.7.0 TPM EK management (trust-ek, list-eks, untrust-ek) and enroll --tpm / windows_hello_tpm = required (K1-K4, K14, U8, D2).
        {
            pyloros::test_support::SimulatedTpm2 tpm;
            const auto ek_hex = rr::fingerprint_hex(tpm.ek_spki_sha256);

            // Empty list-eks before any confirmation.
            const auto empty_eks = run_cli({"list-eks"}, rt_store);
            check(empty_eks.status == 0
                      && empty_eks.out == "No trusted TPM endorsement keys configured.\n",
                  "Empty list-eks output mismatch");

            // Non-root rejected for trust-ek and untrust-ek.
            fake_euid = 1000;
            expect_throws([&] {
                static_cast<void>(run_cli({"trust-ek", "--server", "reader.home.internal", "--ek-sha256", ek_hex}, rt_store));
            }, "root privileges", "Non-root trust-ek accepted");
            expect_throws([&] {
                static_cast<void>(run_cli({"untrust-ek", "--server", "reader.home.internal"}, rt_store));
            }, "root privileges", "Non-root untrust-ek accepted");
            fake_euid = 0;

            // Live Protocol 6 TPM server for CLI enroll --tpm tests (first without --hello-tpm -> K14 426, then with TPM enabled!).
            rt::ServerConfig tpm_srv_cfg;
            tpm_srv_cfg.listen_host = "127.0.0.1";
            tpm_srv_cfg.listen_port = 0;
            tpm_srv_cfg.expected_host_header = "reader.home.internal:8443";
            tpm_srv_cfg.credentials = {ca.cert_pem, srv.cert_pem, srv.key_pem};
            tpm_srv_cfg.supports_windows_hello = true;
            tpm_srv_cfg.supports_windows_hello_tpm = false;
            tpm_srv_cfg.hello_handler = [](const rt::HelloTransportContext&) {
                return rt::HelloProxyResponse{503, "Unexpected"};
            };
            rt::RemoteReaderServer hello_only_srv(
                std::move(tpm_srv_cfg), allow, rt::with_approval,
                [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
            hello_only_srv.start();
            const auto conf_k14 = dir.write(
                "k14.conf",
                "connect_host = 127.0.0.1\nport = " + std::to_string(hello_only_srv.bound_port())
                    + "\nserver_dns_name = reader.home.internal\nhost_header = reader.home.internal:8443\n"
                    + "ca_cert = " + ca_path + "\nclient_cert = " + cli_cert_path + "\nclient_key = " + cli_key_path
                    + "\ntimeout_ms = 45000\nwindows_hello = required\nwindows_hello_tpm = required\n",
                0644);
            expect_throws([&] { static_cast<void>(run_cli({"enroll", "--config", conf_k14, "--user", "alice"}, rt_store)); },
                          "Windows Hello + TPM approval", "K14: 1.6.0 Hello-only server accepted TPM enroll");
            hello_only_srv.stop();

            // Start full TPM-enabled server:
            const hello::Bytes tpm_cred_id{0xbe, 0xef, 0x17, 0x07};
            rt::ServerConfig v6_srv_cfg;
            v6_srv_cfg.listen_host = "127.0.0.1";
            v6_srv_cfg.listen_port = 0;
            v6_srv_cfg.expected_host_header = "reader.home.internal:8443";
            v6_srv_cfg.credentials = {ca.cert_pem, srv.cert_pem, srv.key_pem};
            v6_srv_cfg.supports_windows_hello = true;
            v6_srv_cfg.supports_windows_hello_tpm = true;
            v6_srv_cfg.hello_handler = [&](const rt::HelloTransportContext& ctx) -> rt::HelloProxyResponse {
                check(ctx.on_reserved(15s), "102 write failed");
                const auto c1 = op::bind_challenge(ctx.request.nonce, ctx.request.operation_digest);
                const auto e1 = ctx.derive_exporter(c1);
                const auto t_cert = hello::derive_tpm_challenge(hello::TpmChallengePurpose::certify, c1, e1);
                auto [ci, cs] = tpm.certify_key(t_cert);
                hello::WireTpmAttestationOffer offer{
                    key1.registration_auth_data(tpm_cred_id),
                    tpm.ek_spki_der,
                    {tpm.ek_leaf_cert_der, tpm.ek_issuer_cert_der},
                    tpm.aik_public_area,
                    tpm.tpm_public_area,
                    std::move(ci),
                    std::move(cs),
                };
                const auto act = ctx.exchange_tpm_activation(hello::encode_wire_tpm_attestation_offer(offer));
                if (!act.has_value()) {
                    return rt::HelloProxyResponse{400, "Bad Request"};
                }
                const auto secret = tpm.activate_credential(act->activation_blob);
                const auto c2 = op::bind_challenge(act->nonce, act->operation_digest);
                const auto e2 = ctx.derive_exporter(c2);
                const auto w2 = hello::derive_challenge(hello::Ceremony::get, c2, e2);
                const auto t_conf = hello::derive_tpm_challenge(hello::TpmChallengePurpose::enroll_confirm, c2, e2);
                const auto [ad2, hsig2] = key1.sign_assertion(w2);
                const auto tsig2 = tpm.sign_tpm_challenge(t_conf);
                auto wire = hello::encode_wire_tpm_activation_confirmation(hello::WireTpmActivationConfirmation{
                    secret,
                    hello::WireAssertionProof{tpm_cred_id, ctx.request.user_handle, ad2, hsig2},
                    tsig2,
                });
                return rt::HelloProxyResponse{200, "OK", hp::HelloResponseStage::confirmed, std::move(wire)};
            };
            rt::RemoteReaderServer v6_srv(
                std::move(v6_srv_cfg), allow, rt::with_approval,
                [](const rt::ApprovalRequest&) -> rt::ProxyResponse { return {503, "Unexpected", std::nullopt}; });
            v6_srv.start();

            const auto ek_ca_path = dir.write("tpm-ek-root.pem", tpm.ek_root_ca_pem, 0644);
            const auto conf_tpm = dir.write(
                "tpm.conf",
                "connect_host = 127.0.0.1\nport = " + std::to_string(v6_srv.bound_port())
                    + "\nserver_dns_name = reader.home.internal\nhost_header = reader.home.internal:8443\n"
                    + "ca_cert = " + ca_path + "\nclient_cert = " + cli_cert_path + "\nclient_key = " + cli_key_path
                    + "\ntimeout_ms = 45000\nwindows_hello = optional\n"
                    + "tpm_ek_ca_cert = " + ek_ca_path + "\n",
                0644);

            // K2: First enroll --tpm before trust-ek refuses and prints exact EK SHA-256 + trust-ek command!
            expect_throws([&] {
                static_cast<void>(run_cli({"enroll", "--config", conf_tpm, "--user", "alice", "--tpm"}, rt_store));
            }, ek_hex, "K2: unconfirmed EK refusal must display exact EK SHA-256 fingerprint");

            {
                auto rt_incomplete = rt_store;
                rt_incomplete.request_tpm_enrollment = [](const hp::HelloTpmEnrollEndpoint&) {
                    hp::HelloTpmEnrollExchangeResult r;
                    r.completed = false;
                    r.http_status = 200;
                    r.reserved = true;
                    return r;
                };
                expect_throws([&] {
                    static_cast<void>(
                        run_cli({"enroll", "--config", conf_tpm, "--user", "alice", "--tpm"}, rt_incomplete));
                }, "registration exchange failed", "Incomplete 200 TPM enrollment accepted");
            }

            // K1: Confirm EK via trust-ek, inspect via list-eks, then enroll --tpm succeeds!
            const auto tr_ok = run_cli(
                {"trust-ek", "--server", "READER.HOME.INTERNAL", "--ek-sha256", ek_hex}, rt_store);
            check(tr_ok.status == 0
                      && tr_ok.out.find("Trusted TPM endorsement key for reader 'reader.home.internal'")
                             != std::string::npos
                      && tr_ok.out.find(ek_hex) != std::string::npos,
                  "trust-ek output mismatch");

            const auto listed_eks = run_cli({"list-eks"}, rt_store);
            check(listed_eks.status == 0
                      && listed_eks.out == "[1] reader.home.internal ek_spki_sha256=" + ek_hex + "\n",
                  "list-eks output mismatch");

            const auto tpm_enr = run_cli({"enroll", "--config", conf_tpm, "--user", "alice", "--tpm"}, rt_store);
            check(tpm_enr.status == 0
                      && tpm_enr.out.find("Windows Hello and TPM approval keys enrolled for 'alice' on reader 'reader.home.internal' (generation 3).")
                             != std::string::npos,
                  "Live enroll --tpm with EK pin + EK CA bundle failed");

            // hello list shows policy=hello-tpm-1.7 and ek_spki_sha256, never raw credential ID "beef1707" (U8, D2).
            const auto listed_tpm = run_cli({"list", "--user", "alice"}, rt_store);
            check(listed_tpm.status == 0
                      && listed_tpm.out.find("policy=hello-tpm-1.7 generation=3") != std::string::npos
                      && listed_tpm.out.find("ek_spki_sha256=" + ek_hex) != std::string::npos
                      && !contains_case_insensitive(listed_tpm.out, "beef1707"),
                  "hello list for hello-tpm-1.7 violated format or U8");

            // untrust-ek removes the EK entry, and second untrust-ek throws!
            const auto untr = run_cli({"untrust-ek", "--server", "READER.HOME.INTERNAL"}, rt_store);
            check(untr.status == 0
                      && untr.out == "Removed trusted TPM endorsement key for reader 'reader.home.internal'.\n",
                  "untrust-ek output mismatch");
            expect_throws([&] {
                static_cast<void>(run_cli({"untrust-ek", "--server", "reader.home.internal"}, rt_store));
            }, "No trusted TPM endorsement key", "Second untrust-ek succeeded");

            // E6: card binding file STILL untouched by a single byte!
            check(read_card_bytes() == initial_card_bytes,
                  "E6: card binding file changed after TPM EK trust/enroll/untrust");
            v6_srv.stop();
        }

        std::cout << "Windows Hello CLI tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
