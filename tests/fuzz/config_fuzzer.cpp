// The configuration files remote.conf and proxy.conf.
#include "fuzz.hpp"
#include "pyloros/remote_config.hpp"

#include <algorithm>

namespace {

namespace config = pyloros::remote_config;
using pyloros::fuzz::accepted;
using pyloros::fuzz::check;

bool in_range(std::chrono::milliseconds value, std::chrono::milliseconds low, std::chrono::milliseconds high)
{
    return value >= low && value <= high;
}

void fuzz_client(const std::string& text)
{
    const auto client = accepted([&text] { return config::parse_client_config(text); });
    if (!client.has_value()) {
        return;
    }
    check(client->port != 0 && in_range(client->timeout, config::min_timeout, config::max_timeout),
          "client limits must hold");
    check(!client->connect_host.empty() && !client->server_dns_name.empty() && !client->host_header.empty()
              && !client->ca_cert_path.empty() && !client->client_cert_path.empty()
              && !client->client_key_path.empty()
              && (!client->windows_hello_tpm_required || client->windows_hello != config::WindowsHelloPolicy::off),
          "a client configuration must be complete");
}

void fuzz_proxy(const std::string& text)
{
    const auto proxy = accepted([&text] { return config::parse_proxy_config(text); });
    if (!proxy.has_value()) {
        return;
    }
    check(in_range(proxy->handshake_timeout, config::min_timeout, config::max_timeout)
              && in_range(proxy->request_timeout, config::min_timeout, config::max_timeout)
              && in_range(proxy->poll_slice, config::min_poll_slice, config::max_poll_slice),
          "proxy times must stay in their ranges");
    check(proxy->max_connections >= 1 && proxy->max_connections <= config::max_connections_limit
              && proxy->allowed_clients.size() <= config::max_allowed_clients
              && pyloros::token::valid_kind_mask(proxy->allowed_token_kinds),
          "proxy limits must hold");
    check(proxy->listen_port != 0 && !proxy->expected_host_header.empty() && !proxy->ca_cert_path.empty()
              && !proxy->server_cert_path.empty() && !proxy->server_key_path.empty()
              && !proxy->allowed_clients.empty(),
          "a proxy configuration must be complete");
    pyloros::remote_reader::ClientAllowlist allowlist;
    config::populate_client_allowlist(*proxy, allowlist);
    check(std::ranges::all_of(proxy->allowed_clients,
                              [&allowlist](const config::AllowedClient& client) {
                                  return allowlist.lookup(client.fingerprint) == client.host_name;
                              }),
          "every allowed client must be found under its own name");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const auto text = pyloros::fuzz::to_text({data, size});
    fuzz_client(text);
    fuzz_proxy(text);
    return 0;
}
