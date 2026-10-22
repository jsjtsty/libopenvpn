// The proxy mode as a tunnel backend: the tunnel's packets go to the
// user-space IP stack of src/proxy/, behind a local SOCKS5 / HTTP proxy.
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core.hpp"

namespace nulproxy {
class Engine;
}

namespace libovpn {

struct ProxySettings
{
    std::string listen_host = "127.0.0.1";
    std::uint16_t port = 1080;
    // "routes": serve a PAC file that sends the VPN's networks and domains
    // through the proxy and everything else directly. Empty: no PAC.
    std::string pac_mode;
    // Host name suffixes added to the PAC's proxied domains.
    std::vector<std::string> extra_domains;
};

// What the proxy listens on, and what the server pushed for the tunnel.
// Handed to the session once the proxy listens, and with port 0 when it stops.
struct ProxyInfo
{
    std::string host;
    std::uint16_t port = 0;
    std::vector<std::string> dns_servers;
    std::vector<std::string> search_domains;
    std::vector<std::string> routes; // CIDR, IPv4 and IPv6
    bool redirect_all = false;
    bool has_pac = false;
};
using ProxyListener = std::function<void(const ProxyInfo &)>;

class ProxyBackend final : public core::TunnelBackend
{
  public:
    ProxyBackend(ProxySettings settings, ProxyListener listener);
    ~ProxyBackend() override;

    void start(asio::io_context &io, const core::TunnelSetup &setup, PacketSink sink) override;
    void input(const std::uint8_t *data, std::size_t size) override;
    void stop() override;

  private:
    ProxySettings settings_;
    ProxyListener listener_;
    std::unique_ptr<nulproxy::Engine> engine_;
};

} // namespace libovpn
