// The proxy mode's data path: a user-space IP stack (lwIP) behind the OpenVPN
// tunnel, and a local SOCKS5 / HTTP proxy that opens its connections through
// that stack. It keeps lwIP and the proxy's use of asio out of the OpenVPN
// core's translation unit.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <asio/io_context.hpp>

namespace nulproxy {

// What the VPN server pushed for the tunnel.
struct TunnelConfig
{
    std::string ip4;       // empty when the tunnel has no IPv4 address
    int prefix4 = 32;
    std::string ip6;
    int prefix6 = 128;
    int mtu = 1500;
    std::vector<std::string> dns_servers;
    std::vector<std::string> search_domains;
};

struct ProxyOptions
{
    std::string listen_host = "127.0.0.1";
    std::uint16_t port = 1080; // 0 picks a free port
    // Served at http://<listen>:<port>/proxy.pac when not empty. The text
    // "{{PROXY}}" becomes <listen>:<port>.
    std::string pac;
};

class Engine
{
  public:
    // Takes one IP packet that the stack produced for the tunnel. Runs on the
    // io_context thread.
    using PacketSink = std::function<void(const std::uint8_t *data, std::size_t size)>;

    Engine(asio::io_context &io, PacketSink sink);
    ~Engine();

    Engine(const Engine &) = delete;
    Engine &operator=(const Engine &) = delete;

    // Brings the stack up and starts listening. Throws std::runtime_error
    // with a user-readable message, for example when the port is taken.
    void start(const TunnelConfig &tunnel, const ProxyOptions &options);

    // One IP packet that arrived through the tunnel.
    void input(const std::uint8_t *data, std::size_t size);

    // Closes all connections and the listener. Safe to call twice.
    void stop();

    std::uint16_t port() const;
    std::string listen_host() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nulproxy
