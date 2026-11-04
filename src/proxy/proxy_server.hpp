// The local listener: SOCKS5 and HTTP proxy (CONNECT and plain requests) on
// one port, told apart by the first byte of each connection.
#pragma once

#include <cstdint>
#include <memory>
#include <set>
#include <string>

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>

#include "engine.hpp"
#include "netstack.hpp"

namespace nulproxy {

class ProxySession;

class ProxyServer
{
  public:
    ProxyServer(asio::io_context &io, NetStack &stack, ProxyOptions options);
    ~ProxyServer();

    // Throws std::runtime_error when the address cannot be bound.
    void start();
    void stop();

    std::uint16_t port() const { return port_; }
    const ProxyOptions &options() const { return options_; }
    NetStack &stack() { return stack_; }
    asio::io_context &io() { return io_; }

  private:
    friend class ProxySession;

    void accept();
    void remove(const std::shared_ptr<ProxySession> &session);

    asio::io_context &io_;
    NetStack &stack_;
    ProxyOptions options_;
    asio::ip::tcp::acceptor acceptor_;
    std::set<std::shared_ptr<ProxySession>> sessions_;
    std::uint16_t port_ = 0;
    bool running_ = false;
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
};

} // namespace nulproxy
