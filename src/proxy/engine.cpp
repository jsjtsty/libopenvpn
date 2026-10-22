#include "engine.hpp"

#include <stdexcept>

#include "netstack.hpp"
#include "proxy_server.hpp"

namespace nulproxy {

struct Engine::Impl
{
    Impl(asio::io_context &io, PacketSink sink)
        : stack(io, std::move(sink)),
          io(io)
    {
    }

    NetStack stack;
    asio::io_context &io;
    std::unique_ptr<ProxyServer> server;
};

Engine::Engine(asio::io_context &io, PacketSink sink)
    : impl_(new Impl(io, std::move(sink)))
{
}

Engine::~Engine()
{
    stop();
}

void Engine::start(const TunnelConfig &tunnel, const ProxyOptions &options)
{
    impl_->stack.configure(tunnel);
    impl_->server = std::make_unique<ProxyServer>(impl_->io, impl_->stack, options);
    impl_->server->start();
}

void Engine::input(const std::uint8_t *data, std::size_t size)
{
    impl_->stack.input(data, size);
}

void Engine::stop()
{
    if (impl_->server)
        impl_->server->stop();
    impl_->stack.shutdown();
}

std::uint16_t Engine::port() const
{
    return impl_->server ? impl_->server->port() : 0;
}

std::string Engine::listen_host() const
{
    return impl_->server ? impl_->server->options().listen_host : std::string();
}

} // namespace nulproxy
