#include "proxy_backend.hpp"

#include <algorithm>
#include <cstdio>
#include <stdexcept>

#include "proxy/engine.hpp"

namespace libovpn {

namespace {

// A proxy auto-config file for the system proxy setting: the VPN's
// networks and domains go through the proxy, everything else directly.
std::string make_pac(const ProxyInfo &info, const nulproxy::TunnelConfig &tunnel, const std::vector<std::string> &extra_domains)
{
    const auto quoted = [](const std::string &text) {
        std::string result = "\"";
        for (char c : text)
        {
            if (c == '"' || c == '\\')
                result += '\\';
            if (c >= 0x20)
                result += c;
        }
        return result + "\"";
    };
    const std::string proxy = "\"PROXY {{PROXY}}\"";
    if (info.redirect_all)
        return "function FindProxyForURL(url, host) {\n  return " + proxy + ";\n}\n";

    std::string pac = "function FindProxyForURL(url, host) {\n";
    pac += "  host = host.toLowerCase();\n";
    pac += "  if (isPlainHostName(host)) return " + proxy + ";\n";
    std::vector<std::string> domains = tunnel.search_domains;
    domains.insert(domains.end(), extra_domains.begin(), extra_domains.end());
    for (const auto &domain : domains)
    {
        std::string suffix = domain;
        while (!suffix.empty() && suffix[0] == '.')
            suffix.erase(0, 1);
        if (suffix.empty())
            continue;
        pac += "  if (host === " + quoted(suffix) + " || dnsDomainIs(host, " + quoted("." + suffix) + ")) return " + proxy + ";\n";
    }
    pac += "  if (/^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/.test(host)) {\n";
    for (const auto &route : info.routes)
    {
        const auto slash = route.find('/');
        const std::string address = route.substr(0, slash);
        if (address.find(':') != std::string::npos)
            continue;
        const int prefix = std::stoi(route.substr(slash + 1));
        const unsigned long mask = prefix <= 0 ? 0 : (0xFFFFFFFFul << (32 - std::min(prefix, 32))) & 0xFFFFFFFFul;
        const std::string dotted = std::to_string((mask >> 24) & 255) + "." + std::to_string((mask >> 16) & 255) + "." + std::to_string((mask >> 8) & 255) + "." + std::to_string(mask & 255);
        pac += "    if (isInNet(host, " + quoted(address) + ", " + quoted(dotted) + ")) return " + proxy + ";\n";
    }
    if (!tunnel.ip4.empty())
    {
        // The VPN's own subnet.
        const int prefix = tunnel.prefix4;
        const unsigned long mask = prefix <= 0 ? 0 : (0xFFFFFFFFul << (32 - std::min(prefix, 32))) & 0xFFFFFFFFul;
        const std::string dotted = std::to_string((mask >> 24) & 255) + "." + std::to_string((mask >> 16) & 255) + "." + std::to_string((mask >> 8) & 255) + "." + std::to_string(mask & 255);
        unsigned long network = 0;
        unsigned a, b, c, d;
        if (std::sscanf(tunnel.ip4.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4)
            network = ((a << 24) | (b << 16) | (c << 8) | d) & mask;
        const std::string network_text = std::to_string((network >> 24) & 255) + "." + std::to_string((network >> 16) & 255) + "." + std::to_string((network >> 8) & 255) + "." + std::to_string(network & 255);
        pac += "    if (isInNet(host, " + quoted(network_text) + ", " + quoted(dotted) + ")) return " + proxy + ";\n";
    }
    pac += "  }\n  return \"DIRECT\";\n}\n";
    return pac;
}

} // namespace

ProxyBackend::ProxyBackend(ProxySettings settings, ProxyListener listener)
    : settings_(std::move(settings)),
      listener_(std::move(listener))
{
}

ProxyBackend::~ProxyBackend()
{
    stop();
}

void ProxyBackend::start(asio::io_context &io, const core::TunnelSetup &setup, PacketSink sink)
{
    nulproxy::TunnelConfig tunnel;
    tunnel.mtu = setup.mtu;
    tunnel.ip4 = setup.ip4;
    tunnel.prefix4 = setup.prefix4;
    tunnel.ip6 = setup.ip6;
    tunnel.prefix6 = setup.prefix6;
    tunnel.dns_servers = setup.dns_servers;
    tunnel.search_domains = setup.search_domains;

    ProxyInfo info;
    info.dns_servers = setup.dns_servers;
    info.search_domains = setup.search_domains;
    info.routes = setup.routes;
    info.redirect_all = setup.redirect_all;

    nulproxy::ProxyOptions options;
    options.listen_host = settings_.listen_host;
    options.port = settings_.port;
    if (settings_.pac_mode == "routes")
    {
        options.pac = make_pac(info, tunnel, settings_.extra_domains);
        info.has_pac = true;
    }

    engine_ = std::make_unique<nulproxy::Engine>(io, std::move(sink));
    engine_->start(tunnel, options);
    info.host = engine_->listen_host();
    info.port = engine_->port();
    if (listener_)
        listener_(info);
}

void ProxyBackend::input(const std::uint8_t *data, std::size_t size)
{
    if (engine_)
        engine_->input(data, size);
}

void ProxyBackend::stop()
{
    if (!engine_)
        return;
    engine_.reset();
    if (listener_)
        listener_(ProxyInfo{});
}

} // namespace libovpn
