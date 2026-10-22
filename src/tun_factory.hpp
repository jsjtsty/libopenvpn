// Tun backends for ovpn_session. OPENVPN_EXTERNAL_TUN_FACTORY replaces the
// core's built-in tun selection, so both modes are provided here:
//
//   TUN    the core's own macOS utun client (needs root), set up exactly as
//          the core would have done it;
//   proxy  no interface at all. Packets go to a user-space IP stack that a
//          local SOCKS5/HTTP proxy opens its connections through.
//
// Include after <client/ovpncli.cpp>.
#pragma once

#include <algorithm>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/tun/client/tunprop.hpp>

#include "proxy/engine.hpp"

namespace libovpn {

enum class TunMode
{
    Tun,
    Proxy,
};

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

namespace proxy_tun {

class ProxyClient;

class ProxyConfig : public openvpn::TunClientFactory
{
  public:
    using Ptr = openvpn::RCPtr<ProxyConfig>;

    openvpn::TunProp::Config tun_prop;
    openvpn::Frame::Ptr frame;
    openvpn::SessionStats::Ptr stats;
    ProxySettings settings;
    ProxyListener listener;

    openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                               openvpn::TunClientParent &parent,
                                               openvpn::TransportClient *transcli) override;

    bool supports_epoch_data() override
    {
        return true;
    }
};

class ProxyClient : public openvpn::TunClient
{
  public:
    ProxyClient(openvpn_io::io_context &io_context, ProxyConfig *config, openvpn::TunClientParent &parent)
        : io_context_(io_context),
          config_(config),
          parent_(parent)
    {
    }

    ~ProxyClient() override
    {
        stop_engine();
    }

    void tun_start(const openvpn::OptionList &opt, openvpn::TransportClient &transcli, openvpn::CryptoDCSettings &) override
    {
        if (engine_)
            return;
        try
        {
            parent_.tun_pre_tun_config();

            state_.reset(new openvpn::TunProp::State);
            openvpn::TunBuilderCapture::Ptr capture(new openvpn::TunBuilderCapture());
            openvpn::TunProp::configure_builder(capture.get(),
                                                state_.get(),
                                                config_->stats.get(),
                                                transcli.server_endpoint_addr(),
                                                config_->tun_prop,
                                                opt,
                                                nullptr,
                                                false);
            if (!capture->mtu)
                capture->mtu = openvpn::TUN_MTU_DEFAULT;
            state_->mtu = capture->mtu;
            OPENVPN_LOG("CAPTURED OPTIONS:" << std::endl
                                            << capture->to_string());

            parent_.tun_pre_route_config();

            nulproxy::TunnelConfig tunnel;
            tunnel.mtu = capture->mtu;
            if (capture->tunnel_address_index_ipv4 >= 0)
            {
                const auto &address = capture->tunnel_addresses[capture->tunnel_address_index_ipv4];
                tunnel.ip4 = address.address;
                tunnel.prefix4 = address.net30 ? 30 : address.prefix_length;
            }
            if (capture->tunnel_address_index_ipv6 >= 0)
            {
                const auto &address = capture->tunnel_addresses[capture->tunnel_address_index_ipv6];
                tunnel.ip6 = address.address;
                tunnel.prefix6 = address.prefix_length;
            }
            const auto add_domain = [&tunnel](const std::string &domain) {
                if (!domain.empty() && std::find(tunnel.search_domains.begin(), tunnel.search_domains.end(), domain) == tunnel.search_domains.end())
                    tunnel.search_domains.push_back(domain);
            };
            for (const auto &domain : capture->dns_options.search_domains)
                add_domain(domain.domain);
            for (const auto &[priority, server] : capture->dns_options.servers)
            {
                for (const auto &address : server.addresses)
                    tunnel.dns_servers.push_back(address.address);
                // "dhcp-option DOMAIN" ends up here rather than in the global list.
                for (const auto &domain : server.domains)
                    add_domain(domain.domain);
            }

            ProxyInfo info;
            info.dns_servers = tunnel.dns_servers;
            info.search_domains = tunnel.search_domains;
            info.redirect_all = capture->reroute_gw.ipv4;
            for (const auto &route : capture->add_routes)
                info.routes.push_back(route.address + "/" + std::to_string(route.prefix_length));

            nulproxy::ProxyOptions options;
            options.listen_host = config_->settings.listen_host;
            options.port = config_->settings.port;
            if (config_->settings.pac_mode == "routes")
            {
                options.pac = make_pac(info, tunnel, config_->settings.extra_domains);
                info.has_pac = true;
            }

            engine_ = std::make_unique<nulproxy::Engine>(io_context_, [this](const std::uint8_t *data, std::size_t size) {
                deliver_to_core(data, size);
            });
            engine_->start(tunnel, options);
            info.host = engine_->listen_host();
            info.port = engine_->port();
            info_ = info;
            if (config_->listener)
                config_->listener(info_);

            parent_.tun_connected();
        }
        catch (const std::exception &e)
        {
            stop_engine();
            parent_.tun_error(openvpn::Error::TUN_SETUP_FAILED, e.what());
        }
    }

    bool tun_send(openvpn::BufferAllocated &buf) override
    {
        if (!engine_)
            return false;
        config_->stats->inc_stat(openvpn::SessionStats::TUN_BYTES_OUT, buf.size());
        config_->stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_OUT, 1);
        engine_->input(buf.c_data(), buf.size());
        return true;
    }

    std::string tun_name() const override
    {
        return "proxy";
    }

    std::string vpn_ip4() const override
    {
        return state_ && state_->vpn_ip4_addr.specified() ? state_->vpn_ip4_addr.to_string() : std::string();
    }

    std::string vpn_ip6() const override
    {
        return state_ && state_->vpn_ip6_addr.specified() ? state_->vpn_ip6_addr.to_string() : std::string();
    }

    std::string vpn_gw4() const override
    {
        return state_ && state_->vpn_ip4_gw.specified() ? state_->vpn_ip4_gw.to_string() : std::string();
    }

    std::string vpn_gw6() const override
    {
        return state_ && state_->vpn_ip6_gw.specified() ? state_->vpn_ip6_gw.to_string() : std::string();
    }

    int vpn_mtu() const override
    {
        return state_ ? state_->mtu : 0;
    }

    void set_disconnect() override
    {
    }

    void stop() override
    {
        stop_engine();
    }

    void apply_push_update(const openvpn::OptionList &opt, openvpn::TransportClient &transcli) override
    {
        stop_engine();
        openvpn::CryptoDCSettings unused;
        tun_start(opt, transcli, unused);
    }

  private:
    void stop_engine()
    {
        if (!engine_)
            return;
        engine_.reset();
        if (config_ && config_->listener)
            config_->listener(ProxyInfo{});
    }

    // A proxy auto-config file for the system proxy setting: the VPN's
    // networks and domains go through the proxy, everything else directly.
    static std::string make_pac(const ProxyInfo &info, const nulproxy::TunnelConfig &tunnel, const std::vector<std::string> &extra_domains)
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

    void deliver_to_core(const std::uint8_t *data, std::size_t size)
    {
        const auto &context = (*config_->frame)[openvpn::Frame::READ_TUN];
        if (size == 0 || size > context.payload())
            return;
        openvpn::BufferAllocated buf;
        context.prepare(buf);
        buf.write(data, size);
        config_->stats->inc_stat(openvpn::SessionStats::TUN_BYTES_IN, size);
        config_->stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_IN, 1);
        parent_.tun_recv(buf);
    }

    openvpn_io::io_context &io_context_;
    ProxyConfig::Ptr config_;
    openvpn::TunClientParent &parent_;
    openvpn::TunProp::State::Ptr state_;
    std::unique_ptr<nulproxy::Engine> engine_;
    ProxyInfo info_;
};

inline openvpn::TunClient::Ptr ProxyConfig::new_tun_client_obj(openvpn_io::io_context &io_context,
                                                               openvpn::TunClientParent &parent,
                                                               openvpn::TransportClient *)
{
    return openvpn::TunClient::Ptr(new ProxyClient(io_context, this, parent));
}

} // namespace proxy_tun

// The session's tun factory: picks the backend for the configured mode.
// ClientOptions takes ownership of the factory it gets, so a delegating
// wrapper lets us hand over a fresh object while the backend stays an
// ordinary reference-counted one.
class DelegatingFactory : public openvpn::TunClientFactory
{
  public:
    explicit DelegatingFactory(openvpn::TunClientFactory::Ptr inner)
        : inner_(std::move(inner))
    {
    }

    openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                               openvpn::TunClientParent &parent,
                                               openvpn::TransportClient *transcli) override
    {
        return inner_->new_tun_client_obj(io_context, parent, transcli);
    }

    bool layer_2_supported() const override
    {
        return inner_->layer_2_supported();
    }

    bool supports_epoch_data() override
    {
        return inner_->supports_epoch_data();
    }

    void finalize(const bool disconnected) override
    {
        inner_->finalize(disconnected);
    }

  private:
    openvpn::TunClientFactory::Ptr inner_;
};

} // namespace libovpn
