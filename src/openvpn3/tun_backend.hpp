// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

// A tun client for the OpenVPN 3 core that hands the tunnel's packets to a
// core::TunnelBackend instead of a utun interface, and a factory wrapper.
//
// OPENVPN_EXTERNAL_TUN_FACTORY replaces the core's built-in tun selection.
// Include after <client/ovpncli.cpp>.
#pragma once

#include <algorithm>
#include <memory>
#include <string>

#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/tun/client/tunprop.hpp>

#include "../core.hpp"

namespace libovpn::openvpn3 {

class BackendConfig : public openvpn::TunClientFactory
{
  public:
    using Ptr = openvpn::RCPtr<BackendConfig>;

    openvpn::TunProp::Config tun_prop;
    openvpn::Frame::Ptr frame;
    openvpn::SessionStats::Ptr stats;
    core::BackendFactory backend_factory;

    openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                               openvpn::TunClientParent &parent,
                                               openvpn::TransportClient *transcli) override;

    bool supports_epoch_data() override
    {
        return true;
    }
};

class BackendClient : public openvpn::TunClient
{
  public:
    BackendClient(openvpn_io::io_context &io_context, BackendConfig *config, openvpn::TunClientParent &parent)
        : io_context_(io_context),
          config_(config),
          parent_(parent)
    {
    }

    ~BackendClient() override
    {
        backend_.reset();
    }

    void tun_start(const openvpn::OptionList &opt, openvpn::TransportClient &transcli, openvpn::CryptoDCSettings &) override
    {
        if (backend_)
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

            core::TunnelSetup setup;
            setup.mtu = capture->mtu;
            if (capture->tunnel_address_index_ipv4 >= 0)
            {
                const auto &address = capture->tunnel_addresses[capture->tunnel_address_index_ipv4];
                setup.ip4 = address.address;
                setup.prefix4 = address.net30 ? 30 : address.prefix_length;
            }
            if (capture->tunnel_address_index_ipv6 >= 0)
            {
                const auto &address = capture->tunnel_addresses[capture->tunnel_address_index_ipv6];
                setup.ip6 = address.address;
                setup.prefix6 = address.prefix_length;
            }
            const auto add_domain = [&setup](const std::string &domain) {
                if (!domain.empty() && std::find(setup.search_domains.begin(), setup.search_domains.end(), domain) == setup.search_domains.end())
                    setup.search_domains.push_back(domain);
            };
            for (const auto &domain : capture->dns_options.search_domains)
                add_domain(domain.domain);
            for (const auto &[priority, server] : capture->dns_options.servers)
            {
                for (const auto &address : server.addresses)
                    setup.dns_servers.push_back(address.address);
                // "dhcp-option DOMAIN" ends up here rather than in the global list.
                for (const auto &domain : server.domains)
                    add_domain(domain.domain);
            }
            setup.redirect_all = capture->reroute_gw.ipv4;
            for (const auto &route : capture->add_routes)
                setup.routes.push_back(route.address + "/" + std::to_string(route.prefix_length));

            backend_ = config_->backend_factory();
            backend_->start(io_context_, setup, [this](const std::uint8_t *data, std::size_t size) {
                deliver_to_core(data, size);
            });

            parent_.tun_connected();
        }
        catch (const std::exception &e)
        {
            backend_.reset();
            parent_.tun_error(openvpn::Error::TUN_SETUP_FAILED, e.what());
        }
    }

    bool tun_send(openvpn::BufferAllocated &buf) override
    {
        if (!backend_)
            return false;
        config_->stats->inc_stat(openvpn::SessionStats::TUN_BYTES_OUT, buf.size());
        config_->stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_OUT, 1);
        backend_->input(buf.c_data(), buf.size());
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
        backend_.reset();
    }

    void apply_push_update(const openvpn::OptionList &opt, openvpn::TransportClient &transcli) override
    {
        backend_.reset();
        openvpn::CryptoDCSettings unused;
        tun_start(opt, transcli, unused);
    }

  private:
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
    BackendConfig::Ptr config_;
    openvpn::TunClientParent &parent_;
    openvpn::TunProp::State::Ptr state_;
    std::unique_ptr<core::TunnelBackend> backend_;
};

inline openvpn::TunClient::Ptr BackendConfig::new_tun_client_obj(openvpn_io::io_context &io_context,
                                                                 openvpn::TunClientParent &parent,
                                                                 openvpn::TransportClient *)
{
    return openvpn::TunClient::Ptr(new BackendClient(io_context, this, parent));
}

// The session's tun factory. ClientOptions takes ownership of the factory it
// gets, so a delegating wrapper lets us hand over a fresh object while the
// backend stays an ordinary reference-counted one.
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

} // namespace libovpn::openvpn3
