// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

// The only place where the OpenVPN 3 client API is used. It is compiled into
// this translation unit, as its configuration macros must be consistent across
// everything that includes the core headers. The rest of libopenvpn sees the
// plain types of core.hpp.

#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
// The tun backend is chosen per session (see tun_backend.hpp), so the core's
// built-in selection is switched off.
#define OPENVPN_EXTERNAL_TUN_FACTORY
#include <client/ovpncli.cpp>

#ifdef __APPLE__
#include <openvpn/apple/maclife.hpp>
#include <openvpn/tun/mac/client/tuncli.hpp>
#elif defined(_WIN32)
#include <openvpn/tun/win/client/tuncli.hpp>
#endif

#include <mutex>
#include <string>

#include "../core.hpp"
#include "tun_backend.hpp"

namespace api = openvpn::ClientAPI;

namespace libovpn::core {

namespace {

api::Config to_api(const Config &config)
{
    api::Config result;
    result.content = config.content;
    result.privateKeyPassword = config.private_key_password;
    result.serverOverride = config.server_override;
    result.portOverride = config.port_override;
    result.protoOverride = config.proto_override;
    result.connTimeout = config.connect_timeout;
    result.allowLocalLanAccess = config.allow_local_lan_access;
    result.googleDnsFallback = config.google_dns_fallback;
    result.tunPersist = config.tun_persist;
    result.compressionMode = config.compression_mode;
    result.tlsVersionMinOverride = config.tls_version_min_override;
    result.enableLegacyAlgorithms = config.enable_legacy_algorithms;
    result.disableClientCert = config.disable_client_cert;
    result.ssoMethods = config.sso_methods;
    result.guiVersion = config.gui_version;
    // INFO events carry the server's WEB_AUTH / OPEN_URL / CR_TEXT requests.
    result.info = true;
    for (const auto &[key, value] : config.peer_info)
        result.peerInfo.emplace_back(key, value);
    return result;
}

EvalResult from_api(const api::EvalConfig &eval)
{
    EvalResult result;
    result.error = eval.error;
    result.message = eval.message;
    if (eval.error)
        return result;
    result.profile_name = eval.profileName;
    result.friendly_name = eval.friendlyName;
    result.autologin = eval.autologin;
    result.external_pki = eval.externalPki;
    result.private_key_password_required = eval.privateKeyPasswordRequired;
    result.allow_password_save = eval.allowPasswordSave;
    result.userlocked_username = eval.userlockedUsername;
    result.static_challenge = eval.staticChallenge;
    result.static_challenge_echo = eval.staticChallengeEcho;
    result.remote_host = eval.remoteHost;
    result.remote_port = eval.remotePort;
    result.remote_proto = eval.remoteProto;
    for (const auto &server : eval.serverList)
        result.servers.push_back({server.server, server.friendlyName});
    return result;
}

Status from_api(const api::Status &status)
{
    return {status.error, status.status, status.message};
}

std::string trim_line(std::string text)
{
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
        text.pop_back();
    return text;
}

// The core keeps scopes registered on the async stop object until the
// OpenVPNClient base is destroyed, so the Stop must live in a base that is
// constructed before it and destroyed after it.
struct StopHolder
{
    openvpn::Stop stop_;
};

} // namespace

Version version()
{
    return {OPENVPN_VERSION, api::OpenVPNClientHelper::platform(), api::OpenVPNClientHelper::copyright()};
}

MergeResult merge_profile_file(const std::string &path)
{
    api::OpenVPNClientHelper helper;
    const api::MergeConfig merged = helper.merge_config(path, true);
    return {merged.status, merged.errorText, merged.basename, merged.profileContent, merged.refPathList};
}

EvalResult eval_config(const Config &config)
{
    api::OpenVPNClientHelper helper;
    return from_api(helper.eval_config(to_api(config)));
}

bool parse_dynamic_challenge(const std::string &cookie, DynamicChallenge &challenge)
{
    api::DynamicChallenge parsed;
    if (!api::OpenVPNClientHelper::parse_dynamic_challenge(cookie, parsed))
        return false;
    challenge = {parsed.challenge, parsed.echo, parsed.responseRequired, parsed.stateID};
    return true;
}

struct Session::Impl final : private StopHolder, public api::OpenVPNClient
{
    explicit Impl(SessionObserver &observer)
        : observer_(observer)
    {
    }

    ~Impl() override
    {
        stop_lifecycle();
    }

    BackendFactory backend_factory_;

    openvpn::TunClientFactory *new_tun_factory(const openvpn::ExternalTun::Config &conf, const openvpn::OptionList &) override
    {
        if (backend_factory_)
        {
            auto *config = new openvpn3::BackendConfig;
            config->tun_prop = conf.tun_prop;
            config->frame = conf.frame;
            config->stats = conf.stats;
            config->backend_factory = backend_factory_;
            return config;
        }

#ifdef __APPLE__
        // Same setup as the core's own macOS branch.
        openvpn::TunMac::ClientConfig::Ptr config = openvpn::TunMac::ClientConfig::new_obj();
        config->tun_prop = conf.tun_prop;
        config->frame = conf.frame;
        config->stats = conf.stats;
        config->stop = conf.stop;
        if (conf.tun_persist)
        {
            config->tun_persist.reset(new openvpn::TunMac::TunPersist(true, openvpn::TunWrapObjRetain::NO_RETAIN, nullptr));
            // The remote list is what makes remote_bypass work.
            config->tun_prop.remote_bypass = true;
        }
        return new openvpn3::DelegatingFactory(config);
#elif defined(_WIN32)
        openvpn::TunWin::ClientConfig::Ptr config = openvpn::TunWin::ClientConfig::new_obj();
        config->tun_prop = conf.tun_prop;
        config->frame = conf.frame;
        config->stats = conf.stats;
        config->stop = conf.stop;
        config->tun_type = openvpn::TunWin::Wintun;
        if (conf.tun_persist)
        {
            config->tun_persist.reset(new openvpn::TunWin::TunPersist(true, openvpn::TunWrapObjRetain::NO_RETAIN, nullptr));
            config->tun_prop.remote_bypass = true;
        }
        return new openvpn3::DelegatingFactory(config);
#else
        (void)conf;
        return nullptr;
#endif
    }

    void request_stop()
    {
        // Unlike OpenVPNClient::stop(), this also works before the session
        // has finished setting up: scopes created after the stop register
        // run their handler immediately.
        stop_.stop();
    }

    // connect() reports success after most fatal errors, which only arrive
    // as events, so remember the last one for the run result.
    bool fatal_error(Status &status) const
    {
        std::lock_guard<std::mutex> lock(fatal_mutex_);
        status = fatal_error_;
        return status.error;
    }

    bool pause_on_connection_timeout() override
    {
        return false;
    }

    void event(const api::Event &event) override
    {
        // The core's log context is only set up inside connect(), which is
        // where the lifecycle monitor wants to capture it.
        start_lifecycle();
        if (event.fatal)
        {
            std::lock_guard<std::mutex> lock(fatal_mutex_);
            fatal_error_ = {true, event.name, event.info.empty() ? event.name : event.info};
        }
        observer_.on_event({event.name, event.info, event.error, event.fatal});
    }

    void acc_event(const api::AppCustomControlMessageEvent &) override
    {
    }

    void log(const api::LogInfo &info) override
    {
        observer_.on_log(trim_line(info.text));
    }

    void external_pki_cert_request(api::ExternalPKICertRequest &request) override
    {
        request.error = true;
        request.errorText = "external PKI is not supported";
    }

    void external_pki_sign_request(api::ExternalPKISignRequest &request) override
    {
        request.error = true;
        request.errorText = "external PKI is not supported";
    }

    void stop_lifecycle()
    {
        if (lifecycle_)
        {
            lifecycle_->stop();
            lifecycle_.reset();
        }
    }

  protected:
    openvpn::Stop *get_async_stop() override
    {
        return &stop_;
    }

  private:
    // Sleep, wake-up and network changes: the pieces of the core's macOS
    // client lifecycle that the external tun factory switches off.
    struct LifecycleBridge final : openvpn::ClientLifeCycle::NotifyCallback
    {
        explicit LifecycleBridge(Impl &session)
            : session_(session)
        {
        }
        void cln_stop() override { session_.request_stop(); }
        void cln_pause(const std::string &reason) override { session_.pause(reason); }
        void cln_resume() override { session_.resume(); }
        void cln_reconnect(int seconds) override { session_.reconnect(seconds); }
        Impl &session_;
    };

    void start_lifecycle()
    {
#ifdef __APPLE__
        if (lifecycle_)
            return;
        lifecycle_.reset(new openvpn::MacLifeCycle);
        lifecycle_->start(&lifecycle_bridge_);
#endif
    }

    SessionObserver &observer_;
    LifecycleBridge lifecycle_bridge_{*this};
    openvpn::ClientLifeCycle::Ptr lifecycle_;
    mutable std::mutex fatal_mutex_;
    Status fatal_error_;
};

Session::Session(SessionObserver &observer)
    : impl_(new Impl(observer))
{
}

Session::~Session() = default;

void Session::set_backend_factory(BackendFactory backend_factory)
{
    impl_->backend_factory_ = std::move(backend_factory);
}

EvalResult Session::eval_config(const Config &config)
{
    return from_api(impl_->eval_config(to_api(config)));
}

Status Session::provide_credentials(const Credentials &credentials)
{
    api::ProvideCreds creds;
    creds.username = credentials.username;
    creds.password = credentials.password;
    creds.dynamicChallengeCookie = credentials.dynamic_challenge_cookie;
    creds.response = credentials.response;
    return from_api(impl_->provide_creds(creds));
}

Status Session::run()
{
    const api::Status status = impl_->connect();
    impl_->stop_lifecycle();
    if (status.error)
        return from_api(status);
    Status fatal;
    impl_->fatal_error(fatal);
    return fatal;
}

void Session::stop()
{
    impl_->request_stop();
}

void Session::pause(const std::string &reason)
{
    impl_->pause(reason);
}

void Session::resume()
{
    impl_->resume();
}

void Session::reconnect(int seconds)
{
    impl_->reconnect(seconds);
}

void Session::send_cr_response(const std::string &response)
{
    impl_->post_cc_msg("CR_RESPONSE," + openvpn::base64->encode(response));
}

ConnectionInfo Session::connection_info()
{
    const api::ConnectionInfo info = impl_->connection_info();
    return {info.defined, info.user, info.serverHost, info.serverPort, info.serverProto, info.serverIp, info.vpnIp4, info.vpnIp6, info.vpnMtu, info.gw4, info.gw6, info.clientIp, info.tunName};
}

Stats Session::stats()
{
    const api::TransportStats transport = impl_->transport_stats();
    const api::InterfaceStats tun = impl_->tun_stats();
    Stats result;
    result.bytes_in = transport.bytesIn;
    result.bytes_out = transport.bytesOut;
    result.packets_in = transport.packetsIn;
    result.packets_out = transport.packetsOut;
    result.last_packet_received = transport.lastPacketReceived;
    result.tun = {tun.bytesIn, tun.bytesOut, tun.packetsIn, tun.packetsOut, tun.errorsIn, tun.errorsOut};
    return result;
}

} // namespace libovpn::core
