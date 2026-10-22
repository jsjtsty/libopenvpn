// The OpenVPN 3 client API is compiled into this translation unit, as its
// configuration macros must be consistent across everything that includes
// the core headers.
#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
// The tun backend is chosen per session (see tun_factory.hpp), so the core's
// built-in selection is switched off.
#define OPENVPN_EXTERNAL_TUN_FACTORY
#include <client/ovpncli.cpp>

#include <openvpn/apple/maclife.hpp>
#include <openvpn/tun/mac/client/tuncli.hpp>

#include <openssl/crypto.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "libopenvpn.h"
#include "tun_factory.hpp"

#ifndef LIBOPENVPN_VERSION
#define LIBOPENVPN_VERSION "0.0.0"
#endif

using nlohmann::json;
namespace api = openvpn::ClientAPI;

namespace {

char *copy_string(const std::string &value)
{
    char *result = static_cast<char *>(std::malloc(value.size() + 1));
    if (result)
        std::memcpy(result, value.c_str(), value.size() + 1);
    return result;
}

char *to_c_string(const json &value)
{
    return copy_string(value.dump(-1, ' ', false, json::error_handler_t::replace));
}

json error_object(const std::string &message, const std::string &status = {})
{
    json result = {{"ok", false}, {"message", message}};
    if (!status.empty())
        result["status"] = status;
    return result;
}

template <typename T>
T value_or(const json &object, const char *key, T fallback)
{
    auto it = object.find(key);
    if (it == object.end() || it->is_null())
        return fallback;
    return it->get<T>();
}

json parse_object(const char *text)
{
    if (!text)
        throw std::invalid_argument("missing JSON input");
    json result = json::parse(text);
    if (!result.is_object())
        throw std::invalid_argument("JSON input must be an object");
    return result;
}

api::Config make_config(const json &object)
{
    api::Config config;
    config.content = value_or<std::string>(object, "content", "");
    if (config.content.empty())
        throw std::invalid_argument("profile content is empty");

    config.privateKeyPassword = value_or<std::string>(object, "private_key_password", "");
    config.serverOverride = value_or<std::string>(object, "server_override", "");
    config.portOverride = value_or<std::string>(object, "port_override", "");
    config.protoOverride = value_or<std::string>(object, "proto_override", "");
    config.connTimeout = value_or<int>(object, "connect_timeout", 0);
    config.allowLocalLanAccess = value_or<bool>(object, "allow_local_lan_access", false);
    config.googleDnsFallback = value_or<bool>(object, "google_dns_fallback", false);
    config.tunPersist = value_or<bool>(object, "tun_persist", true);
    config.compressionMode = value_or<std::string>(object, "compression_mode", "");
    config.tlsVersionMinOverride = value_or<std::string>(object, "tls_version_min_override", "");
    config.enableLegacyAlgorithms = value_or<bool>(object, "enable_legacy_algorithms", false);
    config.disableClientCert = value_or<bool>(object, "disable_client_cert", false);
    config.ssoMethods = value_or<std::string>(object, "sso_methods", "openurl,webauth,crtext");
    config.guiVersion = value_or<std::string>(object, "gui_version", "libopenvpn " LIBOPENVPN_VERSION);
    // INFO events carry the server's WEB_AUTH / OPEN_URL / CR_TEXT requests.
    config.info = true;

    auto peer_info = object.find("peer_info");
    if (peer_info != object.end() && peer_info->is_object())
    {
        for (const auto &[key, value] : peer_info->items())
            config.peerInfo.emplace_back(key, value.get<std::string>());
    }
    return config;
}

json eval_to_json(const api::EvalConfig &eval)
{
    if (eval.error)
        return error_object(eval.message);

    json servers = json::array();
    for (const auto &server : eval.serverList)
        servers.push_back({{"server", server.server}, {"friendly_name", server.friendlyName}});

    json static_challenge = nullptr;
    if (!eval.staticChallenge.empty())
        static_challenge = {{"text", eval.staticChallenge}, {"echo", eval.staticChallengeEcho}};

    return {
        {"ok", true},
        {"profile_name", eval.profileName},
        {"friendly_name", eval.friendlyName},
        {"autologin", eval.autologin},
        {"external_pki", eval.externalPki},
        {"private_key_password_required", eval.privateKeyPasswordRequired},
        {"allow_password_save", eval.allowPasswordSave},
        {"userlocked_username", eval.userlockedUsername},
        {"static_challenge", static_challenge},
        {"remote", {{"host", eval.remoteHost}, {"port", eval.remotePort}, {"proto", eval.remoteProto}}},
        {"servers", servers},
    };
}

json connection_info_to_json(const api::ConnectionInfo &info)
{
    return {
        {"defined", info.defined},
        {"user", info.user},
        {"server_host", info.serverHost},
        {"server_port", info.serverPort},
        {"server_proto", info.serverProto},
        {"server_ip", info.serverIp},
        {"vpn_ip4", info.vpnIp4},
        {"vpn_ip6", info.vpnIp6},
        {"vpn_mtu", info.vpnMtu},
        {"gateway4", info.gw4},
        {"gateway6", info.gw6},
        {"client_ip", info.clientIp},
        {"tun_name", info.tunName},
    };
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

struct ovpn_session final : private StopHolder, public api::OpenVPNClient
{
    explicit ovpn_session(ovpn_callbacks callbacks)
        : callbacks_(callbacks)
    {
    }

    ~ovpn_session() override
    {
        stop_lifecycle();
    }

    // "mode": "tun" (default) or "proxy", with "proxy": {"listen", "port", "pac"}.
    void configure_mode(const json &object)
    {
        const std::string mode = value_or<std::string>(object, "mode", "tun");
        if (mode == "proxy")
            mode_ = libovpn::TunMode::Proxy;
        else if (mode == "tun")
            mode_ = libovpn::TunMode::Tun;
        else
            throw std::invalid_argument("unknown mode: " + mode);

        auto proxy = object.find("proxy");
        if (proxy != object.end() && proxy->is_object())
        {
            proxy_.listen_host = value_or<std::string>(*proxy, "listen", proxy_.listen_host);
            const int port = value_or<int>(*proxy, "port", proxy_.port);
            if (port < 0 || port > 65535)
                throw std::invalid_argument("invalid proxy port");
            proxy_.port = static_cast<std::uint16_t>(port);
            proxy_.pac_mode = value_or<std::string>(*proxy, "pac", "");
            if (!proxy_.pac_mode.empty() && proxy_.pac_mode != "routes")
                throw std::invalid_argument("unknown pac mode: " + proxy_.pac_mode);
            auto domains = proxy->find("extra_domains");
            if (domains != proxy->end() && domains->is_array())
            {
                for (const auto &domain : *domains)
                    proxy_.extra_domains.push_back(domain.get<std::string>());
            }
        }
    }

    // The core's connection info, plus the proxy's address in proxy mode.
    json connection_json()
    {
        json result = connection_info_to_json(connection_info());
        result["proxy"] = proxy_info();
        return result;
    }

    json proxy_info() const
    {
        std::lock_guard<std::mutex> lock(proxy_mutex_);
        if (mode_ != libovpn::TunMode::Proxy || proxy_info_.port == 0)
            return nullptr;
        return {
            {"listen", proxy_info_.host},
            {"port", proxy_info_.port},
            {"dns_servers", proxy_info_.dns_servers},
            {"search_domains", proxy_info_.search_domains},
            {"routes", proxy_info_.routes},
            {"redirect_all", proxy_info_.redirect_all},
            {"pac_url", proxy_info_.has_pac ? json("http://" + proxy_info_.host + ":" + std::to_string(proxy_info_.port) + "/proxy.pac") : json(nullptr)},
        };
    }

    openvpn::TunClientFactory *new_tun_factory(const openvpn::ExternalTun::Config &conf, const openvpn::OptionList &) override
    {
        if (mode_ == libovpn::TunMode::Proxy)
        {
            auto *config = new libovpn::proxy_tun::ProxyConfig;
            config->tun_prop = conf.tun_prop;
            config->frame = conf.frame;
            config->stats = conf.stats;
            config->settings = proxy_;
            config->listener = [this](const libovpn::ProxyInfo &info) {
                std::lock_guard<std::mutex> lock(proxy_mutex_);
                proxy_info_ = info;
            };
            return config;
        }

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
        return new libovpn::DelegatingFactory(config);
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
    json fatal_error() const
    {
        std::lock_guard<std::mutex> lock(fatal_mutex_);
        return fatal_error_;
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
            fatal_error_ = error_object(event.info.empty() ? event.name : event.info, event.name);
        }
        if (!callbacks_.on_event)
            return;
        json object = {
            {"name", event.name},
            {"info", event.info},
            {"error", event.error},
            {"fatal", event.fatal},
        };
        if (event.name == "CONNECTED")
            object["connection"] = connection_json();
        const std::string text = object.dump(-1, ' ', false, json::error_handler_t::replace);
        callbacks_.on_event(callbacks_.context, text.c_str());
    }

    void acc_event(const api::AppCustomControlMessageEvent &) override
    {
    }

    void log(const api::LogInfo &info) override
    {
        if (!callbacks_.on_log)
            return;
        const std::string line = trim_line(info.text);
        callbacks_.on_log(callbacks_.context, line.c_str());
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

    // Called by ovpn_session_run() once connect() has returned.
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
        explicit LifecycleBridge(ovpn_session &session)
            : session_(session)
        {
        }
        void cln_stop() override { session_.request_stop(); }
        void cln_pause(const std::string &reason) override { session_.pause(reason); }
        void cln_resume() override { session_.resume(); }
        void cln_reconnect(int seconds) override { session_.reconnect(seconds); }
        ovpn_session &session_;
    };

    void start_lifecycle()
    {
        if (lifecycle_)
            return;
        lifecycle_.reset(new openvpn::MacLifeCycle);
        lifecycle_->start(&lifecycle_bridge_);
    }

    ovpn_callbacks callbacks_;
    libovpn::TunMode mode_ = libovpn::TunMode::Tun;
    libovpn::ProxySettings proxy_;
    mutable std::mutex proxy_mutex_;
    libovpn::ProxyInfo proxy_info_;
    LifecycleBridge lifecycle_bridge_{*this};
    openvpn::ClientLifeCycle::Ptr lifecycle_;
    mutable std::mutex fatal_mutex_;
    json fatal_error_;
};

extern "C" {

void ovpn_string_free(char *string)
{
    std::free(string);
}

char *ovpn_version(void)
{
    return to_c_string({
        {"library", LIBOPENVPN_VERSION},
        {"core", OPENVPN_VERSION},
        {"platform", api::OpenVPNClientHelper::platform()},
        {"copyright", api::OpenVPNClientHelper::copyright()},
        {"ssl", OpenSSL_version(OPENSSL_VERSION)},
    });
}

char *ovpn_merge_profile_file(const char *path)
{
    try
    {
        if (!path)
            return to_c_string(error_object("missing profile path"));
        api::OpenVPNClientHelper helper;
        const api::MergeConfig merged = helper.merge_config(path, true);
        if (merged.status != "MERGE_SUCCESS")
            return to_c_string(error_object(merged.errorText, merged.status));
        return to_c_string({
            {"ok", true},
            {"basename", merged.basename},
            {"content", merged.profileContent},
            {"references", merged.refPathList},
        });
    }
    catch (const std::exception &e)
    {
        return to_c_string(error_object(e.what()));
    }
}

char *ovpn_eval_profile(const char *config_json)
{
    try
    {
        const api::Config config = make_config(parse_object(config_json));
        api::OpenVPNClientHelper helper;
        return to_c_string(eval_to_json(helper.eval_config(config)));
    }
    catch (const std::exception &e)
    {
        return to_c_string(error_object(e.what()));
    }
}

char *ovpn_parse_dynamic_challenge(const char *cookie)
{
    api::DynamicChallenge challenge;
    if (!cookie || !api::OpenVPNClientHelper::parse_dynamic_challenge(cookie, challenge))
        return to_c_string(error_object("invalid dynamic challenge cookie"));
    return to_c_string({
        {"ok", true},
        {"challenge", challenge.challenge},
        {"echo", challenge.echo},
        {"response_required", challenge.responseRequired},
        {"state_id", challenge.stateID},
    });
}

ovpn_session *ovpn_session_create(const char *config_json, ovpn_callbacks callbacks, char **error_json)
{
    if (error_json)
        *error_json = nullptr;
    try
    {
        const json object = parse_object(config_json);
        auto session = std::make_unique<ovpn_session>(callbacks);
        session->configure_mode(object);

        const api::EvalConfig eval = session->eval_config(make_config(object));
        if (eval.error)
        {
            if (error_json)
                *error_json = to_c_string(error_object(eval.message, "CONFIG_ERROR"));
            return nullptr;
        }

        api::ProvideCreds creds;
        creds.username = value_or<std::string>(object, "username", "");
        creds.password = value_or<std::string>(object, "password", "");
        creds.dynamicChallengeCookie = value_or<std::string>(object, "dynamic_challenge_cookie", "");
        creds.response = creds.dynamicChallengeCookie.empty()
                             ? value_or<std::string>(object, "static_challenge_response", "")
                             : value_or<std::string>(object, "dynamic_challenge_response", "");
        if (!creds.username.empty() || !creds.password.empty() || !creds.dynamicChallengeCookie.empty())
        {
            const api::Status status = session->provide_creds(creds);
            if (status.error)
            {
                if (error_json)
                    *error_json = to_c_string(error_object(status.message, status.status));
                return nullptr;
            }
        }
        return session.release();
    }
    catch (const std::exception &e)
    {
        if (error_json)
            *error_json = to_c_string(error_object(e.what(), "CONFIG_ERROR"));
        return nullptr;
    }
}

char *ovpn_session_run(ovpn_session *session)
{
    if (!session)
        return to_c_string(error_object("missing session"));
    try
    {
        const api::Status status = session->connect();
        session->stop_lifecycle();
        if (status.error)
            return to_c_string(error_object(status.message, status.status));
        const json fatal = session->fatal_error();
        if (!fatal.is_null())
            return to_c_string(fatal);
        return to_c_string({{"ok", true}});
    }
    catch (const std::exception &e)
    {
        return to_c_string(error_object(e.what()));
    }
}

void ovpn_session_stop(ovpn_session *session)
{
    if (session)
        session->request_stop();
}

void ovpn_session_pause(ovpn_session *session, const char *reason)
{
    if (session)
        session->pause(reason ? reason : "");
}

void ovpn_session_resume(ovpn_session *session)
{
    if (session)
        session->resume();
}

void ovpn_session_reconnect(ovpn_session *session, int seconds)
{
    if (session)
        session->reconnect(seconds);
}

void ovpn_session_send_cr_response(ovpn_session *session, const char *response)
{
    if (session && response)
        session->post_cc_msg("CR_RESPONSE," + openvpn::base64->encode(std::string(response)));
}

char *ovpn_session_connection_info(ovpn_session *session)
{
    if (!session)
        return to_c_string({{"defined", false}});
    return to_c_string(session->connection_json());
}

char *ovpn_session_stats(ovpn_session *session)
{
    if (!session)
        return to_c_string(error_object("missing session"));
    const api::TransportStats transport = session->transport_stats();
    const api::InterfaceStats tun = session->tun_stats();
    return to_c_string({
        {"bytes_in", transport.bytesIn},
        {"bytes_out", transport.bytesOut},
        {"packets_in", transport.packetsIn},
        {"packets_out", transport.packetsOut},
        {"last_packet_received", transport.lastPacketReceived},
        {"tun",
         {
             {"bytes_in", tun.bytesIn},
             {"bytes_out", tun.bytesOut},
             {"packets_in", tun.packetsIn},
             {"packets_out", tun.packetsOut},
             {"errors_in", tun.errorsIn},
             {"errors_out", tun.errorsOut},
         }},
    });
}

void ovpn_session_destroy(ovpn_session *session)
{
    delete session;
}

} // extern "C"
