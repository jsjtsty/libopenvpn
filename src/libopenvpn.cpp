// The C API: JSON in and out over the plain types of core.hpp. The OpenVPN 3
// core itself is used only in src/openvpn3/.
#include <openssl/crypto.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "core.hpp"
#include "libopenvpn.h"
#include "proxy_backend.hpp"

#ifndef LIBOPENVPN_VERSION
#define LIBOPENVPN_VERSION "0.0.0"
#endif

using nlohmann::json;
namespace core = libovpn::core;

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

core::Config make_config(const json &object)
{
    core::Config config;
    config.content = value_or<std::string>(object, "content", "");
    if (config.content.empty())
        throw std::invalid_argument("profile content is empty");

    config.private_key_password = value_or<std::string>(object, "private_key_password", "");
    config.server_override = value_or<std::string>(object, "server_override", "");
    config.port_override = value_or<std::string>(object, "port_override", "");
    config.proto_override = value_or<std::string>(object, "proto_override", "");
    config.connect_timeout = value_or<int>(object, "connect_timeout", 0);
    config.allow_local_lan_access = value_or<bool>(object, "allow_local_lan_access", false);
    config.google_dns_fallback = value_or<bool>(object, "google_dns_fallback", false);
    config.tun_persist = value_or<bool>(object, "tun_persist", true);
    config.compression_mode = value_or<std::string>(object, "compression_mode", "");
    config.tls_version_min_override = value_or<std::string>(object, "tls_version_min_override", "");
    config.enable_legacy_algorithms = value_or<bool>(object, "enable_legacy_algorithms", false);
    config.disable_client_cert = value_or<bool>(object, "disable_client_cert", false);
    config.sso_methods = value_or<std::string>(object, "sso_methods", "openurl,webauth,crtext");
    config.gui_version = value_or<std::string>(object, "gui_version", "libopenvpn " LIBOPENVPN_VERSION);

    auto peer_info = object.find("peer_info");
    if (peer_info != object.end() && peer_info->is_object())
    {
        for (const auto &[key, value] : peer_info->items())
            config.peer_info.emplace_back(key, value.get<std::string>());
    }
    return config;
}

json eval_to_json(const core::EvalResult &eval)
{
    if (eval.error)
        return error_object(eval.message);

    json servers = json::array();
    for (const auto &server : eval.servers)
        servers.push_back({{"server", server.server}, {"friendly_name", server.friendly_name}});

    json static_challenge = nullptr;
    if (!eval.static_challenge.empty())
        static_challenge = {{"text", eval.static_challenge}, {"echo", eval.static_challenge_echo}};

    return {
        {"ok", true},
        {"profile_name", eval.profile_name},
        {"friendly_name", eval.friendly_name},
        {"autologin", eval.autologin},
        {"external_pki", eval.external_pki},
        {"private_key_password_required", eval.private_key_password_required},
        {"allow_password_save", eval.allow_password_save},
        {"userlocked_username", eval.userlocked_username},
        {"static_challenge", static_challenge},
        {"remote", {{"host", eval.remote_host}, {"port", eval.remote_port}, {"proto", eval.remote_proto}}},
        {"servers", servers},
    };
}

json connection_info_to_json(const core::ConnectionInfo &info)
{
    return {
        {"defined", info.defined},
        {"user", info.user},
        {"server_host", info.server_host},
        {"server_port", info.server_port},
        {"server_proto", info.server_proto},
        {"server_ip", info.server_ip},
        {"vpn_ip4", info.vpn_ip4},
        {"vpn_ip6", info.vpn_ip6},
        {"vpn_mtu", info.vpn_mtu},
        {"gateway4", info.gateway4},
        {"gateway6", info.gateway6},
        {"client_ip", info.client_ip},
        {"tun_name", info.tun_name},
    };
}

json status_to_json(const core::Status &status)
{
    return error_object(status.message, status.status);
}

} // namespace

struct ovpn_session final : public core::SessionObserver
{
    explicit ovpn_session(ovpn_callbacks callbacks)
        : callbacks_(callbacks),
          core_(*this)
    {
    }

    // "mode": "tun" (default) or "proxy", with "proxy": {"listen", "port", "pac"}.
    void configure_mode(const json &object)
    {
        const std::string mode = value_or<std::string>(object, "mode", "tun");
        if (mode == "proxy")
        {
            proxy_mode_ = true;
            core_.set_backend_factory([this]() { return make_backend(); });
        }
        else if (mode == "tun")
            proxy_mode_ = false;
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
        json result = connection_info_to_json(core_.connection_info());
        result["proxy"] = proxy_info();
        return result;
    }

    json proxy_info() const
    {
        std::lock_guard<std::mutex> lock(proxy_mutex_);
        if (!proxy_mode_ || proxy_info_.port == 0)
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

    void on_event(const core::Event &event) override
    {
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

    void on_log(const std::string &line) override
    {
        if (callbacks_.on_log)
            callbacks_.on_log(callbacks_.context, line.c_str());
    }

    core::Session &core()
    {
        return core_;
    }

  private:
    std::unique_ptr<core::TunnelBackend> make_backend()
    {
        return std::make_unique<libovpn::ProxyBackend>(proxy_, [this](const libovpn::ProxyInfo &info) {
            std::lock_guard<std::mutex> lock(proxy_mutex_);
            proxy_info_ = info;
        });
    }

    ovpn_callbacks callbacks_;
    bool proxy_mode_ = false;
    libovpn::ProxySettings proxy_;
    mutable std::mutex proxy_mutex_;
    libovpn::ProxyInfo proxy_info_;
    core::Session core_;
};

extern "C" {

void ovpn_string_free(char *string)
{
    std::free(string);
}

char *ovpn_version(void)
{
    const core::Version version = core::version();
    return to_c_string({
        {"library", LIBOPENVPN_VERSION},
        {"core", version.core},
        {"platform", version.platform},
        {"copyright", version.copyright},
        {"ssl", OpenSSL_version(OPENSSL_VERSION)},
    });
}

char *ovpn_merge_profile_file(const char *path)
{
    try
    {
        if (!path)
            return to_c_string(error_object("missing profile path"));
        const core::MergeResult merged = core::merge_profile_file(path);
        if (merged.status != "MERGE_SUCCESS")
            return to_c_string(error_object(merged.error_text, merged.status));
        return to_c_string({
            {"ok", true},
            {"basename", merged.basename},
            {"content", merged.content},
            {"references", merged.references},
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
        return to_c_string(eval_to_json(core::eval_config(make_config(parse_object(config_json)))));
    }
    catch (const std::exception &e)
    {
        return to_c_string(error_object(e.what()));
    }
}

char *ovpn_parse_dynamic_challenge(const char *cookie)
{
    core::DynamicChallenge challenge;
    if (!cookie || !core::parse_dynamic_challenge(cookie, challenge))
        return to_c_string(error_object("invalid dynamic challenge cookie"));
    return to_c_string({
        {"ok", true},
        {"challenge", challenge.challenge},
        {"echo", challenge.echo},
        {"response_required", challenge.response_required},
        {"state_id", challenge.state_id},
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

        const core::EvalResult eval = session->core().eval_config(make_config(object));
        if (eval.error)
        {
            if (error_json)
                *error_json = to_c_string(error_object(eval.message, "CONFIG_ERROR"));
            return nullptr;
        }

        core::Credentials creds;
        creds.username = value_or<std::string>(object, "username", "");
        creds.password = value_or<std::string>(object, "password", "");
        creds.dynamic_challenge_cookie = value_or<std::string>(object, "dynamic_challenge_cookie", "");
        creds.response = creds.dynamic_challenge_cookie.empty()
                             ? value_or<std::string>(object, "static_challenge_response", "")
                             : value_or<std::string>(object, "dynamic_challenge_response", "");
        if (!creds.username.empty() || !creds.password.empty() || !creds.dynamic_challenge_cookie.empty())
        {
            const core::Status status = session->core().provide_credentials(creds);
            if (status.error)
            {
                if (error_json)
                    *error_json = to_c_string(status_to_json(status));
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
        const core::Status status = session->core().run();
        if (status.error)
            return to_c_string(status_to_json(status));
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
        session->core().stop();
}

void ovpn_session_pause(ovpn_session *session, const char *reason)
{
    if (session)
        session->core().pause(reason ? reason : "");
}

void ovpn_session_resume(ovpn_session *session)
{
    if (session)
        session->core().resume();
}

void ovpn_session_reconnect(ovpn_session *session, int seconds)
{
    if (session)
        session->core().reconnect(seconds);
}

void ovpn_session_send_cr_response(ovpn_session *session, const char *response)
{
    if (session && response)
        session->core().send_cr_response(response);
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
    const core::Stats stats = session->core().stats();
    return to_c_string({
        {"bytes_in", stats.bytes_in},
        {"bytes_out", stats.bytes_out},
        {"packets_in", stats.packets_in},
        {"packets_out", stats.packets_out},
        {"last_packet_received", stats.last_packet_received},
        {"tun",
         {
             {"bytes_in", stats.tun.bytes_in},
             {"bytes_out", stats.tun.bytes_out},
             {"packets_in", stats.tun.packets_in},
             {"packets_out", stats.tun.packets_out},
             {"errors_in", stats.tun.errors_in},
             {"errors_out", stats.tun.errors_out},
         }},
    });
}

void ovpn_session_destroy(ovpn_session *session)
{
    delete session;
}

} // extern "C"
