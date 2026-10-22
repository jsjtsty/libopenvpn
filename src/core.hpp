// The boundary between the OpenVPN 3 core and the rest of libopenvpn.
//
// Everything that touches the core's headers lives in src/openvpn3/ (MPL-2.0).
// It speaks to the rest through the plain types below, which hold no core
// types, so the JSON C API, the proxy and the helper never include the core.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <asio/io_context.hpp>

namespace libovpn::core {

struct Status
{
    bool error = false;
    std::string status; // a short error label
    std::string message;
};

struct Config
{
    std::string content;
    std::string private_key_password;
    std::string server_override;
    std::string port_override;
    std::string proto_override;
    int connect_timeout = 0;
    bool allow_local_lan_access = false;
    bool google_dns_fallback = false;
    bool tun_persist = true;
    std::string compression_mode;
    std::string tls_version_min_override;
    bool enable_legacy_algorithms = false;
    bool disable_client_cert = false;
    std::string sso_methods;
    std::string gui_version;
    std::vector<std::pair<std::string, std::string>> peer_info;
};

struct ServerEntry
{
    std::string server;
    std::string friendly_name;
};

struct EvalResult
{
    bool error = false;
    std::string message;
    std::string profile_name;
    std::string friendly_name;
    bool autologin = false;
    bool external_pki = false;
    bool private_key_password_required = false;
    bool allow_password_save = false;
    std::string userlocked_username;
    std::string static_challenge; // empty when the profile has none
    bool static_challenge_echo = false;
    std::string remote_host;
    std::string remote_port;
    std::string remote_proto;
    std::vector<ServerEntry> servers;
};

struct MergeResult
{
    std::string status; // "MERGE_SUCCESS" on success
    std::string error_text;
    std::string basename;
    std::string content;
    std::vector<std::string> references;
};

struct DynamicChallenge
{
    std::string challenge;
    bool echo = false;
    bool response_required = false;
    std::string state_id;
};

struct Credentials
{
    std::string username;
    std::string password;
    std::string dynamic_challenge_cookie;
    std::string response;
};

struct Event
{
    std::string name;
    std::string info;
    bool error = false;
    bool fatal = false;
};

struct ConnectionInfo
{
    bool defined = false;
    std::string user;
    std::string server_host;
    std::string server_port;
    std::string server_proto;
    std::string server_ip;
    std::string vpn_ip4;
    std::string vpn_ip6;
    std::string vpn_mtu;
    std::string gateway4;
    std::string gateway6;
    std::string client_ip;
    std::string tun_name;
};

struct InterfaceStats
{
    long long bytes_in = 0;
    long long bytes_out = 0;
    long long packets_in = 0;
    long long packets_out = 0;
    long long errors_in = 0;
    long long errors_out = 0;
};

struct Stats
{
    long long bytes_in = 0;
    long long bytes_out = 0;
    long long packets_in = 0;
    long long packets_out = 0;
    int last_packet_received = -1;
    InterfaceStats tun;
};

struct Version
{
    std::string core;
    std::string platform;
    std::string copyright;
};

Version version();
MergeResult merge_profile_file(const std::string &path);
EvalResult eval_config(const Config &config);
bool parse_dynamic_challenge(const std::string &cookie, DynamicChallenge &challenge);

// What the VPN server pushed for the tunnel.
struct TunnelSetup
{
    int mtu = 1500;
    std::string ip4; // empty when the tunnel has no IPv4 address
    int prefix4 = 32;
    std::string ip6;
    int prefix6 = 128;
    std::vector<std::string> dns_servers;
    std::vector<std::string> search_domains;
    std::vector<std::string> routes; // CIDR, IPv4 and IPv6
    bool redirect_all = false;
};

// Where the tunnel's packets go instead of a utun interface.
class TunnelBackend
{
  public:
    // Takes one IP packet for the tunnel. Runs on the io_context thread.
    using PacketSink = std::function<void(const std::uint8_t *data, std::size_t size)>;

    virtual ~TunnelBackend() = default;

    // Throws std::runtime_error with a user-readable message.
    virtual void start(asio::io_context &io, const TunnelSetup &setup, PacketSink sink) = 0;

    // One IP packet that arrived through the tunnel.
    virtual void input(const std::uint8_t *data, std::size_t size) = 0;

    // Safe to call twice.
    virtual void stop() = 0;
};

using BackendFactory = std::function<std::unique_ptr<TunnelBackend>()>;

// One connection lifetime. Called from the core's threads.
class SessionObserver
{
  public:
    virtual ~SessionObserver() = default;
    virtual void on_event(const Event &event) = 0;
    virtual void on_log(const std::string &line) = 0;
};

class Session
{
  public:
    explicit Session(SessionObserver &observer);
    ~Session();

    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    // Before run(): the factory makes the backend that gets the tunnel's
    // packets. Without one, the session creates a utun interface (needs root).
    void set_backend_factory(BackendFactory backend_factory);

    EvalResult eval_config(const Config &config);
    Status provide_credentials(const Credentials &credentials);

    // Blocks until the session ends. A fatal event counts as an error here,
    // as the core reports most fatal errors only as events.
    Status run();

    void stop();
    void pause(const std::string &reason);
    void resume();
    void reconnect(int seconds);
    void send_cr_response(const std::string &response);

    ConnectionInfo connection_info();
    Stats stats();

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace libovpn::core
