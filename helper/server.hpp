#pragma once

#include <atomic>
#include <string>
#include <sys/types.h>

#include "sysproxy.hpp"
#include "tunnel.hpp"

namespace helper {

struct ServerOptions
{
    std::string socket_path;
    std::string state_directory;
    uid_t owner_uid = 0;
    gid_t owner_gid = 0;
};

// Serves newline-delimited JSON over a Unix socket that only the owning user
// (and root) may use.
//
// Request:  {"id": "...", "command": "status", ...}
// Response: {"id": "...", "ok": true, "data": {...}}
//           {"id": "...", "ok": false, "error": {"code": "...", "message": "..."}}
//
// After a successful "subscribe" response the connection becomes a one-way
// stream of Tunnel listener messages until the client closes it.
//
// "system_proxy" (root only) works the same way: the system proxy settings
// stay applied for as long as that connection stays open, or until it sends
// {"command": "system_proxy_off"}, so they cannot outlive a crashed app.
class Server
{
  public:
    Server(ServerOptions options, Tunnel &tunnel);

    // Blocks until stop() is called.
    int run();
    void stop();

  private:
    void handle_connection(int fd);
    json dispatch(const json &request);
    void stream_subscription(int fd);
    void hold_system_proxy(int fd, std::string &buffer, const json &request, const json &id);

    ServerOptions options_;
    Tunnel &tunnel_;
    SystemProxy system_proxy_;
    std::atomic<int> system_proxy_lease_{0};
    int listen_fd_ = -1;
    // stop() writes here to wake the accept loop; shutdown() on a listening
    // socket does not interrupt accept() on macOS.
    int wake_pipe_[2] = {-1, -1};
    std::atomic<bool> stopping_{false};
};

} // namespace helper
