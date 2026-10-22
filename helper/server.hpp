#pragma once

#include <atomic>
#include <string>
#include <sys/types.h>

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

    ServerOptions options_;
    Tunnel &tunnel_;
    int listen_fd_ = -1;
    // stop() writes here to wake the accept loop; shutdown() on a listening
    // socket does not interrupt accept() on macOS.
    int wake_pipe_[2] = {-1, -1};
    std::atomic<bool> stopping_{false};
};

} // namespace helper
