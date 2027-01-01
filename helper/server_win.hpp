#pragma once

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "tunnel.hpp"

namespace helper {

struct ServerOptions
{
    std::string pipe_name;
    std::string state_directory;
    // When empty, restricts the Named Pipe DACL to the current process's user SID + SYSTEM.
    // When running as a LocalSystem Windows Service, set this to the installing user's SID.
    std::string allowed_user_sid;
};

// Serves newline-delimited UTF-8 JSON over a Windows Named Pipe restricted to
// the current user and SYSTEM.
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
    ~Server();

    Server(const Server &) = delete;
    Server &operator=(const Server &) = delete;

    // Blocks until stop() is called.
    int run();
    void stop();

  private:
    void handle_connection(void *pipe_handle);
    json dispatch(const json &request);
    void stream_subscription(void *pipe_handle);
    void join_clients();

    ServerOptions options_;
    Tunnel &tunnel_;
    void *stop_event_ = nullptr;
    std::atomic<bool> stopping_{false};
    std::mutex clients_mutex_;
    std::vector<std::thread> clients_;
};

} // namespace helper
