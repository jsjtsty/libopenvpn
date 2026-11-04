#pragma once

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "libopenvpn.h"
#include "async_log.hpp"

namespace helper {

using nlohmann::json;

struct CommandError : std::runtime_error
{
    CommandError(std::string code, const std::string &message)
        : std::runtime_error(message), code(std::move(code))
    {
    }
    std::string code;
};

// Owns at most one OpenVPN session and tracks its state for clients.
//
// Messages delivered to listeners:
//   {"type": "state", "status": {...}}         whenever status() changes
//   {"type": "event", "event": {...}}          every OpenVPN core event
//   {"type": "log", "seq": 12, "line": "..."}  every core log line
class Tunnel
{
  public:
    using Listener = std::function<void(const json &)>;

    Tunnel() = default;
    ~Tunnel();

    Tunnel(const Tunnel &) = delete;
    Tunnel &operator=(const Tunnel &) = delete;

    // Starts a session in the background, replacing any active one.
    // request: {"profile_id": "...", "config": {<libopenvpn config>}}
    json connect(const json &request);
    // Stops the active session and waits for routes and DNS to be restored.
    void disconnect();
    void pause(const std::string &reason);
    void resume();
    void reconnect(int seconds);
    void send_cr_response(const std::string &response);

    json status();
    json logs(std::uint64_t after_seq);

    int subscribe(Listener listener);
    void unsubscribe(int token);

    // Mirrors log lines into a file; an empty path turns it off.
    void set_log_file(const std::string &path);

  private:
    static void on_event_thunk(void *context, const char *event_json);
    static void on_log_thunk(void *context, const char *line);

    void handle_event(const json &event);
    void handle_log(const std::string &line);
    void run_session(ovpn_session *session, std::uint64_t generation);
    void join_worker(std::unique_lock<std::mutex> &lock);
    json status_locked() const;
    void set_state_locked(const std::string &state);
    void broadcast(const json &message);
    void broadcast_status();

    std::mutex mutex_;
    std::condition_variable idle_;
    ovpn_session *session_ = nullptr;
    std::thread worker_;
    bool worker_running_ = false;
    std::uint64_t generation_ = 0;
    bool stop_requested_ = false;

    std::string state_ = "idle";
    std::string profile_id_;
    std::int64_t state_since_ = 0;
    std::int64_t connected_at_ = 0;
    json connection_ = nullptr;
    json error_ = nullptr;
    json pending_auth_ = nullptr;
    json last_event_ = nullptr;

    std::mutex log_mutex_;
    std::deque<std::pair<std::uint64_t, std::string>> log_lines_;
    std::uint64_t log_seq_ = 0;
    AsyncLog log_file_;

    std::mutex listener_mutex_;
    std::map<int, Listener> listeners_;
    int next_listener_ = 1;
};

} // namespace helper
