#include "tunnel.hpp"

#include <chrono>
#include <memory>

namespace helper {

namespace {

constexpr std::size_t kMaxLogLines = 2000;

std::int64_t now_seconds()
{
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

// Takes ownership of a string returned by libopenvpn.
json take_json(char *text)
{
    std::unique_ptr<char, decltype(&ovpn_string_free)> owned(text, ovpn_string_free);
    if (!owned)
        throw std::bad_alloc();
    return json::parse(owned.get());
}

bool starts_with(const std::string &text, const std::string &prefix)
{
    return text.compare(0, prefix.size(), prefix) == 0;
}

// INFO events with these prefixes are authentication requests from the
// server that the user has to complete while the session is AUTH_PENDING.
json pending_auth_from_info(const std::string &info)
{
    if (starts_with(info, "WEB_AUTH:"))
    {
        // WEB_AUTH:<flags>:<url>
        const auto separator = info.find(':', 9);
        if (separator != std::string::npos)
        {
            return {{"kind", "web"},
                    {"flags", info.substr(9, separator - 9)},
                    {"url", info.substr(separator + 1)}};
        }
    }
    if (starts_with(info, "OPEN_URL:"))
        return {{"kind", "web"}, {"flags", ""}, {"url", info.substr(9)}};
    if (starts_with(info, "CR_TEXT:"))
    {
        // CR_TEXT:<flags>:<prompt>, flag "E" means the response may be echoed.
        const auto separator = info.find(':', 8);
        if (separator != std::string::npos)
        {
            const std::string flags = info.substr(8, separator - 8);
            return {{"kind", "challenge"},
                    {"echo", flags.find('E') != std::string::npos},
                    {"text", info.substr(separator + 1)}};
        }
    }
    return nullptr;
}

} // namespace

Tunnel::~Tunnel()
{
    disconnect();
}

json Tunnel::connect(const json &request)
{
    auto config = request.find("config");
    if (config == request.end() || !config->is_object())
        throw CommandError("invalid_request", "missing config object");

    std::unique_lock<std::mutex> lock(mutex_);
    if (session_)
        ovpn_session_stop(session_);
    stop_requested_ = true;
    join_worker(lock);

    const ovpn_callbacks callbacks{this, &Tunnel::on_event_thunk, &Tunnel::on_log_thunk};
    char *error_text = nullptr;
    const std::string config_text = config->dump();
    ovpn_session *session = ovpn_session_create(config_text.c_str(), callbacks, &error_text);
    if (!session)
    {
        const json error = error_text ? take_json(error_text) : json{{"message", "could not create session"}};
        throw CommandError(error.value("status", "CONFIG_ERROR"), error.value("message", "invalid profile"));
    }

    session_ = session;
    stop_requested_ = false;
    profile_id_ = request.value("profile_id", "");
    connected_at_ = 0;
    connection_ = nullptr;
    error_ = nullptr;
    pending_auth_ = nullptr;
    last_event_ = nullptr;
    set_state_locked("connecting");
    const std::uint64_t generation = ++generation_;
    worker_running_ = true;
    worker_ = std::thread(&Tunnel::run_session, this, session, generation);
    json result = status_locked();
    lock.unlock();

    broadcast_status();
    return result;
}

void Tunnel::disconnect()
{
    std::unique_lock<std::mutex> lock(mutex_);
    if (!worker_running_ && !worker_.joinable())
        return;
    stop_requested_ = true;
    if (session_)
    {
        set_state_locked("disconnecting");
        ovpn_session_stop(session_);
        lock.unlock();
        broadcast_status();
        lock.lock();
    }
    join_worker(lock);
}

void Tunnel::pause(const std::string &reason)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!session_)
        throw CommandError("not_connected", "no active session");
    ovpn_session_pause(session_, reason.c_str());
}

void Tunnel::resume()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!session_)
        throw CommandError("not_connected", "no active session");
    ovpn_session_resume(session_);
}

void Tunnel::reconnect(int seconds)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!session_)
        throw CommandError("not_connected", "no active session");
    ovpn_session_reconnect(session_, seconds);
}

void Tunnel::send_cr_response(const std::string &response)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!session_)
            throw CommandError("not_connected", "no active session");
        ovpn_session_send_cr_response(session_, response.c_str());
        pending_auth_ = nullptr;
    }
    broadcast_status();
}

json Tunnel::status()
{
    std::lock_guard<std::mutex> lock(mutex_);
    json result = status_locked();
    if (session_ && state_ == "connected")
        result["stats"] = take_json(ovpn_session_stats(session_));
    return result;
}

json Tunnel::logs(std::uint64_t after_seq)
{
    std::lock_guard<std::mutex> lock(log_mutex_);
    json lines = json::array();
    for (const auto &[seq, line] : log_lines_)
    {
        if (seq > after_seq)
            lines.push_back({{"seq", seq}, {"line", line}});
    }
    return {{"lines", lines}, {"last_seq", log_seq_}};
}

int Tunnel::subscribe(Listener listener)
{
    std::lock_guard<std::mutex> lock(listener_mutex_);
    const int token = next_listener_++;
    listeners_.emplace(token, std::move(listener));
    return token;
}

void Tunnel::unsubscribe(int token)
{
    std::lock_guard<std::mutex> lock(listener_mutex_);
    listeners_.erase(token);
}

void Tunnel::set_log_file(const std::string &path)
{
    std::lock_guard<std::mutex> lock(log_mutex_);
    if (log_file_.is_open())
        log_file_.close();
    if (!path.empty())
        log_file_.open(path, std::ios::app);
}

void Tunnel::on_event_thunk(void *context, const char *event_json)
{
    static_cast<Tunnel *>(context)->handle_event(json::parse(event_json));
}

void Tunnel::on_log_thunk(void *context, const char *line)
{
    static_cast<Tunnel *>(context)->handle_log(line);
}

void Tunnel::handle_event(const json &event)
{
    json augmented = event;
    const std::string name = event.value("name", "");
    const std::string info = event.value("info", "");

    if (name == "DYNAMIC_CHALLENGE")
    {
        json challenge = take_json(ovpn_parse_dynamic_challenge(info.c_str()));
        challenge.erase("ok");
        challenge["cookie"] = info;
        augmented["challenge"] = challenge;
    }

    bool status_changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        last_event_ = augmented;
        const std::string previous = state_;

        if (name == "CONNECTED")
        {
            connection_ = event.value("connection", json(nullptr));
            connected_at_ = now_seconds();
            pending_auth_ = nullptr;
            error_ = nullptr;
            set_state_locked("connected");
        }
        else if (name == "RECONNECTING")
        {
            set_state_locked("reconnecting");
        }
        else if (name == "PAUSE")
        {
            set_state_locked("paused");
        }
        else if (name == "RESUME")
        {
            set_state_locked("reconnecting");
        }
        else if (name == "AUTH_PENDING")
        {
            set_state_locked("authenticating");
        }
        else if (name == "INFO")
        {
            json pending = pending_auth_from_info(info);
            if (!pending.is_null())
            {
                pending_auth_ = pending;
                status_changed = true;
            }
        }
        else if (name == "DYNAMIC_CHALLENGE")
        {
            error_ = {{"name", name}, {"message", "the server requires an additional response"}, {"challenge", augmented["challenge"]}};
            status_changed = true;
        }
        else if (event.value("fatal", false))
        {
            error_ = {{"name", name}, {"message", info.empty() ? name : info}};
            status_changed = true;
        }

        status_changed = status_changed || previous != state_;
    }

    broadcast({{"type", "event"}, {"event", augmented}});
    if (status_changed)
        broadcast_status();
}

void Tunnel::handle_log(const std::string &line)
{
    std::uint64_t seq;
    {
        std::lock_guard<std::mutex> lock(log_mutex_);
        seq = ++log_seq_;
        log_lines_.emplace_back(seq, line);
        while (log_lines_.size() > kMaxLogLines)
            log_lines_.pop_front();
        if (log_file_.is_open())
            log_file_ << line << '\n' << std::flush;
    }
    broadcast({{"type", "log"}, {"seq", seq}, {"line", line}});
}

void Tunnel::run_session(ovpn_session *session, std::uint64_t generation)
{
    json result;
    try
    {
        result = take_json(ovpn_session_run(session));
    }
    catch (const std::exception &e)
    {
        result = {{"ok", false}, {"message", e.what()}};
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        session_ = nullptr;
        ovpn_session_destroy(session);
        if (generation == generation_)
        {
            connection_ = nullptr;
            connected_at_ = 0;
            pending_auth_ = nullptr;
            if (!result.value("ok", false) && error_.is_null())
                error_ = {{"name", result.value("status", "ERROR")}, {"message", result.value("message", "")}};
            set_state_locked(!stop_requested_ && !error_.is_null() ? "failed" : "idle");
        }
        worker_running_ = false;
    }
    idle_.notify_all();
    broadcast_status();
}

void Tunnel::join_worker(std::unique_lock<std::mutex> &lock)
{
    idle_.wait(lock, [this] { return !worker_running_; });
    if (worker_.joinable())
    {
        std::thread worker = std::move(worker_);
        lock.unlock();
        worker.join();
        lock.lock();
    }
}

json Tunnel::status_locked() const
{
    return {
        {"state", state_},
        {"profile_id", profile_id_.empty() ? json(nullptr) : json(profile_id_)},
        {"state_since", state_since_},
        {"connected_at", connected_at_ ? json(connected_at_) : json(nullptr)},
        {"connection", connection_},
        {"error", error_},
        {"pending_auth", pending_auth_},
        {"last_event", last_event_},
    };
}

void Tunnel::set_state_locked(const std::string &state)
{
    if (state_ == state)
        return;
    state_ = state;
    state_since_ = now_seconds();
}

void Tunnel::broadcast(const json &message)
{
    std::map<int, Listener> listeners;
    {
        std::lock_guard<std::mutex> lock(listener_mutex_);
        listeners = listeners_;
    }
    for (const auto &[token, listener] : listeners)
        listener(message);
}

void Tunnel::broadcast_status()
{
    json current;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        current = status_locked();
    }
    broadcast({{"type", "state"}, {"status", current}});
}

} // namespace helper
