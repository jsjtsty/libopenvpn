#include "server.hpp"

#include <cerrno>
#include <cstring>
#include <deque>
#include <iostream>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace helper {

namespace {

constexpr std::size_t kMaxRequestBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxQueuedMessages = 4096;

bool write_line(int fd, const json &message)
{
    std::string line = message.dump(-1, ' ', false, json::error_handler_t::replace);
    line.push_back('\n');
    const char *data = line.data();
    std::size_t remaining = line.size();
    while (remaining > 0)
    {
        const ssize_t written = ::write(fd, data, remaining);
        if (written < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        data += written;
        remaining -= static_cast<std::size_t>(written);
    }
    return true;
}

// Reads one line into `line`. Returns false on EOF, error, or oversize input.
bool read_line(int fd, std::string &buffer, std::string &line)
{
    for (;;)
    {
        const auto newline = buffer.find('\n');
        if (newline != std::string::npos)
        {
            line = buffer.substr(0, newline);
            buffer.erase(0, newline + 1);
            return true;
        }
        if (buffer.size() > kMaxRequestBytes)
            return false;
        char chunk[16384];
        const ssize_t count = ::read(fd, chunk, sizeof(chunk));
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        buffer.append(chunk, static_cast<std::size_t>(count));
    }
}

json error_response(const json &id, const std::string &code, const std::string &message)
{
    return {{"id", id}, {"ok", false}, {"error", {{"code", code}, {"message", message}}}};
}

} // namespace

Server::Server(ServerOptions options, Tunnel &tunnel)
    : options_(std::move(options)), tunnel_(tunnel), system_proxy_(options_.state_directory)
{
}

int Server::run()
{
    // Undo what a helper that was killed left applied.
    system_proxy_.recover();

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (options_.socket_path.size() >= sizeof(address.sun_path))
    {
        std::cerr << "socket path too long\n";
        return 1;
    }
    std::strncpy(address.sun_path, options_.socket_path.c_str(), sizeof(address.sun_path) - 1);

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
    {
        std::perror("socket");
        return 1;
    }
    ::unlink(options_.socket_path.c_str());
    // Create the socket inaccessible, then hand it to the owning user.
    const mode_t previous_umask = ::umask(0177);
    const int bound = ::bind(listen_fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address));
    ::umask(previous_umask);
    if (bound < 0)
    {
        std::perror("bind");
        return 1;
    }
    if (::chown(options_.socket_path.c_str(), options_.owner_uid, options_.owner_gid) < 0
        || ::chmod(options_.socket_path.c_str(), 0600) < 0)
    {
        std::perror("chown/chmod socket");
        return 1;
    }
    if (::listen(listen_fd_, 16) < 0)
    {
        std::perror("listen");
        return 1;
    }

    if (::pipe(wake_pipe_) < 0)
    {
        std::perror("pipe");
        return 1;
    }

    while (!stopping_)
    {
        pollfd fds[2] = {{listen_fd_, POLLIN, 0}, {wake_pipe_[0], POLLIN, 0}};
        if (::poll(fds, 2, -1) < 0)
        {
            if (errno == EINTR)
                continue;
            std::perror("poll");
            return 1;
        }
        if (stopping_ || (fds[1].revents & POLLIN))
            break;
        if (!(fds[0].revents & POLLIN))
            continue;

        const int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0)
        {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (stopping_)
                break;
            std::perror("accept");
            return 1;
        }

        uid_t peer_uid = 0;
        gid_t peer_gid = 0;
        if (::getpeereid(client, &peer_uid, &peer_gid) < 0
            || (peer_uid != 0 && peer_uid != options_.owner_uid))
        {
            ::close(client);
            continue;
        }
        int no_sigpipe = 1;
        ::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
        std::thread(&Server::handle_connection, this, client).detach();
    }

    ::unlink(options_.socket_path.c_str());
    return 0;
}

void Server::stop()
{
    stopping_ = true;
    if (wake_pipe_[1] >= 0)
    {
        const char byte = 0;
        (void)!::write(wake_pipe_[1], &byte, 1);
    }
}

void Server::handle_connection(int fd)
{
    std::string buffer;
    std::string line;
    while (read_line(fd, buffer, line))
    {
        if (line.empty())
            continue;

        json request;
        try
        {
            request = json::parse(line);
        }
        catch (const std::exception &e)
        {
            write_line(fd, error_response(nullptr, "invalid_json", e.what()));
            break;
        }
        const json id = request.value("id", json(nullptr));

        if (request.value("command", "") == "subscribe")
        {
            if (write_line(fd, {{"id", id}, {"ok", true}, {"data", {{"status", tunnel_.status()}}}}))
                stream_subscription(fd);
            break;
        }

        if (request.value("command", "") == "system_proxy")
        {
            hold_system_proxy(fd, buffer, request, id);
            break;
        }

        json response;
        try
        {
            response = {{"id", id}, {"ok", true}, {"data", dispatch(request)}};
        }
        catch (const CommandError &e)
        {
            response = error_response(id, e.code, e.what());
        }
        catch (const std::exception &e)
        {
            response = error_response(id, "internal_error", e.what());
        }
        if (!write_line(fd, response))
            break;
    }
    ::close(fd);
}

json Server::dispatch(const json &request)
{
    const std::string command = request.value("command", "");

    if (command == "version")
    {
        std::unique_ptr<char, decltype(&ovpn_string_free)> info(ovpn_version(), ovpn_string_free);
        json result = json::parse(info.get());
        result["version"] = HELPER_VERSION;
        result["api"] = OVPN_API_VERSION;
        return result;
    }
    if (command == "status")
        return tunnel_.status();
    if (command == "connect")
        return tunnel_.connect(request);
    if (command == "disconnect" || command == "cleanup")
    {
        tunnel_.disconnect();
        return tunnel_.status();
    }
    if (command == "pause")
    {
        tunnel_.pause(request.value("reason", "user"));
        return json::object();
    }
    if (command == "resume")
    {
        tunnel_.resume();
        return json::object();
    }
    if (command == "reconnect")
    {
        tunnel_.reconnect(request.value("seconds", 0));
        return json::object();
    }
    if (command == "cr_response")
    {
        tunnel_.send_cr_response(request.value("response", ""));
        return json::object();
    }
    if (command == "logs")
        return tunnel_.logs(request.value("after", std::uint64_t{0}));
    if (command == "set_logging")
    {
        const bool enabled = request.value("enabled", false);
        tunnel_.set_log_file(enabled ? options_.state_directory + "/helper.log" : "");
        return json::object();
    }
    throw CommandError("unknown_command", "unknown command: " + command);
}

void Server::hold_system_proxy(int fd, std::string &buffer, const json &request, const json &id)
{
    int lease = 0;
    try
    {
        const json result = system_proxy_.apply(request);
        lease = ++system_proxy_lease_;
        if (!write_line(fd, {{"id", id}, {"ok", true}, {"data", result}}))
        {
            if (lease == system_proxy_lease_)
                system_proxy_.restore();
            return;
        }
    }
    catch (const CommandError &e)
    {
        write_line(fd, error_response(id, e.code, e.what()));
        return;
    }
    catch (const std::exception &e)
    {
        write_line(fd, error_response(id, "system_proxy_failed", e.what()));
        return;
    }

    // Held until the client closes the connection or asks to release.
    std::string line;
    while (read_line(fd, buffer, line))
    {
        try
        {
            if (!line.empty() && json::parse(line).value("command", "") == "system_proxy_off")
                break;
        }
        catch (const std::exception &)
        {
        }
    }
    // A newer lease owns the settings now.
    if (lease == system_proxy_lease_)
        system_proxy_.restore();
    write_line(fd, {{"id", id}, {"ok", true}, {"data", json::object()}});
}

void Server::stream_subscription(int fd)
{
    struct Queue
    {
        std::mutex mutex;
        std::condition_variable ready;
        std::deque<json> messages;
        bool overflowed = false;
    };
    auto queue = std::make_shared<Queue>();

    // The listener runs on the session thread, so it only queues.
    const int token = tunnel_.subscribe([queue](const json &message)
                                        {
        std::lock_guard<std::mutex> lock(queue->mutex);
        if (queue->messages.size() >= kMaxQueuedMessages)
            queue->overflowed = true;
        else
            queue->messages.push_back(message);
        queue->ready.notify_one(); });

    // Detect the client hanging up while we wait for messages.
    std::atomic<bool> closed{false};
    std::thread watcher([fd, &closed, queue]
                        {
        char byte;
        while (::read(fd, &byte, 1) > 0)
        {
        }
        closed = true;
        queue->ready.notify_one(); });

    for (;;)
    {
        std::deque<json> batch;
        {
            std::unique_lock<std::mutex> lock(queue->mutex);
            queue->ready.wait(lock, [&]
                              { return closed || stopping_ || queue->overflowed || !queue->messages.empty(); });
            if (closed || stopping_ || queue->overflowed)
                break;
            batch.swap(queue->messages);
        }
        bool ok = true;
        for (const auto &message : batch)
        {
            if (!(ok = write_line(fd, message)))
                break;
        }
        if (!ok)
            break;
    }

    tunnel_.unsubscribe(token);
    ::shutdown(fd, SHUT_RDWR);
    watcher.join();
}

} // namespace helper
