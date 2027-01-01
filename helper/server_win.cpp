#include "server_win.hpp"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <memory>

namespace helper {

namespace {

constexpr std::size_t kMaxRequestBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxQueuedMessages = 4096;
constexpr DWORD kPipeBufferBytes = 64 * 1024;

std::wstring utf8_to_wide(const std::string &text)
{
    if (text.empty())
        return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0)
        return {};
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), needed);
    return wide;
}

std::string current_user_sid_string()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return {};

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0)
    {
        CloseHandle(token);
        return {};
    }
    std::vector<BYTE> buffer(needed);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed))
    {
        CloseHandle(token);
        return {};
    }
    CloseHandle(token);

    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    LPSTR sid_text = nullptr;
    if (!ConvertSidToStringSidA(user->User.Sid, &sid_text) || !sid_text)
        return {};
    std::string result(sid_text);
    LocalFree(sid_text);
    return result;
}

struct SecurityDescriptorHolder
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};

    bool init_allowed_user_and_system(const std::string &explicit_user_sid)
    {
        const std::string user_sid = explicit_user_sid.empty() ? current_user_sid_string() : explicit_user_sid;
        std::wstring sddl = L"D:P(A;;GA;;;SY)";
        if (!user_sid.empty())
            sddl += L"(A;;GA;;;" + utf8_to_wide(user_sid) + L")";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
            return false;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        return true;
    }

    ~SecurityDescriptorHolder()
    {
        if (sd)
            LocalFree(sd);
    }
};

struct HandleCloser
{
    void operator()(HANDLE h) const noexcept
    {
        if (h && h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};

using UniqueHandle = std::unique_ptr<void, HandleCloser>;

bool overlapped_write_all(HANDLE pipe, HANDLE stop_event, const char *data, std::size_t size)
{
    UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event)
        return false;

    std::size_t offset = 0;
    while (offset < size)
    {
        ResetEvent(event.get());
        OVERLAPPED ov{};
        ov.hEvent = event.get();
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(size - offset, kPipeBufferBytes));
        DWORD written = 0;
        const BOOL ok = WriteFile(pipe, data + offset, chunk, &written, &ov);
        if (!ok)
        {
            const DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING)
                return false;
            HANDLE waits[2] = {event.get(), stop_event};
            const DWORD count = stop_event ? 2 : 1;
            const DWORD wait = WaitForMultipleObjects(count, waits, FALSE, INFINITE);
            if (wait != WAIT_OBJECT_0)
            {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &written, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &written, FALSE))
                return false;
        }
        if (written == 0)
            return false;
        offset += written;
    }
    return true;
}

bool write_line(HANDLE pipe, HANDLE stop_event, const json &message)
{
    std::string line = message.dump(-1, ' ', false, json::error_handler_t::replace);
    line.push_back('\n');
    return overlapped_write_all(pipe, stop_event, line.data(), line.size());
}

bool read_line(HANDLE pipe, HANDLE stop_event, std::string &buffer, std::string &line)
{
    UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event)
        return false;

    for (;;)
    {
        const auto newline = buffer.find('\n');
        if (newline != std::string::npos)
        {
            line = buffer.substr(0, newline);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            buffer.erase(0, newline + 1);
            return true;
        }
        if (buffer.size() > kMaxRequestBytes)
            return false;

        ResetEvent(event.get());
        OVERLAPPED ov{};
        ov.hEvent = event.get();
        char chunk[16384];
        DWORD read = 0;
        const BOOL ok = ReadFile(pipe, chunk, sizeof(chunk), &read, &ov);
        if (!ok)
        {
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING)
            {
                HANDLE waits[2] = {event.get(), stop_event};
                const DWORD count = stop_event ? 2 : 1;
                const DWORD wait = WaitForMultipleObjects(count, waits, FALSE, INFINITE);
                if (wait != WAIT_OBJECT_0)
                {
                    CancelIoEx(pipe, &ov);
                    GetOverlappedResult(pipe, &ov, &read, TRUE);
                    return false;
                }
                if (!GetOverlappedResult(pipe, &ov, &read, FALSE))
                    return false;
            }
            else
            {
                return false;
            }
        }
        if (read == 0)
            return false;
        buffer.append(chunk, static_cast<std::size_t>(read));
    }
}

json error_response(const json &id, const std::string &code, const std::string &message)
{
    return {{"id", id}, {"ok", false}, {"error", {{"code", code}, {"message", message}}}};
}

} // namespace

Server::Server(ServerOptions options, Tunnel &tunnel)
    : options_(std::move(options)), tunnel_(tunnel)
{
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

Server::~Server()
{
    stop();
    join_clients();
    if (stop_event_)
        CloseHandle(static_cast<HANDLE>(stop_event_));
}

int Server::run()
{
    if (!stop_event_)
    {
        std::cerr << "failed to create stop event\n";
        return 1;
    }

    const std::wstring wide_pipe = utf8_to_wide(options_.pipe_name);
    if (wide_pipe.empty())
    {
        std::cerr << "empty pipe name\n";
        return 1;
    }

    SecurityDescriptorHolder security;
    if (!security.init_allowed_user_and_system(options_.allowed_user_sid))
    {
        std::cerr << "failed to build pipe security descriptor: " << GetLastError() << "\n";
        return 1;
    }

    UniqueHandle connect_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!connect_event)
    {
        std::cerr << "failed to create connect event\n";
        return 1;
    }

    while (!stopping_)
    {
        HANDLE pipe = CreateNamedPipeW(
            wide_pipe.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            kPipeBufferBytes,
            kPipeBufferBytes,
            0,
            &security.sa);
        if (pipe == INVALID_HANDLE_VALUE)
        {
            std::cerr << "CreateNamedPipeW failed: " << GetLastError() << "\n";
            return 1;
        }

        ResetEvent(connect_event.get());
        OVERLAPPED ov{};
        ov.hEvent = connect_event.get();
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        if (!connected)
        {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED)
            {
                connected = TRUE;
            }
            else if (err == ERROR_IO_PENDING)
            {
                HANDLE waits[2] = {connect_event.get(), static_cast<HANDLE>(stop_event_)};
                const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (wait == WAIT_OBJECT_0)
                {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE);
                }
                else
                {
                    CancelIoEx(pipe, &ov);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(pipe);
                    break;
                }
            }
            else
            {
                CloseHandle(pipe);
                if (stopping_)
                    break;
                std::cerr << "ConnectNamedPipe failed: " << err << "\n";
                continue;
            }
        }

        if (!connected)
        {
            CloseHandle(pipe);
            continue;
        }

        std::lock_guard<std::mutex> lock(clients_mutex_);
        clients_.emplace_back(&Server::handle_connection, this, pipe);
    }

    join_clients();
    return 0;
}

void Server::stop()
{
    stopping_ = true;
    if (stop_event_)
        SetEvent(static_cast<HANDLE>(stop_event_));
}

void Server::join_clients()
{
    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        to_join.swap(clients_);
    }
    for (auto &t : to_join)
    {
        if (t.joinable())
            t.join();
    }
}

void Server::handle_connection(void *pipe_handle)
{
    HANDLE pipe = static_cast<HANDLE>(pipe_handle);
    HANDLE stop_event = static_cast<HANDLE>(stop_event_);

    std::string buffer;
    std::string line;
    while (!stopping_ && read_line(pipe, stop_event, buffer, line))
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
            write_line(pipe, stop_event, error_response(nullptr, "invalid_json", e.what()));
            break;
        }
        const json id = request.value("id", json(nullptr));

        if (request.value("command", "") == "subscribe")
        {
            if (write_line(pipe, stop_event, {{"id", id}, {"ok", true}, {"data", {{"status", tunnel_.status()}}}}))
                stream_subscription(pipe);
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
        if (!write_line(pipe, stop_event, response))
            break;
    }

    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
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
        tunnel_.set_log_file(enabled ? options_.state_directory + "\\helper.log" : "");
        return json::object();
    }
    throw CommandError("unknown_command", "unknown command: " + command);
}

void Server::stream_subscription(void *pipe_handle)
{
    HANDLE pipe = static_cast<HANDLE>(pipe_handle);
    HANDLE stop_event = static_cast<HANDLE>(stop_event_);

    struct Queue
    {
        std::mutex mutex;
        std::condition_variable ready;
        std::deque<json> messages;
        bool overflowed = false;
    };
    auto queue = std::make_shared<Queue>();

    const int token = tunnel_.subscribe([queue](const json &message) {
        std::lock_guard<std::mutex> lock(queue->mutex);
        if (queue->messages.size() >= kMaxQueuedMessages)
            queue->overflowed = true;
        else
            queue->messages.push_back(message);
        queue->ready.notify_one();
    });

    std::atomic<bool> closed{false};
    UniqueHandle watcher_done(CreateEventW(nullptr, TRUE, FALSE, nullptr));

    // Detect client disconnect while streaming.
    std::thread watcher([pipe, stop_event, done = watcher_done.get(), &closed, queue] {
        UniqueHandle read_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (read_event)
        {
            char byte = 0;
            for (;;)
            {
                ResetEvent(read_event.get());
                OVERLAPPED ov{};
                ov.hEvent = read_event.get();
                DWORD read = 0;
                const BOOL ok = ReadFile(pipe, &byte, 1, &read, &ov);
                if (!ok)
                {
                    const DWORD err = GetLastError();
                    if (err == ERROR_IO_PENDING)
                    {
                        HANDLE waits[3] = {read_event.get(), done, stop_event};
                        const DWORD wait = WaitForMultipleObjects(3, waits, FALSE, INFINITE);
                        if (wait != WAIT_OBJECT_0)
                        {
                            CancelIoEx(pipe, &ov);
                            GetOverlappedResult(pipe, &ov, &read, TRUE);
                            break;
                        }
                        if (!GetOverlappedResult(pipe, &ov, &read, FALSE) || read == 0)
                            break;
                    }
                    else
                    {
                        break;
                    }
                }
                else if (read == 0)
                {
                    break;
                }
            }
        }
        closed = true;
        queue->ready.notify_one();
    });

    for (;;)
    {
        std::deque<json> batch;
        {
            std::unique_lock<std::mutex> lock(queue->mutex);
            queue->ready.wait(lock, [&] {
                return closed || stopping_ || queue->overflowed || !queue->messages.empty();
            });
            if (closed || stopping_ || queue->overflowed)
                break;
            batch.swap(queue->messages);
        }
        bool ok = true;
        for (const auto &message : batch)
        {
            if (!(ok = write_line(pipe, stop_event, message)))
                break;
        }
        if (!ok)
            break;
    }

    tunnel_.unsubscribe(token);
    if (watcher_done)
        SetEvent(watcher_done.get());
    watcher.join();
}

} // namespace helper
