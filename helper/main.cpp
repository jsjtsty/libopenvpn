#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <memory>
#include <pthread.h>
#include <readpassphrase.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "server.hpp"
#include "tunnel.hpp"

using helper::json;

namespace {

void usage()
{
    std::cerr << "Usage:\n"
                 "  nulopenconnect-helper version\n"
                 "  nulopenconnect-helper info\n"
                 "  nulopenconnect-helper serve <socket> <state-dir> <uid> <gid> [--parent PID]\n"
                 "  nulopenconnect-helper eval <profile.ovpn>\n"
                 "  nulopenconnect-helper merge-profile <profile.ovpn>   (JSON on stdout)\n"
                 "  nulopenconnect-helper eval-profile                   (JSON request on stdin, JSON on stdout)\n"
                 "  nulopenconnect-helper connect <profile.ovpn> [--username NAME]\n";
}

json take_json(char *text)
{
    std::unique_ptr<char, decltype(&ovpn_string_free)> owned(text, ovpn_string_free);
    return json::parse(owned.get());
}

// Blocks SIGINT/SIGTERM in every thread and calls `handler` from a dedicated
// thread when one arrives.
template <typename Handler>
std::thread start_signal_thread(Handler handler)
{
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    std::signal(SIGPIPE, SIG_IGN);
    return std::thread([signals, handler]() mutable
                       {
        int signal = 0;
        sigwait(&signals, &signal);
        handler(); });
}

json load_profile(const std::string &path)
{
    json merged = take_json(ovpn_merge_profile_file(path.c_str()));
    if (!merged.value("ok", false))
        throw std::runtime_error("cannot read profile: " + merged.value("message", "") + " (" + merged.value("status", "") + ")");
    return merged;
}

std::string prompt(const std::string &label, bool echo)
{
    char buffer[1024];
    const int flags = RPP_REQUIRE_TTY | (echo ? RPP_ECHO_ON : RPP_ECHO_OFF);
    if (!readpassphrase((label + ": ").c_str(), buffer, sizeof(buffer), flags))
        throw std::runtime_error("cannot read " + label);
    return buffer;
}

int command_serve(int argc, char **argv)
{
    // --parent: stop when that process exits, for a helper that the app
    // starts for itself (proxy mode) rather than one that launchd keeps.
    pid_t parent = 0;
    if (argc == 8 && std::string(argv[6]) == "--parent")
        parent = static_cast<pid_t>(std::strtol(argv[7], nullptr, 10));
    else if (argc != 6)
    {
        usage();
        return 2;
    }
    helper::ServerOptions options;
    options.socket_path = argv[2];
    options.state_directory = argv[3];
    options.owner_uid = static_cast<uid_t>(std::strtoul(argv[4], nullptr, 10));
    options.owner_gid = static_cast<gid_t>(std::strtoul(argv[5], nullptr, 10));
    ::mkdir(options.state_directory.c_str(), 0755);

    helper::Tunnel tunnel;
    helper::Server server(options, tunnel);
    std::thread signals = start_signal_thread([&]
                                              { server.stop(); });
    std::atomic<bool> done{false};
    std::thread watcher;
    if (parent > 0)
    {
        watcher = std::thread([&]
                              {
            while (!done.load())
            {
                if (::kill(parent, 0) != 0 && errno == ESRCH)
                {
                    server.stop();
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            } });
    }
    const int result = server.run();
    done.store(true);
    if (watcher.joinable())
        watcher.join();
    // Tear the tunnel down so routes and DNS are restored before launchd
    // restarts or unloads us.
    tunnel.disconnect();
    signals.detach();
    return result;
}

int command_eval(int argc, char **argv)
{
    if (argc != 3)
    {
        usage();
        return 2;
    }
    const json profile = load_profile(argv[2]);
    const json config = {{"content", profile["content"]}};
    std::cout << take_json(ovpn_eval_profile(config.dump().c_str())).dump(2) << '\n';
    return 0;
}

// merge-profile and eval-profile expose ovpn_merge_profile_file() and
// ovpn_eval_profile() to the app, which does not link the library itself. They
// print the library's JSON as it is; failures are {"ok": false, ...} with exit
// status 0, so that a non-zero status only ever means the helper itself broke.
int command_merge_profile(int argc, char **argv)
{
    if (argc != 3)
    {
        usage();
        return 2;
    }
    std::unique_ptr<char, decltype(&ovpn_string_free)> result(ovpn_merge_profile_file(argv[2]), ovpn_string_free);
    std::cout << result.get() << '\n';
    return 0;
}

int command_eval_profile(int argc, char **)
{
    if (argc != 2)
    {
        usage();
        return 2;
    }
    const std::string request{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    std::unique_ptr<char, decltype(&ovpn_string_free)> result(ovpn_eval_profile(request.c_str()), ovpn_string_free);
    std::cout << result.get() << '\n';
    return 0;
}

// Interactive foreground client for testing profiles; needs root to create
// the utun interface.
int command_connect(int argc, char **argv)
{
    if (argc < 3)
    {
        usage();
        return 2;
    }
    std::string username;
    for (int i = 3; i < argc; ++i)
    {
        const std::string argument = argv[i];
        if (argument == "--username" && i + 1 < argc)
            username = argv[++i];
        else
        {
            usage();
            return 2;
        }
    }
    if (::geteuid() != 0)
        std::cerr << "warning: not running as root; creating the tunnel interface will fail\n";

    const json profile = load_profile(argv[2]);
    json config = {{"content", profile["content"]}, {"gui_version", "nulopenconnect-helper " HELPER_VERSION}};
    const json eval = take_json(ovpn_eval_profile(config.dump().c_str()));
    if (!eval.value("ok", false))
        throw std::runtime_error("invalid profile: " + eval.value("message", ""));

    if (!eval.value("autologin", false))
    {
        if (!eval.value("userlocked_username", "").empty())
            username = eval["userlocked_username"];
        if (username.empty())
            username = prompt("Username", true);
        config["username"] = username;
        config["password"] = prompt("Password", false);
        if (eval["static_challenge"].is_object())
            config["static_challenge_response"] = prompt(eval["static_challenge"].value("text", "Challenge"),
                                                         eval["static_challenge"].value("echo", false));
    }
    if (eval.value("private_key_password_required", false))
        config["private_key_password"] = prompt("Private key password", false);

    helper::Tunnel tunnel;
    std::mutex mutex;
    std::condition_variable finished_cv;
    bool finished = false;
    json last_status;

    tunnel.subscribe([&](const json &message)
                     {
        const std::string type = message.value("type", "");
        if (type == "log")
        {
            std::cerr << message.value("line", "") << '\n';
        }
        else if (type == "event")
        {
            const json &event = message["event"];
            std::cout << "[event] " << event.value("name", "") << ' ' << event.value("info", "") << '\n';
        }
        else if (type == "state")
        {
            std::lock_guard<std::mutex> lock(mutex);
            last_status = message["status"];
            const std::string state = last_status.value("state", "");
            std::cout << "[state] " << state << '\n';
            if (last_status["pending_auth"].is_object())
                std::cout << "[auth] " << last_status["pending_auth"].dump() << '\n';
            if (state == "connected")
                std::cout << "[connection] " << last_status["connection"].dump() << '\n';
            if (state == "idle" || state == "failed")
            {
                finished = true;
                finished_cv.notify_all();
            }
        } });

    std::thread signals = start_signal_thread([&]
                                              { tunnel.disconnect(); });

    for (;;)
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            finished = false;
        }
        tunnel.connect({{"profile_id", "cli"}, {"config", config}});
        std::unique_lock<std::mutex> lock(mutex);
        finished_cv.wait(lock, [&]
                         { return finished; });

        const json error = last_status["error"];
        if (error.is_object() && error.value("name", "") == "DYNAMIC_CHALLENGE")
        {
            const json challenge = error["challenge"];
            lock.unlock();
            config["dynamic_challenge_cookie"] = challenge.value("cookie", "");
            config["dynamic_challenge_response"] = prompt(challenge.value("challenge", "Response"), challenge.value("echo", false));
            continue;
        }
        if (error.is_object())
        {
            std::cerr << "error: " << error.value("name", "") << ": " << error.value("message", "") << '\n';
            signals.detach();
            return 1;
        }
        signals.detach();
        return 0;
    }
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        usage();
        return 2;
    }
    const std::string command = argv[1];
    try
    {
        if (command == "version")
        {
            std::cout << HELPER_VERSION << '\n';
            return 0;
        }
        if (command == "info")
        {
            json info = take_json(ovpn_version());
            info["helper"] = HELPER_VERSION;
            std::cout << info.dump(2) << '\n';
            return 0;
        }
        if (command == "serve")
            return command_serve(argc, argv);
        if (command == "eval")
            return command_eval(argc, argv);
        if (command == "merge-profile")
            return command_merge_profile(argc, argv);
        if (command == "eval-profile")
            return command_eval_profile(argc, argv);
        if (command == "connect")
            return command_connect(argc, argv);
    }
    catch (const std::exception &e)
    {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    usage();
    return 2;
}
