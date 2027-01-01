#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "server_win.hpp"
#include "tunnel.hpp"

using helper::json;

namespace {

constexpr const wchar_t *kServiceName = L"NulOpenConnectHelper";
constexpr const wchar_t *kServiceDisplayName = L"NulOpenConnect Helper Service";
constexpr const wchar_t *kServiceDescription = L"Privileged TUN/VPN helper service for NulOpenConnect.";
constexpr const char *kServicePipeName = "\\\\.\\pipe\\NulOpenConnectHelper";

helper::Server *g_active_server = nullptr;
SERVICE_STATUS_HANDLE g_service_status_handle = nullptr;
SERVICE_STATUS g_service_status{};
std::string g_service_user_sid;

std::string wide_to_utf8(const wchar_t *text)
{
    if (!text || !*text)
        return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1)
        return {};
    std::string result(static_cast<std::size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), needed, nullptr, nullptr);
    return result;
}

std::wstring utf8_to_wide(const std::string &text)
{
    if (text.empty())
        return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0)
        return {};
    std::wstring result(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), needed);
    return result;
}

std::vector<std::string> get_utf8_args()
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> args;
    if (argv)
    {
        args.reserve(static_cast<std::size_t>(argc));
        for (int i = 0; i < argc; ++i)
            args.push_back(wide_to_utf8(argv[i]));
        LocalFree(argv);
    }
    return args;
}

std::filesystem::path known_folder_path(REFKNOWNFOLDERID id)
{
    PWSTR raw = nullptr;
    std::filesystem::path result;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) && raw)
        result = raw;
    if (raw)
        CoTaskMemFree(raw);
    return result;
}

std::filesystem::path service_install_dir()
{
    return known_folder_path(FOLDERID_ProgramFiles) / L"NulOpenConnect" / L"Helper";
}

std::filesystem::path service_state_dir()
{
    return known_folder_path(FOLDERID_ProgramData) / L"NulOpenConnect" / L"Logs";
}

std::filesystem::path current_exe_path()
{
    std::wstring buf(MAX_PATH, L'\0');
    for (;;)
    {
        const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len < buf.size())
        {
            buf.resize(len);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

BOOL WINAPI console_ctrl_handler(DWORD)
{
    if (g_active_server)
        g_active_server->stop();
    return TRUE;
}

void report_service_state(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0)
{
    if (!g_service_status_handle)
        return;
    static DWORD checkpoint = 1;
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_service_status.dwCurrentState = state;
    g_service_status.dwWin32ExitCode = exit_code;
    g_service_status.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING)
        g_service_status.dwControlsAccepted = 0;
    else
        g_service_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (state == SERVICE_RUNNING || state == SERVICE_STOPPED)
        g_service_status.dwCheckPoint = 0;
    else
        g_service_status.dwCheckPoint = checkpoint++;
    SetServiceStatus(g_service_status_handle, &g_service_status);
}

DWORD WINAPI service_ctrl_handler(DWORD control, DWORD, LPVOID, LPVOID)
{
    switch (control)
    {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        report_service_state(SERVICE_STOP_PENDING, NO_ERROR, 10000);
        if (g_active_server)
            g_active_server->stop();
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

VOID WINAPI service_main(DWORD, LPWSTR *)
{
    g_service_status_handle = RegisterServiceCtrlHandlerExW(kServiceName, service_ctrl_handler, nullptr);
    if (!g_service_status_handle)
        return;

    report_service_state(SERVICE_START_PENDING, NO_ERROR, 5000);

    const std::filesystem::path state_dir = service_state_dir();
    std::error_code ec;
    std::filesystem::create_directories(state_dir, ec);

    helper::ServerOptions options;
    options.pipe_name = kServicePipeName;
    options.state_directory = wide_to_utf8(state_dir.c_str());
    options.allowed_user_sid = g_service_user_sid;

    helper::Tunnel tunnel;
    helper::Server server(options, tunnel);
    g_active_server = &server;

    report_service_state(SERVICE_RUNNING);
    const int result = server.run();
    g_active_server = nullptr;

    tunnel.disconnect();
    report_service_state(SERVICE_STOPPED, result == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR);
}

bool wait_for_service_state(SC_HANDLE service, DWORD desired_state, DWORD timeout_ms)
{
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < deadline)
    {
        SERVICE_STATUS status{};
        if (!QueryServiceStatus(service, &status))
            return false;
        if (status.dwCurrentState == desired_state)
            return true;
        Sleep(150);
    }
    return false;
}

void usage()
{
    std::cerr << "Usage:\n"
                 "  nulopenconnect-helper version\n"
                 "  nulopenconnect-helper info\n"
                 "  nulopenconnect-helper serve <pipe-name> <state-dir> [--parent PID]\n"
                 "  nulopenconnect-helper service [--user-sid SID]\n"
                 "  nulopenconnect-helper install-service [--user-sid SID]\n"
                 "  nulopenconnect-helper uninstall-service\n"
                 "  nulopenconnect-helper eval <profile.ovpn>\n"
                 "  nulopenconnect-helper merge-profile <profile.ovpn>   (JSON on stdout)\n"
                 "  nulopenconnect-helper eval-profile                   (JSON request on stdin, JSON on stdout)\n";
}

json take_json(char *text)
{
    std::unique_ptr<char, decltype(&ovpn_string_free)> owned(text, ovpn_string_free);
    return json::parse(owned.get());
}

json load_profile(const std::string &path)
{
    json merged = take_json(ovpn_merge_profile_file(path.c_str()));
    if (!merged.value("ok", false))
        throw std::runtime_error("cannot read profile: " + merged.value("message", "") + " (" + merged.value("status", "") + ")");
    return merged;
}

int command_service(const std::vector<std::string> &args)
{
    g_service_user_sid.clear();
    for (std::size_t i = 2; i + 1 < args.size(); ++i)
    {
        if (args[i] == "--user-sid")
            g_service_user_sid = args[++i];
    }

    wchar_t name[] = L"NulOpenConnectHelper";
    SERVICE_TABLE_ENTRYW table[] = {
        {name, service_main},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table))
    {
        const DWORD err = GetLastError();
        std::cerr << "StartServiceCtrlDispatcherW failed: " << err << '\n';
        return 1;
    }
    return 0;
}

int command_install_service(const std::vector<std::string> &args)
{
    std::string user_sid;
    for (std::size_t i = 2; i + 1 < args.size(); ++i)
    {
        if (args[i] == "--user-sid")
            user_sid = args[++i];
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm)
    {
        std::cerr << "OpenSCManagerW failed: " << GetLastError() << '\n';
        return 1;
    }

    // Stop existing service if running before replacing its executable.
    if (SC_HANDLE existing = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS))
    {
        SERVICE_STATUS status{};
        if (QueryServiceStatus(existing, &status) && status.dwCurrentState != SERVICE_STOPPED)
        {
            ControlService(existing, SERVICE_CONTROL_STOP, &status);
            wait_for_service_state(existing, SERVICE_STOPPED, 15000);
        }
        CloseServiceHandle(existing);
    }

    const std::filesystem::path src_exe = current_exe_path();
    const std::filesystem::path src_dir = src_exe.parent_path();
    const std::filesystem::path dst_dir = service_install_dir();
    const std::filesystem::path dst_exe = dst_dir / L"nulopenconnect-helper.exe";

    std::error_code ec;
    std::filesystem::create_directories(dst_dir, ec);
    if (!std::filesystem::equivalent(src_exe, dst_exe, ec))
    {
        std::filesystem::copy_file(src_exe, dst_exe, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
        {
            CloseServiceHandle(scm);
            std::cerr << "Failed to copy helper executable: " << ec.message() << '\n';
            return 1;
        }
    }
    const std::filesystem::path src_wintun = src_dir / L"wintun.dll";
    const std::filesystem::path dst_wintun = dst_dir / L"wintun.dll";
    if (std::filesystem::exists(src_wintun, ec) && !std::filesystem::equivalent(src_wintun, dst_wintun, ec))
    {
        std::filesystem::copy_file(src_wintun, dst_wintun, std::filesystem::copy_options::overwrite_existing, ec);
    }

    std::wstring bin_path = L"\"" + dst_exe.wstring() + L"\" service";
    if (!user_sid.empty())
        bin_path += L" --user-sid " + utf8_to_wide(user_sid);

    SC_HANDLE service = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!service)
    {
        service = CreateServiceW(
            scm,
            kServiceName,
            kServiceDisplayName,
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_path.c_str(),
            nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    else
    {
        ChangeServiceConfigW(
            service,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_path.c_str(),
            nullptr, nullptr, nullptr, nullptr, nullptr, kServiceDisplayName);
    }

    if (!service)
    {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        std::cerr << "CreateServiceW/ChangeServiceConfigW failed: " << err << '\n';
        return 1;
    }

    SERVICE_DESCRIPTIONW desc{};
    desc.lpDescription = const_cast<LPWSTR>(kServiceDescription);
    ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &desc);

    if (!StartServiceW(service, 0, nullptr))
    {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING)
        {
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            std::cerr << "StartServiceW failed: " << err << '\n';
            return 1;
        }
    }
    wait_for_service_state(service, SERVICE_RUNNING, 15000);

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return 0;
}

int command_uninstall_service()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm)
    {
        std::cerr << "OpenSCManagerW failed: " << GetLastError() << '\n';
        return 1;
    }

    if (SC_HANDLE service = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS))
    {
        SERVICE_STATUS status{};
        if (QueryServiceStatus(service, &status) && status.dwCurrentState != SERVICE_STOPPED)
        {
            ControlService(service, SERVICE_CONTROL_STOP, &status);
            wait_for_service_state(service, SERVICE_STOPPED, 15000);
        }
        DeleteService(service);
        CloseServiceHandle(service);
    }
    CloseServiceHandle(scm);

    std::error_code ec;
    std::filesystem::remove_all(service_install_dir(), ec);
    return 0;
}

int command_serve(const std::vector<std::string> &args)
{
    DWORD parent_pid = 0;
    if (args.size() == 6 && args[4] == "--parent")
    {
        parent_pid = static_cast<DWORD>(std::strtoul(args[5].c_str(), nullptr, 10));
    }
    else if (args.size() != 4)
    {
        usage();
        return 2;
    }

    helper::ServerOptions options;
    options.pipe_name = args[2];
    options.state_directory = args[3];
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::u8path(options.state_directory), ec);

    helper::Tunnel tunnel;
    helper::Server server(options, tunnel);
    g_active_server = &server;
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    HANDLE done_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread watcher;
    if (parent_pid > 0 && done_event)
    {
        HANDLE parent_handle = OpenProcess(SYNCHRONIZE, FALSE, parent_pid);
        if (!parent_handle)
        {
            g_active_server = nullptr;
            CloseHandle(done_event);
            return 0;
        }
        watcher = std::thread([parent_handle, done_event, &server] {
            HANDLE waits[2] = {parent_handle, done_event};
            const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (wait == WAIT_OBJECT_0)
                server.stop();
            CloseHandle(parent_handle);
        });
    }

    const int result = server.run();
    if (done_event)
        SetEvent(done_event);
    if (watcher.joinable())
        watcher.join();
    if (done_event)
        CloseHandle(done_event);

    g_active_server = nullptr;
    SetConsoleCtrlHandler(console_ctrl_handler, FALSE);
    tunnel.disconnect();
    return result;
}

int command_eval(const std::vector<std::string> &args)
{
    if (args.size() != 3)
    {
        usage();
        return 2;
    }
    const json profile = load_profile(args[2]);
    const json config = {{"content", profile["content"]}};
    std::cout << take_json(ovpn_eval_profile(config.dump().c_str())).dump(2) << '\n';
    return 0;
}

int command_merge_profile(const std::vector<std::string> &args)
{
    if (args.size() != 3)
    {
        usage();
        return 2;
    }
    std::unique_ptr<char, decltype(&ovpn_string_free)> result(ovpn_merge_profile_file(args[2].c_str()), ovpn_string_free);
    std::cout << result.get() << '\n';
    return 0;
}

int command_eval_profile(const std::vector<std::string> &args)
{
    if (args.size() != 2)
    {
        usage();
        return 2;
    }
    const std::string request{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    std::unique_ptr<char, decltype(&ovpn_string_free)> result(ovpn_eval_profile(request.c_str()), ovpn_string_free);
    std::cout << result.get() << '\n';
    return 0;
}

} // namespace

int main()
{
    const auto args = get_utf8_args();
    if (args.size() < 2)
    {
        usage();
        return 2;
    }
    const std::string &command = args[1];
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
            return command_serve(args);
        if (command == "service")
            return command_service(args);
        if (command == "install-service")
            return command_install_service(args);
        if (command == "uninstall-service")
            return command_uninstall_service();
        if (command == "eval")
            return command_eval(args);
        if (command == "merge-profile")
            return command_merge_profile(args);
        if (command == "eval-profile")
            return command_eval_profile(args);
    }
    catch (const std::exception &e)
    {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    usage();
    return 2;
}
