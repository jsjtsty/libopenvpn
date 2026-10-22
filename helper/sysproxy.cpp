#include "sysproxy.hpp"

#include <SystemConfiguration/SystemConfiguration.h>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>

#include <sys/stat.h>
#include <unistd.h>

#include "tunnel.hpp"

namespace helper {

namespace {

template <typename T>
struct CFDeleter
{
    void operator()(T value) const
    {
        if (value)
            CFRelease(value);
    }
};
template <typename T>
using CFOwned = std::unique_ptr<std::remove_pointer_t<T>, CFDeleter<T>>;

CFOwned<CFStringRef> cf_string(const std::string &text)
{
    return CFOwned<CFStringRef>(CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8 *>(text.data()),
                                                        static_cast<CFIndex>(text.size()), kCFStringEncodingUTF8, false));
}

void set_number(CFMutableDictionaryRef dictionary, CFStringRef key, int value)
{
    CFOwned<CFNumberRef> number(CFNumberCreate(nullptr, kCFNumberIntType, &value));
    CFDictionarySetValue(dictionary, key, number.get());
}

void set_string(CFMutableDictionaryRef dictionary, CFStringRef key, const std::string &value)
{
    auto text = cf_string(value);
    CFDictionarySetValue(dictionary, key, text.get());
}

CFOwned<CFMutableDictionaryRef> make_configuration(const json &request)
{
    CFOwned<CFMutableDictionaryRef> dictionary(CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));

    const std::string pac_url = request.value("pac_url", "");
    if (!pac_url.empty())
    {
        set_number(dictionary.get(), kSCPropNetProxiesProxyAutoConfigEnable, 1);
        set_string(dictionary.get(), kSCPropNetProxiesProxyAutoConfigURLString, pac_url);
        return dictionary;
    }

    const std::string host = request.value("host", "");
    const int port = request.value("port", 0);
    if (host.empty() || port <= 0 || port > 65535)
        throw CommandError("invalid_request", "a proxy host and port are required");

    set_number(dictionary.get(), kSCPropNetProxiesHTTPEnable, 1);
    set_string(dictionary.get(), kSCPropNetProxiesHTTPProxy, host);
    set_number(dictionary.get(), kSCPropNetProxiesHTTPPort, port);
    set_number(dictionary.get(), kSCPropNetProxiesHTTPSEnable, 1);
    set_string(dictionary.get(), kSCPropNetProxiesHTTPSProxy, host);
    set_number(dictionary.get(), kSCPropNetProxiesHTTPSPort, port);
    set_number(dictionary.get(), kSCPropNetProxiesSOCKSEnable, 1);
    set_string(dictionary.get(), kSCPropNetProxiesSOCKSProxy, host);
    set_number(dictionary.get(), kSCPropNetProxiesSOCKSPort, port);

    CFOwned<CFMutableArrayRef> exceptions(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
    for (const char *entry : {"127.0.0.1", "localhost", "::1", "*.local", "169.254.0.0/16"})
    {
        auto text = cf_string(entry);
        CFArrayAppendValue(exceptions.get(), text.get());
    }
    CFDictionarySetValue(dictionary.get(), kSCPropNetProxiesExceptionsList, exceptions.get());
    set_number(dictionary.get(), kSCPropNetProxiesExcludeSimpleHostnames, 0);
    return dictionary;
}

// All enabled network services, including inactive ones, so that switching
// from Wi-Fi to Ethernet keeps the setting.
CFOwned<CFArrayRef> copy_services(SCPreferencesRef preferences)
{
    CFOwned<SCNetworkSetRef> set(SCNetworkSetCopyCurrent(preferences));
    if (!set)
        throw std::runtime_error("no current network set");
    return CFOwned<CFArrayRef>(SCNetworkSetCopyServices(set.get()));
}

} // namespace

SystemProxy::SystemProxy(std::string state_directory)
    : state_directory_(std::move(state_directory))
{
}

SystemProxy::~SystemProxy()
{
    restore();
}

std::string SystemProxy::state_file() const
{
    return state_directory_ + "/system-proxy-restore.plist";
}

json SystemProxy::apply(const json &request)
{
    std::lock_guard<std::mutex> lock(mutex_);
    restore_locked();

    const auto configuration = make_configuration(request);
    CFOwned<SCPreferencesRef> preferences(SCPreferencesCreate(nullptr, CFSTR("nulopenconnect-helper"), nullptr));
    if (!preferences || !SCPreferencesLock(preferences.get(), true))
        throw CommandError("system_proxy_failed", "could not lock the network preferences");
    struct Unlock
    {
        SCPreferencesRef preferences;
        ~Unlock() { SCPreferencesUnlock(preferences); }
    } unlock{preferences.get()};

    const auto services = copy_services(preferences.get());
    CFOwned<CFMutableDictionaryRef> previous(CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    int count = 0;
    for (CFIndex i = 0; services && i < CFArrayGetCount(services.get()); ++i)
    {
        auto service = static_cast<SCNetworkServiceRef>(const_cast<void *>(CFArrayGetValueAtIndex(services.get(), i)));
        if (!SCNetworkServiceGetEnabled(service))
            continue;
        CFOwned<SCNetworkProtocolRef> protocol(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
        if (!protocol)
            continue;
        CFDictionaryRef old = SCNetworkProtocolGetConfiguration(protocol.get());
        CFOwned<CFDictionaryRef> saved(old ? CFDictionaryCreateCopy(nullptr, old) : CFDictionaryCreate(nullptr, nullptr, nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
        CFDictionarySetValue(previous.get(), SCNetworkServiceGetServiceID(service), saved.get());
        if (SCNetworkProtocolSetConfiguration(protocol.get(), configuration.get()))
            ++count;
    }

    // Record what to put back before changing anything on the system.
    CFOwned<CFDataRef> data(CFPropertyListCreateData(nullptr, previous.get(), kCFPropertyListXMLFormat_v1_0, 0, nullptr));
    if (!data)
        throw CommandError("system_proxy_failed", "could not record the previous settings");
    {
        std::ofstream file(state_file(), std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char *>(CFDataGetBytePtr(data.get())), static_cast<std::streamsize>(CFDataGetLength(data.get())));
        if (!file)
            throw CommandError("system_proxy_failed", "could not write " + state_file());
    }
    ::chmod(state_file().c_str(), 0600);

    if (!SCPreferencesCommitChanges(preferences.get()) || !SCPreferencesApplyChanges(preferences.get()))
    {
        ::unlink(state_file().c_str());
        throw CommandError("system_proxy_failed", std::string("could not save the network preferences: ") + SCErrorString(SCError()));
    }
    applied_ = true;
    return {{"services", count}};
}

void SystemProxy::restore()
{
    std::lock_guard<std::mutex> lock(mutex_);
    restore_locked();
}

void SystemProxy::recover()
{
    std::lock_guard<std::mutex> lock(mutex_);
    applied_ = true; // whatever the file says
    restore_locked();
}

void SystemProxy::restore_locked()
{
    if (!applied_)
        return;
    applied_ = false;

    std::ifstream file(state_file(), std::ios::binary);
    if (!file)
        return;
    std::stringstream contents;
    contents << file.rdbuf();
    const std::string bytes = contents.str();
    CFOwned<CFDataRef> data(CFDataCreate(nullptr, reinterpret_cast<const UInt8 *>(bytes.data()), static_cast<CFIndex>(bytes.size())));
    CFOwned<CFPropertyListRef> list(CFPropertyListCreateWithData(nullptr, data.get(), kCFPropertyListImmutable, nullptr, nullptr));
    if (!list || CFGetTypeID(list.get()) != CFDictionaryGetTypeID())
    {
        ::unlink(state_file().c_str());
        return;
    }

    CFOwned<SCPreferencesRef> preferences(SCPreferencesCreate(nullptr, CFSTR("nulopenconnect-helper"), nullptr));
    if (!preferences || !SCPreferencesLock(preferences.get(), true))
        return; // keep the file; recover() tries again at the next start
    struct Unlock
    {
        SCPreferencesRef preferences;
        ~Unlock() { SCPreferencesUnlock(preferences); }
    } unlock{preferences.get()};

    const auto dictionary = static_cast<CFDictionaryRef>(list.get());
    const auto services = copy_services(preferences.get());
    for (CFIndex i = 0; services && i < CFArrayGetCount(services.get()); ++i)
    {
        auto service = static_cast<SCNetworkServiceRef>(const_cast<void *>(CFArrayGetValueAtIndex(services.get(), i)));
        const void *saved = CFDictionaryGetValue(dictionary, SCNetworkServiceGetServiceID(service));
        if (!saved)
            continue;
        CFOwned<SCNetworkProtocolRef> protocol(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
        if (protocol)
            SCNetworkProtocolSetConfiguration(protocol.get(), static_cast<CFDictionaryRef>(saved));
    }
    if (SCPreferencesCommitChanges(preferences.get()) && SCPreferencesApplyChanges(preferences.get()))
        ::unlink(state_file().c_str());
}

} // namespace helper
