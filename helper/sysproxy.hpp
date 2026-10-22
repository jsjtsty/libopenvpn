#pragma once

#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace helper {

using nlohmann::json;

// Points the macOS system proxy settings of every enabled network service at
// a local proxy, and puts the previous settings back. Needs root.
//
// What it replaced is also written to a file, so that a helper that was
// killed while a setting was applied can undo it the next time it starts.
class SystemProxy
{
  public:
    explicit SystemProxy(std::string state_directory);
    ~SystemProxy();

    // request: {"host": "127.0.0.1", "port": 1080}                  manual: SOCKS, HTTP and HTTPS
    //          {"pac_url": "http://127.0.0.1:1080/proxy.pac"}       automatic configuration
    // Returns {"services": <count>}. Replaces any previous application.
    json apply(const json &request);
    // Restores the settings that apply() replaced. Safe to call at any time.
    void restore();
    // Restores what a previous run left behind.
    void recover();

  private:
    std::string state_file() const;
    void restore_locked();

    std::string state_directory_;
    std::mutex mutex_;
    bool applied_ = false;
};

} // namespace helper
