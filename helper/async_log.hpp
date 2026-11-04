#pragma once

#include <condition_variable>
#include <deque>
#include <fstream>
#include <future>
#include <mutex>
#include <string>
#include <thread>

namespace helper {

// The VPN thread only appends to a bounded memory queue. A separate worker
// owns the stream and batches disk writes. Reconfiguration and destruction
// drain preceding records, so disabling logging does not lose queued lines.
class AsyncLog
{
  public:
    AsyncLog();
    ~AsyncLog();
    AsyncLog(const AsyncLog &) = delete;
    AsyncLog &operator=(const AsyncLog &) = delete;
    void set_path(const std::string &path);
    void append(const std::string &line);

  private:
    struct Record
    {
        std::string text;
        std::shared_ptr<std::promise<void>> configured;
    };
    void run();
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<Record> queue_;
    std::size_t bytes_ = 0, dropped_ = 0, configuration_pending_ = 0;
    bool enabled_ = false, stopping_ = false;
    std::thread worker_;
};
}
