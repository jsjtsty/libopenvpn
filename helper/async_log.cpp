#include "async_log.hpp"

#include <chrono>
#include <algorithm>

namespace helper {
namespace {
constexpr std::size_t kQueueBytes = 1024 * 1024;
constexpr std::size_t kMaxLine = 64 * 1024;
}

AsyncLog::AsyncLog() : worker_([this] { run(); }) {}

AsyncLog::~AsyncLog()
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        enabled_ = false;
        stopping_ = true;
    }
    ready_.notify_one();
    worker_.join();
}

void AsyncLog::set_path(const std::string &path)
{
    auto configured = std::make_shared<std::promise<void>>();
    auto done = configured->get_future();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        enabled_ = !path.empty();
        ++configuration_pending_;
        queue_.push_back({path, configured});
    }
    ready_.notify_one();
    done.wait(); // Only control requests wait for disk I/O.
}

void AsyncLog::append(const std::string &line)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!enabled_ || stopping_)
        return;
    const auto size = std::min(line.size(), kMaxLine);
    if (bytes_ + size + 1 > kQueueBytes || queue_.size() >= 8192)
    {
        ++dropped_;
        return;
    }
    const bool was_empty = queue_.empty();
    queue_.push_back({line.substr(0, size) + '\n', {}});
    bytes_ += size + 1;
    // Start a flush deadline for the first line, then wake again only when
    // a sizeable batch is ready. An idle/disabled logger never polls.
    if (was_empty || bytes_ >= 64 * 1024)
        ready_.notify_one();
}

void AsyncLog::run()
{
    std::ofstream file;
    for (;;)
    {
        std::deque<Record> batch;
        std::size_t dropped;
        bool stop;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            ready_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
            ready_.wait_for(lock, std::chrono::milliseconds(100), [this] {
                return stopping_ || bytes_ >= 64 * 1024 || configuration_pending_ != 0;
            });
            batch.swap(queue_);
            bytes_ = 0;
            configuration_pending_ = 0;
            dropped = dropped_;
            dropped_ = 0;
            stop = stopping_;
        }
        for (auto &record : batch)
        {
            if (record.configured)
            {
                if (file.is_open())
                    file.close();
                file.clear();
                if (!record.text.empty())
                    file.open(record.text, std::ios::app);
                record.configured->set_value();
            }
            else if (file.is_open())
                file << record.text;
        }
        if (file.is_open())
        {
            if (dropped)
                file << "[NulOpenConnect] file log queue full; dropped " << dropped << " lines\n";
            file.flush();
        }
        if (stop)
            return;
    }
}
}
