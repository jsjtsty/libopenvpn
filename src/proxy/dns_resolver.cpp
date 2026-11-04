#include "dns_resolver.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <deque>
#include <unordered_map>
#include <vector>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>

extern "C" {
#include "lwip/dns.h"
#include "lwip/ip_addr.h"
}

namespace nulproxy {
namespace {
constexpr std::size_t kConcurrency = 16; // Leave lwIP slots for late replies after a reconnect.
constexpr std::size_t kMaxJobs = 1024;
constexpr std::size_t kMaxWaiters = 4096;
constexpr auto kDeadline = std::chrono::seconds(18);
constexpr auto kRetry = std::chrono::milliseconds(50);

struct Request { DnsResolver::Answer answer; };

void dns_answer(const char *, const ip_addr_t *address, void *arg)
{
    std::unique_ptr<Request> request(static_cast<Request *>(arg));
    char text[IPADDR_STRLEN_MAX] = {};
    if (address)
        ipaddr_ntoa_r(address, text, sizeof(text));
    request->answer(address ? text : "");
}
}

struct DnsResolver::State : std::enable_shared_from_this<State>
{
    struct Job
    {
        std::string key;
        std::vector<std::string> names;
        std::size_t next = 0;
        std::vector<Answer> waiters;
        std::chrono::steady_clock::time_point deadline;
        bool finished = false;
    };

    State(asio::io_context &context, const TunnelConfig &config, Lookup query)
        : io(context), timer(context), tunnel(config), lookup(std::move(query)) {}

    void complete(const std::shared_ptr<Job> &job, std::string result)
    {
        if (job->finished)
            return;
        job->finished = true;
        jobs.erase(job->key);
        waiters -= job->waiters.size();
        auto callbacks = std::move(job->waiters);
        // Consumers may destroy the resolver, so never invoke them inline
        // while walking scheduler state or inside a lwIP DNS callback.
        asio::post(io, [weak = weak_from_this(), callbacks = std::move(callbacks), result = std::move(result)] {
            if (auto self = weak.lock(); self && !self->stopped)
                for (const auto &done : callbacks)
                    done(result);
        });
    }

    void enqueue(const std::string &host, Answer done)
    {
        std::string key = host;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return std::tolower(c); });
        if (waiters >= kMaxWaiters || (jobs.size() >= kMaxJobs && jobs.count(key) == 0))
        {
            asio::post(io, [done = std::move(done)] { done(""); });
            return;
        }
        ++waiters;
        if (auto found = jobs.find(key); found != jobs.end())
        {
            found->second->waiters.push_back(std::move(done));
            return;
        }
        auto job = std::make_shared<Job>();
        job->key = key;
        job->waiters.push_back(std::move(done));
        job->deadline = std::chrono::steady_clock::now() + kDeadline;
        const bool absolute = !key.empty() && key.back() == '.';
        if (absolute)
            key.pop_back();
        const bool dotted = key.find('.') != std::string::npos;
        auto search = [&] {
            for (const auto &domain : tunnel.search_domains)
                if (!domain.empty())
                    job->names.push_back(key + "." + domain);
        };
        if (!absolute && !dotted)
            search();
        job->names.push_back(key);
        if (!absolute && dotted)
            search();
        jobs.emplace(job->key, job);
        pending.push_back(job);
        // Admission on the next loop turn also coalesces a burst of callers.
        schedule();
    }

    void schedule()
    {
        if (scheduled || stopped)
            return;
        scheduled = true;
        asio::post(io, [weak = weak_from_this()] {
            if (auto self = weak.lock(); self && !self->stopped)
            {
                self->scheduled = false;
                self->dispatch();
            }
        });
    }

    void dispatch()
    {
        const auto now = std::chrono::steady_clock::now();
        std::vector<std::shared_ptr<Job>> expired;
        for (const auto &[key, job] : jobs)
            if (now >= job->deadline)
                expired.push_back(job);
        for (const auto &job : expired)
            complete(job, "");

        pending.erase(std::remove_if(pending.begin(), pending.end(), [](const auto &job) {
            return job->finished;
        }), pending.end());
        while (!pending.empty() && active < kConcurrency)
        {
            auto job = pending.front();
            pending.pop_front();
            if (job->finished)
                continue;
            ++active;
            const bool admitted = lookup(job->names[job->next], [weak = weak_from_this(), job](std::string answer) {
                if (auto self = weak.lock(); self && !self->stopped)
                {
                    // Uniformly defer completion, including cached answers.
                    asio::post(self->io, [self, job, answer = std::move(answer)] {
                        if (self->stopped)
                            return;
                        --self->active;
                        if (!job->finished)
                        {
                            if (!answer.empty() || ++job->next == job->names.size())
                                self->complete(job, answer);
                            else
                                self->pending.push_back(job);
                        }
                        self->schedule();
                    });
                }
            });
            if (!admitted)
            {
                --active;
                pending.push_front(job);
                break; // Keep the same candidate; retry after resource pressure subsides.
            }
        }
        if (!jobs.empty() && !timer_armed)
        {
            timer_armed = true;
            timer.expires_after(kRetry);
            timer.async_wait([weak = weak_from_this()](const std::error_code &error) {
                if (auto self = weak.lock(); self && !error && !self->stopped)
                {
                    self->timer_armed = false;
                    self->dispatch();
                }
            });
        }
    }

    asio::io_context &io;
    asio::steady_timer timer;
    TunnelConfig tunnel;
    Lookup lookup;
    std::unordered_map<std::string, std::shared_ptr<Job>> jobs;
    std::deque<std::shared_ptr<Job>> pending;
    std::size_t active = 0, waiters = 0;
    bool scheduled = false, timer_armed = false, stopped = false;
};

DnsResolver::DnsResolver(asio::io_context &io, const TunnelConfig &tunnel, Lookup lookup)
{
    if (!lookup)
    {
        const std::uint8_t type = tunnel.ip6.empty() ? LWIP_DNS_ADDRTYPE_IPV4 : LWIP_DNS_ADDRTYPE_IPV4_IPV6;
        lookup = [type](const std::string &name, Answer answer) {
            auto request = std::make_unique<Request>();
            request->answer = std::move(answer);
            ip_addr_t address;
            const auto err = dns_gethostbyname_addrtype(name.c_str(), &address, dns_answer, request.get(), type);
            if (err == ERR_MEM)
                return false;
            if (err == ERR_INPROGRESS)
                request.release(); // The lwIP callback owns it until answered or timed out.
            else
            {
                char text[IPADDR_STRLEN_MAX] = {};
                if (err == ERR_OK)
                    ipaddr_ntoa_r(&address, text, sizeof(text));
                request->answer(err == ERR_OK ? text : "");
            }
            return true;
        };
    }
    state_ = std::make_shared<State>(io, tunnel, std::move(lookup));
}

DnsResolver::~DnsResolver()
{
    state_->stopped = true;
    state_->timer.cancel();
    state_->jobs.clear();
    state_->pending.clear();
}

void DnsResolver::resolve(const std::string &host, Answer done)
{
    state_->enqueue(host, std::move(done));
}
}
