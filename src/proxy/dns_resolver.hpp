#pragma once

#include <functional>
#include <memory>
#include <string>
#include <asio/io_context.hpp>
#include "engine.hpp"

namespace nulproxy {

// A session-scoped resolver. Admission is bounded, equal host lookups share
// one query, and temporary lwIP resource pressure queues rather than fails.
class DnsResolver
{
  public:
    using Answer = std::function<void(std::string)>;
    // false means temporary resource pressure; no callback is then retained.
    // A successful admission must eventually invoke the callback, even on error.
    using Lookup = std::function<bool(const std::string &, Answer)>;
    DnsResolver(asio::io_context &io, const TunnelConfig &tunnel, Lookup lookup = {});
    ~DnsResolver();
    void resolve(const std::string &host, Answer done);

  private:
    struct State;
    std::shared_ptr<State> state_;
};

} // namespace nulproxy
