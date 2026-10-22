// A thin C++ layer over lwIP: one point-to-point interface fed with the
// tunnel's IP packets, TCP flows opened through it, and DNS over it.
//
// Everything runs on the io_context thread, so there is no locking. lwIP
// keeps global state, so at most one NetStack may exist at a time.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

#include <asio/io_context.hpp>
#include <asio/steady_timer.hpp>

#include "engine.hpp"

struct netif;
struct pbuf;
struct tcp_pcb;

namespace nulproxy {

class NetStack;

// An outgoing TCP connection through the tunnel. Callbacks run on the
// io_context thread and may release the flow.
class Flow : public std::enable_shared_from_this<Flow>
{
  public:
    ~Flow();

    // Called once with the outcome of connect().
    std::function<void(bool ok)> on_connect;
    // Data from the remote end. The consumer calls ack() once it has dealt
    // with it; until then lwIP's receive window stays closed over it, which
    // is the back-pressure towards the remote end.
    std::function<void(std::string chunk)> on_data;
    // Send buffer space became available after write() accepted less than
    // offered.
    std::function<void()> on_writable;
    // The remote end sent FIN.
    std::function<void()> on_eof;
    // The connection was reset or aborted; the flow is unusable afterwards.
    std::function<void()> on_error;

    void connect(const std::string &ip, std::uint16_t port);
    // Queues up to size bytes and returns how many were taken.
    std::size_t write(const std::uint8_t *data, std::size_t size);
    void ack(std::size_t size);
    // Sends FIN once queued data is out.
    void shutdown_write();
    void close();
    void abort();

  private:
    friend class NetStack;
    explicit Flow(NetStack &stack);

    static std::int8_t connected_cb(void *arg, tcp_pcb *pcb, std::int8_t err);
    static std::int8_t recv_cb(void *arg, tcp_pcb *pcb, pbuf *p, std::int8_t err);
    static std::int8_t sent_cb(void *arg, tcp_pcb *pcb, std::uint16_t len);
    static void err_cb(void *arg, std::int8_t err);

    void release(bool abort_connection);

    NetStack &stack_;
    std::shared_ptr<bool> stack_alive_;
    tcp_pcb *pcb_ = nullptr;
    bool write_stalled_ = false;
};

class NetStack
{
  public:
    NetStack(asio::io_context &io, Engine::PacketSink sink);
    ~NetStack();

    void configure(const TunnelConfig &tunnel);
    void input(const std::uint8_t *data, std::size_t size);
    std::shared_ptr<Flow> create_flow();

    // Resolves through the tunnel's DNS servers (or the system resolver when
    // the server pushed none). `done` gets the address text, or an empty
    // string when the name cannot be resolved.
    void resolve(const std::string &host, std::function<void(std::string)> done);

    void shutdown();

    asio::io_context &io() { return io_; }
    // Hands an IP packet that lwIP produced to the tunnel.
    void emit(pbuf *p);

  private:
    friend class Flow;
    struct Resolution;

    void arm_timer(std::chrono::milliseconds delay);
    void tick();
    void drain();
    void try_resolve(std::shared_ptr<Resolution> state);
    void resolve_with_system(const std::string &host, std::function<void(std::string)> done);

    asio::io_context &io_;
    Engine::PacketSink sink_;
    asio::steady_timer timer_;
    std::unique_ptr<netif> netif_;
    // Packets for the tunnel leave in small bursts. lwIP sends a whole
    // congestion window back to back, which overflows the UDP receive buffer
    // of a typical OpenVPN server and costs lwIP a retransmission timeout.
    std::deque<std::vector<std::uint8_t>> output_;
    asio::steady_timer pacer_;
    bool drain_scheduled_ = false;
    std::unordered_set<Flow *> flows_;
    TunnelConfig tunnel_;
    bool running_ = false;
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
};

} // namespace nulproxy
