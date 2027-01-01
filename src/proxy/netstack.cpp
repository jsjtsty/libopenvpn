#include "netstack.hpp"

#include <algorithm>
#include <chrono>
#include <deque>
#ifndef __APPLE__
#include <random>
#endif
#include <stdexcept>
#include <vector>

#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>

extern "C" {
#include "lwip/dns.h"
#include "lwip/init.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
}

extern "C" std::uint32_t sys_now(void)
{
    using namespace std::chrono;
    return static_cast<std::uint32_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

#ifndef __APPLE__
extern "C" std::uint32_t nulproxy_rand32(void)
{
    thread_local std::mt19937 rng{std::random_device{}()};
    return rng();
}
#endif

namespace nulproxy {

namespace {

NetStack *g_stack = nullptr;
bool g_lwip_initialized = false;
// Across slow readers, cap payloads retained by the local socket relay.
// Returning ERR_MEM leaves a refused pbuf with lwIP for a later retry; no
// receive-window credit is returned until the socket consumes the data.
std::size_t g_receive_bytes = 0;
constexpr std::size_t kReceiveBudget = 64 * 1024 * 1024;

err_t output_ip4(struct netif *, struct pbuf *p, const ip4_addr_t *)
{
    if (g_stack)
        g_stack->emit(p);
    return ERR_OK;
}

err_t output_ip6(struct netif *, struct pbuf *p, const ip6_addr_t *)
{
    if (g_stack)
        g_stack->emit(p);
    return ERR_OK;
}

err_t init_netif(struct netif *netif)
{
    netif->name[0] = 'n';
    netif->name[1] = 'p';
    netif->output = output_ip4;
    netif->output_ip6 = output_ip6;
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

bool parse_address(const std::string &text, ip_addr_t *address)
{
    return ipaddr_aton(text.c_str(), address) != 0;
}

ip4_addr_t netmask_for_prefix(int prefix)
{
    ip4_addr_t mask;
    const std::uint32_t bits = prefix <= 0 ? 0 : (prefix >= 32 ? 0xFFFFFFFFu : ~((1u << (32 - prefix)) - 1));
    mask.addr = lwip_htonl(bits);
    return mask;
}

} // namespace

// Flow ------------------------------------------------------------------

Flow::Flow(NetStack &stack)
    : stack_(stack),
      stack_alive_(stack.alive_)
{
}

Flow::~Flow()
{
    release(true);
    // Handlers still queued in asio can outlive the stack.
    if (*stack_alive_)
    {
        stack_.flows_.erase(this);
        stack_.memory_stalled_.erase(this);
    }
}

void Flow::connect(const std::string &ip, std::uint16_t port)
{
    ip_addr_t address;
    if (!parse_address(ip, &address))
    {
        asio::post(stack_.io(), [self = shared_from_this()] {
            if (self->on_connect)
                self->on_connect(false);
        });
        return;
    }
    pcb_ = tcp_new_ip_type(IP_GET_TYPE(&address));
    if (!pcb_)
    {
        asio::post(stack_.io(), [self = shared_from_this()] {
            if (self->on_connect)
                self->on_connect(false);
        });
        return;
    }
    tcp_arg(pcb_, this);
    tcp_recv(pcb_, &Flow::recv_cb);
    tcp_sent(pcb_, &Flow::sent_cb);
    tcp_err(pcb_, &Flow::err_cb);
    tcp_nagle_disable(pcb_);
    const err_t err = tcp_connect(pcb_, &address, port, &Flow::connected_cb);
    stack_.arm_timer();
    if (err != ERR_OK)
    {
        release(true);
        asio::post(stack_.io(), [self = shared_from_this()] {
            if (self->on_connect)
                self->on_connect(false);
        });
    }
}

std::size_t Flow::write(const std::uint8_t *data, std::size_t size)
{
    if (!pcb_ || size == 0)
        return 0;
    std::size_t taken = 0;
    while (taken < size)
    {
        const auto count = static_cast<std::uint16_t>(std::min<std::size_t>({size - taken, tcp_sndbuf(pcb_), 0xFFFF}));
        if (count == 0)
            break; // The next ACK wakes the writer.
        if (tcp_write(pcb_, data + taken, count, TCP_WRITE_FLAG_COPY) != ERR_OK)
        {
            // A memory shortage may have no ACK to wake us. Only these
            // flows need timer retries; do not scan every active TCP flow.
            stack_.memory_stalled_.insert(this);
            stack_.arm_timer();
            break;
        }
        taken += count;
    }
    write_stalled_ = taken < size;
    // Submit the whole socket read before producing packets.
    tcp_output(pcb_);
    return taken;
}

void Flow::ack(std::size_t size)
{
    while (pcb_ && size > 0)
    {
        const std::uint16_t part = static_cast<std::uint16_t>(std::min<std::size_t>(size, 0xFFFF));
        tcp_recved(pcb_, part);
        size -= part;
    }
}

void Flow::shutdown_write()
{
    if (pcb_)
        tcp_shutdown(pcb_, 0, 1);
}

void Flow::close()
{
    release(false);
}

void Flow::abort()
{
    release(true);
}

void Flow::release(bool abort_connection)
{
    if (!pcb_)
        return;
    tcp_pcb *pcb = pcb_;
    pcb_ = nullptr;
    stack_.memory_stalled_.erase(this);
    tcp_arg(pcb, nullptr);
    tcp_recv(pcb, nullptr);
    tcp_sent(pcb, nullptr);
    tcp_err(pcb, nullptr);
    if (abort_connection || tcp_close(pcb) != ERR_OK)
        tcp_abort(pcb);
}

err_t Flow::connected_cb(void *arg, tcp_pcb *, err_t err)
{
    auto *flow = static_cast<Flow *>(arg);
    if (!flow)
        return ERR_OK;
    auto self = flow->weak_from_this().lock();
    if (!self)
        return ERR_OK;
    if (err == ERR_OK)
    {
        if (self->on_connect)
            self->on_connect(true);
    }
    else if (self->on_connect)
    {
        self->on_connect(false);
    }
    return ERR_OK;
}

err_t Flow::recv_cb(void *arg, tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    auto *flow = static_cast<Flow *>(arg);
    auto self = flow ? flow->weak_from_this().lock() : nullptr;
    if (!self)
    {
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (!p)
    {
        if (self->on_eof)
            self->on_eof();
        return ERR_OK;
    }
    if (err != ERR_OK)
    {
        pbuf_free(p);
        return ERR_OK;
    }
    if (g_receive_bytes + p->tot_len > kReceiveBudget)
        return ERR_MEM;
    // A short segment can be an interactive record. Waiting for the delayed
    // ACK timer can stall the peer's next small write even after its data has
    // reached the local socket. Let tcp_input flush this ACK on return.
    // tcp_mss accounts for negotiated timestamps; full-sized bulk packets
    // keep lwIP's normal ACK policy. Window credit still waits for ack().
    if (p->tot_len < tcp_mss(pcb))
        tcp_ack_now(pcb);
    auto packet = std::make_shared<ReceivedPacket>(p);
    g_receive_bytes += packet->size();
    if (self->on_data)
        self->on_data(std::move(packet));
    else
        self->ack(packet->size());
    return ERR_OK;
}

err_t Flow::sent_cb(void *arg, tcp_pcb *, std::uint16_t)
{
    auto *flow = static_cast<Flow *>(arg);
    auto self = flow ? flow->weak_from_this().lock() : nullptr;
    if (self && self->write_stalled_)
    {
        self->stack_.memory_stalled_.erase(self.get());
        self->write_stalled_ = false;
        if (self->on_writable)
            self->on_writable();
    }
    return ERR_OK;
}

void Flow::err_cb(void *arg, err_t)
{
    auto *flow = static_cast<Flow *>(arg);
    auto self = flow ? flow->weak_from_this().lock() : nullptr;
    if (!self)
        return;
    // lwIP has freed the pcb already.
    self->stack_.memory_stalled_.erase(self.get());
    self->pcb_ = nullptr;
    if (self->on_error)
        self->on_error();
}

ReceivedPacket::~ReceivedPacket()
{
    g_receive_bytes -= packet_->tot_len;
    pbuf_free(packet_);
}

std::size_t ReceivedPacket::size() const
{
    return packet_->tot_len;
}

void ReceivedPacket::append_buffers(std::vector<asio::const_buffer> &buffers) const
{
    for (const pbuf *part = packet_; part; part = part->next)
        buffers.emplace_back(part->payload, part->len);
}

// NetStack --------------------------------------------------------------

NetStack::NetStack(asio::io_context &io, Engine::PacketSink sink)
    : io_(io),
      sink_(std::move(sink)),
      timer_(io)
{
    if (g_stack)
        throw std::runtime_error("only one proxy engine can run at a time");
    if (!g_lwip_initialized)
    {
        lwip_init();
        g_lwip_initialized = true;
    }
    g_stack = this;
}

NetStack::~NetStack()
{
    shutdown();
    if (g_stack == this)
        g_stack = nullptr;
}

void NetStack::configure(const TunnelConfig &tunnel)
{
    tunnel_ = tunnel;
    netif_ = std::make_unique<struct netif>();

    ip4_addr_t ip4, mask, gateway;
    ip4_addr_set_zero(&ip4);
    ip4_addr_set_zero(&mask);
    ip4_addr_set_zero(&gateway);
    if (!tunnel.ip4.empty())
    {
        if (!ip4addr_aton(tunnel.ip4.c_str(), &ip4))
            throw std::runtime_error("invalid tunnel address " + tunnel.ip4);
        mask = netmask_for_prefix(tunnel.prefix4);
    }

    if (!netif_add(netif_.get(), &ip4, &mask, &gateway, nullptr, &init_netif, &ip_input))
        throw std::runtime_error("could not create the tunnel interface");
    netif_.get()->mtu = static_cast<std::uint16_t>(tunnel.mtu > 0 ? tunnel.mtu : 1500);
    netif_set_default(netif_.get());

    if (!tunnel.ip6.empty())
    {
        ip_addr_t address;
        if (!parse_address(tunnel.ip6, &address) || !IP_IS_V6(&address))
            throw std::runtime_error("invalid tunnel address " + tunnel.ip6);
        netif_ip6_addr_set(netif_.get(), 0, ip_2_ip6(&address));
        netif_ip6_addr_set_state(netif_.get(), 0, IP6_ADDR_PREFERRED);
    }
    netif_set_up(netif_.get());
    netif_set_link_up(netif_.get());

    int index = 0;
    for (const auto &server : tunnel.dns_servers)
    {
        ip_addr_t address;
        if (index < DNS_MAX_SERVERS && parse_address(server, &address))
            dns_setserver(static_cast<std::uint8_t>(index++), &address);
    }
    for (; index < DNS_MAX_SERVERS; ++index)
        dns_setserver(static_cast<std::uint8_t>(index), nullptr);

    resolver_ = std::make_unique<DnsResolver>(io_, tunnel_);
    running_ = true;
    arm_timer();
}

void NetStack::arm_timer()
{
    if (!running_)
        return;
    auto delay = std::min<std::uint32_t>(sys_timeouts_sleeptime(), memory_stalled_.empty() ? 250 : 25);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<std::uint32_t>(delay, 1));
    // Packets can introduce an earlier timeout, but must not continually
    // cancel and postpone the timer under sustained traffic.
    if (deadline >= timer_deadline_)
        return;
    timer_deadline_ = deadline;
    timer_.expires_at(deadline);
    timer_.async_wait([this, alive = alive_](const std::error_code &error) {
        if (error || !*alive)
            return;
        timer_deadline_ = std::chrono::steady_clock::time_point::max();
        tick();
    });
}

void NetStack::tick()
{
    if (!running_)
        return;
    sys_check_timeouts();

    std::vector<std::shared_ptr<Flow>> stalled;
    for (Flow *flow : memory_stalled_)
        if (auto self = flow->weak_from_this().lock())
            stalled.push_back(std::move(self));
    memory_stalled_.clear();
    for (auto &flow : stalled)
    {
        flow->write_stalled_ = false;
        if (flow->on_writable)
            flow->on_writable();
    }
    arm_timer();
}

void NetStack::input(const std::uint8_t *data, std::size_t size)
{
    if (!running_ || !netif_ || size == 0 || size > 0xFFFF)
        return;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, static_cast<std::uint16_t>(size), PBUF_RAM);
    if (!p)
        return;
    pbuf_take(p, data, static_cast<std::uint16_t>(size));
    if (netif_->input(p, netif_.get()) != ERR_OK)
        pbuf_free(p);
    arm_timer();
}

void NetStack::emit(struct pbuf *p)
{
    if (!running_ || !sink_)
        return;
    if (!p->next)
    {
        sink_(static_cast<const std::uint8_t *>(p->payload), p->len);
        return;
    }
    thread_local std::vector<std::uint8_t> flat;
    flat.resize(p->tot_len);
    pbuf_copy_partial(p, flat.data(), p->tot_len, 0);
    sink_(flat.data(), flat.size());
}

std::shared_ptr<Flow> NetStack::create_flow()
{
    std::shared_ptr<Flow> flow(new Flow(*this));
    flows_.insert(flow.get());
    return flow;
}

void NetStack::resolve(const std::string &host, std::function<void(std::string)> done)
{
    ip_addr_t literal;
    if (parse_address(host, &literal))
        done(host);
    else if (tunnel_.dns_servers.empty())
        resolve_with_system(host, std::move(done));
    else if (resolver_)
        resolver_->resolve(host, std::move(done));
    else
        done("");
}

void NetStack::resolve_with_system(const std::string &host, std::function<void(std::string)> done)
{
    auto resolver = std::make_shared<asio::ip::tcp::resolver>(io_);
    const bool want_v6 = !tunnel_.ip6.empty();
    resolver->async_resolve(host, "", [resolver, done = std::move(done), want_v6, alive = alive_](const std::error_code &error, asio::ip::tcp::resolver::results_type results) {
        if (!*alive)
            return;
        if (error)
        {
            done("");
            return;
        }
        std::string fallback;
        for (const auto &entry : results)
        {
            const auto address = entry.endpoint().address();
            if (address.is_v4())
            {
                done(address.to_string());
                return;
            }
            if (want_v6 && fallback.empty())
                fallback = address.to_string();
        }
        done(fallback);
    });
}

void NetStack::shutdown()
{
    if (!running_ && !netif_)
        return;
    running_ = false;
    *alive_ = false;
    timer_.cancel();
    resolver_.reset();
    memory_stalled_.clear();

    // Aborting calls back into the flows' owners.
    std::vector<std::shared_ptr<Flow>> flows;
    for (Flow *flow : flows_)
    {
        if (auto self = flow->weak_from_this().lock())
            flows.push_back(std::move(self));
    }
    for (auto &flow : flows)
        flow->abort();
    flows.clear();

    if (netif_)
    {
        netif_set_down(netif_.get());
        netif_remove(netif_.get());
        netif_.reset();
    }
    for (int i = 0; i < DNS_MAX_SERVERS; ++i)
        dns_setserver(static_cast<std::uint8_t>(i), nullptr);
}

} // namespace nulproxy
