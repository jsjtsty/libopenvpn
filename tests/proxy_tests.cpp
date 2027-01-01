#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <thread>
#include <vector>
#include <asio.hpp>
#include "proxy/dns_resolver.hpp"
#include "proxy/engine.hpp"
#include "async_log.hpp"

using namespace std::chrono_literals;
using nulproxy::DnsResolver;
#define CHECK(x) do { if (!(x)) throw std::runtime_error(std::string("check failed: ") + #x); } while (0)

#ifndef NUL_PROXY_TRANSFER_ONLY
void dns_tests()
{
    {
        asio::io_context io;
        std::size_t calls = 0, answers = 0, active = 0, peak = 0;
        nulproxy::TunnelConfig config;
        DnsResolver resolver(io, config, [&](const std::string &, DnsResolver::Answer answer) {
            ++calls; peak = std::max(peak, ++active);
            asio::post(io, [&, answer] { --active; answer("10.0.0.1"); });
            return true;
        });
        for (int i = 0; i < 200; ++i)
            resolver.resolve("host" + std::to_string(i) + ".test", [&](std::string value) { CHECK(value == "10.0.0.1"); ++answers; });
        io.run();
        CHECK(calls == 200 && answers == 200 && peak <= 16);
    }
    {
        asio::io_context io;
        int calls = 0, answers = 0;
        DnsResolver resolver(io, {}, [&](const std::string &, DnsResolver::Answer answer) {
            ++calls;
            asio::post(io, [answer] { answer("10.0.0.1"); });
            return true;
        });
        for (int i = 0; i < 200; ++i)
            resolver.resolve(i % 2 ? "HOST.test" : "host.test", [&](std::string value) { CHECK(!value.empty()); ++answers; });
        io.run(); CHECK(calls == 1 && answers == 200);
    }
    {
        asio::io_context io;
        int attempts = 0, answers = 0;
        nulproxy::TunnelConfig config; config.search_domains = {"corp.test"};
        std::vector<std::string> names;
        DnsResolver resolver(io, config, [&](const std::string &name, DnsResolver::Answer answer) {
            names.push_back(name);
            if (++attempts == 1) return false; // Exhausted lwIP slots.
            answer(name == "app" ? "10.0.0.2" : ""); // Cached/synchronous completion.
            return true;
        });
        resolver.resolve("app", [&](std::string value) { CHECK(value == "10.0.0.2"); ++answers; });
        io.run();
        CHECK(answers == 1 && names == std::vector<std::string>({"app.corp.test", "app.corp.test", "app"}));
    }
    {
        asio::io_context io;
        DnsResolver::Answer late;
        auto resolver = std::make_unique<DnsResolver>(io, nulproxy::TunnelConfig{}, [&](const std::string &, DnsResolver::Answer answer) {
            late = std::move(answer); return true;
        });
        resolver->resolve("late.test", [](std::string) { throw std::runtime_error("callback after resolver destruction"); });
        io.poll(); resolver.reset(); late("10.0.0.1"); io.restart(); io.run();
    }
    std::cout << "ok DNS: 200 distinct lookups, coalescing, resource retry, search, late reply\n";
}

#endif

std::uint16_t get16(const std::uint8_t *p) { return (p[0] << 8) | p[1]; }
std::uint32_t get32(const std::uint8_t *p) { return (std::uint32_t(get16(p)) << 16) | get16(p+2); }
void put16(std::uint8_t *p, std::uint16_t v) { p[0] = v >> 8; p[1] = v; }
void put32(std::uint8_t *p, std::uint32_t v) { put16(p, v >> 16); put16(p+2, v); }
std::uint16_t checksum(const std::uint8_t *p, std::size_t size, std::uint32_t sum = 0)
{
    while (size >= 2) { sum += get16(p); p += 2; size -= 2; }
    if (size) sum += *p << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~sum;
}

// A deterministic IP/TCP peer at the tunnel boundary. Exercises the real
// proxy listener, lwIP, socket back-pressure and half-closes without root,
// a VPN server, or changing the machine's routes. All peer work is on io.
class Peer
{
  public:
    Peer(asio::io_context &io, std::size_t download, std::chrono::milliseconds delay, bool ack_gated = false)
        : io(io), download(download), delay(delay), ack_gated(ack_gated) {}
    nulproxy::Engine *engine = nullptr;
    std::size_t received = 0;
    std::uint32_t advertised_window = 0;
    bool reset = false;
    std::size_t delayed_small_acks = 0;
    std::size_t full_packets = 0, immediate_full_acks = 0;
    void input(const std::uint8_t *data, std::size_t size)
    {
        if (delay.count() == 0)
            return process(data, size);
        auto packet = std::make_shared<std::vector<std::uint8_t>>(data, data + size);
        auto timer = std::make_shared<asio::steady_timer>(io, delay);
        timer->async_wait([this, packet, timer](const std::error_code &error) {
            if (!error) process(packet->data(), packet->size());
        });
    }
    void process(const std::uint8_t *data, std::size_t size)
    {
        if (size < 40 || data[9] != 6) return;
        const auto *tcp = data + (data[0] & 15) * 4;
        const auto tcp_size = size - (tcp - data);
        const auto header = (tcp[12] >> 4) * 4;
        CHECK(header >= 20 && tcp_size >= header);
        client_port = get16(tcp); server_port = get16(tcp+2);
        auto seq = get32(tcp+4);
        auto ack = get32(tcp+8);
        if (tcp[13] & 4) { reset = true; return; }
        if (tcp[13] & 2)
        {
            expected = seq + 1;
            scale = 0;
            for (std::size_t at = 20; at < header;)
            {
                if (tcp[at] == 0) break;
                if (tcp[at] == 1) { ++at; continue; }
                CHECK(at + 1 < header && tcp[at+1] >= 2 && at + tcp[at+1] <= header);
                if (tcp[at] == 3 && tcp[at+1] == 3) scale = tcp[at+2];
                at += tcp[at+1];
            }
            next = 1001; acked = next;
            reply(1000, expected, 0x12, {}, true);
            return;
        }
        advertised_window = std::uint32_t(get16(tcp+14)) << scale;
        if (tcp[13] & 16) acked = std::max(acked, ack);
        const std::size_t count = tcp_size - header;
        if (count && seq == expected)
        {
            for (std::size_t i = 0; i < count; ++i)
                CHECK(tcp[header+i] == std::uint8_t((received+i) % 251));
            received += count; expected += count; started = true;
            reply(next, expected, 0x10, {});
        }
        if ((tcp[13] & 1) && seq + count == expected)
        {
            ++expected; eof = true;
            reply(next, expected, 0x10, {});
        }
        pump();
    }

  private:
    void reply(std::uint32_t seq, std::uint32_t ack, std::uint8_t flags, const std::vector<std::uint8_t> &payload, bool syn = false)
    {
        const auto tcp_length = 20 + (syn ? 8 : 0) + payload.size();
        auto packet = std::make_shared<std::vector<std::uint8_t>>(20 + tcp_length);
        auto *ip = packet->data(); ip[0] = 0x45; ip[8] = 64; ip[9] = 6;
        put16(ip+2, packet->size()); put32(ip+12, 0x0A000001); put32(ip+16, 0x0A000002);
        put16(ip+10, checksum(ip, 20));
        auto *tcp = ip+20;
        put16(tcp, server_port); put16(tcp+2, client_port); put32(tcp+4, seq); put32(tcp+8, ack);
        tcp[12] = (syn ? 7 : 5) << 4; tcp[13] = flags; put16(tcp+14, 65535);
        if (syn) { const std::uint8_t options[] = {2,4,5,180,1,3,3,9}; std::copy(std::begin(options), std::end(options), tcp+20); }
        std::copy(payload.begin(), payload.end(), packet->end()-payload.size());
        const std::uint32_t pseudo = 0x0A00 + 1 + 0x0A00 + 2 + 6 + tcp_length;
        put16(tcp+16, checksum(tcp, tcp_length, pseudo));
        if (delay.count() == 0)
            asio::post(io, [this, packet, seq, bytes = payload.size()] {
                engine->input(packet->data(), packet->size());
                if (ack_gated && bytes && acked < seq + bytes)
                    ++delayed_small_acks;
                if (bytes == 1460)
                {
                    ++full_packets;
                    if (acked >= seq + bytes) ++immediate_full_acks;
                }
            });
        else
        {
            auto timer = std::make_shared<asio::steady_timer>(io, delay);
            timer->async_wait([this, packet, timer](const std::error_code &error) {
                if (!error) engine->input(packet->data(), packet->size());
            });
        }
    }
    void pump()
    {
        if (!started || pumping) return;
        pumping = true;
        asio::post(io, [this] {
            pumping = false;
            for (int burst = 0; burst < 64 && sent < download; ++burst)
            {
                const auto outstanding = next - acked;
                if (advertised_window <= outstanding || (ack_gated && outstanding)) break;
                const auto count = std::min<std::size_t>({ack_gated ? 1u : 1460u, download-sent, advertised_window-outstanding});
                std::vector<std::uint8_t> payload(count);
                for (std::size_t i = 0; i < count; ++i) payload[i] = (sent+i) % 251;
                reply(next, expected, 0x18, payload);
                next += count; sent += count;
            }
            if (eof && sent == download && !fin)
            {
                fin = true; reply(next, expected, 0x11, {}); ++next;
            }
        });
    }
    asio::io_context &io;
    std::size_t download, sent = 0;
    std::chrono::milliseconds delay;
    std::uint16_t client_port = 0, server_port = 0;
    std::uint32_t expected = 0, next = 0, acked = 0;
    int scale = 0;
    bool ack_gated;
    bool started = false, pumping = false, eof = false, fin = false;
};

void transfer_test(bool http, std::size_t upload, std::size_t download, bool slow, std::chrono::milliseconds delay = 0ms, bool ack_gated = false)
{
    asio::io_context io;
    Peer peer(io, download, delay, ack_gated);
    nulproxy::Engine engine(io, [&](const auto *data, auto size) { peer.input(data, size); }); peer.engine = &engine;
    nulproxy::TunnelConfig tunnel; tunnel.ip4 = "10.0.0.2"; tunnel.prefix4 = 24;
    nulproxy::ProxyOptions proxy; proxy.port = 0;
    engine.start(tunnel, proxy);
    std::exception_ptr failure;
    std::atomic<bool> done = false;
    const auto start = std::chrono::steady_clock::now();
    std::thread client([&] {
        try {
            asio::io_context client_io;
            asio::ip::tcp::socket socket(client_io);
            socket.connect({asio::ip::make_address("127.0.0.1"), engine.port()});
            if (http)
            {
                const std::string request = "CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n";
                asio::write(socket, asio::buffer(request));
                std::string response(39, '\0');
                asio::read(socket, asio::buffer(response));
                CHECK(response == "HTTP/1.1 200 Connection Established\r\n\r\n");
            }
            else
            {
                const std::uint8_t greeting[] = {5,1,0};
                asio::write(socket, asio::buffer(greeting));
                std::array<std::uint8_t,2> method;
                asio::read(socket, asio::buffer(method)); CHECK(method[0] == 5 && method[1] == 0);
                const std::uint8_t request[] = {5,1,0,1,10,0,0,1,0,80};
                asio::write(socket, asio::buffer(request));
                std::array<std::uint8_t,10> response;
                asio::read(socket, asio::buffer(response)); CHECK(response[0] == 5 && response[1] == 0);
            }
            // Download concurrently with upload, exercising both relay directions.
            std::exception_ptr writer_failure;
            std::thread writer([&] {
                try {
                    std::vector<std::uint8_t> buffer(65536);
                    for (std::size_t at = 0; at < upload;)
                    {
                        const auto size = std::min(buffer.size(), upload-at);
                        for (std::size_t i = 0; i < size; ++i) buffer[i] = (at+i) % 251;
                        asio::write(socket, asio::buffer(buffer.data(), size)); at += size;
                    }
                    socket.shutdown(asio::ip::tcp::socket::shutdown_send);
                } catch (...) { writer_failure = std::current_exception(); }
            });
            std::exception_ptr reader_failure;
            try {
                std::vector<std::uint8_t> buffer(65536);
                std::size_t at = 0;
                for (;;)
                {
                    std::error_code error;
                    const auto count = socket.read_some(asio::buffer(buffer), error);
                    for (std::size_t i = 0; i < count; ++i) CHECK(buffer[i] == (at+i) % 251);
                    at += count;
                    if (slow) std::this_thread::sleep_for(1ms);
                    if (error == asio::error::eof) break;
                    CHECK(!error);
                }
                CHECK(at == download);
            } catch (...) { reader_failure = std::current_exception(); socket.close(); }
            writer.join();
            if (writer_failure) std::rethrow_exception(writer_failure);
            if (reader_failure) std::rethrow_exception(reader_failure);
        } catch (...) { failure = std::current_exception(); }
        done = true;
        asio::post(io, [&] { engine.stop(); });
    });
    asio::steady_timer watchdog(io, 20s);
    watchdog.async_wait([&](const std::error_code &error) {
        if (!error && !done) { std::cerr << "transfer timed out\n"; std::abort(); }
    });
    while (!done) io.run_for(10ms);
    client.join();
    engine.stop(); watchdog.cancel(); io.restart(); io.run_for(50ms);
    if (failure) std::rethrow_exception(failure);
    CHECK(peer.received == upload);
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
    std::cout << "ok " << (http ? "HTTP CONNECT" : "SOCKS5") << ": upload=" << upload << " download=" << download
              << (slow ? " slow-reader" : "") << " simulated_RTT=" << delay.count()*2 << "ms elapsed=" << seconds << "s" << (ack_gated ? " ACK-gated-small-writes" : "") << std::endl;
    if (ack_gated) CHECK(peer.delayed_small_acks == 0);
    if (!ack_gated && download >= 4*1024*1024 && delay == 0ms)
    {
        CHECK(peer.full_packets > 0);
        // Immediate ACKs for interactive records must not turn every
        // full-sized bulk segment into a separate upstream ACK packet.
        CHECK(peer.immediate_full_acks * 4 < peer.full_packets * 3);
    }
}

#ifndef NUL_PROXY_TRANSFER_ONLY
void wire_dns_test()
{
    asio::io_context io;
    nulproxy::Engine *target = nullptr;
    std::size_t queries = 0;
    nulproxy::Engine engine(io, [&](const std::uint8_t *ip, std::size_t size) {
        if (size < 40 || ip[9] != 17) return;
        const auto ihl = (ip[0] & 15) * 4;
        const auto *udp = ip + ihl;
        if (get16(udp+2) != 53) return;
        ++queries;
        const auto dns_size = get16(udp+4) - 8;
        CHECK(dns_size >= 12 && ihl + 8 + dns_size <= size);
        auto response = std::make_shared<std::vector<std::uint8_t>>(20 + 8 + dns_size + 16);
        auto *out = response->data();
        out[0] = 0x45; out[8] = 64; out[9] = 17; put16(out+2, response->size());
        std::copy(ip+16, ip+20, out+12); std::copy(ip+12, ip+16, out+16);
        put16(out+10, checksum(out, 20));
        put16(out+20, 53); put16(out+22, get16(udp)); put16(out+24, response->size()-20);
        std::copy(udp+8, udp+8+dns_size, out+28);
        auto *dns = out+28;
        put16(dns+2, 0x8180); put16(dns+6, 1); put16(dns+8, 0); put16(dns+10, 0);
        const std::uint8_t answer[] = {0xC0,0x0C,0,1,0,1,0,0,0,60,0,4,10,0,0,1};
        std::copy(std::begin(answer), std::end(answer), dns+dns_size);
        asio::post(io, [&, response] { target->input(response->data(), response->size()); });
    });
    target = &engine;
    nulproxy::TunnelConfig config; config.ip4 = "10.0.0.2"; config.prefix4 = 24; config.dns_servers = {"10.0.0.1"};
    nulproxy::ProxyOptions proxy; proxy.port = 0; engine.start(config, proxy);
    int answers = 0;
    {
        DnsResolver resolver(io, config);
        for (int i = 0; i < 200; ++i)
            resolver.resolve("wire" + std::to_string(i) + ".test", [&](std::string value) { CHECK(value == "10.0.0.1"); ++answers; });
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (answers < 200 && std::chrono::steady_clock::now() < deadline) io.run_for(10ms);
        CHECK(answers == 200 && queries == 200);
    }
    engine.stop(); io.restart(); io.run_for(10ms);
    std::cout << "ok DNS wire: 200 uncached names through lwIP UDP\n";
}

void destruction_test()
{
    asio::io_context io;
    for (int i = 0; i < 20; ++i)
    {
        auto engine = std::make_unique<nulproxy::Engine>(io, [](const auto *, auto) {});
        nulproxy::TunnelConfig config; config.ip4 = "10.0.0.2";
        nulproxy::ProxyOptions proxy; proxy.port = 0; engine->start(config, proxy);
        asio::ip::tcp::socket socket(io);
        socket.connect({asio::ip::make_address("127.0.0.1"), engine->port()});
        io.restart(); io.poll();
        engine.reset(); // Accept/read/remove callbacks are still pending.
        io.restart(); io.run_for(1ms);
    }
    std::cout << "ok repeated destruction with pending socket callbacks\n";
}

void log_tests()
{
    const auto path = std::filesystem::temp_directory_path() / ("nulopenconnect-log-test-" + std::to_string(::getpid()));
    {
        helper::AsyncLog log;
        log.set_path(path.string());
        for (int i = 0; i < 1000; ++i) log.append("line " + std::to_string(i));
        log.set_path(""); // Must drain the queue before returning.
        log.append("must not appear");
    }
    {
        std::ifstream input(path);
        std::string line;
        int count = 0;
        while (std::getline(input, line)) { CHECK(line == "line " + std::to_string(count)); ++count; }
        CHECK(count == 1000);
    }
    std::filesystem::remove(path);
    std::cout << "ok file logging: ordering, drain on disable, disabled state\n";
}

#endif

int main()
{
    try {
#ifndef NUL_PROXY_TRANSFER_ONLY
        dns_tests(); wire_dns_test(); log_tests(); destruction_test();
#endif
        // A peer waiting for the previous tiny write's ACK reproduces the
        // Nagle/delayed-ACK interaction hidden by bulk throughput tests.
        transfer_test(false, 1, 32, false, 0ms, true);
        transfer_test(true, 1, 32, false, 0ms, true);
        transfer_test(false, 4*1024*1024, 32*1024*1024, false);
        transfer_test(true, 512*1024, 4*1024*1024, true);
        transfer_test(false, 1024, 0, false);
        transfer_test(false, 1, 16*1024*1024, false, 25ms);
        std::cout << "all proxy tests passed\n";
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
