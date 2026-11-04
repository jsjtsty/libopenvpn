#include "proxy_server.hpp"

#include <array>
#include <cctype>
#include <cstdio>
#include <deque>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <vector>

#include <asio/buffer.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/write.hpp>

namespace nulproxy {

namespace {

constexpr std::size_t kMaxHandshake = 64 * 1024;
constexpr auto kConnectTimeout = std::chrono::seconds(20);

enum SocksReply : std::uint8_t
{
    kSocksOk = 0x00,
    kSocksFailure = 0x01,
    kSocksNetworkUnreachable = 0x03,
    kSocksHostUnreachable = 0x04,
    kSocksRefused = 0x05,
    kSocksTtlExpired = 0x06,
    kSocksCommandNotSupported = 0x07,
    kSocksAddressNotSupported = 0x08,
};

std::string lowercase(std::string text)
{
    for (char &c : text)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

bool parse_port(const std::string &text, std::uint16_t &port)
{
    if (text.empty() || text.size() > 5)
        return false;
    unsigned long value = 0;
    for (char c : text)
    {
        if (c < '0' || c > '9')
            return false;
        value = value * 10 + static_cast<unsigned long>(c - '0');
    }
    if (value == 0 || value > 65535)
        return false;
    port = static_cast<std::uint16_t>(value);
    return true;
}

// "host:port", "[v6]:port" or a bare host.
bool split_host_port(const std::string &text, std::uint16_t default_port, std::string &host, std::uint16_t &port)
{
    port = default_port;
    if (text.empty())
        return false;
    if (text[0] == '[')
    {
        const auto close = text.find(']');
        if (close == std::string::npos)
            return false;
        host = text.substr(1, close - 1);
        if (close + 1 < text.size())
        {
            if (text[close + 1] != ':' || !parse_port(text.substr(close + 2), port))
                return false;
        }
        return !host.empty();
    }
    const auto colon = text.rfind(':');
    if (colon == std::string::npos || text.find(':') != colon)
    {
        // No port, or a bare IPv6 literal.
        host = text;
        return port != 0;
    }
    host = text.substr(0, colon);
    if (!parse_port(text.substr(colon + 1), port))
        return false;
    return !host.empty();
}

} // namespace

class ProxySession : public std::enable_shared_from_this<ProxySession>
{
  public:
    ProxySession(ProxyServer &server, asio::ip::tcp::socket socket)
        : server_(server),
          socket_(std::move(socket)),
          timer_(server.io()),
          read_buffer_(32 * 1024)
    {
    }

    void start()
    {
        std::error_code ignored;
        socket_.set_option(asio::ip::tcp::no_delay(true), ignored);
        read_handshake();
    }

    void stop()
    {
        finish(true);
    }

  private:
    enum class Kind
    {
        Unknown,
        Socks,
        Http,
    };

    enum class SocksStage
    {
        Greeting,
        Request,
    };

    // Handshake ------------------------------------------------------------

    void read_handshake()
    {
        auto self = shared_from_this();
        socket_.async_read_some(asio::buffer(read_buffer_.data(), 32 * 1024), [this, self](const std::error_code &error, std::size_t count) {
            if (closed_)
                return;
            if (error)
            {
                finish(true);
                return;
            }
            input_.append(read_buffer_.data(), count);
            if (input_.size() > kMaxHandshake)
            {
                finish(true);
                return;
            }
            process_handshake();
        });
    }

    void process_handshake()
    {
        if (kind_ == Kind::Unknown)
        {
            if (input_.empty())
            {
                read_handshake();
                return;
            }
            kind_ = static_cast<unsigned char>(input_[0]) == 0x05 ? Kind::Socks : Kind::Http;
        }
        const bool complete = kind_ == Kind::Socks ? process_socks() : process_http();
        if (!complete && !closed_ && !connecting_)
            read_handshake();
    }

    // SOCKS5 ---------------------------------------------------------------

    bool process_socks()
    {
        const auto byte = [this](std::size_t index) { return static_cast<unsigned char>(input_[index]); };
        if (socks_stage_ == SocksStage::Greeting)
        {
            if (input_.size() < 2)
                return false;
            const std::size_t methods = byte(1);
            if (input_.size() < 2 + methods)
                return false;
            bool no_auth = false;
            for (std::size_t i = 0; i < methods; ++i)
                no_auth = no_auth || byte(2 + i) == 0x00;
            input_.erase(0, 2 + methods);
            auto reply = std::make_shared<std::array<char, 2>>(std::array<char, 2>{0x05, static_cast<char>(no_auth ? 0x00 : 0xFF)});
            auto self = shared_from_this();
            asio::async_write(socket_, asio::buffer(*reply), [this, self, reply, no_auth](const std::error_code &error, std::size_t) {
                if (closed_)
                    return;
                if (error || !no_auth)
                {
                    finish(true);
                    return;
                }
                socks_stage_ = SocksStage::Request;
                connecting_ = false;
                if (input_.empty())
                    read_handshake();
                else
                    process_handshake();
            });
            connecting_ = true; // no more reads until the reply is out
            return true;
        }

        if (input_.size() < 4)
            return false;
        if (byte(0) != 0x05)
        {
            finish(true);
            return true;
        }
        const unsigned command = byte(1);
        const unsigned type = byte(3);
        std::size_t header = 0;
        std::string host;
        switch (type)
        {
        case 0x01:
            header = 4 + 4 + 2;
            if (input_.size() < header)
                return false;
            host = std::to_string(byte(4)) + "." + std::to_string(byte(5)) + "." + std::to_string(byte(6)) + "." + std::to_string(byte(7));
            break;
        case 0x03:
        {
            if (input_.size() < 5)
                return false;
            const std::size_t length = byte(4);
            header = 4 + 1 + length + 2;
            if (input_.size() < header)
                return false;
            host = input_.substr(5, length);
            break;
        }
        case 0x04:
        {
            header = 4 + 16 + 2;
            if (input_.size() < header)
                return false;
            char text[64];
            std::snprintf(text, sizeof(text), "%x:%x:%x:%x:%x:%x:%x:%x",
                          byte(4) << 8 | byte(5), byte(6) << 8 | byte(7), byte(8) << 8 | byte(9), byte(10) << 8 | byte(11),
                          byte(12) << 8 | byte(13), byte(14) << 8 | byte(15), byte(16) << 8 | byte(17), byte(18) << 8 | byte(19));
            host = text;
            break;
        }
        default:
            socks_fail(kSocksAddressNotSupported);
            return true;
        }
        const std::uint16_t port = static_cast<std::uint16_t>(byte(header - 2) << 8 | byte(header - 1));
        input_.erase(0, header);

        if (command != 0x01)
        {
            socks_fail(kSocksCommandNotSupported);
            return true;
        }
        if (host.empty() || port == 0)
        {
            socks_fail(kSocksFailure);
            return true;
        }
        socks_ = true;
        connect_target(host, port);
        return true;
    }

    void socks_fail(SocksReply code)
    {
        if (closed_)
            return;
        connecting_ = true;
        const char reply[10] = {0x05, static_cast<char>(code), 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        auto self = shared_from_this();
        auto message = std::make_shared<std::string>(reply, sizeof(reply));
        asio::async_write(socket_, asio::buffer(*message), [this, self, message](const std::error_code &, std::size_t) {
            finish(false);
        });
    }

    // HTTP -----------------------------------------------------------------

    bool process_http()
    {
        const auto end = input_.find("\r\n\r\n");
        if (end == std::string::npos)
            return false;
        const std::string head = input_.substr(0, end);
        input_.erase(0, end + 4);

        const auto line_end = head.find("\r\n");
        const std::string request_line = head.substr(0, line_end);
        const std::string headers = line_end == std::string::npos ? "" : head.substr(line_end + 2);

        std::istringstream line(request_line);
        std::string method, target, version;
        line >> method >> target >> version;
        if (method.empty() || target.empty() || version.rfind("HTTP/", 0) != 0)
        {
            http_fail("400 Bad Request", "Bad request");
            return true;
        }

        if (method == "CONNECT")
        {
            std::string host;
            std::uint16_t port;
            if (!split_host_port(target, 443, host, port))
            {
                http_fail("400 Bad Request", "Bad request");
                return true;
            }
            http_connect_ = true;
            connect_target(host, port);
            return true;
        }

        if (!target.empty() && target[0] == '/')
        {
            serve_local(method, target);
            return true;
        }

        const std::string prefix = "http://";
        if (lowercase(target.substr(0, prefix.size())) != prefix)
        {
            http_fail("400 Bad Request", "Only http:// URLs can be requested through this proxy; use CONNECT for https");
            return true;
        }
        const std::string rest = target.substr(prefix.size());
        const auto slash = rest.find_first_of("/?");
        const std::string authority = rest.substr(0, slash);
        std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
        if (path[0] == '?')
            path.insert(0, "/");
        std::string host;
        std::uint16_t port;
        if (!split_host_port(authority, 80, host, port))
        {
            http_fail("400 Bad Request", "Bad request");
            return true;
        }

        // The connection to the origin is not reused, so ask it to close.
        std::string rewritten = method + " " + path + " " + version + "\r\n";
        std::istringstream header_lines(headers);
        std::string header_line;
        while (std::getline(header_lines, header_line))
        {
            if (!header_line.empty() && header_line.back() == '\r')
                header_line.pop_back();
            if (header_line.empty())
                continue;
            const std::string name = lowercase(header_line.substr(0, header_line.find(':')));
            if (name == "proxy-connection" || name == "proxy-authorization" || name == "connection" || name == "keep-alive")
                continue;
            rewritten += header_line + "\r\n";
        }
        rewritten += "Connection: close\r\n\r\n";
        initial_to_remote_ = std::move(rewritten);
        connect_target(host, port);
        return true;
    }

    void serve_local(const std::string &method, const std::string &target)
    {
        std::string pac = server_.options().pac;
        const std::string placeholder = "{{PROXY}}";
        const std::string &host = server_.options().listen_host;
        const std::string address = (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" + std::to_string(server_.port());
        for (auto at = pac.find(placeholder); at != std::string::npos; at = pac.find(placeholder, at + address.size()))
            pac.replace(at, placeholder.size(), address);
        if ((method == "GET" || method == "HEAD") && target.rfind("/proxy.pac", 0) == 0 && !pac.empty())
        {
            std::string response = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: " + std::to_string(pac.size()) + "\r\n\r\n";
            if (method == "GET")
                response += pac;
            write_and_close(std::move(response));
            return;
        }
        http_fail("404 Not Found", "This is a proxy, not a web server");
    }

    void http_fail(const std::string &status, const std::string &text)
    {
        write_and_close("HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: " + std::to_string(text.size()) + "\r\n\r\n" + text);
    }

    void write_and_close(std::string response)
    {
        if (closed_)
            return;
        connecting_ = true;
        auto self = shared_from_this();
        auto message = std::make_shared<std::string>(std::move(response));
        asio::async_write(socket_, asio::buffer(*message), [this, self, message](const std::error_code &, std::size_t) {
            finish(false);
        });
    }

    // Connecting through the tunnel ------------------------------------------

    void connect_target(const std::string &host, std::uint16_t port)
    {
        connecting_ = true;
        target_pending_ = true;
        auto self = shared_from_this();

        timer_.expires_after(kConnectTimeout);
        timer_.async_wait([this, self](const std::error_code &error) {
            if (error || closed_ || relaying_)
                return;
            connect_failed(kSocksTtlExpired, "504 Gateway Timeout");
        });

        server_.stack().resolve(host, [weak = weak_from_this(), port](std::string address) {
            auto self = weak.lock();
            if (!self)
                return;
            self->resolved_target(std::move(address), port);
        });
    }

    void resolved_target(std::string address, std::uint16_t port)
    {
        auto self = shared_from_this();
        if (closed_ || !target_pending_)
            return;
        target_pending_ = false;
        if (address.empty())
        {
            connect_failed(kSocksHostUnreachable, "502 Bad Gateway");
            return;
        }
        flow_ = server_.stack().create_flow();
        flow_->on_connect = [this, self](bool ok) {
            if (closed_)
                return;
            if (!ok)
            {
                connect_failed(kSocksRefused, "502 Bad Gateway");
                return;
            }
            connected();
        };
        flow_->on_error = [this, self] {
            if (closed_)
                return;
            if (!relaying_)
                connect_failed(kSocksRefused, "502 Bad Gateway");
            else
                finish(true);
        };
        flow_->connect(address, port);
    }

    void connect_failed(SocksReply socks_code, const char *http_status)
    {
        target_pending_ = false;
        timer_.cancel();
        if (flow_)
        {
            flow_->abort();
            flow_.reset();
        }
        if (socks_)
            socks_fail(socks_code);
        else if (http_connect_ || initial_to_remote_.size())
            http_fail(http_status, http_status);
        else
            finish(true);
    }

    void connected()
    {
        timer_.cancel();
        if (socks_)
        {
            const char reply[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            auto self = shared_from_this();
            auto message = std::make_shared<std::string>(reply, sizeof(reply));
            asio::async_write(socket_, asio::buffer(*message), [this, self, message](const std::error_code &error, std::size_t) {
                if (closed_)
                    return;
                if (error)
                {
                    finish(true);
                    return;
                }
                begin_relay(std::move(input_));
            });
            return;
        }
        if (http_connect_)
        {
            auto self = shared_from_this();
            auto message = std::make_shared<std::string>("HTTP/1.1 200 Connection Established\r\n\r\n");
            asio::async_write(socket_, asio::buffer(*message), [this, self, message](const std::error_code &error, std::size_t) {
                if (closed_)
                    return;
                if (error)
                {
                    finish(true);
                    return;
                }
                begin_relay(std::move(input_));
            });
            return;
        }
        begin_relay(initial_to_remote_ + input_);
    }

    // Relay ------------------------------------------------------------------

    void begin_relay(std::string initial)
    {
        relaying_ = true;
        read_buffer_.resize(256 * 1024);
        input_.clear();
        auto self = shared_from_this();
        flow_->on_data = [this, self](std::shared_ptr<ReceivedPacket> chunk) {
            if (closed_)
                return;
            to_client_.push_back(std::move(chunk));
            schedule_client_write();
        };
        flow_->on_writable = [this, self] {
            if (!closed_)
                pump_to_remote();
        };
        flow_->on_eof = [this, self] {
            if (closed_)
                return;
            remote_eof_ = true;
            schedule_client_write();
        };
        to_remote_ = std::move(initial);
        upload_size_ = to_remote_.size();
        to_remote_offset_ = 0;
        if (to_remote_.empty())
            read_client();
        else
            pump_to_remote();
    }

    void read_client()
    {
        if (closed_ || client_reading_ || client_eof_ || to_remote_offset_ < upload_size_)
            return;
        client_reading_ = true;
        auto self = shared_from_this();
        // The socket buffer stays intact until lwIP has accepted every
        // byte. Reuse it directly, without copying or zero-filling a string.
        socket_.async_read_some(asio::buffer(read_buffer_), [this, self](const std::error_code &error, std::size_t count) {
            client_reading_ = false;
            if (closed_)
                return;
            if (error)
            {
                if (error == asio::error::eof)
                {
                    client_eof_ = true;
                    if (flow_)
                        flow_->shutdown_write();
                    check_done();
                }
                else
                {
                    finish(true);
                }
                return;
            }
            upload_size_ = count;
            to_remote_offset_ = 0;
            pump_to_remote();
        });
    }

    void pump_to_remote()
    {
        if (closed_ || !flow_)
            return;
        const auto *data = reinterpret_cast<const std::uint8_t *>(to_remote_.empty() ? read_buffer_.data() : to_remote_.data());
        while (to_remote_offset_ < upload_size_)
        {
            const std::size_t taken = flow_->write(data + to_remote_offset_, upload_size_ - to_remote_offset_);
            if (taken == 0)
                return; // continues from on_writable
            to_remote_offset_ += taken;
        }
        to_remote_.clear();
        upload_size_ = 0;
        to_remote_offset_ = 0;
        read_client();
    }

    void schedule_client_write()
    {
        if (closed_ || writing_client_ || client_write_scheduled_)
            return;
        client_write_scheduled_ = true;
        // Coalesce packets already ready in this event-loop turn without
        // introducing a timer or an artificial latency floor.
        asio::post(server_.io(), [self = shared_from_this()] {
            self->client_write_scheduled_ = false;
            self->pump_to_client();
        });
    }

    void pump_to_client()
    {
        if (closed_ || writing_client_)
            return;
        if (to_client_.empty())
        {
            if (remote_eof_ && !client_shutdown_)
            {
                client_shutdown_ = true;
                std::error_code ignored;
                socket_.shutdown(asio::ip::tcp::socket::shutdown_send, ignored);
            }
            check_done();
            return;
        }
        writing_client_ = true;
        auto self = shared_from_this();
        client_buffers_.clear();
        std::size_t packets = 0, bytes = 0;
        for (const auto &packet : to_client_)
        {
            packet->append_buffers(client_buffers_);
            bytes += packet->size();
            ++packets;
            if (bytes >= 256 * 1024 || client_buffers_.size() >= 64)
                break;
        }
        asio::async_write(socket_, client_buffers_, [this, self, packets](const std::error_code &error, std::size_t count) {
            writing_client_ = false;
            if (closed_)
                return;
            if (error)
            {
                finish(true);
                return;
            }
            if (flow_)
                flow_->ack(count);
            for (std::size_t i = 0; i < packets; ++i)
                to_client_.pop_front();
            pump_to_client();
        });
    }

    void check_done()
    {
        if (client_eof_ && remote_eof_ && to_client_.empty() && !writing_client_)
            finish(false);
    }

    void finish(bool abort_connection)
    {
        if (closed_)
            return;
        closed_ = true;
        timer_.cancel();
        std::error_code ignored;
        socket_.close(ignored);
        if (flow_)
        {
            if (abort_connection)
                flow_->abort();
            else
                flow_->close();
            flow_->on_connect = nullptr;
            flow_->on_data = nullptr;
            flow_->on_writable = nullptr;
            flow_->on_eof = nullptr;
            flow_->on_error = nullptr;
            flow_.reset();
        }
        // Deferred so that the callback that got us here can unwind first.
        auto self = shared_from_this();
        asio::post(server_.io(), [this, self, alive = server_.alive_] {
            if (*alive)
                server_.remove(self);
        });
    }

    ProxyServer &server_;
    asio::ip::tcp::socket socket_;
    asio::steady_timer timer_;
    std::vector<char> read_buffer_;
    std::shared_ptr<Flow> flow_;

    Kind kind_ = Kind::Unknown;
    SocksStage socks_stage_ = SocksStage::Greeting;
    std::string input_;
    std::string initial_to_remote_;
    bool socks_ = false;
    bool http_connect_ = false;
    bool connecting_ = false;
    bool target_pending_ = false;
    bool relaying_ = false;
    bool closed_ = false;

    std::string to_remote_;
    std::size_t upload_size_ = 0;
    std::size_t to_remote_offset_ = 0;
    std::deque<std::shared_ptr<ReceivedPacket>> to_client_;
    std::vector<asio::const_buffer> client_buffers_;
    bool client_write_scheduled_ = false;
    bool client_reading_ = false;
    bool client_eof_ = false;
    bool remote_eof_ = false;
    bool writing_client_ = false;
    bool client_shutdown_ = false;
};

ProxyServer::ProxyServer(asio::io_context &io, NetStack &stack, ProxyOptions options)
    : io_(io),
      stack_(stack),
      options_(std::move(options)),
      acceptor_(io)
{
}

ProxyServer::~ProxyServer()
{
    stop();
    *alive_ = false;
}

void ProxyServer::start()
{
    std::error_code error;
    const auto address = asio::ip::make_address(options_.listen_host, error);
    if (error)
        throw std::runtime_error("Invalid proxy listen address " + options_.listen_host);
    const asio::ip::tcp::endpoint endpoint(address, options_.port);
    const auto describe = [&](const std::error_code &failure) {
        return "Could not listen on " + options_.listen_host + ":" + std::to_string(options_.port) + ": " + failure.message();
    };
    acceptor_.open(endpoint.protocol(), error);
    if (!error)
        acceptor_.set_option(asio::ip::tcp::acceptor::reuse_address(true), error);
    if (!error)
        acceptor_.bind(endpoint, error);
    if (!error)
        acceptor_.listen(asio::socket_base::max_listen_connections, error);
    if (error)
    {
        std::error_code ignored;
        acceptor_.close(ignored);
        throw std::runtime_error(describe(error));
    }
    port_ = acceptor_.local_endpoint().port();
    running_ = true;
    accept();
}

void ProxyServer::accept()
{
    acceptor_.async_accept([this, alive = alive_](const std::error_code &error, asio::ip::tcp::socket socket) {
        if (!*alive || !running_)
            return;
        if (!error)
        {
            auto session = std::make_shared<ProxySession>(*this, std::move(socket));
            sessions_.insert(session);
            session->start();
        }
        else if (error == asio::error::operation_aborted)
        {
            return;
        }
        accept();
    });
}

void ProxyServer::remove(const std::shared_ptr<ProxySession> &session)
{
    sessions_.erase(session);
}

void ProxyServer::stop()
{
    if (!running_)
        return;
    running_ = false;
    std::error_code ignored;
    acceptor_.close(ignored);
    auto sessions = std::move(sessions_);
    sessions_.clear();
    for (const auto &session : sessions)
        session->stop();
}

} // namespace nulproxy
