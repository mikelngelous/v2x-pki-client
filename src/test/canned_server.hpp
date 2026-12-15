// Loopback HTTP/1.1 server with canned responses, for tests.

#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace v2xpki::test {

class CannedServer {
public:
    explicit CannedServer(std::string response)
        : CannedServer(std::vector<std::string>{std::move(response)}) {}
    explicit CannedServer(std::vector<std::string> responses)
        : responses_(std::move(responses)) {
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        listen(fd_, 8);
        thread_ = std::thread(&CannedServer::serve, this);
    }
    ~CannedServer() {
        stop_ = true;
        shutdown(fd_, SHUT_RDWR);
        close(fd_);
        thread_.join();
    }
    CannedServer(const CannedServer&) = delete;
    CannedServer& operator=(const CannedServer&) = delete;

    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_) + "/x"; }
    int hits() const { return hits_; }

private:
    void serve() {
        while (!stop_) {
            int c = accept(fd_, nullptr, nullptr);
            if (c < 0) return;
            char buf[4096];
            (void)recv(c, buf, sizeof(buf), 0);
            const auto& r = responses_[std::min<size_t>(hits_, responses_.size() - 1)];
            ++hits_;
            (void)send(c, r.data(), r.size(), 0);
            close(c);
        }
    }

    std::vector<std::string> responses_;
    int fd_ = -1;
    unsigned short port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> hits_{0};
    std::thread thread_;
};

inline std::string ok(const std::vector<uint8_t>& body) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\nConnection: close\r\n\r\n" + std::string(body.begin(), body.end());
}

inline std::string too_many_requests(int retry_after) {
    return "HTTP/1.1 429 Too Many Requests\r\nRetry-After: " + std::to_string(retry_after) +
           "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
}

} // namespace v2xpki::test
