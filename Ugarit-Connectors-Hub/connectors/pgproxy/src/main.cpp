#include "pg_session.hpp"
#include "pg_wire.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_stop{false};

void on_signal(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

#ifdef _WIN32
BOOL WINAPI on_ctrl(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_stop.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}
#endif

void print_usage() {
    std::cerr << "Usage: ugarit-pgproxy --upstream-port <port> --ca <pem> [options]\n"
              << "Options:\n"
              << "  --listen <ip>          Listen address (default: 127.0.0.1)\n"
              << "  --port <n>             Listen TCP port (default: 5432, 0 = ephemeral)\n"
              << "  --upstream-host <ip>   Ugarit-DBMS server host (default: 127.0.0.1). Several servers of a cluster: db1,db2:5433,db3\n"
              << "  --target <which>       main (default for several servers), standby, prefer-standby or any\n"
              << "  --client-cert <pem>    Optional client mTLS certificate\n"
              << "  --client-key <pem>     Optional client mTLS private key\n"
              << "  --alpn <proto>         ALPN protocol (default: ugarit-dbms-v1)\n"
              << "  --max-connections <n>  Max concurrent clients (default: 32)\n"
              << "  --exit-on-stdin-eof    Shut down cleanly when stdin closes\n";
}

} // namespace

int main(int argc, char **argv) {
    std::string listen_ip = "127.0.0.1";
    std::uint16_t listen_port = 5432;
    ugarit::connectors::pgproxy::UpstreamConfig upstream;
    bool exit_on_eof = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto need = [&](std::string &dst) -> bool {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        std::string tmp;
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else if (arg == "--listen" && need(listen_ip)) {
        } else if (arg == "--port" && need(tmp)) {
            listen_port = static_cast<std::uint16_t>(std::stoul(tmp));
        } else if (arg == "--upstream-host" && need(upstream.host)) {
        } else if (arg == "--target" && need(tmp) && (tmp == "main" || tmp == "standby" || tmp == "prefer-standby" || tmp == "any")) {
            upstream.target = tmp == "main" ? UGARIT_TARGET_MAIN : tmp == "standby" ? UGARIT_TARGET_STANDBY
                : tmp == "any" ? UGARIT_TARGET_ANY : UGARIT_TARGET_PREFER_STANDBY;
        } else if (arg == "--upstream-port" && need(tmp)) {
            upstream.port = static_cast<std::uint16_t>(std::stoul(tmp));
        } else if (arg == "--ca" && need(upstream.ca_file)) {
        } else if (arg == "--client-cert" && need(upstream.client_cert_file)) {
        } else if (arg == "--client-key" && need(upstream.client_key_file)) {
        } else if (arg == "--alpn" && need(upstream.alpn_protocol)) {
        } else if (arg == "--max-connections" && need(tmp)) {
            upstream.max_sessions = static_cast<std::uint32_t>(std::stoul(tmp));
        } else if (arg == "--exit-on-stdin-eof") {
            exit_on_eof = true;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 2;
        }
    }

    if (upstream.ca_file.empty()) {
        std::cerr << "Missing required --ca <pem>\n";
        print_usage();
        return 2;
    }

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }
    SetConsoleCtrlHandler(on_ctrl, TRUE);
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    using namespace ugarit::connectors::pgproxy;
    SocketHandle srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == kInvalidSocket) {
        std::cerr << "socket() failed\n";
        return 1;
    }

    int reuse = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(listen_port);
    if (inet_pton(AF_INET, listen_ip.c_str(), &addr.sin_addr) != 1) {
        std::cerr << "Invalid --listen IPv4 address: " << listen_ip << "\n";
        close_socket(srv);
        return 2;
    }
    if (bind(srv, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        std::cerr << "bind/listen failed on " << listen_ip << ":" << listen_port << "\n";
        close_socket(srv);
        return 1;
    }

    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (getsockname(srv, reinterpret_cast<sockaddr *>(&bound), &blen) == 0) {
        listen_port = ntohs(bound.sin_port);
    }

    std::thread eof_thread;
    if (exit_on_eof) {
        eof_thread = std::thread([]() {
            char c = 0;
            while (std::cin.get(c)) {}
            g_stop.store(true, std::memory_order_relaxed);
        });
    }

    std::cout << "READY " << listen_port << "\n" << std::flush;

    std::atomic<std::uint32_t> active{0};
    std::uint32_t next_id = 1;
    std::vector<std::thread> workers;

    while (!g_stop.load(std::memory_order_relaxed)) {
#ifdef _WIN32
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv, &rfds);
        timeval tv{0, 200000};
        const int ready = select(0, &rfds, nullptr, nullptr, &tv);
#else
        pollfd pfd{srv, POLLIN, 0};
        const int ready = poll(&pfd, 1, 200);
#endif
        if (ready <= 0) continue;

        SocketHandle cli = accept(srv, nullptr, nullptr);
        if (cli == kInvalidSocket) continue;
        // Some more than the sessions, because a request to cancel comes on a connection of its own.
        if (active.load(std::memory_order_relaxed) >= std::uint64_t{upstream.max_sessions} + 16U) {
            send_error_response(cli, "FATAL", "53300", "Too many connections");
            close_socket(cli);
            continue;
        }
        active.fetch_add(1, std::memory_order_relaxed);
        const std::uint32_t cid = next_id++;
        workers.emplace_back([cli, &upstream, &active, cid]() {
            handle_pg_client(cli, upstream, cid);
            active.fetch_sub(1, std::memory_order_relaxed);
        });
    }

    close_socket(srv);
    for (auto &w : workers) {
        if (w.joinable()) w.join();
    }
    if (eof_thread.joinable()) eof_thread.join();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
