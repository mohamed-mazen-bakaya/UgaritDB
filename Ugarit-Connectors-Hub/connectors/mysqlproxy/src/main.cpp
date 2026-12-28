#include "my_session.hpp"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#endif

#include <array>
#include <atomic>
#include <charconv>
#include <csignal>
#include <iostream>
#include <list>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_stop{false};

void on_signal(int) { g_stop.store(true, std::memory_order_relaxed); }

#ifdef _WIN32
BOOL WINAPI on_ctrl(DWORD type) {
    if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT && type != CTRL_CLOSE_EVENT) return FALSE;
    g_stop.store(true, std::memory_order_relaxed);
    return TRUE;
}
#endif

void print_usage() {
    std::cerr << "Usage: ugarit-mysqlproxy --upstream-port <port> --ca <pem> [options]\n"
              << "Options:\n"
              << "  --listen <ip>          Listen address (default: 127.0.0.1). With another one, clients must connect with TLS\n"
              << "  --port <n>             Listen TCP port (default: 3306, 0 = any free port)\n"
              << "  --cert <pem>           Certificate for the MySQL clients (default: one that is made at the start)\n"
              << "  --key <pem>            Its private key\n"
              << "  --upstream-host <ip>   UgaritDB server host (default: 127.0.0.1). Several servers of a cluster: db1,db2:5433,db3\n"
              << "  --upstream-port <n>    UgaritDB server port (default: 5433)\n"
              << "  --target <which>       main (default for several servers), standby, prefer-standby or any\n"
              << "  --ca <pem>             Certificate authority of the UgaritDB server\n"
              << "  --client-cert <pem>    Optional client mTLS certificate\n"
              << "  --client-key <pem>     Optional client mTLS private key\n"
              << "  --alpn <proto>         ALPN protocol (default: ugarit-dbms-v1)\n"
              << "  --max-connections <n>  Max concurrent clients (default: 32)\n"
              << "  --exit-on-stdin-eof    Shut down cleanly when stdin closes\n";
}

template <typename Number> bool read_number(const std::string &s, Number &out) {
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), out);
    return error == std::errc{} && end == s.data() + s.size();
}

struct Worker {
    std::thread thread;
    std::atomic<bool> done{false};
};

} // namespace

int main(int argc, char **argv) {
    using namespace ugarit::connectors::mysqlproxy;
    std::string listen_ip = "127.0.0.1";
    std::string cert;
    std::string key;
    ProxyConfig config;
    bool exit_on_eof = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        const auto need = [&](std::string &to) {
            if (i + 1 >= argc) return false;
            to = argv[++i];
            return true;
        };
        std::string v;
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
        if (arg == "--exit-on-stdin-eof") {
            exit_on_eof = true;
            continue;
        }
        const bool ok = arg == "--listen"          ? need(listen_ip)
                      : arg == "--port"            ? need(v) && read_number(v, config.listen_port)
                      : arg == "--cert"            ? need(cert)
                      : arg == "--key"             ? need(key)
                      : arg == "--upstream-host"   ? need(config.host)
                      : arg == "--upstream-port"   ? need(v) && read_number(v, config.port)
                      : arg == "--target"          ? need(v) && (v == "main" || v == "standby" || v == "prefer-standby" || v == "any")
                      : arg == "--ca"              ? need(config.ca_file)
                      : arg == "--client-cert"     ? need(config.client_cert_file)
                      : arg == "--client-key"      ? need(config.client_key_file)
                      : arg == "--alpn"            ? need(config.alpn_protocol)
                      : arg == "--max-connections" ? need(v) && read_number(v, config.max_sessions)
                                                   : false;
        if (!ok) {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 2;
        }
        if (arg == "--target") config.target = v == "main" ? UGARIT_TARGET_MAIN : v == "standby" ? UGARIT_TARGET_STANDBY : v == "any" ? UGARIT_TARGET_ANY : UGARIT_TARGET_PREFER_STANDBY;
    }
    if (config.ca_file.empty()) {
        std::cerr << "Missing required --ca <pem>\n";
        print_usage();
        return 2;
    }
    if (cert.empty() != key.empty()) {
        std::cerr << "--cert and --key belong together\n";
        return 2;
    }
    config.needs_tls = !listen_ip.starts_with("127.");

    ServerKeys keys;
    if (std::string error; !keys.open(cert, key, error)) {
        std::cerr << error << "\n";
        return 2;
    }

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }
    SetConsoleCtrlHandler(on_ctrl, TRUE);
#else
    std::signal(SIGPIPE, SIG_IGN); // A client that leaves is not an error.
#endif
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    const SocketHandle srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == kInvalidSocket) {
        std::cerr << "socket() failed\n";
        return 1;
    }
    const int yes = 1;
#ifdef _WIN32
    // SO_REUSEADDR of Windows would let two programs share the port.
    setsockopt(srv, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&yes), sizeof(yes));
#else
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config.listen_port);
    if (inet_pton(AF_INET, listen_ip.c_str(), &addr.sin_addr) != 1) {
        std::cerr << "Invalid --listen IPv4 address: " << listen_ip << "\n";
        close_socket(srv);
        return 2;
    }
    if (bind(srv, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        std::cerr << "bind/listen failed on " << listen_ip << ":" << config.listen_port << ". Another program, such as MySQL, may use the port\n";
        close_socket(srv);
        return 1;
    }
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    if (getsockname(srv, reinterpret_cast<sockaddr *>(&bound), &length) == 0) config.listen_port = ntohs(bound.sin_port);

    std::thread eof_thread;
    if (exit_on_eof) {
        eof_thread = std::thread([] {
            char c = 0;
            while (std::cin.get(c)) {}
            g_stop.store(true, std::memory_order_relaxed);
        });
    }
    std::cout << "READY " << config.listen_port << "\n" << std::flush;

    std::uint32_t next_id = 1;
    std::list<Worker> workers;
    while (!g_stop.load(std::memory_order_relaxed)) {
#ifdef _WIN32
        fd_set set;
        FD_ZERO(&set);
        FD_SET(srv, &set);
        const timeval wait{0, 200000};
        const int ready = select(0, &set, nullptr, nullptr, &wait);
#else
        pollfd waits{srv, POLLIN, 0};
        const int ready = poll(&waits, 1, 200);
#endif
        for (auto it = workers.begin(); it != workers.end();) {
            if (it->done.load(std::memory_order_acquire)) {
                it->thread.join();
                it = workers.erase(it);
            } else {
                ++it;
            }
        }
        if (ready <= 0) continue;
        sockaddr_in from{};
        socklen_t size = sizeof(from);
        const SocketHandle client = accept(srv, reinterpret_cast<sockaddr *>(&from), &size);
        if (client == kInvalidSocket) continue;
        (void)setsockopt(client, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&yes), sizeof(yes));
        if (workers.size() >= config.max_sessions) {
            refuse_client(client);
            continue;
        }
        std::array<char, INET_ADDRSTRLEN> ip{};
        const std::string host = inet_ntop(AF_INET, &from.sin_addr, ip.data(), ip.size()) != nullptr ? ip.data() : "unknown";
        Worker &w = workers.emplace_back();
        w.thread = std::thread([&w, &config, &keys, client, host, id = next_id++] {
            handle_client(client, host, config, keys, id);
            w.done.store(true, std::memory_order_release);
        });
    }

    close_socket(srv);
    while (!workers.empty()) {
        end_all_clients(); // again, for a connection that has only just begun
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        for (auto it = workers.begin(); it != workers.end();) {
            if (!it->done.load(std::memory_order_acquire)) {
                ++it;
                continue;
            }
            it->thread.join();
            it = workers.erase(it);
        }
    }
    if (eof_thread.joinable()) {
        if (exit_on_eof && std::cin.eof()) eof_thread.join();
        else eof_thread.detach();
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
