// Clients that write and read while the servers of a cluster stop and change their roles. Used by test_audit_cluster.py.
// They end when the standard input does.
#include "ugarit/libugarit.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

ugarit_connect_options_t options{};
std::atomic<bool> stopped{false};

// Tells what takes long. The change of the main server should not.
struct Watch {
    std::string what;
    std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    explicit Watch(std::string name) : what(std::move(name)) {}
    Watch(const Watch &) = delete;
    Watch &operator=(const Watch &) = delete;
    ~Watch() {
        const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        if (seconds > 5.0) std::cerr << what + " took " + std::to_string(seconds) + " s\n";
    }
};

[[noreturn]] void fail(const std::string &text) {
    std::cerr << text << '\n';
    std::_Exit(EXIT_FAILURE);
}

struct Client {
    ugarit_client_t *handle = nullptr;
    explicit Client(ugarit_target_t target) {
        const Watch watch("a connection for " + std::to_string(target));
        // A server that stops can also end a login.
        for (int attempt = 0; attempt < 40; ++attempt) {
            if (ugarit_client_connect_target(&options, target, &handle) == UGARIT_OK) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        fail("no server to connect to");
    }
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;
    ~Client() { ugarit_client_close(handle); }

    ugarit_status_t execute(const std::string &sql, std::int64_t *number = nullptr) const {
        const Watch watch(sql);
        ugarit_result_t *result = nullptr;
        const auto status = ugarit_client_execute(handle, sql.data(), sql.size(), &result);
        if (number && ugarit_result_row_count(result) == 1U) (void)ugarit_result_get_int64(result, 0, 0, number);
        ugarit_result_free(result);
        return status;
    }
    std::string problem() const {
        char text[256]{};
        (void)ugarit_client_last_error(handle, nullptr, text, sizeof(text));
        return text;
    }
};

// Each row is written until a server confirms it, on whichever server is the main one.
std::int64_t write(std::int64_t writer) {
    std::int64_t row = 0;
    while (!stopped) {
        const Client client(UGARIT_TARGET_MAIN);
        while (!stopped) {
            const auto id = std::to_string(row * 100 + writer);
            const auto status = client.execute("INSERT INTO load_rows VALUES (" + id + ", 'row " + id + "')");
            // The server before this one may have written it and stopped before its answer.
            if (status == UGARIT_ERR_ALREADY_EXISTS) {
                std::int64_t there = 0;
                if (client.execute("SELECT COUNT(*) FROM load_rows WHERE id = " + id, &there) != UGARIT_OK) break;
                if (there != 1) fail("row " + id + " is refused, but not there");
            } else if (status != UGARIT_OK) {
                if (status != UGARIT_ERR_TLS && status != UGARIT_ERR_READ_ONLY && status != UGARIT_ERR_POISONED && status != UGARIT_ERR_WRITE_BUSY) {
                    std::cerr << "write: " << status << ' ' << client.problem() << '\n';
                }
                break;
            }
            ++row;
        }
    }
    return row;
}

void read(ugarit_target_t target, std::map<std::uint16_t, std::size_t> &counts) {
    while (!stopped) {
        const Client client(target);
        std::uint16_t port = 0;
        (void)ugarit_client_server(client.handle, nullptr, &port);
        // Short connections, so that they spread over the servers.
        for (int i = 0; i < 20 && !stopped; ++i) {
            std::int64_t orders = 0;
            if (client.execute("SELECT COUNT(*) FROM sales.orders", &orders) != UGARIT_OK) break;
            if (orders != 1000) fail("a server has " + std::to_string(orders) + " orders");
            ++counts[port];
        }
    }
}

} // namespace

int main(int argc, char **argv) {
    const char *password = std::getenv("UGARIT_PASSWORD");
    if (argc != 3 || !password) return EXIT_FAILURE;
    options.host = argv[1];
    options.port = 1; // Every server has its own
    options.ca_file = argv[2];
    options.username = "operator";
    options.password = password;
    options.io_timeout_ms = 30000;
    {
        const Client client(UGARIT_TARGET_MAIN);
        if (client.execute("CREATE ROW TABLE load_rows (id BIGINT PRIMARY KEY, t TEXT)") != UGARIT_OK) fail(client.problem());
    }
    constexpr std::size_t writers = 4;
    std::vector<std::int64_t> rows(writers);
    std::vector<std::map<std::uint16_t, std::size_t>> counts(4);
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < writers; ++i) threads.emplace_back([&rows, i] { rows[i] = write(static_cast<std::int64_t>(i)); });
    for (std::size_t i = 0; i < counts.size(); ++i) {
        threads.emplace_back([&counts, i] { read(i % 2U == 0U ? UGARIT_TARGET_PREFER_STANDBY : UGARIT_TARGET_ANY, counts[i]); });
    }
    std::cout << "RUNNING" << std::endl;
    std::string line;
    while (std::getline(std::cin, line)) {}
    stopped = true;
    for (auto &thread : threads) thread.join();

    const Client client(UGARIT_TARGET_MAIN);
    std::int64_t total = 0;
    for (std::size_t i = 0; i < writers; ++i) {
        std::int64_t there = 0;
        const auto status = client.execute("SELECT COUNT(*) FROM load_rows WHERE MOD(id, 100) = " + std::to_string(i) + " AND id < " + std::to_string(rows[i] * 100), &there);
        if (status != UGARIT_OK) fail(client.problem());
        if (there != rows[i]) fail(std::to_string(rows[i] - there) + " confirmed rows are lost");
        total += there;
    }
    std::cout << "ROWS " << total << '\n';
    std::map<std::uint16_t, std::size_t> reads;
    for (const auto &one : counts) {
        for (const auto &[port, count] : one) reads[port] += count;
    }
    for (const auto &[port, count] : reads) std::cout << "READS " << port << ' ' << count << '\n';
    return EXIT_SUCCESS;
}
