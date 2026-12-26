// Many clients of a server with few workers, through the client library. Used by test_audit_server.py.
#include "ugarit/libugarit.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

#define CHECK(condition)                                                                    \
    do {                                                                                    \
        if (!(condition)) {                                                                 \
            std::cerr << "check failed at line " << __LINE__ << ": " << #condition << '\n'; \
            std::_Exit(EXIT_FAILURE);                                                       \
        }                                                                                   \
    } while (false)

struct Client {
    ugarit_client_t *handle = nullptr;
    ~Client() { ugarit_client_close(handle); }

    ugarit_status_t execute(const std::string &sql, std::int64_t *number = nullptr) const {
        ugarit_result_t *result = nullptr;
        const auto status = ugarit_client_execute(handle, sql.data(), sql.size(), &result);
        if (number && ugarit_result_row_count(result) == 1U) (void)ugarit_result_get_int64(result, 0, 0, number);
        ugarit_result_free(result);
        return status;
    }
    void ok(const std::string &sql) const {
        if (execute(sql) == UGARIT_OK) return;
        char text[256]{};
        (void)ugarit_client_last_error(handle, nullptr, text, sizeof(text));
        std::cerr << sql << ": " << text << '\n';
        std::_Exit(EXIT_FAILURE);
    }
    std::int64_t number(const std::string &sql) const {
        std::int64_t out = -1;
        const auto status = execute(sql, &out);
        if (status != UGARIT_OK) ok(sql);
        return out;
    }
};

ugarit_connect_options_t options{};

std::unique_ptr<Client> connect() {
    auto client = std::make_unique<Client>();
    CHECK(ugarit_client_connect(&options, &client->handle) == UGARIT_OK);
    return client;
}

double seconds_since(Clock::time_point start) { return std::chrono::duration<double>(Clock::now() - start).count(); }

// So many clients stay open, and all of them get their answers.
void many(std::size_t count, bool shared) {
    std::vector<std::unique_ptr<Client>> clients(count);
    const auto each = [&](const auto &work) {
        std::atomic<std::size_t> next{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t) {
            threads.emplace_back([&] {
                for (std::size_t i = next++; i < count; i = next++) work(i);
            });
        }
        for (auto &thread : threads) thread.join();
    };
    auto start = Clock::now();
    each([&](std::size_t i) { clients[i] = connect(); });
    std::cout << count << " clients logged in after " << seconds_since(start) << " s\n";
    clients[0]->ok("CREATE ROW TABLE visits (id BIGINT PRIMARY KEY, n BIGINT)");
    start = Clock::now();
    for (int round = 0; round < 3; ++round) {
        each([&](std::size_t i) { CHECK(clients[i]->number("SELECT " + std::to_string(i) + " + 1") == static_cast<std::int64_t>(i) + 1); });
    }
    std::cout << 3 * count << " statements took " << seconds_since(start) << " s\n";
    // What a session sets is there in its next statement, whoever ran in between.
    each([&](std::size_t i) { clients[i]->ok("SET parallel_workers = " + std::to_string(1 + i % 2)); });
    each([&](std::size_t i) { CHECK(clients[i]->number("SHOW parallel_workers") == static_cast<std::int64_t>(1 + i % 2)); });
    if (!shared) {
        // All of them have a transaction open at the same time.
        each([&](std::size_t i) {
            clients[i]->ok("BEGIN");
            clients[i]->ok("INSERT INTO visits VALUES (" + std::to_string(i) + ", 1)");
        });
        CHECK(connect()->number("SELECT count(*) FROM visits") == 0);
        each([&](std::size_t i) {
            CHECK(clients[i]->number("SELECT count(*) FROM visits") == 1);
            clients[i]->ok("COMMIT");
        });
    } else {
        each([&](std::size_t i) {
            clients[i]->ok("BEGIN");
            clients[i]->ok("INSERT INTO visits VALUES (" + std::to_string(i) + ", 1)");
            clients[i]->ok("COMMIT");
        });
    }
    CHECK(clients[0]->number("SELECT count(*) FROM visits") == static_cast<std::int64_t>(count));
    // Clients that are gone, with open transactions, leave nothing behind.
    if (!shared) each([&](std::size_t i) { clients[i]->ok("BEGIN"); clients[i]->ok("UPDATE visits SET n = 2 WHERE id = " + std::to_string(i)); });
    clients.clear();
    const auto last = connect();
    start = Clock::now();
    last->ok("SET lock_timeout = '10s'");
    last->ok("UPDATE visits SET n = n + 1 WHERE id >= 0");
    CHECK(last->number("SELECT sum(n) FROM visits") == 2 * static_cast<std::int64_t>(count));
}

// With two workers, more clients than that wait for a lock. The one that has it can still commit.
void locks() {
    const auto holder = connect();
    holder->ok("CREATE ROW TABLE one (id BIGINT PRIMARY KEY, n BIGINT)");
    holder->ok("INSERT INTO one VALUES (1, 0)");
    holder->ok("BEGIN");
    holder->ok("UPDATE one SET n = n + 1 WHERE id = 1");
    std::vector<std::thread> waiting;
    for (int t = 0; t < 6; ++t) {
        waiting.emplace_back([] {
            const auto client = connect();
            client->ok("SET lock_timeout = '60s'");
            client->ok("UPDATE one SET n = n + 1 WHERE id = 1");
        });
    }
    std::this_thread::sleep_for(std::chrono::seconds(3));
    const auto start = Clock::now();
    CHECK(holder->number("SELECT n FROM one") == 1);
    holder->ok("COMMIT");
    CHECK(seconds_since(start) < 5.0);
    for (auto &thread : waiting) thread.join();
    CHECK(holder->number("SELECT n FROM one") == 7);
}

// Two sessions for all clients. A third transaction waits until one of them ends.
void turns() {
    const auto a = connect(), b = connect(), c = connect();
    a->ok("CREATE ROW TABLE turns (id BIGINT PRIMARY KEY)");
    a->ok("BEGIN");
    b->ok("BEGIN");
    std::atomic<bool> through{false};
    std::thread third([&] {
        c->ok("INSERT INTO turns VALUES (3)");
        through = true;
    });
    std::this_thread::sleep_for(std::chrono::seconds(1));
    CHECK(!through);
    a->ok("INSERT INTO turns VALUES (1)");
    a->ok("COMMIT");
    third.join();
    // Nobody ends one in time.
    a->ok("BEGIN");
    const auto start = Clock::now();
    CHECK(c->execute("SELECT 1") == UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(seconds_since(start) > 20.0);
    b->ok("ROLLBACK");
    CHECK(c->number("SELECT count(*) FROM turns") == 2);
    a->ok("ROLLBACK");
}

} // namespace

int main(int argc, char **argv) {
    const char *password = std::getenv("UGARIT_PASSWORD");
    if (argc != 5 || !password) return 2;
    options.host = "127.0.0.1";
    options.port = static_cast<std::uint16_t>(std::atoi(argv[3]));
    options.ca_file = argv[4];
    options.username = "operator";
    options.password = password;
    options.io_timeout_ms = 100000;
    const std::string name = argv[1];
    const auto count = static_cast<std::size_t>(std::atoi(argv[2]));
    if (name == "many") many(count, false);
    else if (name == "shared") many(count, true);
    else if (name == "locks") locks();
    else if (name == "turns") turns();
    else return 2;
    std::cout << name << " PASSED\n";
    return 0;
}
