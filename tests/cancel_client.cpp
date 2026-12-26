// Cancels statements through the client library. Used by test_audit_server.py.
#include "ugarit/libugarit.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

namespace {

using Clock = std::chrono::steady_clock;

// More work than a test may wait for.
const std::string endless = "SELECT count(*) FROM n a WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > a.id) > 5";

#define CHECK(condition)                                                                    \
    do {                                                                                    \
        if (!(condition)) {                                                                 \
            std::cerr << "check failed at line " << __LINE__ << ": " << #condition << '\n'; \
            std::_Exit(EXIT_FAILURE);                                                       \
        }                                                                                   \
    } while (false)

struct Answer {
    ugarit_status_t status = UGARIT_OK;
    std::uint32_t detail = 0;
    std::int64_t number = -1;
};

Answer run(ugarit_client_t *client, const std::string &sql) {
    ugarit_result_t *result = nullptr;
    Answer answer;
    answer.status = ugarit_client_execute(client, sql.data(), sql.size(), &result);
    (void)ugarit_client_last_error(client, &answer.detail, nullptr, 0);
    if (ugarit_result_row_count(result) == 1U) (void)ugarit_result_get_int64(result, 0, 0, &answer.number);
    ugarit_result_free(result);
    return answer;
}

bool cancelled(const Answer &answer) {
    return answer.status == UGARIT_ERR_LIMIT_EXCEEDED && answer.detail == UGARIT_DETAIL_CANCELLED;
}

} // namespace

int main(int argc, char **argv) {
    const char *password = std::getenv("UGARIT_PASSWORD");
    if (argc != 4 || !password) return 2;
    ugarit_connect_options_t options{};
    options.host = "127.0.0.1";
    options.port = static_cast<std::uint16_t>(std::atoi(argv[2]));
    options.ca_file = argv[3];
    options.username = "operator";
    options.password = password;
    options.io_timeout_ms = 100000;
    ugarit_client_t *client = nullptr;
    CHECK(ugarit_client_connect(&options, &client) == UGARIT_OK);
    if (std::string(argv[1]) == "endless") { // Until the test ends this process
        std::cout << "running" << std::endl;
        (void)run(client, endless);
        return 1;
    }

    CHECK(ugarit_client_cancel(nullptr) == UGARIT_ERR_INVALID_ARG);
    CHECK(ugarit_client_cancel(client) == UGARIT_OK); // Nothing runs, so the next statement does.
    CHECK(run(client, "SELECT 7").number == 7);

    const auto cancel_endless = [&] {
        std::thread other([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            CHECK(ugarit_client_cancel(client) == UGARIT_OK);
        });
        const auto start = Clock::now();
        const auto answer = run(client, endless);
        const std::chrono::duration<double> took = Clock::now() - start;
        other.join();
        std::cout << "stopped after " << took.count() << " s, status " << answer.status << ", detail " << answer.detail << ", value "
                  << answer.number << std::endl;
        CHECK(cancelled(answer));
        CHECK(took.count() < 5.0);
    };
    cancel_endless();
    CHECK(run(client, "SELECT count(*) FROM n").number == 300);

    // In a transaction it is like every other failed statement.
    CHECK(run(client, "BEGIN").status == UGARIT_OK);
    CHECK(run(client, "INSERT INTO n VALUES (1000)").status == UGARIT_OK);
    cancel_endless();
    (void)run(client, "ROLLBACK");
    CHECK(run(client, "SELECT count(*) FROM n").number == 300);

    // Cancels that arrive before, during and after short statements never reach
    // the wrong one, and every statement has one answer.
    std::atomic<bool> done{false};
    std::thread other([&] {
        while (!done) {
            (void)ugarit_client_cancel(client);
            std::this_thread::yield();
        }
    });
    int stopped = 0;
    for (int i = 0; i < 300; ++i) {
        const auto answer = run(client, "SELECT " + std::to_string(i) + " + count(*) FROM n");
        if (cancelled(answer)) ++stopped;
        else CHECK(answer.status == UGARIT_OK && answer.number == i + 300);
    }
    done = true;
    other.join();
    std::cout << stopped << " of 300 short statements stopped\n";
    CHECK(run(client, "SELECT 8").number == 8);
    ugarit_client_close(client);
    std::cout << "cancel PASSED\n";
    return 0;
}
