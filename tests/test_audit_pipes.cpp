// Pipes from Kafka: each message has its effect exactly once, also after broken connections and crashes
#include "ugarit/framework/network.hpp"
#include "audit_server.hpp"
#include "dbtest_sql.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/zstd.hpp"

#include <atomic>
#include <chrono>
#include <list>
#include <map>
#include <mutex>
#include <random>
#include <thread>

namespace {

namespace net = ugarit::framework::net;
using sql::Value;

template <typename Number>
std::string big(Number value) {
    std::string out;
    for (std::size_t i = sizeof(Number); i-- > 0U;) out.push_back(static_cast<char>((static_cast<std::uint64_t>(value) >> (8U * i)) & 0xffU));
    return out;
}
std::string text(const std::string &value) { return big(static_cast<std::int16_t>(value.size())) + value; }
std::string varying(std::int64_t value) {
    auto rest = (static_cast<std::uint64_t>(value) << 1U) ^ static_cast<std::uint64_t>(value >> 63);
    std::string out;
    for (; rest >= 128U; rest >>= 7U) out.push_back(static_cast<char>(rest | 128U));
    out.push_back(static_cast<char>(rest));
    return out;
}
std::string small(std::uint32_t value, int bytes) {
    std::string out;
    for (int i = 0; i < bytes; ++i) out.push_back(static_cast<char>(value >> (8 * i)));
    return out;
}

struct Reader {
    std::string_view rest;
    template <typename Number>
    Number get() {
        std::uint64_t out = 0;
        CHECK(rest.size() >= sizeof(Number));
        for (std::size_t i = 0; i < sizeof(Number); ++i) out = (out << 8U) | static_cast<std::uint8_t>(rest[i]);
        rest.remove_prefix(sizeof(Number));
        return static_cast<Number>(out);
    }
    std::string text() {
        const auto size = static_cast<std::size_t>(get<std::int16_t>());
        std::string out(rest.substr(0, size));
        rest.remove_prefix(size);
        return out;
    }
};

// A small server with the protocol of Kafka and one topic, "orders"
class Broker {
public:
    enum Kind { Plain = 0, Gzip = 1, Snappy = 2, Lz4 = 3, Zstd = 4 };

    Broker() {
        for (port_ = 39'000; port_ < 39'100; ++port_) {
            if (listener_.open({"127.0.0.1", std::to_string(port_), {}}).ok()) break;
        }
        CHECK(port_ < 39'100);
        thread_ = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                auto line = listener_.accept(std::chrono::milliseconds(20), std::chrono::seconds(60), [stop] { return stop.stop_requested() ? fw::Status::Error(UGARIT_ERR_IO, fw::StatusDetail::NONE, "") : fw::Status::Ok(); });
                if (line) clients_.emplace_back([this, line = std::shared_ptr<net::Connection>(std::move(line))] { serve(*line); });
            }
        });
    }
    ~Broker() {
        stops_ = true;
        thread_.request_stop();
        thread_.join();
    }
    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }

    // One batch. A message without a value is a nullopt.
    void write(std::size_t partition, const std::vector<std::optional<std::string>> &values, Kind kind = Plain, std::int64_t writer = -1, std::uint16_t flags = 0U) {
        const std::lock_guard lock(mu_);
        auto &log = logs_.at(partition);
        std::string records;
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto bytes = [](const std::optional<std::string> &one) { return one ? varying(static_cast<std::int64_t>(one->size())) + *one : varying(-1); };
            const auto record = std::string(1U, '\0') + varying(static_cast<std::int64_t>(i)) + varying(static_cast<std::int64_t>(i)) + bytes("k" + std::to_string(partition)) + bytes(values[i]) + varying(0);
            records += varying(static_cast<std::int64_t>(record.size())) + record;
        }
        const auto size = static_cast<std::uint32_t>(records.size());
        CHECK(size < 65'000U);
        if (kind == Gzip) records = std::string("\x1f\x8b\x08\0\0\0\0\0\0\0", 10U) + '\1' + small(size, 2) + small(~size, 2) + records + small(0U, 4) + small(size, 4);
        if (kind == Snappy) {
            std::string head;
            for (auto rest = size;; rest >>= 7U) {
                head.push_back(static_cast<char>(rest >= 128U ? rest | 128U : rest));
                if (rest < 128U) break;
            }
            records = head + static_cast<char>(61 << 2) + small(size - 1U, 2) + records;
        }
        if (kind == Lz4) records = std::string("\x04\x22\x4d\x18\x60\x40\x82", 7U) + small(size | 0x80000000U, 4) + records + small(0U, 4);
        if (kind == Zstd) {
            const auto packed = fw::zstd_compress({reinterpret_cast<const std::uint8_t *>(records.data()), records.size()});
            records.assign(packed.begin(), packed.end());
        }
        const auto last = static_cast<std::int32_t>(values.size()) - 1;
        const auto body = big(static_cast<std::uint16_t>(static_cast<unsigned>(kind) | flags)) + big(last) + big(std::int64_t{1'780'000'000'000}) + big(std::int64_t{1'780'000'000'000 + last}) + big(writer) + big(std::int16_t{0}) +
                          big(std::int32_t{0}) + big(static_cast<std::int32_t>(values.size())) + records;
        const auto crc = ugarit_crc32c(0U, reinterpret_cast<const std::uint8_t *>(body.data()), body.size());
        const auto batch = big(std::int32_t{0}) + '\2' + big(crc) + body;
        log.batches.push_back({log.end, big(log.end) + big(static_cast<std::int32_t>(batch.size())) + batch});
        log.end += static_cast<std::int64_t>(values.size());
    }
    void give_up(std::size_t partition, std::int64_t writer) {
        write(partition, {std::string("end")}, Plain, writer, 48U);
        const std::lock_guard lock(mu_);
        auto &log = logs_.at(partition);
        if (log.open) log.aborted.push_back({*log.open, writer, log.end - 1});
        log.open.reset();
    }
    void begin(std::size_t partition) { // Nobody gets what comes from here on until the transaction has ended.
        const std::lock_guard lock(mu_);
        logs_.at(partition).open = logs_.at(partition).end;
    }
    void remove_before(std::size_t partition, std::int64_t offset) {
        const std::lock_guard lock(mu_);
        auto &log = logs_.at(partition);
        std::erase_if(log.batches, [&](const auto &one) { return one.first < offset; });
        log.begin = offset;
    }
    void add_partition() {
        const std::lock_guard lock(mu_);
        logs_.emplace_back();
    }
    std::atomic<unsigned> breaks{0}; // Every so many answers break off.
    std::atomic<bool> only_newer{false}; // As a topic that is set to Zstandard: requests before version 10 get an error.
    std::atomic<unsigned> newer{0};      // Requests with version 10

private:
    struct Aborted {
        std::int64_t first = 0, writer = 0, last = 0;
    };
    struct Log {
        std::int64_t begin = 0, end = 0;
        std::vector<std::pair<std::int64_t, std::string>> batches;
        std::vector<Aborted> aborted;
        std::optional<std::int64_t> open; // The first message of a transaction
    };

    void serve(net::Connection &line) {
        while (!stops_) {
            if (!line.wait_for_bytes(std::chrono::milliseconds(20))) continue;
            line.extend(std::chrono::seconds(60));
            std::string size, request;
            if (!line.receive(4U, size).ok() || !line.receive(static_cast<std::size_t>(Reader{size}.get<std::int32_t>()), request).ok()) return;
            Reader in{request};
            const auto kind = in.get<std::int16_t>();
            const auto version = in.get<std::int16_t>();
            const auto number = in.get<std::int32_t>();
            (void)in.text();
            auto out = big(number) + (kind == 3 ? metadata() : kind == 2 ? offsets(in) : kind == 1 ? fetch(in, version) : std::string{});
            out = big(static_cast<std::int32_t>(out.size())) + out;
            const auto every = breaks.load();
            if (every != 0U && ++answers_ % every == 0U) {
                (void)line.send(std::string_view(out).substr(0, out.size() / 2U));
                return;
            }
            if (!line.send(out).ok()) return;
        }
    }
    std::string metadata() {
        const std::lock_guard lock(mu_);
        auto out = big(std::int32_t{0}) + big(std::int32_t{1}) + big(std::int32_t{5}) + text("127.0.0.1") + big(port_) + big(std::int16_t{-1}) + text("c") + big(std::int32_t{5}) + big(std::int32_t{1}) + big(std::int16_t{0}) +
                   text("orders") + '\0' + big(static_cast<std::int32_t>(logs_.size()));
        for (std::int32_t i = 0; i < static_cast<std::int32_t>(logs_.size()); ++i) out += big(std::int16_t{0}) + big(i) + big(std::int32_t{5}) + big(std::int32_t{1}) + big(std::int32_t{5}) + big(std::int32_t{0});
        return out;
    }
    std::string offsets(Reader &in) {
        (void)in.get<std::int32_t>();
        (void)in.get<std::int8_t>();
        (void)in.get<std::int32_t>();
        (void)in.text();
        (void)in.get<std::int32_t>();
        const auto partition = in.get<std::int32_t>();
        const auto time = in.get<std::int64_t>();
        const std::lock_guard lock(mu_);
        const auto &log = logs_.at(static_cast<std::size_t>(partition));
        return big(std::int32_t{0}) + big(std::int32_t{1}) + text("orders") + big(std::int32_t{1}) + big(partition) + big(std::int16_t{0}) + big(std::int64_t{-1}) + big(time == -2 ? log.begin : log.end);
    }
    std::string fetch(Reader &in, std::int16_t version) {
        CHECK(version == 4 || version == 10);
        const bool late = version == 10, refused = only_newer && !late;
        if (late) ++newer;
        (void)in.get<std::int32_t>();
        (void)in.get<std::int32_t>();
        (void)in.get<std::int32_t>();
        (void)in.get<std::int32_t>();
        (void)in.get<std::int8_t>();
        if (late) CHECK(in.get<std::int32_t>() == 0 && in.get<std::int32_t>() == -1);
        (void)in.get<std::int32_t>();
        (void)in.text();
        const auto count = in.get<std::int32_t>();
        std::map<std::int32_t, std::int64_t> wanted;
        for (std::int32_t i = 0; i < count; ++i) {
            const auto partition = in.get<std::int32_t>();
            if (late) (void)in.get<std::int32_t>();
            wanted[partition] = in.get<std::int64_t>();
            if (late) (void)in.get<std::int64_t>();
            (void)in.get<std::int32_t>();
        }
        if (late) CHECK(in.get<std::int32_t>() == 0);
        CHECK(in.rest.empty());
        std::string out;
        for (int tries = 0; tries < 10; ++tries) {
            bool some = false;
            out = big(std::int32_t{0}) + (late ? big(std::int16_t{0}) + big(std::int32_t{0}) : std::string{}) + big(std::int32_t{1}) + text("orders") + big(count);
            {
                const std::lock_guard lock(mu_);
                for (const auto &[partition, from] : wanted) {
                    const auto &log = logs_.at(static_cast<std::size_t>(partition));
                    std::string records;
                    std::size_t sent = 0;
                    for (std::size_t i = 0; i < log.batches.size(); ++i) {
                        const auto next = i + 1U < log.batches.size() ? log.batches[i + 1U].first : log.end;
                        if (next > from && log.batches[i].first < log.open.value_or(log.end) && records.size() < 100'000U) records += log.batches[i].second, ++sent;
                    }
                    if (sent > 1U) records.resize(records.size() - 7U); // Kafka cuts the end off, but never in the first batch.
                    const bool gone = from < log.begin;
                    if (refused) records.clear();
                    some = some || gone || refused || !records.empty();
                    out += big(partition) + big(static_cast<std::int16_t>(refused ? 76 : gone ? 1 : 0)) + big(log.end) + big(log.open.value_or(log.end)) + (late ? big(log.begin) : std::string{}) + big(static_cast<std::int32_t>(std::ranges::count_if(log.aborted, [&](const auto &one) { return one.last >= from; })));
                    for (const auto &one : log.aborted) if (one.last >= from) out += big(one.writer) + big(one.first);
                    out += big(static_cast<std::int32_t>(records.size())) + records;
                }
            }
            if (some) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return out;
    }

    net::Listener listener_;
    std::int32_t port_ = 0;
    std::mutex mu_;
    std::vector<Log> logs_{3};
    std::atomic<bool> stops_{false};
    std::atomic<unsigned> answers_{0};
    std::list<std::jthread> clients_;
    std::jthread thread_;
};

DatabaseConfig config() {
    DatabaseConfig cfg;
    cfg.foreign_sources = {"kafka"};
    cfg.automatic_pipes = true;
    cfg.pipe_interval = std::chrono::milliseconds(20);
    return cfg;
}

void wait(Server &s, const std::string &query, const Rows &wanted) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    Rows got;
    while (got != wanted && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        got = s.ok(query);
    }
    if (got != wanted) {
        std::cerr << query << "\n";
        for (const auto &row : got) for (const auto &value : row) std::cerr << show(value) << " ";
        for (const auto &row : s.ok("SELECT * FROM information_schema.pipes")) for (const auto &value : row) std::cerr << "\n" << show(value);
        std::cerr << "\n";
    }
    CHECK(got == wanted);
}
Rows one(std::int64_t value) { return {{value}}; }

std::string order(std::int64_t id) { return "{\"id\": " + std::to_string(id) + ", \"amount\": " + std::to_string(id % 100) + ", \"country\": \"" + (id % 3 == 0 ? "SY" : "DE") + "\"}"; }

void rules(Fixture &) {
    Server s;
    s.refused("CREATE SERVER events FOREIGN DATA WRAPPER kafka OPTIONS (brokers 'localhost')", UGARIT_ERR_PERMISSION_DENIED);
    s.cfg = config();
    s.cfg.data_dir = "/server";
    s.cfg.filesystem = &s.fs;
    s.cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    s.restart(true);
    Broker broker;
    s.refused("CREATE SERVER events FOREIGN DATA WRAPPER kafka", UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE SERVER events FOREIGN DATA WRAPPER kafka OPTIONS (brokers 'x', login 'no')", UGARIT_ERR_INVALID_ARG);
    s.ok("CREATE SERVER events FOREIGN DATA WRAPPER kafka OPTIONS (brokers '" + broker.address() + "')");
    s.refused("CREATE FOREIGN TABLE f (a BIGINT) SERVER events OPTIONS (table_name 'x')", UGARIT_ERR_INVALID_ARG);
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, amount BIGINT, country TEXT, sent TIMESTAMP)");
    const std::string as = " AS INSERT INTO t SELECT CAST(JSON_EXTRACT(message, '$.id') AS BIGINT), CAST(JSON_EXTRACT(message, '$.amount') AS BIGINT), JSON_EXTRACT(message, '$.country'), sent_at FROM messages";
    s.refused("CREATE PIPE p FROM SERVER none TOPIC 'orders'" + as, UGARIT_ERR_NOT_FOUND);
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'or ders'" + as, UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'orders' AS DELETE FROM t", UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'orders' AS INSERT INTO t (id) VALUES (1)", UGARIT_ERR_INVALID_ARG);
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'orders' AS INSERT INTO none SELECT message FROM messages", UGARIT_ERR_NOT_FOUND);
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'orders' AS INSERT INTO t (id) SELECT none FROM messages", UGARIT_ERR_NOT_FOUND);

    broker.write(0, {order(1), order(2)});
    s.ok("CREATE PIPE p FROM SERVER events TOPIC 'orders'" + as + ";");
    s.refused("CREATE PIPE p FROM SERVER events TOPIC 'orders'" + as, UGARIT_ERR_ALREADY_EXISTS);
    wait(s, "SELECT COUNT(*) FROM t", one(2));
    CHECK((s.ok("SELECT id, amount, country FROM t WHERE sent = '2026-05-28 20:26:40' OR id = 2 ORDER BY id") == Rows{{std::int64_t{1}, std::int64_t{1}, std::string("DE")}, {std::int64_t{2}, std::int64_t{2}, std::string("DE")}}));
    // Each compression, a message without a value, one that is no text, and a new partition
    for (const auto kind : {Broker::Gzip, Broker::Snappy, Broker::Lz4}) broker.write(1, {order(10 + kind), order(20 + kind)}, kind);
    wait(s, "SELECT COUNT(*) FROM t", one(8));
    CHECK(broker.newer == 0U);
    broker.only_newer = true;
    broker.write(1, {order(14), order(24)}, Broker::Zstd);
    wait(s, "SELECT COUNT(*) FROM t", one(10));
    CHECK(broker.newer != 0U);
    s.ok("CREATE TABLE raw (word TEXT, text TEXT, bytes BLOB, place BIGINT)");
    s.ok("CREATE PIPE raw FROM SERVER events TOPIC 'orders' START LAST AS INSERT INTO raw SELECT message_key, message, message_bytes, message_offset FROM messages");
    wait(s, "SELECT COUNT(*) FROM information_schema.pipes WHERE pipe_name = 'raw' AND places = '0:2, 1:8, 2:0'", one(1));
    s.ok("ALTER PIPE p PAUSE");
    broker.write(2, {std::nullopt, std::string("\xff\x01", 2U)});
    wait(s, "SELECT COUNT(*) FROM raw", one(2));
    CHECK((s.ok("SELECT word, text, HEX(bytes), place FROM raw ORDER BY place") == Rows{{std::string("k2"), {}, {}, std::int64_t{0}}, {std::string("k2"), {}, std::string("ff01"), std::int64_t{1}}}));
    s.ok("DROP PIPE raw");

    // An error holds the pipe up, unless it may skip.
    s.ok("ALTER PIPE p RESUME");
    wait(s, "SELECT COUNT(*) FROM information_schema.pipes WHERE last_error IS NOT NULL", one(1));
    CHECK(s.ok("SELECT status FROM information_schema.health WHERE component = 'pipes'") == (Rows{{std::string("FAILED")}}));
    s.ok("DROP PIPE p");
    s.ok("CREATE PIPE p FROM SERVER events TOPIC 'orders' ON ERROR SKIP" + as);
    // 10 orders are there already and 2 messages are no orders.
    broker.write(0, {order(30), std::string("no JSON"), order(31), order(30), order(32)});
    wait(s, "SELECT COUNT(*) FROM t", one(13));
    wait(s, "SELECT messages, skipped FROM information_schema.pipes", {{std::int64_t{3}, std::int64_t{14}}});

    // Transactions of the other side, and messages that are gone
    broker.begin(0);
    broker.write(0, {order(40)}, Broker::Plain, 77, 16U);
    broker.write(0, {order(41)}, Broker::Plain, 78, 16U);
    broker.give_up(0, 77);
    broker.write(0, {order(42)}, Broker::Plain, 77, 16U);
    wait(s, "SELECT id FROM t WHERE id >= 40 ORDER BY id", {{std::int64_t{41}}, {std::int64_t{42}}});
    s.ok("ALTER PIPE p PAUSE");
    broker.write(1, {order(50), order(51)});
    broker.remove_before(1, 10);
    broker.write(1, {order(52)});
    s.ok("ALTER PIPE p RESUME");
    wait(s, "SELECT COUNT(*) FROM information_schema.pipes WHERE last_error LIKE '%START FIRST%'", one(1));
    s.ok("ALTER PIPE p START FIRST");
    wait(s, "SELECT id FROM t WHERE id >= 50", {{std::int64_t{52}}});

    s.refused("DROP SERVER events", UGARIT_ERR_INVALID_ARG);
    s.refused("ALTER PIPE none PAUSE", UGARIT_ERR_NOT_FOUND);
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER ann", result, "AnnaPassword-1").ok());
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnnaPassword-1", ann).ok());
    for (const auto &statement : {"CREATE PIPE q FROM SERVER events TOPIC 'orders'" + as, std::string("DROP PIPE p"), std::string("ALTER PIPE p PAUSE")}) CHECK(s.db->execute_sql(ann, statement, result).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(s.db->execute_sql(ann, "SELECT * FROM information_schema.pipes", result).ok() && result.rows.empty());
    s.ok("DROP SERVER events CASCADE");
    CHECK(s.ok("SELECT * FROM information_schema.pipes").empty());
}

// While connections break and the database crashes, each message counts once, and a view with groups follows.
void once(Fixture &) {
    Server s(config());
    Broker broker;
    s.ok("CREATE SCHEMA app");
    s.ok("SET search_path TO app");
    s.ok("CREATE SERVER events FOREIGN DATA WRAPPER kafka OPTIONS (brokers 'localhost:1, " + broker.address() + "')");
    s.ok("CREATE TABLE totals (country TEXT, n BIGINT, amount BIGINT)");
    s.ok("CREATE TABLE seen (part BIGINT, place BIGINT, id BIGINT)");
    s.ok("CREATE TABLE names (country TEXT PRIMARY KEY, name TEXT)");
    s.ok("INSERT INTO names VALUES ('SY', 'Syria'), ('DE', 'Germany')");
    // Groups, and a table beside the messages
    s.ok("CREATE PIPE sums FROM SERVER events TOPIC 'orders' AS INSERT INTO totals SELECT n.name, COUNT(*), SUM(CAST(JSON_EXTRACT(m.message, '$.amount') AS BIGINT)) FROM messages m "
         "JOIN names n ON n.country = JSON_EXTRACT(m.message, '$.country') GROUP BY n.name");
    s.ok("CREATE PIPE seen FROM SERVER events TOPIC 'orders' AS INSERT INTO seen SELECT partition_number, message_offset, CAST(JSON_EXTRACT(message, '$.id') AS BIGINT) FROM messages");
    broker.breaks = 7;
    std::mt19937_64 random(43);
    std::int64_t id = 0, amounts = 0, syria = 0;
    for (int round = 0; round < 60; ++round) {
        for (std::size_t partition = 0; partition < 3U; ++partition) {
            std::vector<std::optional<std::string>> values;
            for (auto count = random() % 60U + 1U; count-- > 0U; ++id) {
                values.emplace_back(order(id));
                amounts += id % 100;
                syria += id % 3 == 0 ? 1 : 0;
            }
            broker.write(partition, values, static_cast<Broker::Kind>(random() % 5U));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(random() % 40U));
        if (round % 15 == 14) s.restart(round % 2 == 0);
    }
    broker.breaks = 0;
    wait(s, "SELECT COUNT(*) FROM app.seen", one(id));
    wait(s, "SELECT CAST(SUM(n) AS BIGINT), CAST(SUM(amount) AS BIGINT) FROM app.totals", {{id, amounts}});
    CHECK(s.ok("SELECT CAST(SUM(n) AS BIGINT) FROM app.totals WHERE country = 'Syria'") == one(syria));
    CHECK(s.ok("SELECT COUNT(DISTINCT id) FROM app.seen") == one(id));
    CHECK(s.ok("SELECT COUNT(*) FROM information_schema.pipes WHERE messages = " + std::to_string(id) + " AND skipped = 0") == one(2));
}

// Orders for the sample database come from a topic, and a continuous view counts them by hour.
void dbtest(Fixture &) {
    Server s(config());
    s.load(kDbtestSql);
    Broker broker;
    s.ok("CREATE SERVER events FOREIGN DATA WRAPPER kafka OPTIONS (brokers '" + broker.address() + "')");
    s.ok("CREATE TABLE sales.web_visits (customer_id BIGINT NOT NULL REFERENCES sales.customers(id), page TEXT, visited_at TIMESTAMP)");
    s.ok("CREATE MATERIALIZED VIEW sales.visits_by_hour CONTINUOUS AS SELECT TIME_BUCKET('1 hour', visited_at) AS hour, page, COUNT(*) AS visits FROM sales.web_visits GROUP BY TIME_BUCKET('1 hour', visited_at), page");
    s.ok("CREATE PIPE visits FROM SERVER events TOPIC 'orders' ON ERROR SKIP AS INSERT INTO sales.web_visits SELECT v.customer, v.page, m.sent_at FROM messages m, "
         "JSON_TABLE(m.message, '$[*]' COLUMNS (customer BIGINT PATH '$.customer', page TEXT PATH '$.page')) v");
    const auto customer = std::get<std::int64_t>(s.ok("SELECT MIN(id) FROM sales.customers")[0][0]);
    for (std::size_t i = 0; i < 90U; ++i) broker.write(i % 3U, {"[{\"customer\": " + std::to_string(customer) + ", \"page\": \"home\"}, {\"customer\": " + std::to_string(customer + 1) + ", \"page\": \"cart\"}]"});
    broker.write(0, {std::string("[{\"customer\": -5, \"page\": \"home\"}]")}); // There is no such customer.
    wait(s, "SELECT messages, skipped FROM information_schema.pipes", {{std::int64_t{90}, std::int64_t{1}}});
    s.ok("REFRESH MATERIALIZED VIEW sales.visits_by_hour");
    CHECK((s.ok("SELECT page, visits FROM sales.visits_by_hour ORDER BY page") == Rows{{std::string("cart"), std::int64_t{90}}, {std::string("home"), std::int64_t{90}}}));
}

} // namespace

int main(int argc, char **argv) { return run_case(argc, argv, {{"rules", rules}, {"once", once}, {"dbtest", dbtest}}); }
