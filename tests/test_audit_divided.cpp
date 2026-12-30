// Tables whose partitions are on some servers of a cluster: the same answers as on one server,
// whatever moves or stops, and transactions that are complete or not there at all
#include "audit_cluster.hpp"

namespace {

using Rows = std::vector<std::vector<sql::Value>>;

std::string text(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &cell : row) out += show_cell(cell) + "|";
        out += "\n";
    }
    return out;
}

std::string text_of(const sql::Value &v) { return std::get<std::string>(v); }

// Which servers have each partition, such as "ab" for complete ones, and "c" for one that gets it
struct Where {
    std::map<std::string, std::string> complete, coming;
};

Where where(Servers &s, const std::string &table) {
    Where out;
    for (const auto &row : s.ok(s.main(), "SELECT partition_name, server_name, state FROM information_schema.cluster_partitions WHERE table_name = '" + table + "' ORDER BY partition_name, server_name")) {
        (text_of(row[2]) == "complete" ? out.complete : out.coming)[text_of(row[0])] += text_of(row[1]);
    }
    return out;
}

// Every partition has so many copies, and no server has two more partitions than another.
void until_even(Servers &s, const std::string &table, std::size_t copies, std::size_t servers, std::chrono::seconds limit = 60s) {
    s.until(table + " is spread evenly", [&] {
        const auto now = where(s, table);
        std::map<char, std::size_t> count;
        for (const auto &[_, on] : now.complete) {
            if (on.size() != copies) return false;
            for (const char c : on) ++count[c];
        }
        if (now.complete.empty() || !now.coming.empty() || count.size() != servers) return false;
        const auto [least, most] = std::minmax_element(count.begin(), count.end(), [](const auto &a, const auto &b) { return a.second < b.second; });
        return most->second - least->second <= 1U;
    }, limit);
}

// The rows of a divided table that the store of this server has itself
std::size_t own_rows(Servers &s, std::size_t i, const std::string &root) {
    std::size_t count = 0;
    std::uint64_t index = 0;
    for (const auto &[key, _] : Servers::content(*s.nodes[i]->db, index)) count += key.starts_with(root) ? 1U : 0U;
    return count;
}

std::string divide(std::string line) {
    static const std::vector<std::pair<std::string, std::string>> tables = {
        {" TABLE hr.employees ", "id"}, {" TABLE sales.customers ", "id"}, {" TABLE sales.products ", "id"}, {" TABLE sales.orders ", "id"}, {" TABLE sales.order_items ", "order_id"}};
    for (const auto &[name, column] : tables) {
        if (line.starts_with("CREATE ") && line.find(name) != std::string::npos) return line + " PARTITION BY HASH (" + column + ") PARTITIONS 6 COPIES 2";
    }
    return line;
}

const std::vector<std::string> dbtest_queries = {
    "SELECT c.country, COUNT(*) AS n, SUM(i.quantity * i.unit_price) AS value FROM sales.customers c JOIN sales.orders o ON o.customer_id = c.id "
    "JOIN sales.order_items i ON i.order_id = o.id GROUP BY c.country ORDER BY c.country",
    "SELECT * FROM hr.staff ORDER BY id",
    "SELECT * FROM sales.order_totals ORDER BY total DESC, id LIMIT 50",
    "SELECT * FROM sales.units_by_country ORDER BY country",
    "SELECT p.category, COUNT(DISTINCT o.customer_id) AS buyers, AVG(i.quantity) AS average, MIN(o.ordered) AS first, MAX(o.ordered) AS last FROM sales.order_items i "
    "JOIN sales.products p ON p.id = i.product_id JOIN sales.orders o ON o.id = i.order_id GROUP BY p.category ORDER BY p.category",
    "SELECT c.id, c.name, COUNT(o.id) AS orders FROM sales.customers c LEFT JOIN sales.orders o ON o.customer_id = c.id GROUP BY c.id, c.name ORDER BY orders, c.id",
    "SELECT id, name FROM sales.products p WHERE NOT EXISTS (SELECT 1 FROM sales.order_items i WHERE i.product_id = p.id AND i.quantity > 4) ORDER BY id",
    "SELECT id, salary, RANK() OVER (PARTITION BY department_id ORDER BY salary DESC, id) AS place FROM hr.employees ORDER BY department_id, place",
    "SELECT status, COUNT(*) AS n FROM sales.orders WHERE ordered >= '2024-06-01' GROUP BY status HAVING COUNT(*) > 1 ORDER BY status",
    "SELECT * FROM sales.orders WHERE id = 77",
    "SELECT * FROM sales.order_items WHERE order_id IN (5, 500, 900) ORDER BY order_id, line",
    "SELECT name FROM hr.employees WHERE email LIKE 'a%' ORDER BY name, id LIMIT 7",
    "WITH big AS (SELECT order_id, SUM(quantity) AS q FROM sales.order_items GROUP BY order_id) SELECT o.employee_id, SUM(b.q) AS q FROM big b JOIN sales.orders o ON o.id = b.order_id GROUP BY o.employee_id ORDER BY q DESC, o.employee_id",
    "SELECT country FROM sales.customers UNION SELECT city FROM hr.departments ORDER BY 1",
    "SELECT COUNT(*) AS n, SUM(quantity) AS q, MIN(unit_price) AS least, MAX(unit_price) AS most, AVG(unit_price) AS average FROM sales.order_items",
};

void dbtest(Fixture &f) {
    // On a and b, several threads work also on small tables.
    // The changes go to server a, which stays the main server on a busy computer too.
    Servers s(3, [](DatabaseConfig &cfg) {
        cfg.parallel_min_rows = cfg.cluster->name == "c" ? 20000U : 1U;
        cfg.cluster->election_time = 3s;
    });
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (line.empty() || line.starts_with("--")) continue;
        f.ok(line);
        s.ok(0, divide(line));
    }
    const std::vector<std::string> divided = {"hr.employees", "sales.customers", "sales.products", "sales.orders", "sales.order_items"};
    for (const auto &table : divided) until_even(s, table, 2U, 3U);
    std::vector<std::string> queries = dbtest_queries;
    for (const auto &table : divided) queries.push_back("SELECT * FROM " + table + " ORDER BY 1, 2");
    const auto compare = [&](const std::string &when) {
        for (const auto &query : queries) {
            const auto wanted = text(f.ok(query).rows);
            for (std::size_t i = 0; i < 3U; ++i) {
                if (!s.nodes[i]->db) continue;
                const auto got = text(s.ok(i, query));
                if (got == wanted) continue;
                std::cerr << s.nodes[i]->name << ' ' << when << ": " << query << "\nwanted:\n" << wanted.substr(0, 2000) << "\ngot:\n" << got.substr(0, 2000) << '\n';
                std::_Exit(EXIT_FAILURE);
            }
        }
    };
    compare("at first");
    s.all_same();
    const std::vector<std::string> changes = {
        "UPDATE sales.products SET stock = stock + 5 WHERE category = 'Home'",
        "UPDATE sales.order_items SET quantity = quantity + 1 WHERE product_id < 30",
        "DELETE FROM sales.orders WHERE id BETWEEN 100 AND 140",
        "INSERT INTO sales.orders VALUES (2001, 5, 12, '2025-12-24', 'new'), (2002, 6, 13, '2025-12-25', 'paid')",
        "INSERT INTO sales.order_items SELECT o.id, 1, o.customer_id, 3, '9.90' FROM sales.orders o WHERE o.id > 2000",
        "UPDATE hr.employees SET salary = salary * 2 WHERE department_id = 2",
        "DELETE FROM sales.customers WHERE id > 195",
    };
    for (const auto &change : changes) {
        f.ok(change);
        s.ok(0, change);
    }
    compare("after changes");
    for (std::size_t i = 0; i < 3U; ++i) (void)s.nodes[i]->db->checkpoint();
    compare("after checkpoints");
    for (const std::string table : {"sales.order_items", "sales.orders"}) {
        f.ok("VACUUM " + table);
        s.ok(0, "VACUUM " + table);
    }
    compare("after VACUUM");
    s.refused(0, "INSERT INTO sales.orders VALUES (2001, 5, 12, '2025-12-24', 'new')", UGARIT_ERR_ALREADY_EXISTS);
    s.refused(0, "INSERT INTO sales.orders VALUES (3001, 199999, 12, '2025-12-24', 'new')", UGARIT_ERR_INVALID_ARG);
    // Two copies: one server can be away.
    s.stop(2);
    compare("without c");
    s.start(2);
    s.all_ready();
    s.command({"promote", "b"});
    s.until("b is the main server", [&] { return s.main() == 1U; });
    s.all_ready();
    compare("with another main server");
    s.all_same();
    std::string answer;
    s.command({"check"}, &answer);
    CHECK(answer.find("different") == std::string::npos);
}

// Transactions change rows of several partitions, so that their sum stays the same.
struct Transfers {
    static constexpr int accounts = 60;

    explicit Transfers(Servers &servers, const std::string &kind, const std::string &rule, int threads_count = 3) : s(servers) {
        s.ok(s.main(), "CREATE " + kind + " TABLE accounts (id BIGINT PRIMARY KEY, amount BIGINT NOT NULL, note TEXT) PARTITION BY HASH (id) PARTITIONS 6 " + rule);
        s.ok(s.main(), "CREATE ROW TABLE done (id BIGINT PRIMARY KEY, thread BIGINT) PARTITION BY HASH (id) PARTITIONS 6 " + rule);
        std::string values;
        for (int i = 0; i < accounts; ++i) values += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 1000, 'account')";
        s.ok(s.main(), "INSERT INTO accounts VALUES " + values);
        for (int t = 0; t < threads_count; ++t) threads.emplace_back([this, t](std::stop_token stop) { run(t, stop); });
    }
    void run(int t, std::stop_token stop) {
        std::mt19937 random(static_cast<std::uint32_t>(t) + 77U);
        std::int64_t id = t;
        SqlSession session;
        Database *of = nullptr;
        while (!stop.stop_requested()) {
            const std::shared_lock lock(mu);
            Database *db = nullptr;
            for (auto &node : s.nodes) {
                if (node->db && node->db->takes_changes()) db = node->db.get();
            }
            if (db == nullptr) {
                std::this_thread::sleep_for(5ms);
                continue;
            }
            if (db != of && !db->authenticate("operator", kPassword, session).ok()) continue;
            of = db;
            id += 100;
            const auto from = random() % accounts, to = (from + 1U + random() % (accounts - 1U)) % accounts, amount = random() % 50U;
            const std::vector<std::string> work = {
                "BEGIN",
                "UPDATE accounts SET amount = amount - " + std::to_string(amount) + " WHERE id = " + std::to_string(from),
                "UPDATE accounts SET amount = amount + " + std::to_string(amount) + " WHERE id = " + std::to_string(to),
                "INSERT INTO done VALUES (" + std::to_string(id) + ", " + std::to_string(t) + ")",
                "COMMIT",
            };
            fw::Status status;
            sql::QueryResult result;
            for (const auto &statement : work) {
                status = db->execute_sql(session, statement, result);
                if (!status.ok()) break;
            }
            if (status.ok()) {
                const std::lock_guard saved(saved_mu);
                confirmed.insert(id);
                continue;
            }
            ++failed;
            (void)db->execute_sql(session, "ROLLBACK", result);
            const bool known = status.code == UGARIT_ERR_READ_ONLY || status.code == UGARIT_ERR_STALE_SNAPSHOT || status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_POISONED ||
                               status.code == UGARIT_ERR_IO || status.code == UGARIT_ERR_PERMISSION_DENIED || status.code == UGARIT_ERR_INVALID_ARG;
            if (status.code != UGARIT_ERR_STALE_SNAPSHOT && status.code != UGARIT_ERR_WRITE_BUSY) of = nullptr;
            if (!known) std::cerr << "Transfer: " << status.format() << '\n';
            CHECK(known);
        }
    }
    std::size_t count() {
        const std::lock_guard saved(saved_mu);
        return confirmed.size();
    }
    void more(std::size_t rows) {
        const auto from = count();
        s.until("more transactions", [&] { return count() >= from + rows; }, 60s);
    }
    // On a server that can answer
    bool sum_is_right(std::size_t i) {
        sql::QueryResult result;
        const auto status = s.run(i, "SELECT SUM(amount), COUNT(*) FROM accounts", result);
        if (!status.ok()) return false;
        const auto got = text(result.rows);
        if (got != std::to_string(accounts * 1000) + "|" + std::to_string(accounts) + "|\n") {
            std::cerr << s.nodes[i]->name << " has half a transaction: " << got;
            s.print();
            std::_Exit(EXIT_FAILURE);
        }
        return true;
    }
    void check() {
        threads.clear();
        s.all_same();
        for (std::size_t i = 0; i < s.nodes.size(); ++i) {
            if (!s.nodes[i]->db) continue;
            CHECK(sum_is_right(i));
            std::set<std::int64_t> found;
            for (const auto &row : s.ok(i, "SELECT id FROM done")) found.insert(std::get<std::int64_t>(row[0]));
            std::size_t lost = 0;
            for (const auto id : confirmed) lost += found.contains(id) ? 0U : 1U;
            if (lost != 0U) std::cerr << lost << " of " << confirmed.size() << " confirmed transactions are lost\n";
            CHECK(lost == 0U);
        }
        std::cout << count() << " transactions confirmed, " << failed << " failed\n";
    }

    Servers &s;
    FairMutex mu; // Exclusive: a server is stopped or started.
    std::mutex saved_mu;
    std::set<std::int64_t> confirmed;
    std::atomic<std::size_t> failed{0};
    std::vector<std::jthread> threads;
};

// Servers come and go while transactions go on.
void new_server(Fixture &) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        Servers s(4, [](DatabaseConfig &cfg) { cfg.wal_config.wal_segment_size_bytes = 1U << 20U; }, true);
        for (std::size_t i = 1; i < 3U; ++i) {
            s.start(i);
            s.add(i);
        }
        s.until("three servers", [&] {
            const auto list = s.nodes[0]->db->cluster_servers();
            return list.size() == 3U && std::all_of(list.begin(), list.end(), [](const auto &m) { return m.state == "ready"; });
        });
        Transfers load(s, kind, "COPIES 2");
        until_even(s, "accounts", 2U, 3U);
        until_even(s, "done", 2U, 3U);
        load.more(50);
        {
            const std::unique_lock lock(load.mu);
            s.start(3);
        }
        s.add(3);
        until_even(s, "accounts", 2U, 4U);
        until_even(s, "done", 2U, 4U);
        load.more(50);
        for (std::size_t i = 0; i < 4U; ++i) CHECK(load.sum_is_right(i));
        // It gives its rows away before it leaves.
        std::string answer;
        s.command({"remove", "b"}, &answer);
        CHECK(answer.find("first") != std::string::npos);
        s.until("b has left", [&] { return s.nodes[0]->db->cluster_servers().size() == 3U; }, 60s);
        until_even(s, "accounts", 2U, 3U);
        load.more(50);
        {
            const std::unique_lock lock(load.mu);
            s.stop(1);
        }
        load.check();
    }
}

// Joins whose tables are on different servers
void joins(Fixture &f) {
    Servers s(3);
    const std::vector<std::string> on = {"a", "b", "c"};
    for (std::size_t t = 0; t < 3U; ++t) {
        for (const std::string kind : {"ROW", "COLUMN"}) {
            const auto name = "t" + std::to_string(t) + (kind == "ROW" ? "row" : "column");
            const auto create = "CREATE " + kind + " TABLE " + name + " (id BIGINT PRIMARY KEY, k BIGINT, word TEXT) PARTITION BY HASH (id) PARTITIONS 3";
            const auto rows = "INSERT INTO " + name + " WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) SELECT i, mod(i * " + std::to_string(7U + t) + ", 50), concat('w', mod(i, 13)) FROM n";
            f.ok(create);
            f.ok(rows);
            s.ok(0, create + " COPIES 1 ON SERVERS (" + on[t] + ")");
            s.ok(0, rows);
            s.until(name + " is only on " + on[t], [&] {
                const auto now = where(s, name);
                return now.complete.size() == 3U && std::all_of(now.complete.begin(), now.complete.end(), [&](const auto &p) { return p.second == on[t]; });
            });
        }
    }
    const std::vector<std::string> queries = {
        "SELECT a.id, b.id, c.word FROM t0row a JOIN t1row b ON b.id = a.k JOIN t2row c ON c.id = b.k ORDER BY a.id, b.id, c.word",
        "SELECT a.id, b.id, c.word FROM t0column a JOIN t1column b ON b.id = a.k JOIN t2column c ON c.id = b.k ORDER BY a.id, b.id, c.word",
        "SELECT a.word, COUNT(*) AS n, SUM(b.k) AS total FROM t0row a LEFT JOIN t1column b ON b.k = a.id GROUP BY a.word ORDER BY a.word",
        "SELECT a.word, COUNT(*) AS n, SUM(c.id) AS total FROM t2column a JOIN t0row b ON b.k = a.k JOIN t1row c ON c.k = b.k WHERE a.id < 60 GROUP BY a.word ORDER BY a.word",
        "SELECT COUNT(*) AS n FROM t1row a FULL JOIN t2row b ON a.id = b.k",
        "SELECT a.id FROM t0row a WHERE a.k IN (SELECT id FROM t1row WHERE word = 'w3') AND EXISTS (SELECT 1 FROM t2column c WHERE c.k = a.k) ORDER BY a.id",
        "SELECT COUNT(*) AS n, MIN(word) AS w FROM t2row",
    };
    for (const auto &query : queries) {
        const auto wanted = text(f.ok(query).rows);
        CHECK(!wanted.empty());
        for (std::size_t i = 0; i < 3U; ++i) {
            if (text(s.ok(i, query)) == wanted) continue;
            std::cerr << s.nodes[i]->name << " answers another way: " << query << '\n';
            std::_Exit(EXIT_FAILURE);
        }
    }
    s.stop(2);
    CHECK(s.refused(0, "SELECT COUNT(*) FROM t2row", UGARIT_ERR_IO).find("only on c") != std::string::npos);
    CHECK(text(s.ok(0, "SELECT COUNT(*) FROM t1row")) == "400|\n");
    s.start(2);
    s.all_ready();
    CHECK(text(s.ok(0, "SELECT COUNT(*) FROM t2row")) == "400|\n");
}

// Parts of queries run on the servers that have the rows.
void queries(Fixture &f) {
    // b has little memory for a statement, so it writes temporary files.
    Servers s(3, [](DatabaseConfig &cfg) {
        cfg.parallel_min_rows = 1U;
        if (cfg.cluster->name == "b") cfg.statements_memory_bytes = 6U << 20U;
        cfg.temp_dir = "/temp";
    });
    const auto both = [&](const std::string &sql, const std::string &rule = {}) {
        f.ok(sql);
        s.ok(0, sql + rule);
    };
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const auto name = kind == "ROW" ? std::string("r") : std::string("c");
        both("CREATE " + kind + " TABLE " + name + " (id BIGINT PRIMARY KEY, k BIGINT, price DECIMAL(12,2), ratio DOUBLE, word TEXT, day DATE) PARTITION BY HASH (id) PARTITIONS 6", " COPIES 1");
        until_even(s, name, 1U, 3U);
        both("INSERT INTO " + name + " WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 4000) SELECT i, CASE WHEN mod(i, 11) = 0 THEN NULL ELSE mod(i * 37, 400) END, "
             "concat(mod(i, 900), '.', mod(i, 90) + 10), 1.0 / i, concat('word ', mod(i, 57)), concat('2025-0', mod(i, 9) + 1, '-11') FROM x");
    }
    both("CREATE TABLE small (k BIGINT PRIMARY KEY, name TEXT)");
    both("INSERT INTO small WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 300) SELECT i, concat('name ', mod(i, 5)) FROM x");
    const std::vector<std::string> shapes = {
        "SELECT COUNT(*), COUNT(k), SUM(k), SUM(price), SUM(ratio), AVG(price), AVG(ratio), MIN(word), MAX(day), COUNT(DISTINCT word) FROM T",
        "SELECT k, COUNT(*), SUM(price), SUM(ratio), MIN(id), MAX(word) FROM T GROUP BY k ORDER BY k",
        "SELECT id, COUNT(*), SUM(price) FROM T GROUP BY id ORDER BY id DESC LIMIT 20 OFFSET 5",
        "SELECT word, COUNT(DISTINCT k) AS n FROM T WHERE id > 100 GROUP BY word HAVING COUNT(*) > 60 ORDER BY n DESC, word",
        "SELECT word, XMLAGG(XMLELEMENT(NAME n, id) ORDER BY id DESC) FROM T WHERE id < 500 GROUP BY word ORDER BY word",
        "SELECT * FROM T ORDER BY price DESC, id LIMIT 30",
        "SELECT * FROM T ORDER BY price, id LIMIT 7 OFFSET 13",
        "SELECT id, upper(word), price * 2 FROM T WHERE k BETWEEN 10 AND 60 ORDER BY id",
        "SELECT DISTINCT word, day FROM T ORDER BY word, day",
        "SELECT DISTINCT k FROM T ORDER BY k LIMIT 9",
        "SELECT id, RANK() OVER (PARTITION BY word ORDER BY price DESC, id) AS place, SUM(price) OVER (PARTITION BY k ORDER BY id) AS total FROM T ORDER BY id",
        "SELECT s.name, COUNT(*), SUM(t.price) FROM T t JOIN small s ON s.k = t.k GROUP BY s.name ORDER BY s.name",
        "SELECT t.id, s.name FROM T t LEFT JOIN small s ON s.k = t.k AND s.k < 50 ORDER BY t.id",
        "SELECT s.k, COUNT(t.id), SUM(t.price) FROM small s LEFT JOIN T t ON t.k = s.k GROUP BY s.k ORDER BY s.k",
        "SELECT a.word, COUNT(*), SUM(b.price) FROM T a JOIN T b ON b.id = a.k GROUP BY a.word ORDER BY a.word",
        "SELECT COUNT(*) FROM r JOIN c ON c.k = r.k AND c.id < r.id WHERE r.price > 100",
        "SELECT word, COUNT(*) FROM T WHERE id < 0 GROUP BY word",
        "SELECT COUNT(*), SUM(k), MIN(word) FROM T WHERE id < 0",
        "SELECT word FROM T WHERE id = 77 UNION SELECT word FROM T WHERE id > 3990 ORDER BY 1",
        "SELECT word, COUNT(*) FROM (SELECT word, k FROM T WHERE k > 100) x GROUP BY word ORDER BY word",
        "WITH w AS (SELECT word, SUM(price) AS total FROM T GROUP BY word) SELECT * FROM w WHERE total > (SELECT AVG(total) FROM w) ORDER BY word",
        "SELECT id FROM T WHERE k IN (SELECT k FROM small WHERE name = 'name 3') ORDER BY id",
    };
    const auto compare = [&](const std::string &when) {
        for (const auto &shape : shapes) {
            for (const std::string name : {"r", "c"}) {
                auto query = shape;
                for (auto at = query.find("T"); at != std::string::npos; at = query.find("T", at + 1U)) {
                    if (at > 0U && query[at - 1U] == ' ' && (at + 1U == query.size() || query[at + 1U] == ' ')) query.replace(at, 1U, name);
                }
                const auto wanted = text(f.ok(query).rows);
                for (std::size_t i = 0; i < 3U; ++i) {
                    if (!s.nodes[i]->db) continue;
                    const auto got = text(s.ok(i, query));
                    if (got == wanted) continue;
                    std::cerr << s.nodes[i]->name << ' ' << when << ": " << query << "\nwanted:\n" << wanted.substr(0, 1000) << "\ngot:\n" << got.substr(0, 1000) << '\n';
                    std::_Exit(EXIT_FAILURE);
                }
            }
        }
    };
    compare("at first");
    for (std::size_t i = 0; i < 3U; ++i) {
        for (const std::string query : {"SELECT word, COUNT(*) FROM r GROUP BY word", "SELECT * FROM c ORDER BY price LIMIT 5"}) {
            const auto plan = text(s.ok(i, "EXPLAIN " + query));
            if (plan.find("read by other servers") == std::string::npos) std::cerr << plan;
            CHECK(plan.find("read by other servers") != std::string::npos);
        }
    }
    // Problems on the other servers arrive as they are.
    s.refused(0, "SELECT word, SUM(1 / (id - id)) FROM r GROUP BY word", UGARIT_ERR_INVALID_ARG);
    for (const std::string sql : {"UPDATE r SET price = price + 1 WHERE mod(id, 3) = 0", "DELETE FROM c WHERE mod(id, 5) = 0", "INSERT INTO c SELECT id + 10000, k, price, ratio, word, day FROM r WHERE id < 600"}) both(sql);
    compare("after changes");
    for (auto &node : s.nodes) (void)node->db->checkpoint();
    both("VACUUM c");
    compare("after VACUUM");
    // With another copy, a server can stop at any moment.
    for (const std::string name : {"r", "c"}) {
        s.ok(0, "ALTER TABLE " + name + " SET COPIES 2");
        until_even(s, name, 2U, 3U);
    }
    const auto wanted = text(f.ok("SELECT word, COUNT(*), SUM(price) FROM r GROUP BY word ORDER BY word").rows);
    std::atomic<std::size_t> right{0}, again{0};
    std::jthread asks([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            sql::QueryResult result;
            const auto status = s.run(0, "SELECT word, COUNT(*), SUM(price) FROM r GROUP BY word ORDER BY word", result);
            if (!status.ok()) {
                if (status.code != UGARIT_ERR_WRITE_BUSY && status.code != UGARIT_ERR_IO) std::cerr << status.format() << '\n';
                CHECK(status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_IO);
                ++again;
                continue;
            }
            CHECK(text(result.rows) == wanted);
            ++right;
        }
    });
    for (int round = 0; round < 6; ++round) {
        const auto from = right.load();
        s.kill(2);
        s.until("answers without c", [&] { return right.load() >= from + 5U; });
        s.start(2);
        s.all_ready();
    }
    asks = {};
    std::cout << right << " right answers, " << again << " to run again\n";
    compare("at the end");
}

// A server stops at each write to its disk while a transaction changes rows of all partitions.
void stopped(Fixture &) {
    Servers s(3, [](DatabaseConfig &cfg) { cfg.cluster->election_time = 300ms; });
    s.ok(0, "CREATE ROW TABLE accounts (id BIGINT PRIMARY KEY, amount BIGINT NOT NULL) PARTITION BY HASH (id) PARTITIONS 6 COPIES 2");
    s.ok(0, "CREATE COLUMN TABLE others (id BIGINT PRIMARY KEY, amount BIGINT NOT NULL) PARTITION BY HASH (id) PARTITIONS 6 COPIES 1");
    for (const std::string table : {"accounts", "others"}) {
        std::string values;
        for (int i = 0; i < 24; ++i) values += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 0)";
        s.ok(0, "INSERT INTO " + table + " VALUES " + values);
    }
    until_even(s, "accounts", 2U, 3U);
    until_even(s, "others", 1U, 3U);
    std::int64_t round = 0, least = 0;
    std::size_t kept = 0, undone = 0;
    for (const auto op : {fw::FaultOp::PWRITE, fw::FaultOp::FSYNC}) {
        for (std::uint32_t step = 1; step <= 4U; ++step) {
            for (std::size_t i = 0; i < 3U; ++i) {
                ++round;
                s.nodes[i]->fs->inject_fault(op, step, UGARIT_ERR_IO, true);
                const auto main = s.main();
                bool confirmed = true;
                sql::QueryResult result;
                const auto value = std::to_string(round);
                for (const std::string &statement : {std::string("BEGIN"), "UPDATE accounts SET amount = " + value, "UPDATE others SET amount = " + value, std::string("COMMIT")}) {
                    const auto status = s.run(main, statement, result);
                    if (status.ok()) continue;
                    confirmed = false;
                    (void)s.run(main, "ROLLBACK", result);
                    break;
                }
                s.kill(i);
                s.start(i);
                s.all_ready();
                // A server that has just started can still be behind.
                s.until("all servers have everything", [&] {
                    return std::all_of(s.nodes.begin(), s.nodes.end(), [&](const auto &node) { return node->db->stats().committed_ts == s.nodes[s.main()]->db->stats().committed_ts; });
                });
                for (std::size_t j = 0; j < 3U; ++j) {
                    const auto rows = s.ok(j, "SELECT MIN(a.amount), MAX(a.amount), MIN(o.amount), MAX(o.amount), COUNT(*) FROM accounts a JOIN others o ON o.id = a.id");
                    const auto low = std::get<std::int64_t>(rows[0][0]);
                    const bool whole = low == std::get<std::int64_t>(rows[0][1]) && low == std::get<std::int64_t>(rows[0][2]) && low == std::get<std::int64_t>(rows[0][3]);
                    if (!whole || (confirmed && low != round) || low < least) std::cerr << "Step " << step << " of " << s.nodes[i]->name << ": " << s.nodes[j]->name << " has " << text(rows);
                    CHECK(whole && std::get<std::int64_t>(rows[0][4]) == 24 && (!confirmed || low == round) && low >= least);
                    if (j == 2U) least = low;
                }
                ++(least == round ? kept : undone);
            }
        }
    }
    s.all_same();
    std::cout << kept << " transactions are complete, " << undone << " are not there\n";
}

void rules(Fixture &f) {
    // Alone, a rule is only kept.
    f.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 4 COPIES 2 ON SERVERS (a, b)");
    f.ok("INSERT INTO t VALUES (1, 1), (2, 2)");
    f.ok("ALTER TABLE t SET COPIES ALL");
    f.ok("ALTER TABLE t PARTITION t_h1 ON SERVERS (b)");
    CHECK(f.ok("SELECT * FROM information_schema.cluster_partitions").rows.empty());
    f.refused("ALTER TABLE t PARTITION t_h9 ON SERVERS (b)");
    f.refused("ALTER TABLE t SET COPIES 0");
    f.ok("CREATE TABLE plain (id BIGINT)");
    f.refused("ALTER TABLE plain SET COPIES 2");

    Servers s(3);
    for (const std::string kind : {"ROW", "COLUMN"}) {
        const auto name = kind == "ROW" ? std::string("r") : std::string("c");
        s.ok(0, "CREATE " + kind + " TABLE " + name + " (id BIGINT PRIMARY KEY, n BIGINT, word TEXT) PARTITION BY HASH (id) PARTITIONS 6");
        s.ok(0, "CREATE INDEX " + name + "_n ON " + name + " (n)");
        s.ok(0, "INSERT INTO " + name + " WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 600) SELECT i, mod(i, 7), 'word' FROM x");
        CHECK(where(s, name).complete.empty()); // Without a rule
        const auto check = [&](const std::string &rows) {
            s.all_there();
            for (std::size_t i = 0; i < 3U; ++i) {
                const auto got = text(s.ok(i, "SELECT COUNT(*), SUM(n) FROM " + name)) + text(s.ok(i, "SELECT COUNT(*) FROM " + name + " WHERE n = 3"));
                if (got != rows) std::cerr << s.nodes[i]->name << " has " << got;
                CHECK(got == rows);
            }
        };
        const std::string all = "600|1800|\n86|\n";
        check(all);
        s.refused(0, "ALTER TABLE " + name + " SET COPIES 2 ON SERVERS (a, x)", UGARIT_ERR_NOT_FOUND);
        s.ok(0, "ALTER TABLE " + name + " SET COPIES 1");
        until_even(s, name, 1U, 3U);
        check(all);
        s.ok(0, "ALTER TABLE " + name + " PARTITION " + name + "_h2 ON SERVERS (c)");
        s.until("the partition is on c", [&] { return where(s, name).complete[name + "_h2"] == "c"; });
        s.ok(0, "ALTER TABLE " + name + " PARTITION " + name + "_h2 ON ANY SERVER");
        s.ok(0, "ALTER TABLE " + name + " SET COPIES 2 ON SERVERS (a, c)");
        until_even(s, name, 2U, 2U);
        check(all);
        // Quality rules count the rows of all servers, and only the main server checks them.
        s.ok(s.main(), "CREATE QUALITY RULE q ON " + name + " CHECK (n <> 3) ON FAILURE REFUSE");
        s.ok(s.main(), "CREATE QUALITY RULE u ON " + name + " UNIQUE (n)");
        CHECK(text(s.ok(s.main(), "CHECK QUALITY " + name)) ==
              "'" + name + "'|'q'|600|86|85.666667|100.000000|'BAD'|NULL|\n'" + name + "'|'u'|600|600|0.000000|100.000000|'BAD'|NULL|\n");
        s.refused(s.main(), "UPDATE " + name + " SET n = 3 WHERE id <= 6", UGARIT_ERR_INVALID_ARG);
        s.ok(s.main(), "DROP QUALITY RULE q ON " + name);
        s.ok(s.main(), "DROP QUALITY RULE u ON " + name);
        for (std::size_t i = 0; i < 3U; ++i) (void)s.nodes[i]->db->checkpoint();
        s.ok(0, "ALTER TABLE " + name + " ADD COLUMN extra BIGINT");
        s.ok(0, "UPDATE " + name + " SET extra = 1 WHERE id < 10");
        check(all);
        s.ok(0, "ALTER TABLE " + name + " CONVERT TO " + (kind == "ROW" ? "COLUMN" : "ROW"));
        check(all);
        s.ok(0, "ALTER TABLE " + name + " CONVERT TO " + kind);
        s.ok(0, "ALTER TABLE " + name + " SET COPIES 1 ON SERVERS (a, c)"); // Without the servers, b would soon get some.
        until_even(s, name, 1U, 2U);
        s.ok(0, "ALTER TABLE " + name + " SET COPIES ALL");
        s.until("everything is on all servers", [&] {
            const auto now = where(s, name);
            return now.complete.size() == 6U && std::all_of(now.complete.begin(), now.complete.end(), [](const auto &p) { return p.second == "abc"; });
        });
        check(all);
        s.all_same();
        s.ok(0, "ALTER TABLE " + name + " SET COPIES 1");
        until_even(s, name, 1U, 3U);
    }
    // Partitions of ranges come and go.
    s.ok(0, "CREATE TABLE days (id BIGINT, d BIGINT) PARTITION BY RANGE (d) COPIES 1");
    for (int i = 0; i < 4; ++i) s.ok(0, "CREATE TABLE days_" + std::to_string(i) + " PARTITION OF days FOR VALUES FROM (" + std::to_string(i * 100) + ") TO (" + std::to_string(i * 100 + 100) + ")");
    s.ok(0, "INSERT INTO days WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 399) SELECT i, i FROM x");
    s.until("the ranges have servers", [&] {
        const auto now = where(s, "days");
        return now.complete.size() == 5U && now.coming.empty() && std::all_of(now.complete.begin(), now.complete.end(), [](const auto &p) { return p.second.size() == 1U; });
    });
    s.ok(0, "ALTER TABLE days DROP PARTITION days_1");
    s.all_there();
    for (std::size_t i = 0; i < 3U; ++i) CHECK(text(s.ok(i, "SELECT COUNT(*) FROM days")) == "299|\n");
    s.ok(0, "CREATE TABLE days_1 PARTITION OF days FOR VALUES FROM (100) TO (200)");
    s.ok(0, "INSERT INTO days VALUES (1000, 150)");
    s.ok(0, "ALTER TABLE days DETACH PARTITION days_2");
    s.all_there();
    for (std::size_t i = 0; i < 3U; ++i) CHECK(text(s.ok(i, "SELECT COUNT(*) FROM days")) == "200|\n" && text(s.ok(i, "SELECT COUNT(*) FROM days_2")) == "100|\n");

    // A server that has the only copy does not leave alone, and gets no copy of everything.
    s.stop(1);
    auto alone = s.nodes[1]->cfg;
    alone.cluster.reset();
    alone.leave_cluster = true;
    {
        Database db;
        const auto status = db.open(alone);
        CHECK(!status.ok() && status.message.find("only on other servers") != std::string::npos);
    }
    s.start(1);
    s.all_ready();
    for (const std::string table : {"r", "c", "days"}) s.ok(0, "ALTER TABLE " + table + " SET COPIES ALL");
    s.until("everything is on all servers", [&] {
        const auto rows = s.ok(0, "SELECT partition_name FROM information_schema.cluster_partitions");
        return rows.size() == 3U * (6U + 6U + 4U) && s.ok(0, "SELECT partition_name FROM information_schema.cluster_partitions WHERE state = 'copying'").empty();
    });
    s.all_same();
    s.ok(0, "DROP TABLE r");
    s.stop(1);
    {
        Database db;
        SqlSession session;
        sql::QueryResult result;
        Servers::good(db.open(alone));
        Servers::good(db.authenticate("operator", kPassword, session));
        Servers::good(db.execute_sql(session, "SELECT COUNT(*), SUM(n) FROM c", result));
        CHECK(text(result.rows) == "600|1800|\n");
        CHECK(db.close().ok());
    }
}

// The only session changes tables while the balancer moves their partitions. Nothing it does is refused because of that.
void meanwhile(Fixture &) {
    Servers s(3);
    for (int round = 0; round < 12; ++round) {
        const std::string kind = round % 2 == 0 ? "ROW" : "COLUMN";
        s.ok(0, "CREATE " + kind + " TABLE m (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 4 COPIES 1");
        s.ok(0, "INSERT INTO m WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 400) SELECT i, 0 FROM x");
        for (int i = 1; i <= 8; ++i) {
            if (i % 2 == 1) s.ok(0, "ALTER TABLE m SET COPIES " + std::string(i % 4 == 1 ? "ALL" : "1"));
            s.ok(0, "UPDATE m SET n = n + 1");
            s.ok(0, "UPDATE m SET n = n + 1 WHERE id = " + std::to_string(i));
            CHECK(text(s.ok(0, "SELECT COUNT(*), SUM(n) FROM m")) == "400|" + std::to_string(401 * i) + "|\n");
        }
        s.ok(0, "DROP TABLE m");
    }
    s.all_same();
}

// A backup of any server has all rows, and can be opened alone.
void backup(Fixture &) {
    Servers s(3);
    s.ok(0, "CREATE ROW TABLE r (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 6 COPIES 1");
    s.ok(0, "CREATE COLUMN TABLE c (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 6 COPIES 1");
    for (const std::string table : {"r", "c"}) {
        s.ok(0, "INSERT INTO " + table + " WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 900) SELECT i, mod(i, 7) FROM x");
        until_even(s, table, 1U, 3U);
    }
    fw::PassphraseKeyProvider keys("a passphrase for the test", fw::UGARIT_PBKDF2_MIN_ITERATIONS);
    for (std::size_t i = 0; i < 2U; ++i) {
        const auto folder = "/backup" + std::to_string(i);
        Servers::good(s.nodes[i]->db->create_backup(folder, &keys, "backup", {}, nullptr));
        auto cfg = s.nodes[i]->cfg;
        cfg.cluster.reset();
        cfg.data_dir = "/restored" + std::to_string(i);
        Servers::good(Database::restore_from_backup(s.nodes[i]->fs.get(), folder, cfg.data_dir, &keys, {}, nullptr));
        Database db;
        SqlSession session;
        Servers::good(db.open(cfg));
        Servers::good(db.authenticate("operator", kPassword, session));
        for (const std::string table : {"r", "c"}) {
            sql::QueryResult result;
            Servers::good(db.execute_sql(session, "SELECT COUNT(*), SUM(n) FROM " + table, result));
            CHECK(text(result.rows) == text(s.ok(0, "SELECT COUNT(*), SUM(n) FROM " + table)));
        }
        CHECK(db.close().ok());
    }
}

// Rows are really only where they should be, also after a drop.
void space(Fixture &) {
    Servers s(3);
    s.ok(0, "CREATE ROW TABLE t (id BIGINT PRIMARY KEY, word TEXT) PARTITION BY HASH (id) PARTITIONS 6 COPIES 1");
    until_even(s, "t", 1U, 3U);
    for (int i = 0; i < 40; ++i) {
        s.ok(0, "INSERT INTO t WITH RECURSIVE x (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM x WHERE i < 500) SELECT i + " + std::to_string(i * 500) + ", concat('" + std::string(200, 'x') + "', i) FROM x");
    }
    s.all_there();
    CHECK(own_rows(s, 0, "__row/") >= 20000U);
    for (std::size_t i = 0; i < 3U; ++i) CHECK(text(s.ok(i, "SELECT COUNT(*) FROM t")) == "20000|\n");
    std::vector<std::uint64_t> sizes;
    for (auto &node : s.nodes) {
        std::uint64_t size = 0;
        for (int i = 0; i < 3; ++i) (void)node->db->checkpoint();
        std::unique_ptr<fw::FileHandle> file;
        CHECK(node->fs->open("/data/" + fw::CheckpointStore::format_pages_filename(1U), fw::OpenOptions{.read = true}, &file).ok() && file->file_size(&size).ok() && file->close().ok());
        std::cout << node->name << " uses " << size << " bytes\n";
        sizes.push_back(size);
    }
    // 20000 rows of 200 bytes have at least 4 MB.
    for (const auto size : sizes) CHECK(size < 4000000U);
    s.ok(0, "DROP TABLE t");
    s.until("nothing is left of the table", [&] {
        for (auto &node : s.nodes) (void)node->db->checkpoint();
        for (auto &node : s.nodes) {
            std::uint64_t index = 0;
            for (const auto &[key, _] : Servers::content(*node->db, index)) {
                if (key.starts_with("__sys/cluster/placement/")) return false;
            }
        }
        return true;
    }, 60s);
}

// Every query of the main server runs on another one, which asks the main server for rows. ALTER TABLE
// waits for the query, and must let these rows out. Where a waiting writer keeps readers out, as on
// Windows, the servers would wait for each other for ever.
void turns(Fixture &) {
    Servers s(3, [](DatabaseConfig &cfg) {
        cfg.cluster->share_from = 1U;
        cfg.cluster->election_time = 5s; // A busy computer must not lead to a new main server here.
    });
    const auto main = s.main();
    s.ok(main, "CREATE ROW TABLE accounts (id BIGINT PRIMARY KEY, amount BIGINT NOT NULL) PARTITION BY HASH (id) PARTITIONS 6 COPIES 1");
    std::string values;
    for (int i = 0; i < 300; ++i) values += (i == 0 ? "(" : ", (") + std::to_string(i) + ", 1000)";
    s.ok(main, "INSERT INTO accounts VALUES " + values);
    s.all_there();
    auto &db = *s.nodes[main]->db;
    const auto before = db.monitor().snapshot().shared_queries;
    std::atomic<int> answers{0};
    std::vector<std::jthread> readers;
    for (int t = 0; t < 2; ++t) {
        readers.emplace_back([&](std::stop_token stop) {
            SqlSession session;
            CHECK(db.authenticate("operator", kPassword, session).ok());
            sql::QueryResult result;
            while (!stop.stop_requested()) {
                CHECK(db.execute_sql(session, "SELECT SUM(amount), COUNT(*) FROM accounts", result).ok());
                CHECK(text(result.rows) == "300000|300|\n");
                ++answers;
            }
        });
    }
    std::atomic<int> changes{0};
    std::jthread changer([&](std::stop_token stop) {
        SqlSession session;
        CHECK(db.authenticate("operator", kPassword, session).ok());
        sql::QueryResult result;
        for (int i = 0; i < 40 && !stop.stop_requested(); ++i) {
            CHECK(db.execute_sql(session, i % 2 == 0 ? "ALTER TABLE accounts ADD COLUMN extra BIGINT" : "ALTER TABLE accounts DROP COLUMN extra", result).ok());
            ++changes;
        }
    });
    for (int seen = 0; seen < 40;) { // Each change may take its time, but none waits for ever.
        const auto end = std::chrono::steady_clock::now() + 60s;
        while (changes == seen) {
            if (std::chrono::steady_clock::now() > end) {
                std::cerr << "ALTER TABLE does not get its turn after " << seen << " changes\n";
                std::_Exit(EXIT_FAILURE); // Looking at the servers would wait too.
            }
            std::this_thread::sleep_for(5ms);
        }
        seen = changes;
    }
    changer = {};
    readers.clear();
    CHECK(answers > 0);
    CHECK(db.monitor().snapshot().shared_queries > before);
}

// Anything can stop at any time, while partitions move.
void stress(std::uint32_t seed) {
    std::mt19937 random(seed);
    Servers s(4, [&](DatabaseConfig &cfg) {
        cfg.wal_config.wal_segment_size_bytes = 1U << 20U;
        cfg.cluster->election_time = 400ms;
        if (seed % 2U == 0U) cfg.cluster->keep_log_bytes = cfg.cluster->memory_log_bytes = 50000;
    });
    Transfers load(s, seed % 2U == 0U ? "ROW" : "COLUMN", "COPIES 2");
    std::jthread reader([&](std::stop_token stop) {
        std::mt19937 own(seed + 1U);
        while (!stop.stop_requested()) {
            const std::shared_lock lock(load.mu);
            const auto i = own() % 4U;
            if (s.nodes[i]->db) (void)load.sum_is_right(i);
        }
    });
    for (int round = 0; round < 12; ++round) {
        const auto i = random() % 4U;
        switch (random() % 7U) {
        case 0:
        case 1: {
            const bool hard = random() % 2U == 0U;
            {
                const std::unique_lock lock(load.mu);
                if (hard) s.kill(i);
                else s.stop(i);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(random() % 1500U));
            const std::unique_lock lock(load.mu);
            s.start(i);
            break;
        }
        case 2:
            s.separate(i);
            std::this_thread::sleep_for(std::chrono::milliseconds(random() % 2500U));
            s.separate(i, false);
            break;
        case 3: {
            const std::shared_lock lock(load.mu);
            std::string ignored;
            (void)s.nodes[i]->db->cluster_command({"promote", s.nodes[random() % 4U]->name}, ignored);
            break;
        }
        case 4: {
            const std::shared_lock lock(load.mu);
            (void)s.nodes[i]->db->checkpoint();
            break;
        }
        default: {
            const std::shared_lock lock(load.mu);
            sql::QueryResult result;
            const auto copies = random() % 4U;
            const std::string table = random() % 2U == 0U ? "accounts" : "done";
            for (auto &node : s.nodes) {
                if (!node->db || !node->db->takes_changes()) continue;
                SqlSession session;
                if (!node->db->authenticate("operator", kPassword, session).ok()) continue;
                (void)node->db->execute_sql(session, "ALTER TABLE " + table + " SET COPIES " + (copies == 3U ? "ALL" : std::to_string(copies + 1U)), result);
                break;
            }
            break;
        }
        }
        load.more(random() % 60U);
    }
    reader = {};
    s.all_ready();
    load.check();
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 3 && std::string_view(argv[1]) == "stress") {
        stress(static_cast<std::uint32_t>(std::stoul(argv[2])));
        return 0;
    }
    return run_case(argc, argv, {{"dbtest", dbtest}, {"new_server", new_server}, {"joins", joins}, {"queries", queries}, {"stopped", stopped}, {"rules", rules}, {"meanwhile", meanwhile}, {"space", space}, {"backup", backup}, {"turns", turns},
                                 {"stress_1", [](Fixture &) { stress(1); }}, {"stress_2", [](Fixture &) { stress(2); }}});
}
