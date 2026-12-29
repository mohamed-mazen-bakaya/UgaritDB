// COPY FROM: other formats, lines with errors, and large files in parts
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <random>
#include <thread>

namespace {

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &value : row) out += show(value) + " ";
        out += "\n";
    }
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

struct File {
    std::filesystem::path path = std::filesystem::temp_directory_path() / ("ugarit_import_" + std::to_string(std::random_device{}()) + ".csv");
    explicit File(const std::string &text = {}) { write(text); }
    ~File() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
    File(const File &) = delete;
    File &operator=(const File &) = delete;
    void write(const std::string &text) const { std::ofstream(path, std::ios::binary) << text; }
    [[nodiscard]] std::string name() const { return "'" + path.generic_string() + "'"; }
};

// The error has these words.
void fails(Server &s, const std::string &statement, ugarit_status_t code, const std::vector<std::string> &words) {
    sql::QueryResult result;
    const auto status = s.run(statement, result);
    bool good = status.code == code;
    for (const auto &word : words) good = good && status.message.find(word) != std::string::npos;
    if (!good) std::cerr << statement << "\n  -> " << status.format() << "\n";
    CHECK(good);
}

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
const std::vector<std::string> kinds{"ROW", "COLUMN"};

void options(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        const File file("id;w;n\r\n1;a,b;NA\r\n\r\n2;\"NA\";2.5\r\n3;;1\r\n");
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, w TEXT, n DOUBLE)");
        s.ok("COPY t FROM " + file.name() + " WITH (FORMAT CSV, HEADER, DELIMITER ';', NULL 'NA')");
        same(s, "SELECT id, w, n IS NULL FROM t ORDER BY id", "1 a,b true \n2 NA false \n3  false \n");
        // And back
        const File back;
        s.ok("COPY t TO " + back.name() + " WITH (HEADER, DELIMITER ';', NULL 'NA')");
        s.ok("CREATE " + kind + " TABLE u (id BIGINT PRIMARY KEY, w TEXT, n DOUBLE)");
        s.ok("COPY u FROM " + back.name() + " WITH (FORMAT CSV, HEADER, DELIMITER ';', NULL 'NA')");
        CHECK(lines(s.ok("SELECT * FROM t ORDER BY id")) == lines(s.ok("SELECT * FROM u ORDER BY id")));
        const std::string copy = "COPY t FROM " + file.name() + " WITH ";
        for (const std::string wrong : {"(DELIMITER ';;')", "(DELIMITER '\"')", "(DELIMITER '')", "(NULL 'a,b')", "(REJECT_LIMIT 3)", "(REJECT_TABLE x)", "(ON_ERROR IGNORE)", "(BATCH 0)", "(BATCH -1)", "(FORMAT XML)"}) s.refused(copy + wrong, invalid);
        s.refused("COPY t TO " + back.name() + " WITH (BATCH 3)", invalid);
        // Errors say where they are, and store nothing
        const std::string header = "id,w,n\n";
        s.ok("DELETE FROM u");
        const std::string plain = "COPY u FROM " + file.name() + " WITH (HEADER)";
        file.write(header + "1,\"two\nlines\",1\n2,b,x\n");
        fails(s, plain, invalid, {"line 4", "column n", "DOUBLE"});
        file.write(header + "1,a,1\n2,b\n");
        fails(s, plain, invalid, {"line 3", "2 fields for 3 columns"});
        file.write(header + "1,a,1\n2,b,1\n3,c,1\n2,d,1\n");
        fails(s, plain, UGARIT_ERR_ALREADY_EXISTS, {"line 5"});
        file.write(header + "1,a,1\n2,\"b,1\n");
        fails(s, plain, invalid, {"line 3", "quote"});
        same(s, "SELECT COUNT(*) FROM u", "0 \n");
        fails(s, "COPY u FROM '/nowhere/x.csv' WITH (BATCH 3)", UGARIT_ERR_IO, {"Cannot open"});
        s.good("t");
    }
}

void rejects(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE parent (id BIGINT PRIMARY KEY)");
        s.ok("INSERT INTO parent VALUES (1), (2)");
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, p BIGINT REFERENCES parent(id), n BIGINT NOT NULL CHECK (n > 0))");
        const File file("id,p,n\n1,1,1\n2,1\n3,1,x\n4,1,\n5,1,-1\n1,2,2\n6,9,1\n7,2,7\n8,,8\n");
        const std::string copy = "COPY t FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP, REJECT_TABLE bad";
        same(s, copy + ")", "3 6 \n");
        same(s, "SELECT * FROM t ORDER BY id", "1 1 1 \n7 2 7 \n8 NULL 8 \n");
        same(s, "SELECT line, record FROM bad ORDER BY line", "3 2,1 \n4 3,1,x \n5 4,1, \n6 5,1,-1 \n7 1,2,2 \n8 6,9,1 \n");
        same(s, "SELECT COUNT(*) FROM bad WHERE file = " + file.name() + " AND reason <> '' AND rejected_at IS NOT NULL", "6 \n");
        same(s, "SELECT COUNT(*) FROM bad WHERE reason LIKE 'Invalid BIGINT%'", "1 \n");
        // Again: all lines are left out, and the same table gets them
        same(s, copy + ", BATCH 2)", "0 9 \n");
        same(s, "SELECT COUNT(*) FROM bad", "15 \n");
        s.ok("DELETE FROM t");
        s.ok("DELETE FROM bad");
        // A limit: nothing without BATCH, and the batches before with it
        s.refused(copy + ", REJECT_LIMIT 5)", UGARIT_ERR_LIMIT_EXCEEDED);
        same(s, "SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM bad)", "0 0 \n");
        fails(s, copy + ", REJECT_LIMIT 5, BATCH 4)", UGARIT_ERR_LIMIT_EXCEEDED, {"lines up to 5"});
        same(s, "SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM bad)", "1 3 \n");
        s.ok("DELETE FROM t");
        same(s, copy + ", REJECT_LIMIT 6)", "3 6 \n");
        s.ok("DELETE FROM t");
        same(s, "COPY t FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP)", "3 6 \n");
        s.good("t");
        // In a transaction, with a new table
        s.ok("DELETE FROM t");
        s.ok("BEGIN");
        same(s, "COPY t FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP, REJECT_TABLE other)", "3 6 \n");
        same(s, "SELECT COUNT(*) FROM other", "6 \n");
        s.ok("ROLLBACK");
        same(s, "SELECT COUNT(*) FROM t", "0 \n");
        s.refused("SELECT * FROM other", UGARIT_ERR_NOT_FOUND);
        // A table that does not fit
        s.ok("CREATE TABLE wrong (id BIGINT)");
        fails(s, "COPY t FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP, REJECT_TABLE wrong)", UGARIT_ERR_NOT_FOUND, {"REJECT_TABLE wrong"});
        same(s, "SELECT COUNT(*) FROM t", "0 \n");
        // Schemas of the session
        s.ok("CREATE SCHEMA app");
        s.ok("SET search_path TO app, public");
        same(s, "COPY t FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP, REJECT_TABLE fresh)", "3 6 \n");
        same(s, "SELECT COUNT(*) FROM app.fresh", "6 \n");
    }
}

// Foreign keys to the same table, triggers, streams and partitions
void rules(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, up BIGINT REFERENCES t(id))");
        const File file("1,\n2,1\n3,3\n");
        const std::string from_values = "INSERT INTO t VALUES (1, NULL), (2, 1), (3, 3)";
        sql::QueryResult result;
        const auto wanted = s.run(from_values, result).code;
        s.ok("DELETE FROM t");
        CHECK(s.run("COPY t FROM " + file.name(), result).code == wanted);
        s.ok("CREATE TABLE log (id BIGINT)");
        s.ok("CREATE " + kind + " TABLE u (id BIGINT PRIMARY KEY, n BIGINT)");
        s.ok("CREATE TRIGGER tr AFTER INSERT ON u FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO log VALUES (NEW.id); END;");
        s.ok("CREATE STREAM changes ON u");
        file.write("1,1\n2,x\n3,3\n1,4\n5,5\n");
        same(s, "COPY u FROM " + file.name() + " WITH (ON_ERROR SKIP)", "3 2 \n");
        same(s, "SELECT * FROM log ORDER BY id", "1 \n3 \n5 \n");
        same(s, "SELECT COUNT(*) FROM STREAM_CHANGES(changes)", "3 \n");
        s.good("u");
        s.ok("CREATE " + kind + " TABLE parts (id BIGINT PRIMARY KEY, n BIGINT) PARTITION BY HASH (id) PARTITIONS 3");
        same(s, "COPY parts FROM " + file.name() + " WITH (ON_ERROR SKIP, BATCH 1)", "3 2 \n");
        s.good("parts");
        // Without errors a file with many parts is stored whole or not at all
        std::string text;
        for (int i = 0; i < 25000; ++i) text += std::to_string(i) + ",1\n";
        file.write(text + "7,1\n");
        s.ok("CREATE " + kind + " TABLE many (id BIGINT PRIMARY KEY, n BIGINT)");
        fails(s, "COPY many FROM " + file.name(), UGARIT_ERR_ALREADY_EXISTS, {"line 25001"});
        same(s, "SELECT COUNT(*) FROM many", "0 \n");
        same(s, "COPY many FROM " + file.name() + " WITH (ON_ERROR SKIP)", "25000 1 \n");
        s.good("many");
    }
}

void batches(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, n BIGINT)");
        const File file("1,1\n2,2\n3,3\n4,4\n5,x\n6,6\n");
        const std::string copy = "COPY t FROM " + file.name() + " WITH (BATCH 2)";
        fails(s, copy, invalid, {"line 5", "up to 4 are done", "4 stored rows"});
        same(s, "SELECT COUNT(*) FROM t", "4 \n");
        s.refused(copy, UGARIT_ERR_ALREADY_EXISTS);
        s.ok("DELETE FROM t");
        s.ok("BEGIN");
        s.refused(copy, invalid);
        s.ok("ROLLBACK");
        file.write("");
        s.ok(copy);
        file.write("1,1\n2,2\n3,3\n4,4\n5,5\n");
        sql::QueryResult result;
        CHECK(s.run(copy, result).ok() && result.affected_rows == 5U && result.rows.empty());
        s.restart(false);
        same(s, "SELECT COUNT(*), SUM(n) FROM t", "5 15 \n");
        s.good("t");
    }
}

// Other sessions go on while a file is read, and a lock of theirs only makes it wait.
void sessions(Fixture &) {
    for (const auto &kind : kinds) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, n BIGINT)");
        s.ok("CREATE TABLE other (id BIGINT PRIMARY KEY)");
        std::string text;
        constexpr int count = 60000;
        for (int i = 0; i < count; ++i) text += std::to_string(i) + ",1\n";
        const File file(text);
        for (const std::string with : {"", " WITH (BATCH 5000)"}) {
            s.ok("DELETE FROM t");
            std::atomic<bool> done = false;
            std::thread copy([&] {
                SqlSession session;
                sql::QueryResult result;
                CHECK(s.db->authenticate(kUser, kPassword, session).ok());
                const auto status = s.db->execute_sql(session, "COPY t FROM " + file.name() + with, result);
                if (!status.ok()) std::cerr << status.format() << "\n";
                CHECK(status.ok() && result.affected_rows == static_cast<std::size_t>(count));
                done = true;
            });
            int during = 0;
            bool parts = false;
            for (int i = 0; !done; ++i) {
                s.ok("INSERT INTO other VALUES (" + std::to_string(i) + ")");
                const auto seen = std::get<std::int64_t>(s.ok("SELECT COUNT(*) FROM t")[0][0]);
                parts = parts || (seen > 0 && seen < count);
                CHECK(with.empty() ? seen == 0 || seen == count : seen % 5000 == 0);
                if (!done) ++during;
            }
            copy.join();
            CHECK(during > 3);
            CHECK(parts == !with.empty());
            same(s, "SELECT COUNT(*) FROM t", std::to_string(count) + " \n");
            s.ok("DELETE FROM other");
        }
        // The key of a row that another transaction has not committed yet
        s.ok("DELETE FROM t");
        file.write("1,1\n2,2\n3,3\n");
        s.ok("BEGIN");
        s.ok("INSERT INTO t VALUES (2, 0)");
        std::thread copy([&] {
            SqlSession session;
            sql::QueryResult result;
            CHECK(s.db->authenticate(kUser, kPassword, session).ok());
            CHECK(s.db->execute_sql(session, "SET lock_timeout TO '20s'", result).ok());
            const auto status = s.db->execute_sql(session, "COPY t FROM " + file.name() + " WITH (ON_ERROR SKIP, BATCH 3)", result);
            if (!status.ok()) std::cerr << status.format() << "\n";
            CHECK(status.ok() && lines(result.rows) == "2 1 \n");
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        s.ok("COMMIT");
        copy.join();
        same(s, "SELECT * FROM t ORDER BY id", "1 1 \n2 0 \n3 3 \n");
        s.good("t");
    }
}

void rights(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT)");
    s.ok("CREATE ROLE r");
    s.ok("GRANT SELECT, INSERT ON t TO r");
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER worker", result, "ReaderPass-2026!").ok());
    s.ok("GRANT r TO worker");
    SqlSession worker;
    CHECK(s.db->authenticate("worker", "ReaderPass-2026!", worker).ok());
    const File file("1\n2\n");
    for (const std::string with : {"", " WITH (BATCH 1)", " WITH (ON_ERROR SKIP, REJECT_TABLE bad)"}) {
        // The same answer for a file that does not exist
        for (const auto &name : {file.name(), std::string("'/nowhere/x.csv'")}) {
            CHECK(s.db->execute_sql(worker, "COPY t FROM " + name + with, result).code == UGARIT_ERR_PERMISSION_DENIED);
        }
    }
    s.refused("SELECT * FROM bad", UGARIT_ERR_NOT_FOUND);
    same(s, "SELECT COUNT(*) FROM t", "0 \n");
}

void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    const auto before = lines(s.ok("SELECT * FROM sales.customers ORDER BY id"));
    const File file;
    s.ok("COPY sales.customers TO " + file.name() + " WITH (HEADER, DELIMITER ';', NULL 'NA')");
    s.ok("CREATE TABLE copied (id BIGINT PRIMARY KEY, name TEXT NOT NULL, email TEXT, country TEXT NOT NULL, city TEXT NOT NULL, created_at TIMESTAMP NOT NULL)");
    s.ok("COPY copied FROM " + file.name() + " WITH (FORMAT CSV, HEADER, DELIMITER ';', NULL 'NA', BATCH 30)");
    CHECK(lines(s.ok("SELECT * FROM copied ORDER BY id")) == before);
    // Orders: a customer that does not exist, a wrong status, a wrong date, a second key, and too few fields
    file.write("id,customer_id,employee_id,ordered,status\n900001,1,11,2026-01-01,new\n900002,999999,11,2026-01-01,new\n900003,1,11,2026-01-01,lost\n"
               "900004,1,11,yesterday,new\n900001,2,11,2026-01-01,new\n900006,1,11\n900007,2,12,2026-01-02,paid\n");
    same(s, "COPY sales.orders FROM " + file.name() + " WITH (HEADER, ON_ERROR SKIP, REJECT_TABLE sales.rejected_orders, REJECT_LIMIT 5)", "2 5 \n");
    same(s, "SELECT line FROM sales.rejected_orders ORDER BY line", "3 \n4 \n5 \n6 \n7 \n");
    same(s, "SELECT id, customer_id FROM sales.orders WHERE id > 900000 ORDER BY id", "900001 1 \n900007 2 \n");
    s.good("sales.orders");
    s.good("copied");
}

// A file that is much larger than the memory that one statement may use
void large(Fixture &) {
    DatabaseConfig cfg;
    cfg.max_statement_memory_bytes = 24U * 1024U * 1024U;
    Server s(cfg);
    s.load(kDbtestSql);
    s.ok("CREATE TABLE sales.old_orders (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL REFERENCES sales.customers(id), ordered DATE NOT NULL, status TEXT NOT NULL)");
    const File file;
    constexpr int count = 100000;
    {
        std::ofstream out(file.path, std::ios::binary);
        for (int i = 1; i <= count; ++i) out << i << ',' << 1 + i % 200 << ",2026-01-0" << 1 + i % 9 << (i % 1000 == 0 ? "x" : "") << ",paid\n";
    }
    same(s, "COPY sales.old_orders FROM " + file.name() + " WITH (ON_ERROR SKIP, REJECT_TABLE bad, BATCH 10000)", std::to_string(count - count / 1000) + " " + std::to_string(count / 1000) + " \n");
    same(s, "SELECT COUNT(*) FROM sales.old_orders", std::to_string(count - count / 1000) + " \n");
    same(s, "SELECT COUNT(*) FROM bad", std::to_string(count / 1000) + " \n");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"options", options}, {"rejects", rejects}, {"rules", rules}, {"batches", batches}, {"sessions", sessions}, {"rights", rights}, {"dbtest", dbtest}, {"large", large}});
}
