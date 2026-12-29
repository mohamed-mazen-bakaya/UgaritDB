// Quality rules: scores, refused rows, and checks that run by themselves
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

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

void fails(Server &s, SqlSession &session, const std::string &statement, ugarit_status_t code, const std::vector<std::string> &words = {}) {
    sql::QueryResult result;
    const auto status = s.db->execute_sql(session, statement, result);
    bool good = status.code == code;
    for (const auto &word : words) good = good && status.message.find(word) != std::string::npos;
    if (!good) std::cerr << statement << "\n  -> " << status.format() << "\n";
    CHECK(good);
}
void fails(Server &s, const std::string &statement, ugarit_status_t code, const std::vector<std::string> &words = {}) { fails(s, s.admin, statement, code, words); }

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
constexpr auto denied = UGARIT_ERR_PERMISSION_DENIED;
const std::string last = "SELECT rule_name, checked_rows, failed_rows, score, status FROM information_schema.quality_rules ORDER BY rule_name";

void scores(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) ON FAILURE WARN AT LEAST 95 PERCENT");
    s.ok("CREATE QUALITY RULE one_email ON sales.customers UNIQUE (email)");
    s.ok("CREATE QUALITY RULE after_2020 ON sales.customers CHECK (created_at >= '2021-01-01' -- not 2020\n) AT LEAST 99.5 PERCENT");
    s.ok("CREATE QUALITY RULE known ON sales.orders CHECK (status IN ('new', 'paid', 'shipped', 'cancelled'))");
    same(s, last, "after_2020 NULL NULL NULL NOT CHECKED \nhas_email NULL NULL NULL NOT CHECKED \nknown NULL NULL NULL NOT CHECKED \none_email NULL NULL NULL NOT CHECKED \n");
    const auto old = show(s.ok("SELECT COUNT(*) FROM sales.customers WHERE created_at < '2021-01-01'")[0][0]);
    same(s, "CHECK QUALITY sales.customers", "sales.customers after_2020 200 " + old + " " + std::to_string(100.0 * (200 - std::stoi(old)) / 200) + " 99.500000 BAD NULL \n"
                                             "sales.customers has_email 200 8 96.000000 95.000000 OK NULL \nsales.customers one_email 200 0 100.000000 100.000000 OK NULL \n");
    // Two customers with one email: both fail. Values that are NULL are not double.
    s.ok("UPDATE sales.customers SET email = 'customer1@dbtest.example' WHERE id = 2");
    s.ok("CHECK QUALITY");
    CHECK(lines(s.ok(last)).find("one_email 200 2 99.000000 BAD") != std::string::npos);
    same(s, "SELECT rule_name, COUNT(*), MAX(failed_rows) FROM information_schema.quality_results WHERE table_name = 'sales.customers' GROUP BY rule_name ORDER BY rule_name",
         "after_2020 2 " + old + " \nhas_email 2 8 \none_email 2 2 \n");
    // The score is the same as that of a query.
    CHECK(s.ok("SELECT failed_rows FROM information_schema.quality_rules WHERE rule_name = 'has_email'") == s.ok("SELECT COUNT(*) FROM sales.customers WHERE email IS NULL"));
    // Several columns, an empty table, and column storage
    for (const std::string kind : {"ROW", "COLUMN"}) {
        s.ok("CREATE " + kind + " TABLE t (a BIGINT, b TEXT, \"Odd name\" DOUBLE)");
        s.ok("CREATE QUALITY RULE \"No doubles\" ON t UNIQUE (a, b)");
        s.ok("CREATE QUALITY RULE odd ON t CHECK (\"Odd name\" > 0)");
        same(s, "CHECK QUALITY t", "t No doubles 0 0 100.000000 100.000000 OK NULL \nt odd 0 0 100.000000 100.000000 OK NULL \n");
        s.ok("INSERT INTO t VALUES (1, 'x', 1), (1, 'x', NULL), (1, 'y', -1), (NULL, 'x', 0), (NULL, 'x', 5), (1, 'x', 6)");
        same(s, "CHECK QUALITY t", "t No doubles 6 3 50.000000 100.000000 BAD NULL \nt odd 6 2 66.666667 100.000000 BAD NULL \n");
        // Only the last 100 results stay.
        for (int i = 0; i < 105 && kind == "ROW"; ++i) s.ok("CHECK QUALITY t");
        if (kind == "ROW") same(s, "SELECT rule_name, COUNT(*) FROM information_schema.quality_results WHERE table_name = 't' GROUP BY rule_name ORDER BY rule_name", "No doubles 100 \nodd 100 \n");
        s.ok("DROP TABLE t");
    }
    // Results belong to their transaction.
    s.ok("BEGIN");
    s.ok("CHECK QUALITY sales.orders");
    s.ok("ROLLBACK");
    same(s, "SELECT COUNT(*) FROM information_schema.quality_results WHERE rule_name = 'known'", "1 \n");
}

void refuse(Fixture &) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        Server s;
        s.ok("CREATE " + kind + " TABLE t (id BIGINT PRIMARY KEY, city TEXT, n BIGINT)");
        s.ok("INSERT INTO t VALUES (1, 'Berlin', 1), (2, '', 2), (3, NULL, 3)");
        s.ok("CREATE QUALITY RULE known_city ON t CHECK (city <> '') ON FAILURE REFUSE");
        const std::vector<std::string> words{"quality rule known_city on t"};
        // The old row stays, and it can become a good one.
        same(s, "CHECK QUALITY t", "t known_city 3 1 66.666667 100.000000 BAD NULL \n");
        fails(s, "INSERT INTO t VALUES (4, '', 4)", invalid, words);
        fails(s, "INSERT INTO t VALUES (4, 'Lyon', 4), (5, '', 5)", invalid, words);
        fails(s, "INSERT INTO t VALUES (1, '', 1) ON CONFLICT (id) DO UPDATE SET city = excluded.city", invalid, words);
        fails(s, "UPDATE t SET city = '' WHERE id = 1", invalid, words);
        fails(s, "UPDATE t SET n = 7 WHERE id = 2", invalid, words);
        fails(s, "MERGE INTO t USING (SELECT 1 AS id, '' AS city) AS n ON t.id = n.id WHEN MATCHED THEN UPDATE SET city = n.city", invalid, words);
        const auto path = std::filesystem::temp_directory_path() / ("ugarit_quality_" + std::to_string(std::random_device{}()) + ".csv");
        std::ofstream(path) << "7,Paris,1\n8,\"\",1\n";
        fails(s, "COPY t FROM '" + path.generic_string() + "'", invalid, words);
        same(s, "COPY t FROM '" + path.generic_string() + "' WITH (ON_ERROR SKIP, REJECT_TABLE bad)", "1 1 \n");
        CHECK(show(s.ok("SELECT reason FROM bad")[0][0]).find("known_city") != std::string::npos);
        std::filesystem::remove(path);
        s.ok("UPDATE t SET city = 'Lyon' WHERE id = 2");
        s.ok("INSERT INTO t VALUES (9, NULL, 9)"); // Like a CHECK, NULL fits.
        same(s, "CHECK QUALITY t", "t known_city 5 0 100.000000 100.000000 OK NULL \n");
        // It is no constraint for ALTER TABLE.
        same(s, "SELECT constraint_type FROM information_schema.table_constraints WHERE table_name = 't'", "PRIMARY KEY \n");
        fails(s, "ALTER TABLE t DROP CONSTRAINT \"quality rule known_city\"", invalid, {"DROP QUALITY RULE"});
        fails(s, "ALTER TABLE t RENAME CONSTRAINT \"quality rule known_city\" TO x", invalid);
        fails(s, "ALTER TABLE t ADD CONSTRAINT \"quality rule x\" CHECK (n > 0)", invalid);
        fails(s, "CREATE TABLE u (n BIGINT, CONSTRAINT \"quality rule x\" CHECK (n > 0))", invalid);
        // Another kind, and gone
        fails(s, "CREATE QUALITY RULE known_city ON t CHECK (city <> '')", UGARIT_ERR_ALREADY_EXISTS);
        s.ok("CREATE OR REPLACE QUALITY RULE known_city ON t CHECK (city <> '') ON FAILURE WARN");
        s.ok("INSERT INTO t VALUES (10, '', 10)");
        s.ok("CREATE OR REPLACE QUALITY RULE known_city ON t CHECK (city <> '' AND n > 0) ON FAILURE REFUSE");
        fails(s, "INSERT INTO t VALUES (11, 'x', 0)", invalid, words);
        // A new type rewrites the table with its old rows.
        s.ok("ALTER TABLE t ALTER COLUMN n SET DATA TYPE DOUBLE");
        fails(s, "INSERT INTO t VALUES (11, 'x', 0)", invalid, words);
        s.ok("DROP QUALITY RULE known_city ON t");
        s.ok("INSERT INTO t VALUES (11, '', 0)");
        fails(s, "DROP QUALITY RULE known_city ON t", UGARIT_ERR_NOT_FOUND);
        same(s, "SELECT COUNT(*) FROM information_schema.quality_results", "0 \n");
        s.good("t");
    }
}

// Rules follow their table.
void changes(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL)");
    s.ok("CREATE QUALITY RULE one_email ON sales.customers UNIQUE (email, name)");
    s.ok("CREATE QUALITY RULE known_city ON sales.customers CHECK (city <> '') ON FAILURE REFUSE");
    s.ok("CHECK QUALITY");
    s.ok("ALTER TABLE sales.customers RENAME TO clients");
    s.ok("ALTER TABLE sales.clients RENAME COLUMN email TO mail");
    s.ok("ALTER TABLE sales.clients RENAME COLUMN city TO town");
    same(s, "SELECT rule_name, rule FROM information_schema.quality_rules WHERE table_name = 'sales.clients' ORDER BY rule_name", "has_email \"mail\" IS NOT NULL \nknown_city \"town\" <> '' \none_email UNIQUE (mail, name) \n");
    same(s, "SELECT COUNT(*) FROM information_schema.quality_results WHERE table_name = 'sales.clients'", "3 \n");
    fails(s, "UPDATE sales.clients SET town = '' WHERE id = 1", invalid, {"known_city"});
    s.ok("CHECK QUALITY sales.clients");
    same(s, last, "has_email 200 8 96.000000 BAD \nknown_city 200 0 100.000000 OK \none_email 200 0 100.000000 OK \n");
    for (const std::string column : {"mail", "town"}) fails(s, "ALTER TABLE sales.clients DROP COLUMN " + column, invalid, {"quality rule"});
    // Its definition makes the same rule again.
    const auto before = lines(s.ok("SELECT definition FROM information_schema.quality_rules ORDER BY rule_name"));
    for (const auto &row : s.ok("SELECT definition FROM information_schema.quality_rules")) s.ok(show(row[0]));
    CHECK(lines(s.ok("SELECT definition FROM information_schema.quality_rules ORDER BY rule_name")) == before);
    s.ok("ALTER TABLE sales.clients CONVERT TO COLUMN");
    fails(s, "UPDATE sales.clients SET town = '' WHERE id = 1", invalid, {"known_city"});
    s.ok("CREATE TABLE gone (n BIGINT)");
    s.ok("CREATE QUALITY RULE q ON gone CHECK (n > 0)");
    s.ok("CHECK QUALITY gone");
    s.ok("DROP TABLE gone");
    s.ok("CREATE TABLE gone (n BIGINT)");
    same(s, "SELECT COUNT(*) FROM information_schema.quality_rules WHERE table_name = 'gone'", "0 \n");
    // search_path also counts for these statements.
    s.ok("SET search_path TO sales");
    s.ok("CREATE QUALITY RULE shipped ON orders CHECK (status <> 'lost')");
    CHECK(s.ok("CHECK QUALITY orders").size() == 1U);
    s.ok("DROP QUALITY RULE shipped ON orders");
}

void rules(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, w TEXT)");
    s.ok("CREATE TABLE quality (id BIGINT, rule TEXT, domain TEXT, data TEXT)"); // Still names
    s.ok("SELECT rule, domain, data FROM quality");
    s.ok("CHECK TABLE t");
    const std::string create = "CREATE QUALITY RULE q ON t ";
    for (const std::string wrong : {"CHECK (nothing > 1)", "UNIQUE (nothing)"}) fails(s, create + wrong, UGARIT_ERR_NOT_FOUND);
    for (const std::string wrong : {"CHECK (id IN (SELECT id FROM t))", "UNIQUE (id) ON FAILURE REFUSE", "UNIQUE (id, id)", "UNIQUE ()", "CHECK (id > 0) AT LEAST 101 PERCENT", "CHECK (id > 0) AT LEAST -1 PERCENT",
                                    "CHECK (id > 0) EVERY '0 seconds'", "CHECK (id > 0) EVERY '-1 day'", "CHECK (id > 0) EVERY 'soon'", "CHECK (id > 0) ON FAILURE STOP", ""}) fails(s, create + wrong, invalid);
    fails(s, "CREATE QUALITY RULE \"a/b\" ON t CHECK (id > 0)", invalid);
    fails(s, "CREATE QUALITY RULE q ON nothing CHECK (id > 0)", UGARIT_ERR_NOT_FOUND);
    fails(s, "CHECK QUALITY nothing", UGARIT_ERR_NOT_FOUND);
    // A condition that fails for some rows is a result with a problem.
    s.ok("CREATE QUALITY RULE number ON t CHECK (CAST(w AS BIGINT) > 0)");
    s.ok("INSERT INTO t VALUES (1, '5')");
    same(s, "CHECK QUALITY t", "t number 1 0 100.000000 100.000000 OK NULL \n");
    s.ok("INSERT INTO t VALUES (2, 'five')");
    const auto row = s.ok("CHECK QUALITY t")[0];
    CHECK(show(row[6]) == "ERROR" && show(row[2]) == "NULL" && show(row[7]) != "NULL");
    same(s, "SELECT status, COUNT(*) FROM information_schema.quality_results GROUP BY status ORDER BY status", "ERROR 1 \nOK 1 \n");
}

std::string health(Server &s, const std::string &component) { return lines(s.ok("SELECT status, detail FROM information_schema.health WHERE component = '" + component + "'")); }

void health_line(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    CHECK(health(s, "quality").empty());
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) AT LEAST 97 PERCENT");
    CHECK(health(s, "quality") == "OK failed=0 \n");
    s.ok("CHECK QUALITY");
    CHECK(health(s, "quality") == "FAILED failed=1 rules=sales.customers.has_email \n");
    s.ok("UPDATE sales.customers SET email = 'new@dbtest.example' WHERE id <= 100 AND email IS NULL");
    s.ok("CHECK QUALITY");
    CHECK(health(s, "quality") == "OK failed=0 \n");
}

void every(Fixture &) {
    Server s;
    s.ok("CREATE TABLE t (id BIGINT)");
    s.ok("CREATE QUALITY RULE positive ON t CHECK (id > 0) EVERY '1 second'");
    s.ok("CREATE QUALITY RULE seldom ON t CHECK (id > 0) EVERY '1 day'");
    s.ok("CREATE QUALITY RULE by_hand ON t CHECK (id > 0)");
    s.ok("INSERT INTO t VALUES (1), (-1)");
    s.cfg.automatic_quality = true;
    s.cfg.quality_interval = std::chrono::milliseconds(50);
    s.restart(true);
    const auto count = [&](const std::string &rule) { return std::get<std::int64_t>(s.ok("SELECT COUNT(*) FROM information_schema.quality_results WHERE rule_name = '" + rule + "'")[0][0]); };
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (count("positive") < 3) {
        CHECK(std::chrono::steady_clock::now() < until);
        s.ok("INSERT INTO t VALUES (2)"); // Others go on meanwhile.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(count("seldom") == 1 && count("by_hand") == 0);
    same(s, "SELECT rule_name, status FROM information_schema.quality_rules ORDER BY rule_name", "by_hand NOT CHECKED \npositive BAD \nseldom BAD \n");
    s.ok("DROP TABLE t");
    s.restart(true);
}

void rights(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    s.ok("GRANT dbtest_reader TO reader");
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL)");
    s.ok("CHECK QUALITY");
    SqlSession reader;
    CHECK(s.db->authenticate("reader", "ReaderPass-2026!", reader).ok());
    for (const std::string statement : {"CREATE QUALITY RULE q ON sales.customers CHECK (id > 0)", "DROP QUALITY RULE has_email ON sales.customers", "CHECK QUALITY sales.customers", "CHECK QUALITY",
                                        "CHECK QUALITY nothing", "SELECT * FROM information_schema.governance_changes"}) fails(s, reader, statement, denied);
    for (const std::string view : {"quality_rules", "quality_results", "data_domains", "governance", "data_maturity", "data_domain_tables"}) {
        CHECK(s.db->execute_sql(reader, "SELECT * FROM information_schema." + view, result).ok() && result.rows.empty());
    }
    // Inside a routine there are only data statements.
    s.ok("CREATE PROCEDURE p () LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO hr.departments VALUES (99, 'x', 'y'); END");
}

void restart(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE QUALITY RULE known_city ON sales.customers CHECK (city <> '') ON FAILURE REFUSE AT LEAST 99.25 PERCENT EVERY '1 day'");
    s.ok("CHECK QUALITY");
    const std::string all = "SELECT * FROM information_schema.quality_rules";
    const auto before = lines(s.ok(all));
    for (const bool clean : {true, false}) {
        s.restart(clean);
        CHECK(lines(s.ok(all)) == before);
        fails(s, "UPDATE sales.customers SET city = '' WHERE id = 1", invalid, {"known_city"});
    }
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"scores", scores}, {"refuse", refuse}, {"changes", changes}, {"rules", rules}, {"health", health_line}, {"every", every}, {"rights", rights}, {"restart", restart}});
}
