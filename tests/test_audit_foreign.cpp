// Foreign tables: CSV and Parquet files beside tables of the database, the rights, the rules, and damaged files
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>

namespace {

namespace fs = std::filesystem;

const fs::path kFiles = fs::path(UGARIT_TEST_SOURCE_DIR) / "foreign";

struct Folder { // For the files of one test
    fs::path path = fs::temp_directory_path() / ("ugarit-foreign-" + std::to_string(std::random_device{}()));
    Folder() { fs::create_directories(path); }
    ~Folder() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    void write(const std::string &name, std::string_view text) const { std::ofstream(path / name, std::ios::binary) << text; }
};

void open(Server &s, const fs::path &folder) {
    s.cfg.foreign_sources = {"csv", "parquet"};
    s.cfg.foreign_dir = folder.string();
    s.restart(true);
    s.ok("CREATE SERVER files FOREIGN DATA WRAPPER csv");
    s.ok("CREATE SERVER lake FOREIGN DATA WRAPPER parquet");
}

void load_dbtest(Server &s) {
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (!line.empty() && !line.starts_with("--")) s.ok(line);
    }
}

std::string message(Server &s, const std::string &statement) {
    sql::QueryResult result;
    return s.run(statement, result).message;
}

bool has(const std::string &text, std::string_view part) {
    if (text.find(part) == std::string::npos) std::cerr << text << "\nwithout " << part << "\n";
    return text.find(part) != std::string::npos;
}

void equal(Server &s, const std::string &one, const std::string &other, std::size_t least = 1) {
    const auto a = s.sorted(one), b = s.sorted(other);
    if (a != b) std::cerr << one << " (" << a.size() << ") is not " << other << " (" << b.size() << ")\n";
    for (std::size_t r = 0; r < std::min(a.size(), b.size()) && a != b; ++r) {
        if (a[r] == b[r]) continue;
        for (std::size_t c = 0; c < std::min(a[r].size(), b[r].size()); ++c) {
            if (a[r][c] != b[r][c]) std::cerr << "column " << c + 1U << ": " << show(a[r][c]) << " and " << show(b[r][c]) << "\n";
        }
        break;
    }
    CHECK(a == b);
    CHECK(a.size() >= least);
}

constexpr const char *kColumns = "id BIGINT NOT NULL, small INTEGER, large BIGINT, number DOUBLE, single DOUBLE, yes BOOLEAN, word TEXT, bytes BLOB, price DECIMAL(15,3), day DATE, moment TIMESTAMP, kind BIGINT";

// A join between DBTEST and a table outside of it
void dbtest(Fixture &) {
    Folder folder;
    Server s;
    open(s, folder.path);
    load_dbtest(s);
    std::string text = "employee;amount;reason\n";
    s.ok("CREATE TABLE inside (employee BIGINT, amount DECIMAL(10,2), reason TEXT)");
    for (int i = 0; i < 300; ++i) {
        const auto id = std::to_string(i % 90), amount = std::to_string(i * 7) + ".50", reason = i % 5 == 0 ? std::string("late; \"night\"") : "work";
        text += id + ";" + amount + ";" + (i % 7 == 0 ? "" : i % 5 == 0 ? "\"late; \"\"night\"\"\"" : reason) + "\r\n";
        s.ok("INSERT INTO inside VALUES (" + id + ", '" + amount + "', " + (i % 7 == 0 ? "NULL" : "'" + reason + "'") + ")");
    }
    folder.write("bonus.csv", text);
    s.ok("CREATE FOREIGN TABLE hr.bonus (employee BIGINT, amount DECIMAL(10,2), reason TEXT) SERVER files OPTIONS (filename 'bonus.csv', header 'true', delimiter ';')");
    equal(s, "SELECT * FROM hr.bonus", "SELECT * FROM inside", 300);
    for (const std::string query : {
             "SELECT e.name, d.name, b.amount, b.reason FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id JOIN # b ON b.employee = e.id",
             "SELECT e.id, b.amount FROM hr.employees e LEFT JOIN # b ON b.employee = e.id AND b.reason = 'work'",
             "SELECT b.employee, e.name FROM # b LEFT JOIN hr.employees e ON e.id = b.employee",
             "SELECT e.department_id, COUNT(*), SUM(b.amount) FROM # b JOIN hr.employees e ON e.id = b.employee GROUP BY e.department_id",
             "SELECT e.id, (SELECT SUM(b.amount) FROM # b WHERE b.employee = e.id) FROM hr.employees e",
             "SELECT e.id FROM hr.employees e WHERE EXISTS (SELECT 1 FROM # b WHERE b.employee = e.id AND b.reason IS NULL)",
             "SELECT employee FROM # WHERE employee > 20 AND employee <= 40 AND amount > 100 ORDER BY amount LIMIT 5",
             "SELECT COUNT(*) FROM #", "SELECT a.amount, b.amount FROM # a JOIN # b ON a.employee = b.employee WHERE a.employee = 3",
             "WITH big AS (SELECT * FROM # WHERE amount > 1000) SELECT reason, COUNT(*) FROM big GROUP BY reason"}) {
        const auto with = [&](std::string name) {
            std::string out;
            for (const char c : query) c == '#' ? out += name : out += c;
            return out;
        };
        equal(s, with("hr.bonus"), with("inside"));
    }
    s.uses("SELECT * FROM hr.bonus WHERE employee = 1", "SCAN_FOREIGN");
    // A view, a copy, and what the file has now
    s.ok("CREATE VIEW hr.paid AS SELECT employee, SUM(amount) AS total FROM hr.bonus GROUP BY employee");
    s.ok("CREATE MATERIALIZED VIEW copied AS SELECT * FROM hr.bonus");
    equal(s, "SELECT * FROM hr.paid", "SELECT employee, SUM(amount) FROM inside GROUP BY employee");
    folder.write("bonus.csv", "reason;employee;amount\nnew;1;5\n");
    CHECK(s.ok("SELECT * FROM hr.bonus") == (Rows{{std::int64_t{1}, std::string("5.00"), std::string("new")}}));
    CHECK(s.ok("SELECT COUNT(*) FROM copied") == (Rows{{std::int64_t{300}}}));
    s.ok("REFRESH MATERIALIZED VIEW copied");
    CHECK(s.ok("SELECT COUNT(*) FROM copied") == (Rows{{std::int64_t{1}}}));
    s.restart(false);
    CHECK(s.ok("SELECT employee FROM hr.bonus") == (Rows{{std::int64_t{1}}}));
}

void parquet(Fixture &) {
    Server s;
    open(s, kFiles);
    s.ok(std::string("CREATE FOREIGN TABLE wanted (") + kColumns + ") SERVER files OPTIONS (filename 'rows.csv', header 'true', null 'NULL')");
    s.ok("CREATE MATERIALIZED VIEW here AS SELECT * FROM wanted");
    CHECK(s.ok("SELECT COUNT(*), COUNT(word), COUNT(price), COUNT(moment) FROM here")[0][0] == sql::Value{std::int64_t{400}});
    for (const std::string name : {"plain", "dictionary", "snappy", "gzip", "lz4", "zstd", "delta", "split", "integer_decimal", "old_times"}) {
        s.ok("CREATE FOREIGN TABLE t_" + name + " SERVER lake OPTIONS (filename '" + name + ".parquet')");
        equal(s, "SELECT * FROM t_" + name, "SELECT * FROM here", 400);
        equal(s, "SELECT word, id FROM t_" + name + " WHERE kind > 2000000000 AND yes", "SELECT word, id FROM here WHERE kind > 2000000000 AND yes");
        CHECK(s.ok("SELECT COUNT(*) FROM t_" + name) == (Rows{{std::int64_t{400}}}));
        CHECK(s.ok("SELECT id FROM t_" + name + " LIMIT 3").size() == 3U);
    }
    // The types come from the file.
    CHECK(s.sorted("SELECT data_type, column_name FROM information_schema.columns WHERE table_name = 't_plain' AND column_name IN ('price', 'day', 'moment', 'yes', 'bytes', 'single')") ==
          (Rows{{std::string("BLOB"), std::string("bytes")}, {std::string("BOOLEAN"), std::string("yes")}, {std::string("DATE"), std::string("day")},
                {std::string("DECIMAL(15,3)"), std::string("price")}, {std::string("DOUBLE"), std::string("single")}, {std::string("TIMESTAMP"), std::string("moment")}}));
    s.ok("CREATE FOREIGN TABLE t_empty SERVER lake OPTIONS (filename 'empty.parquet')");
    CHECK(s.ok("SELECT * FROM t_empty").empty());
    s.ok("CREATE FOREIGN TABLE t_times SERVER lake OPTIONS (filename 'times.parquet')");
    const std::string first = "2026-01-02 03:04:05.678000", second = "1969-12-31 23:59:59.999000";
    const auto times = s.ok("SELECT * FROM t_times");
    CHECK(times.size() == 2U);
    for (std::size_t c = 0; c < 3U; ++c) {
        if (show(times[0][c]) != first || show(times[1][c]) != second) std::cerr << show(times[0][c]) << " " << show(times[1][c]) << "\n";
        CHECK(first.starts_with(show(times[0][c])) && second.starts_with(show(times[1][c])));
    }
    // What cannot be read says so.
    s.ok("CREATE FOREIGN TABLE t_brotli SERVER lake OPTIONS (filename 'brotli.parquet')");
    CHECK(has(message(s, "SELECT * FROM t_brotli"), "Brotli"));
    CHECK(has(message(s, "CREATE FOREIGN TABLE t_nested SERVER lake OPTIONS (filename 'nested.parquet')"), "The column list needs"));
    s.ok("CREATE FOREIGN TABLE t_nested (final TEXT OPTIONS (column_name 'last'), id BIGINT) SERVER lake OPTIONS (filename 'nested.parquet')");
    CHECK(s.ok("SELECT * FROM t_nested") == (Rows{{std::string("y"), std::int64_t{1}}, {std::string("z"), std::int64_t{2}}}));
    s.ok("CREATE FOREIGN TABLE t_wrong (id TEXT, list BIGINT, other BIGINT) SERVER lake OPTIONS (filename 'nested.parquet')");
    CHECK(has(message(s, "SELECT id FROM t_wrong"), "another type"));
    CHECK(has(message(s, "SELECT list FROM t_wrong"), "lists or structures"));
    CHECK(has(message(s, "SELECT other FROM t_wrong"), "no column other"));
}

// Damaged files give an error or other rows, and never anything worse.
void damaged(Fixture &) {
    Folder folder;
    Server s;
    s.cfg.max_statement_memory_bytes = 256U * 1024U * 1024U;
    s.cfg.statement_timeout = std::chrono::seconds(60);
    open(s, folder.path);
    std::mt19937 random(11);
    std::size_t refused = 0, read = 0;
    for (const std::string name : {"plain", "dictionary", "snappy", "gzip", "lz4", "delta", "nested"}) {
        std::ifstream in(kFiles / (name + ".parquet"), std::ios::binary);
        const std::string good((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(good.size() > 100U);
        folder.write("f.parquet", good);
        s.ok("CREATE FOREIGN TABLE " + name + (name == "nested" ? std::string(" (id BIGINT, last TEXT)") : std::string()) + " SERVER lake OPTIONS (filename 'f.parquet')");
        for (int round = 0; round < 60; ++round) {
            auto bad = good;
            if (round % 10 == 0) bad.resize(random() % bad.size());
            // The description at the end is a small part of the file, but decides the most.
            const bool at_end = round % 2 == 1 && bad.size() > 3000U;
            for (unsigned i = 0; i < 1U + random() % 4U && !bad.empty(); ++i) bad[at_end ? bad.size() - 1U - random() % 3000U : random() % bad.size()] = static_cast<char>(random());
            folder.write("f.parquet", bad);
            sql::QueryResult result;
            s.run("SELECT * FROM " + name, result).ok() ? ++read : ++refused;
        }
    }
    std::cout << refused << " refused, " << read << " read\n";
    CHECK(refused > 100U);
    CHECK(s.ok("SELECT 1") == (Rows{{std::int64_t{1}}}));
}

void rules(Fixture &) {
    Folder folder;
    Server s;
    // Switched off until the configuration says otherwise
    CHECK(has(message(s, "CREATE SERVER files FOREIGN DATA WRAPPER csv"), "switched off"));
    open(s, folder.path);
    folder.write("a.csv", "1,one,true\n2,,false\n3,\"\",\n");
    s.ok("CREATE FOREIGN TABLE a (id BIGINT, word TEXT, yes BOOLEAN) SERVER files OPTIONS (filename 'a.csv')");
    const sql::Value null;
    CHECK(s.ok("SELECT * FROM a") == (Rows{{std::int64_t{1}, std::string("one"), true}, {std::int64_t{2}, null, false}, {std::int64_t{3}, std::string(), null}}));

    // It can only be read.
    s.ok("CREATE TABLE own (id BIGINT PRIMARY KEY, a_id BIGINT)");
    for (const char *statement : {"INSERT INTO a VALUES (4, 'x', true)", "UPDATE a SET word = 'x'", "DELETE FROM a", "DELETE FROM a WHERE id = 1", "CREATE INDEX i ON a (id)", "ANALYZE a",
                                  "ALTER TABLE a ADD COLUMN n BIGINT", "ALTER TABLE a DROP COLUMN yes", "ALTER TABLE a CONVERT TO ROW", "CREATE TABLE f (id BIGINT REFERENCES a (id))",
                                  "ALTER TABLE own ADD COLUMN x BIGINT REFERENCES a (id)", "DROP TABLE a", "DROP FOREIGN TABLE own", "SELECT * FROM a FOR UPDATE",
                                  "CREATE TRIGGER t AFTER INSERT ON a AS BEGIN END;", "CREATE TABLE p PARTITION OF a FOR VALUES FROM (1) TO (2)"}) {
        s.refused(statement, UGARIT_ERR_INVALID_ARG);
    }
    folder.write("copy.csv", "7,x,true\n");
    s.refused("COPY a FROM '" + (folder.path / "copy.csv").generic_string() + "' WITH CSV", UGARIT_ERR_INVALID_ARG);
    CHECK(s.ok("SELECT COUNT(*) FROM a") == (Rows{{std::int64_t{3}}}));

    // Definitions
    for (const char *statement : {"CREATE SERVER x FOREIGN DATA WRAPPER oracle", "CREATE SERVER x FOREIGN DATA WRAPPER csv OPTIONS (host 'h')", "CREATE SERVER x FOREIGN DATA WRAPPER postgresql OPTIONS (host 'h')",
                                  "CREATE SERVER x FOREIGN DATA WRAPPER postgresql OPTIONS (host 'h', dbname 'd', user 'u', port '0')", "CREATE FOREIGN TABLE x (id BIGINT) SERVER files",
                                  "CREATE FOREIGN TABLE x (id BIGINT) SERVER files OPTIONS (filename 'a.csv', filename 'b.csv')", "CREATE FOREIGN TABLE x (id BIGINT) SERVER files OPTIONS (filename 'a.csv', delimiter 'ab')",
                                  "CREATE FOREIGN TABLE x SERVER files OPTIONS (filename 'a.csv')", "CREATE FOREIGN TABLE x (id BIGINT PRIMARY KEY) SERVER files OPTIONS (filename 'a.csv')", "DROP SERVER files"}) {
        s.refused(statement, UGARIT_ERR_INVALID_ARG);
    }
    s.refused("CREATE FOREIGN TABLE x (id BIGINT) SERVER nobody OPTIONS (filename 'a.csv')", UGARIT_ERR_NOT_FOUND);
    s.refused("CREATE SERVER files FOREIGN DATA WRAPPER csv", UGARIT_ERR_ALREADY_EXISTS);
    s.refused("CREATE FOREIGN TABLE own (id BIGINT) SERVER files OPTIONS (filename 'a.csv')", UGARIT_ERR_ALREADY_EXISTS);
    s.refused("CREATE SERVER db FOREIGN DATA WRAPPER postgresql OPTIONS (host 'h', dbname 'd', user 'u')", UGARIT_ERR_PERMISSION_DENIED);

    // Only files below the folder
    const auto secret = folder.path.parent_path() / (folder.path.filename().string() + ".secret");
    std::ofstream(secret) << "42,secret,true\n";
    std::vector<std::string> outside{"../" + secret.filename().string(), secret.generic_string(), "", ".", "missing.csv"};
    std::error_code no_link;
    fs::create_symlink(secret, folder.path / "link.csv", no_link);
    if (!no_link) outside.push_back("link.csv");
    int number = 0;
    for (const auto &name : outside) {
        const auto table = "o" + std::to_string(++number);
        if (name.empty()) continue;
        s.ok("CREATE FOREIGN TABLE " + table + " (id BIGINT, word TEXT, yes BOOLEAN) SERVER files OPTIONS (filename '" + name + "')");
        s.refused("SELECT * FROM " + table, UGARIT_ERR_NOT_FOUND);
    }
    fs::remove(secret);

    // Files that do not fit
    const auto wrong = [&](const std::string &text, const std::string &columns, const std::string &wanted, const std::string &options = "") {
        folder.write("w.csv", text);
        s.ok("CREATE FOREIGN TABLE w (" + columns + ") SERVER files OPTIONS (filename 'w.csv'" + options + ")");
        CHECK(has(message(s, "SELECT * FROM w"), wanted));
        s.ok("DROP FOREIGN TABLE w");
    };
    wrong("1,2\n3\n", "a BIGINT, b BIGINT", "Record 2 of the CSV file has 1 fields, not 2");
    wrong("1\nx\n", "a BIGINT", "no BIGINT (record 2)");
    wrong("1,\"a\n", "a BIGINT, b TEXT", "A quote is not closed in record 1");
    wrong("1\n\n,\n", "a BIGINT", "has 2 fields, not 1");
    wrong("\"\"\n", "a BIGINT", "no BIGINT");
    wrong("NA\n", "a BIGINT NOT NULL", "NOT NULL", ", null 'NA'");
    wrong("\xff\xfe\n", "a TEXT", "no UTF-8");
    wrong("2026-02-30\n", "a DATE", "The column a of the foreign table");
    wrong("b\n1\n", "a BIGINT", "no column a", ", header 'true'");

    // The own rights: to read the table, and to use its server
    s.ok("CREATE ROLE reader");
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER ann", result, "AnnaPassword-1").ok());
    s.ok("GRANT reader TO ann");
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnnaPassword-1", ann).ok());
    const auto as_ann = [&](const std::string &statement) {
        result = {};
        return s.db->execute_sql(ann, statement, result).code;
    };
    CHECK(as_ann("SELECT id FROM a") == UGARIT_ERR_PERMISSION_DENIED);
    s.ok("GRANT SELECT ON a TO reader");
    CHECK(as_ann("SELECT id FROM a") == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as_ann("SELECT * FROM information_schema.foreign_servers") == UGARIT_OK && result.rows.empty());
    s.ok("GRANT USAGE ON FOREIGN SERVER files TO reader");
    CHECK(as_ann("SELECT id FROM a") == UGARIT_OK && result.rows.size() == 3U);
    CHECK(as_ann("SELECT * FROM information_schema.foreign_servers") == UGARIT_OK && result.rows.size() == 1U);
    CHECK(as_ann("SELECT foreign_table_name FROM information_schema.foreign_tables") == UGARIT_OK && result.rows == (Rows{{std::string("a")}}));
    CHECK(as_ann("CREATE SERVER mine FOREIGN DATA WRAPPER csv") == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as_ann("CREATE FOREIGN TABLE mine (id BIGINT) SERVER files OPTIONS (filename 'a.csv')") == UGARIT_ERR_PERMISSION_DENIED);
    // Policies, masks and labels work as for other tables.
    s.ok("CREATE POLICY some ON a FOR SELECT TO reader USING (id < 3)");
    CHECK(as_ann("SELECT id FROM a") == UGARIT_OK && result.rows.size() == 2U);
    s.ok("CREATE MASKING POLICY hide ON a (word) AS '***'");
    CHECK(as_ann("SELECT word FROM a WHERE id = 1") == UGARIT_OK && result.rows == (Rows{{std::string("***")}}));
    s.ok("REVOKE USAGE ON FOREIGN SERVER files FROM reader");
    CHECK(as_ann("SELECT id FROM a") == UGARIT_ERR_PERMISSION_DENIED);

    // Passwords are not shown.
    s.cfg.foreign_sources.push_back("postgresql");
    s.cfg.slow_query_threshold_ms = 0U;
    s.restart(true);
    s.ok("CREATE SERVER db FOREIGN DATA WRAPPER postgresql OPTIONS (host 'db.example.test', dbname 'd', user 'u', password 'Hidden-Word-1')");
    s.refused("create server db Foreign Data Wrapper postgresql options (host 'x', dbname 'd', user 'u', password 'Hidden-Word-1')", UGARIT_ERR_ALREADY_EXISTS);
    for (const char *view : {"foreign_servers", "slow_queries", "audit_log"}) {
        for (const auto &row : s.ok(std::string("SELECT * FROM information_schema.") + view)) {
            for (const auto &value : row) CHECK(show(value).find("Hidden-Word") == std::string::npos);
        }
    }
    CHECK(show(s.ok("SELECT options FROM information_schema.foreign_servers WHERE foreign_server_name = 'db'")[0][0]) == "host 'db.example.test', dbname 'd', user 'u', password '***'");

    CHECK(s.ok("SELECT table_type, storage_kind FROM information_schema.tables WHERE table_name = 'a'") == (Rows{{std::string("FOREIGN TABLE"), std::string("FOREIGN")}}));
    s.ok("CREATE VIEW seen AS SELECT * FROM a");
    s.refused("DROP FOREIGN TABLE a", UGARIT_ERR_INVALID_ARG);
    s.ok("DROP SERVER files CASCADE");
    s.refused("SELECT * FROM a", UGARIT_ERR_NOT_FOUND);
    s.refused("SELECT * FROM seen", UGARIT_ERR_NOT_FOUND);
    CHECK(s.ok("SELECT * FROM information_schema.foreign_tables").empty());
    // A table with the same name has nothing left of the old one.
    s.ok("CREATE TABLE a (id BIGINT)");
    s.ok("INSERT INTO a VALUES (1)");
    CHECK(s.ok("SELECT * FROM a").size() == 1U);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"dbtest", dbtest}, {"parquet", parquet}, {"damaged", damaged}, {"rules", rules}});
}
