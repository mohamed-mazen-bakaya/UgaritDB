// Regression tests for the limits on what one statement may use (audit H10), and
// for text functions on UTF-8 text (audit L3).
#include "audit_fixture.hpp"

#include <chrono>

namespace {

std::string text(Fixture &f, std::string_view query) {
    const auto result = f.ok(query);
    CHECK(result.rows.size() == 1U && std::holds_alternative<std::string>(result.rows[0][0]));
    return std::get<std::string>(result.rows[0][0]);
}

fw::Status run(Fixture &f, std::string_view statement) {
    sql::QueryResult result;
    return f.db.execute_sql(f.admin, statement, result);
}

void limited(Fixture &f, std::string_view statement) {
    const auto status = run(f, statement);
    if (status.code != UGARIT_ERR_LIMIT_EXCEEDED) {
        std::cerr << "Expected a limit error for: " << statement << "\n  -> " << status.format() << '\n';
        std::_Exit(EXIT_FAILURE);
    }
}

DatabaseConfig with_limits(std::chrono::milliseconds time, std::size_t memory) {
    DatabaseConfig config;
    config.statement_timeout = time;
    config.max_statement_memory_bytes = memory;
    return config;
}

void text_size(Fixture &f) {
    CHECK(f.number("SELECT length(lpad('x', 1000000))") == 1000000);
    CHECK(f.number("SELECT length(repeat(repeat('x', 4096), 4096))") == 16777216);
    limited(f, "SELECT length(lpad('x', 1000000000000))");
    limited(f, "SELECT length(rpad('x', 9000000000000000000, 'ab'))");
    limited(f, "SELECT length(repeat(repeat('x', 100000), 100000))");
    limited(f, "SELECT length(replace(repeat('x', 100000), 'x', repeat('y', 100000)))");
    limited(f, "SELECT length(concat(repeat(repeat('x', 4096), 4096), 'x'))");
    limited(f, "SELECT length(concat_ws(repeat('-', 100000), repeat(repeat('x', 4096), 4095), 'y'))");
    limited(f, "SELECT length(repeat(repeat('x', 4096), 4096) || 'x')");

    f.ok("CREATE FUNCTION grow (IN n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN "
         "DECLARE s TEXT := 'x'; DECLARE i BIGINT := 0; "
         "DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN RETURN 0; END; "
         "WHILE i < n DO s := s || s; i := i + 1; END WHILE; RETURN LENGTH(s); END");
    CHECK(f.number("SELECT grow(10)") == 1024);
    limited(f, "SELECT grow(60)");
    f.ok("CREATE FUNCTION wide (IN n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN LENGTH(LPAD('x', n)); END");
    limited(f, "SELECT wide(1000000000000)");
    CHECK(f.number("SELECT 1") == 1);
}

void statement_time(Fixture &) {
    using namespace std::chrono_literals;
    Fixture f(with_limits(300ms, 0U));
    f.ok("CREATE ROW TABLE n (id BIGINT PRIMARY KEY)");
    std::string rows = "INSERT INTO n VALUES (0)";
    for (int i = 1; i < 400; ++i) rows += ", (" + std::to_string(i) + ")";
    f.ok(rows);
    f.ok("CREATE FUNCTION slow (IN n BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN "
         "DECLARE i BIGINT := 0; DECLARE j BIGINT := 0; "
         "DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN RETURN -1; END; "
         "WHILE i < n DO SELECT count(*) INTO j FROM n a JOIN n b ON a.id < b.id; i := i + 1; END WHILE; RETURN i; END");
    for (const std::string_view query : {
             "SELECT count(*) FROM n a JOIN n b ON a.id < b.id JOIN n c ON b.id < c.id + a.id",
             "SELECT count(*) FROM n a WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > a.id) > 5",
             "WITH RECURSIVE r (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM r WHERE i < 90000 AND length(lpad('a', 200000 + i)) > i) SELECT count(*) FROM r",
             "SELECT repeat(repeat('a', 100000), 160) LIKE '%' || repeat(repeat('a', 100000), 80) || 'b%'",
             "SELECT instr(repeat(repeat('a', 100000), 160), repeat(repeat('a', 100000), 80) || 'b')",
             "SELECT slow(9000)",
             "UPDATE n SET id = id + 1000 WHERE (SELECT count(*) FROM n b JOIN n c ON b.id < c.id WHERE b.id > n.id) > 5",
         }) {
        const auto start = std::chrono::steady_clock::now();
        limited(f, query);
        const auto took = std::chrono::steady_clock::now() - start;
        if (took > 5s) {
            std::cerr << "Took too long: " << query << '\n';
            std::_Exit(EXIT_FAILURE);
        }
        CHECK(f.number("SELECT max(id) FROM n") == 399);
    }
    CHECK(f.db.close().ok());
}

void statement_memory(Fixture &) {
    Fixture f(with_limits(std::chrono::milliseconds{0}, 32U * 1024U * 1024U));
    f.ok("CREATE ROW TABLE t (id BIGINT PRIMARY KEY, note TEXT)");
    f.ok("CREATE TABLE c (id BIGINT PRIMARY KEY, note TEXT)");
    for (const std::string table : {"t", "c"}) {
        std::string rows = "INSERT INTO " + table + " VALUES (0, 'x')";
        for (int i = 1; i < 300; ++i) rows += ", (" + std::to_string(i) + ", 'x')";
        f.ok(rows);
        f.ok("SELECT * FROM " + table);
        // A join gives its rows on, and a result has to be held.
        CHECK(f.number("SELECT count(*) FROM " + table + " a CROSS JOIN " + table + " b CROSS JOIN " + table + " c WHERE c.id < 3") == 270000);
        limited(f, "SELECT a.id, b.note, c.id FROM " + table + " a CROSS JOIN " + table + " b CROSS JOIN " + table + " c WHERE a.id < 9");
        limited(f, "SELECT count(*) FROM (SELECT a.id FROM " + table + " a JOIN " + table + " b ON a.id <> b.id JOIN " + table +
                       " c ON a.note = c.note WHERE b.id < 9) q");
        limited(f, "SELECT length(max(note)) FROM (SELECT id, repeat('y', 100000) || id AS note FROM " + table + " a UNION "
                   "SELECT id + 1000, repeat('y', 100000) || id FROM " + table + ") s");
        limited(f, "SELECT count(DISTINCT repeat('yy', 100000) || id) FROM " + table + " a CROSS JOIN (SELECT 1 AS k) b");
        limited(f, "UPDATE " + table + " SET note = repeat(id || 'z', 100000)");
        CHECK(f.number("SELECT count(*) FROM " + table + " WHERE note = 'x'") == 300);
        // Memory of a subquery is free again after each row.
        CHECK(f.number("SELECT count(*) FROM " + table + " a WHERE (SELECT length(max(repeat('y', 1000) || b.id)) FROM " +
                       table + " b WHERE b.id < 150 AND b.id <> a.id) > 0") == 300);
    }
    CHECK(f.db.close().ok());
}

void unicode_text(Fixture &f) {
    CHECK(f.number("SELECT length('Größe')") == 5);
    CHECK(f.number("SELECT char_length('سلام')") == 4);
    CHECK(f.number("SELECT length('a😀b')") == 3);
    CHECK(text(f, "SELECT upper('größe ñandú ελλάς привет ё ž')") == "GRÖßE ÑANDÚ ΕΛΛΆΣ ПРИВЕТ Ё Ž");
    CHECK(text(f, "SELECT lower('GRÖSSE ÑANDÚ ΆΣ ПРИВЕТ Ё Ž')") == "grösse ñandú άσ привет ё ž");
    f.ok("CREATE TABLE w (id BIGINT PRIMARY KEY, note TEXT)");
    f.ok("INSERT INTO w VALUES (1, 'مرحبا😀ö')");
    const auto cell = [&](const std::string &expr) { return text(f, "SELECT " + expr + " FROM w"); };
    CHECK(cell("substr(note, 2, 3)") == "رحب");
    CHECK(cell("substr(note, 6)") == "😀ö");
    CHECK(cell("left(note, 5)") == "مرحبا");
    CHECK(cell("right(note, 2)") == "😀ö");
    CHECK(cell("reverse(note)") == "ö😀ابحرم");
    CHECK(cell("lpad(note, 9, 'é')") == "ééمرحبا😀ö");
    CHECK(cell("rpad(note, 10, 'éü')") == "مرحبا😀öéüé");
    CHECK(cell("lpad(note, 2)") == "مر");
    CHECK(cell("replace(note, '😀', '-')") == "مرحبا-ö");
    CHECK(f.number("SELECT length(note) FROM w") == 7);
    CHECK(f.number("SELECT instr(note, '😀') FROM w") == 6);
    CHECK(f.number("SELECT count(*) FROM w WHERE note LIKE '_____😀_'") == 1);
    CHECK(f.number("SELECT count(*) FROM w WHERE note LIKE '______'") == 0);
    CHECK(f.number("SELECT count(*) FROM w WHERE '%abc' LIKE '%c'") == 1);
    f.ok("CREATE FUNCTION s (IN t TEXT) RETURNS TEXT LANGUAGE UGARITSCRIPT AS BEGIN "
         "RETURN UPPER(SUBSTR(t, 2, 2)) || LENGTH(t) || REVERSE(LEFT(t, 2)) || RIGHT(t, 1) || INSTR(t, 'ü') || "
         "LPAD('é', 3, 'ä'); END");
    CHECK(text(f, "SELECT s('aäöü')") == "ÄÖ4äaü4ääé");
}

// Audit L5: a table that is joined to itself, with its own name as one alias.
void self_joins(Fixture &f) {
    f.ok("CREATE TABLE staff (id BIGINT PRIMARY KEY, boss BIGINT, name TEXT)");
    f.ok("INSERT INTO staff VALUES (1, NULL, 'ann'), (2, 1, 'bob'), (3, 1, 'cid')");
    CHECK(f.number("SELECT count(*) FROM staff JOIN staff b ON staff.boss = b.id") == 2);
    CHECK(f.number("SELECT count(*) FROM staff b JOIN staff ON staff.boss = b.id AND b.name = 'ann'") == 2);
    CHECK(text(f, "SELECT b.name FROM staff JOIN staff b ON staff.boss = b.id WHERE staff.id = 3") == "ann");
    CHECK(f.ok("SELECT staff.* FROM staff JOIN staff b ON staff.boss = b.id").columns.size() == 3U);
    CHECK(f.number("SELECT staff.id FROM staff a WHERE staff.name = 'cid'") == 3);
    f.refused("SELECT staff.id FROM staff a JOIN staff b ON a.boss = b.id");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {
        {"text_size", text_size},
        {"statement_time", statement_time},
        {"statement_memory", statement_memory},
        {"unicode_text", unicode_text},
        {"self_joins", self_joins},
    });
}
