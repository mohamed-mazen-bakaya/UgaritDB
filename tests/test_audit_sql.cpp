// SQL that earlier builds refused or answered differently from other databases.
#include "audit_fixture.hpp"

#include <cstdio>
#include <filesystem>

namespace {

const std::vector<std::string> kinds{"ROW", "COLUMN"};

// All rows as text: cells joined with a comma, rows with a semicolon.
std::string rows(const sql::QueryResult &result) {
    std::string out;
    for (const auto &row : result.rows) {
        if (!out.empty()) out += ';';
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (i > 0) out += ',';
            if (const auto *n = std::get_if<std::int64_t>(&row[i])) out += std::to_string(*n);
            else if (const auto *s = std::get_if<std::string>(&row[i])) out += *s;
            else if (const auto *b = std::get_if<bool>(&row[i])) out += *b ? "true" : "false";
            else if (const auto *d = std::get_if<double>(&row[i])) {
                char buffer[40];
                std::snprintf(buffer, sizeof(buffer), "%.17gd", *d);
                out += buffer;
            } else out += "NULL";
        }
    }
    return out;
}

void same(const std::string &got, const std::string &wanted, int line) {
    if (got == wanted) return;
    std::cerr << "line " << line << ": got [" << got << "], wanted [" << wanted << "]\n";
    std::_Exit(EXIT_FAILURE);
}
#define SAME(query, wanted) same(rows(f.ok(query)), wanted, __LINE__)

void distinct_order(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string t = "dist_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (a BIGINT, b BIGINT)");
        f.ok("INSERT INTO " + t + " VALUES (3, 1), (1, 2), (3, 1), (2, 9), (1, 2)");
        SAME("SELECT DISTINCT a AS x FROM " + t + " ORDER BY a", "1;2;3");
        SAME("SELECT DISTINCT a AS x FROM " + t + " ORDER BY a DESC LIMIT 2", "3;2");
        SAME("SELECT DISTINCT a AS x FROM " + t + " ORDER BY " + t + ".a", "1;2;3");
        SAME("SELECT DISTINCT a AS x FROM " + t + " ORDER BY x DESC", "3;2;1");
        SAME("SELECT DISTINCT a + b AS s FROM " + t + " ORDER BY a + b DESC", "11;4;3");
        SAME("SELECT DISTINCT * FROM " + t + " ORDER BY b DESC", "2,9;1,2;3,1");
        SAME("SELECT DISTINCT -a AS a FROM " + t + " ORDER BY a", "-3;-2;-1"); // The name of the result comes first
        SAME("SELECT DISTINCT a AS x FROM " + t + " ORDER BY 1", "1;2;3");
        SAME("SELECT DISTINCT a AS x, COUNT(*) AS n FROM " + t + " GROUP BY a ORDER BY a DESC", "3,2;2,1;1,2");
        f.refused("SELECT DISTINCT a AS x FROM " + t + " ORDER BY b"); // b has no single value for an a
    }
}

void insert_calculations(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string t = "calc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, n BIGINT, s TEXT)");
        CHECK(f.ok("INSERT INTO " + t + " VALUES (1, 2 + 3 * 4, 'a' || 'b'), (2, -5, UPPER('x')), (1 + 2, NULL, 'plain')").affected_rows == 3U);
        SAME("SELECT * FROM " + t + " ORDER BY id", "1,14,ab;2,-5,X;3,NULL,plain");
        f.ok("INSERT INTO " + t + " (s, id) VALUES (CAST(7 AS TEXT), (SELECT MAX(id) FROM " + t + ") + 1)");
        SAME("SELECT * FROM " + t + " WHERE id = 4", "4,NULL,7");
        f.ok("INSERT INTO " + t + " VALUES (5, -(3), CASE WHEN 1 = 1 THEN 'yes' ELSE 'no' END)");
        SAME("SELECT n, s FROM " + t + " WHERE id = 5", "-3,yes");
        f.refused("INSERT INTO " + t + " VALUES (1 + 0, 1, 'again')");   // The key exists
        f.refused("INSERT INTO " + t + " VALUES (9, 1 + 1)");            // A value is missing
        f.refused("INSERT INTO " + t + " VALUES (9, 1, 'x'), (10, 1 + 1)");
        f.refused("INSERT INTO " + t + " VALUES (9, n + 1, 'x')");       // There is no row to read n from
        f.refused("INSERT INTO " + t + " VALUES (9, 1 +, 'x')");
        CHECK(f.number("SELECT COUNT(*) FROM " + t) == 5);
        f.ok("PREPARE p AS INSERT INTO " + t + " VALUES ($1, $2 + 1, $3)");
        f.ok("EXECUTE p (20, 1, 'it''s')");
        SAME("SELECT n, s FROM " + t + " WHERE id = 20", "2,it's");
        f.ok("DEALLOCATE p");
        // Names of result columns without AS, as SQL Developer writes them, and dates with their type
        SAME("SELECT x \"Name\" FROM (SELECT DISTINCT n x, s word FROM " + t + " WHERE id = 5) a ORDER BY \"Name\"", "-3");
        SAME("SELECT COUNT(*) total FROM " + t + " WHERE id = 5", "1");
        SAME("SELECT n + 1 next, 'a' limit_text FROM " + t + " WHERE id = 5 LIMIT 1", "-2,a");
        SAME("SELECT 1 UNION ALL SELECT 2 ORDER BY 1", "1;2");
        SAME("SELECT date '2026-12-27', TIMESTAMP '2026-12-27 10:30:00'", "2026-12-27,2026-12-27 10:30:00");
        f.refused("SELECT DATE '2026-02-30'");
        f.refused("SELECT TIMESTAMP 'noon'");
        f.refused("SELECT n x y FROM " + t);
        // value::type is CAST(value AS type), as HeidiSQL writes it.
        SAME("SELECT SUBSTRING(\"s\"::text, 1, 3), n::text || '!', '12'::int4 + 1, -5::text, ('1' || '2')::int8::double FROM " + t + " WHERE id::text = '5'", "yes,-3!,13,-5,12d");
        SAME("SELECT COUNT(*) FROM " + t + " WHERE n = '14'::bigint", "1");
        f.ok("UPDATE " + t + " SET s = 7::text WHERE id = '5'::int");
        SAME("SELECT s FROM " + t + " WHERE id = 5", "7");
        f.refused("SELECT id::nothing FROM " + t);
        f.refused("SELECT id: :text FROM " + t);
        // DECIMAL columns take numbers with and without quotes.
        const std::string money = "calc_money_" + kind;
        f.ok("CREATE " + kind + " TABLE " + money + " (id BIGINT PRIMARY KEY, p DECIMAL(18,2) DEFAULT 0.5)");
        f.ok("INSERT INTO " + money + " VALUES (1, 0.10), (2, 7), (3, -1234567.89), (4, '1234567890123456.78'), (5, 1 + 0.25)");
        f.ok("INSERT INTO " + money + " (id) VALUES (6)");
        f.ok("INSERT INTO " + money + " SELECT id + 10, 2.5 FROM " + money + " WHERE id = 1");
        f.ok("UPDATE " + money + " SET p = 0.35 WHERE p = 0.10");
        SAME("SELECT * FROM " + money + " ORDER BY id", "1,0.35;2,7.00;3,-1234567.89;4,1234567890123456.78;5,1.25;6,0.50;11,2.50");
        f.refused("INSERT INTO " + money + " VALUES (7, 1234567890123456.78)"); // It would lose digits.
        f.refused("UPDATE " + money + " SET p = 1234567890123456.78 WHERE id = 1");
        f.refused("INSERT INTO " + money + " VALUES (7, TRUE)");
        f.refused("INSERT INTO " + money + " VALUES (7, 1e17)");
        // Clients see the types of subqueries and of own functions.
        const std::string twice = "calc_twice_" + kind;
        f.ok("CREATE FUNCTION " + twice + "(x BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN x * 2; END");
        const auto typed = f.ok("SELECT (SELECT MAX(id) FROM " + t + ") + 1, (SELECT o.n FROM " + t + " o WHERE o.id = q.id), (SELECT AVG(n) FROM " + t + "), " + twice +
                                "(id), (SELECT MIN(s) FROM " + t + ") FROM " + t + " q WHERE id = 1");
        const std::array types{fw::ColumnType::INT64, fw::ColumnType::INT64, fw::ColumnType::DOUBLE, fw::ColumnType::INT64, fw::ColumnType::TEXT};
        CHECK(typed.columns.size() == types.size() && typed.rows.size() == 1U);
        for (std::size_t i = 0; i < types.size(); ++i) CHECK(typed.columns[i].type == types[i]);
        CHECK(std::get<std::int64_t>(typed.rows[0][0]) == 21 && std::get<std::int64_t>(typed.rows[0][1]) == 14 && std::get<std::int64_t>(typed.rows[0][3]) == 2);
    }
}

void binary_values(Fixture &f) {
    const std::string bytes("\x00\xff'\n\x80", 5);
    for (const auto &kind : kinds) {
        const std::string t = "bin_" + kind, c = "bin_copy_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, b BLOB, s TEXT)");
        f.ok("INSERT INTO " + t + " VALUES (1, X'00ff270A80', 'one'), (2, NULL, 'two'), (3, x'', 'three'), (4, 'text', 'four')");
        const auto result = f.ok("SELECT b FROM " + t + " WHERE id = 1");
        CHECK(result.columns[0].type == fw::ColumnType::BLOB);
        CHECK(std::get<std::string>(result.rows[0][0]) == bytes);
        SAME("SELECT id, hex(b), octet_length(b) FROM " + t + " ORDER BY id", "1,00ff270a80,5;2,NULL,NULL;3,,0;4,74657874,4");
        SAME("SELECT id FROM " + t + " WHERE b = X'00FF270A80'", "1");
        SAME("SELECT id FROM " + t + " WHERE b IS NULL", "2");
        f.ok("UPDATE " + t + " SET b = X'0102' WHERE id = 2");
        f.ok("UPDATE " + t + " SET b = unhex('FFFE') WHERE id = 3");
        SAME("SELECT hex(b) FROM " + t + " WHERE id IN (2, 3) ORDER BY id", "0102;fffe");
        SAME("SELECT CAST(b AS TEXT) FROM " + t + " WHERE id = 4", "text");
        f.refused("SELECT CAST(b AS TEXT) FROM " + t + " WHERE id = 1");
        f.refused("INSERT INTO " + t + " VALUES (9, X'1', 'odd')");
        f.refused("INSERT INTO " + t + " VALUES (9, X'zz', 'no digits')");
        f.refused("INSERT INTO " + t + " VALUES (9, X'00', X'00')"); // Bytes are not text
        f.refused("INSERT INTO " + t + " VALUES (9, 1, 'number')");
        f.refused("SELECT unhex('abc')");

        f.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY, b BLOB)");
        f.ok("INSERT INTO " + c + " SELECT id, b FROM " + t);
        f.refused("INSERT INTO " + t + " SELECT id + 100, b, b FROM " + t);
        SAME("SELECT COUNT(*) FROM " + t + " x JOIN " + c + " y ON x.b = y.b", "4");
        f.ok("PREPARE p AS INSERT INTO " + c + " VALUES ($1, $2)");
        f.ok("EXECUTE p (50, X'0027ff')");
        SAME("SELECT hex(b) FROM " + c + " WHERE id = 50", "0027ff");
        f.ok("DEALLOCATE p");

        // Other storage keeps the bytes.
        f.refused("CREATE INDEX " + c + "_b ON " + c + " (b)");
        CHECK(f.db.convert_table_storage(kind == "ROW" ? "bin_row" : "bin_column", kind == "ROW" ? ugarit::dbms::TableStorageKind::Column
                                                              : ugarit::dbms::TableStorageKind::Row).ok());
        CHECK(std::get<std::string>(f.ok("SELECT b FROM " + t + " WHERE id = 1").rows[0][0]) == bytes);
    }
}

void copy_to_client(Fixture &f) {
    const auto path = (std::filesystem::temp_directory_path() / "ugarit_copy_test.csv").generic_string();
    for (const auto &kind : kinds) {
        const std::string t = "copy_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY, s TEXT, d DOUBLE, b BLOB, ok BOOLEAN)");
        f.ok("INSERT INTO " + t + " VALUES (1, 'a,\"b\"', 0.1, X'00ff', TRUE), (2, NULL, 1e300, NULL, FALSE), (3, '', NULL, X'', NULL)");
        const auto result = f.ok("COPY " + t + " TO STDOUT");
        CHECK(result.affected_rows == 3U && result.rows.size() == 3U && result.columns.size() == 1U);
        SAME("COPY " + t + " (id, s) TO STDOUT", "1,\"a,\"\"b\"\"\";2,;3,\"\"");
        SAME("COPY (SELECT id * 2 AS twice, d FROM " + t + " WHERE id < 3 ORDER BY id DESC) TO STDOUT WITH (FORMAT csv, HEADER)",
             "twice,d;4,1e+300;2,0.1");
        for (const auto *with : {"HEADER true", "HEADER ON"}) SAME("COPY " + t + " (id) TO STDOUT WITH (FORMAT csv, " + with + ")", "id;1;2;3");
        SAME("COPY " + t + " (id) TO STDOUT WITH (HEADER false)", "1;2;3");
        f.refused("COPY " + t + " (missing) TO STDOUT");
        f.refused("COPY " + t + " FROM STDOUT");

        // What COPY writes to a file, COPY reads back.
        f.ok("COPY " + t + " TO '" + path + "'");
        f.ok("CREATE " + kind + " TABLE " + t + "_back (id BIGINT PRIMARY KEY, s TEXT, d DOUBLE, b BLOB, ok BOOLEAN)");
        CHECK(f.ok("COPY " + t + "_back FROM '" + path + "'").affected_rows == 3U);
        CHECK(rows(f.ok("SELECT * FROM " + t + " ORDER BY id")) == rows(f.ok("SELECT * FROM " + t + "_back ORDER BY id")));
    }
    std::filesystem::remove(path);

    // COPY TO STDOUT needs the rights of the SELECT. A file needs an administrator.
    f.ok("CREATE TABLE secret (id BIGINT PRIMARY KEY)");
    SqlSession reader;
    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    f.ok("CREATE ROLE readers");
    f.ok("GRANT SELECT ON copy_row TO readers");
    f.ok("GRANT ROLE readers TO reader");
    CHECK(f.db.authenticate("reader", "ReaderPass-2026!", reader).ok());
    CHECK(f.db.execute_sql(reader, "COPY copy_row TO STDOUT", result).ok() && result.rows.size() == 3U);
    CHECK(!f.db.execute_sql(reader, "COPY secret TO STDOUT", result).ok());
    CHECK(!f.db.execute_sql(reader, "COPY (SELECT id FROM copy_row UNION SELECT id FROM secret) TO STDOUT", result).ok());
    CHECK(!f.db.execute_sql(reader, "COPY copy_row TO '" + path + "'", result).ok());
    CHECK(!f.db.execute_sql(reader, "COPY copy_row FROM '" + path + "'", result).ok());
    CHECK(!std::filesystem::exists(path));
}

void drop_cascade(Fixture &f) {
    for (const auto &kind : kinds) {
        const std::string p = "dp_" + kind, c = "dc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY)");
        f.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY, p BIGINT REFERENCES " + p + " (id))");
        f.ok("INSERT INTO " + p + " VALUES (1)");
        f.ok("INSERT INTO " + c + " VALUES (1, 1)");
        f.refused("DROP TABLE " + p);
        f.ok("DROP TABLE " + p + " CASCADE");
        f.ok("INSERT INTO " + c + " VALUES (2, 77)"); // The key is gone, the rows are not
        SAME("SELECT * FROM " + c + " ORDER BY id", "1,1;2,77");
        f.ok("CREATE " + kind + " TABLE " + p + " (id BIGINT PRIMARY KEY)"); // A new table has no old keys
        f.ok("INSERT INTO " + c + " VALUES (3, 78)");
        f.ok("DROP TABLE " + p);
    }
}

void union_and_division(Fixture &f) {
    f.ok("CREATE TABLE n (i BIGINT, d DOUBLE)");
    f.ok("INSERT INTO n VALUES (5, 5.0), (7, 2.5)");
    SAME("SELECT 5 UNION SELECT 5.0", "5d");
    SAME("SELECT 5 UNION ALL SELECT 5.0", "5d;5d");
    SAME("SELECT i AS x FROM n UNION SELECT d FROM n ORDER BY x", "2.5d;5d;7d");
    CHECK(f.ok("SELECT 5 UNION SELECT 5.0").columns[0].type == fw::ColumnType::DOUBLE);
    // Large whole numbers stay apart where a DOUBLE cannot hold them.
    SAME("SELECT 9007199254740993 AS x UNION SELECT 9007199254740992", "9007199254740993;9007199254740992");
    f.ok("CREATE TABLE pair (x TEXT, y TEXT)");
    f.ok("INSERT INTO pair VALUES ('a', 'b|S:c'), ('a|S:b', 'c'), ('a', 'b;S:c'), ('a;S:b', 'c'), ('a', 'b|S1:c'), ('a|S1:b', 'c')");
    CHECK(f.ok("SELECT DISTINCT x, y FROM pair").rows.size() == 6U);

    // Whole numbers divide to a whole number, as constants and from columns.
    SAME("SELECT 7 / 2, -7 / 2, 7 / -2, 6 / 2, 7.0 / 2, 7 / 2.0", "3,-3,-3,3,3.5d,3.5d");
    SAME("SELECT i / 2 FROM n ORDER BY 1", "2;3");
    SAME("SELECT i FROM n WHERE i / 2 = 7 / 2", "7");
    CHECK(f.ok("SELECT 7 / 2").columns[0].type == fw::ColumnType::INT64);
    f.refused("SELECT 1 / 0");
}

// A client learns which texts are numbers and dates.
void result_kinds(Fixture &f) {
    f.ok("CREATE TABLE things (id BIGINT PRIMARY KEY, price DECIMAL(12,3), day DATE, at TIMESTAMP, place GEOMETRY, doc XML, word TEXT)");
    f.ok("INSERT INTO things VALUES (1, '2.500', '2026-01-31', '2026-01-31 10:11:12', 'POINT (1 2)', '<a/>', 'w')");
    const auto kinds = [&](const std::string &sql) {
        const auto result = f.ok(sql);
        CHECK(result.kinds.size() == result.columns.size());
        std::string out;
        for (const auto &kind : result.kinds) out += "-D/TGX"[static_cast<std::size_t>(kind.type)] + (kind.scale != 0U ? std::to_string(kind.scale) : std::string());
        return out;
    };
    CHECK(kinds("SELECT * FROM things") == "-D3/TGX-");
    CHECK(kinds("SELECT SUM(price), MIN(price), MAX(day), MIN(at), MAX(word), COUNT(day), AVG(id) FROM things") == "D3D3/T---");
    CHECK(kinds("SELECT price * 2, day AS d, concat(day, '') FROM things ORDER BY d LIMIT 1") == "D3/-");
    CHECK(kinds("SELECT t.d FROM (SELECT day AS d FROM things) t UNION ALL SELECT day FROM things") == "/");
    CHECK(kinds("SELECT day FROM things UNION ALL SELECT word FROM things") == "-");
    CHECK(kinds("WITH w AS (SELECT price, at FROM things WHERE id = 7) SELECT * FROM w") == "D3T");
    CHECK(kinds("SELECT price, id FROM things WHERE id = 1 FOR UPDATE") == "D3-");
}

void deep_cascades(Fixture &f) {
    for (const auto &kind : kinds) {
        // A chain of 3000 rows in one table, and 30 tables that depend on each other
        const std::string t = "tree_" + kind;
        f.ok("CREATE " + kind + " TABLE " + t + " (id BIGINT PRIMARY KEY)");
        f.ok("ALTER TABLE " + t + " ADD COLUMN up BIGINT REFERENCES " + t + " (id) ON DELETE CASCADE");
        const int length = kind == "ROW" ? 3000 : 200;
        std::string values = "(0, NULL)";
        for (int i = 1; i < length; ++i) values += ", (" + std::to_string(i) + ", " + std::to_string(i - 1) + ")";
        f.ok("INSERT INTO " + t + " VALUES " + values);
        f.ok("CREATE INDEX " + t + "_up ON " + t + " (up)");
        f.ok("INSERT INTO " + t + " VALUES (100000, NULL)");
        f.ok("DELETE FROM " + t + " WHERE id = 0");
        SAME("SELECT id FROM " + t, "100000");

        // A row that refers to itself, and a circle of three rows
        f.ok("INSERT INTO " + t + " VALUES (1, NULL), (2, 1), (3, 2), (4, 3), (9, NULL)");
        f.ok("UPDATE " + t + " SET up = 9 WHERE id = 9");
        f.ok("UPDATE " + t + " SET up = 3 WHERE id = 1");
        f.ok("DELETE FROM " + t + " WHERE id = 9");
        f.ok("DELETE FROM " + t + " WHERE id = 2");
        SAME("SELECT id FROM " + t, "100000");

        const std::string g = "gen_" + kind;
        f.ok("CREATE " + kind + " TABLE " + g + "0 (id BIGINT PRIMARY KEY)");
        f.ok("INSERT INTO " + g + "0 VALUES (1), (2)");
        for (int i = 1; i < 30; ++i) {
            const auto name = g + std::to_string(i);
            f.ok("CREATE " + kind + " TABLE " + name + " (id BIGINT PRIMARY KEY REFERENCES " + g + std::to_string(i - 1) + " (id) ON DELETE CASCADE)");
            f.ok("INSERT INTO " + name + " VALUES (1), (2)");
        }
        f.ok("DELETE FROM " + g + "0 WHERE id = 1");
        for (const int i : {0, 1, 15, 29}) SAME("SELECT id FROM " + g + std::to_string(i), "2");

        // One statement deletes a row and, through it, a row it would reach later. The trigger runs once a row.
        const std::string log = "log_" + kind, w = "walk_" + kind;
        f.ok("CREATE TABLE " + log + " (id BIGINT)");
        f.ok("CREATE " + kind + " TABLE " + w + " (id BIGINT PRIMARY KEY, up BIGINT REFERENCES " + w + " ON DELETE CASCADE)");
        f.ok("INSERT INTO " + w + " VALUES (1, NULL), (2, 1), (3, 2)");
        f.ok("CREATE TRIGGER " + w + "_t AFTER DELETE ON " + w + " FOR EACH ROW AS BEGIN INSERT INTO " + log + " VALUES (:old.id); END");
        f.ok("DELETE FROM " + w);
        SAME("SELECT id FROM " + log + " ORDER BY id", "1;2;3");
        CHECK(f.number("SELECT COUNT(*) FROM " + w) == 0);

        // RESTRICT further down stops everything.
        const std::string a = "ra_" + kind, b = "rb_" + kind, c = "rc_" + kind;
        f.ok("CREATE " + kind + " TABLE " + a + " (id BIGINT PRIMARY KEY)");
        f.ok("CREATE " + kind + " TABLE " + b + " (id BIGINT PRIMARY KEY REFERENCES " + a + " (id) ON DELETE CASCADE)");
        f.ok("CREATE " + kind + " TABLE " + c + " (id BIGINT PRIMARY KEY REFERENCES " + b + " (id))");
        for (const auto &name : {a, b, c}) f.ok("INSERT INTO " + name + " VALUES (1)");
        f.refused("DELETE FROM " + a);
        for (const auto &name : {a, b, c}) CHECK(f.number("SELECT COUNT(*) FROM " + name) == 1);
    }
}

void search_path(Fixture &f) {
    f.ok("CREATE SCHEMA sales");
    f.ok("CREATE SCHEMA \"Odd \"\"one\"");
    f.ok("CREATE TABLE orders (id BIGINT PRIMARY KEY)");
    f.ok("CREATE TABLE only_public (id BIGINT PRIMARY KEY)");
    f.ok("INSERT INTO orders VALUES (1)");
    f.ok("INSERT INTO only_public VALUES (10)");
    SAME("SHOW search_path", "public");
    f.ok("SET search_path TO sales, public");
    SAME("SHOW search_path", "sales, public");
    SAME("SELECT id FROM orders", "1"); // sales has none yet
    f.ok("CREATE TABLE orders (id BIGINT PRIMARY KEY, up BIGINT REFERENCES orders (id))");
    f.ok("CREATE INDEX i ON orders (up)");
    f.ok("INSERT INTO orders VALUES (2, NULL), (3, 2)");
    f.refused("INSERT INTO orders VALUES (4, 1)"); // 1 is in public.orders
    SAME("SELECT orders.id FROM orders ORDER BY orders.id", "2;3");
    SAME("SELECT o.id, p.id FROM orders o JOIN only_public p ON p.id > o.id WHERE o.id IN (SELECT up FROM orders)", "2,10");
    SAME("SELECT id FROM public.orders", "1");
    f.ok("UPDATE orders SET up = 3 WHERE orders.id = 2");
    f.ok("CREATE VIEW v AS SELECT id FROM orders");
    f.ok("PREPARE p AS SELECT COUNT(*) FROM orders WHERE id = $1");
    SAME("EXECUTE p (2)", "1");
    // The name of a CTE stays a CTE, but not inside its own query.
    SAME("WITH orders AS (SELECT id + 100 AS id FROM orders) SELECT id FROM orders ORDER BY id", "102;103");
    SAME("SELECT COUNT(*) FROM orders WHERE 'from orders' <> ''", "2");
    f.refused("SELECT * FROM nothing");
    // A transaction sees its own tables.
    f.ok("BEGIN");
    f.ok("CREATE TABLE fresh (id BIGINT)");
    f.ok("INSERT INTO fresh VALUES (5)");
    f.ok("COMMIT");
    f.ok("SET SESSION search_path = \"Odd \"\"one\", missing");
    SAME("SHOW search_path", "\"Odd \"\"one\", missing");
    f.ok("CREATE TABLE t (id BIGINT)");
    f.ok("RESET search_path");
    SAME("SELECT id FROM sales.fresh", "5");
    SAME("SELECT COUNT(*) FROM \"Odd \"\"one\".t", "0");
    SAME("SELECT id FROM orders", "1");
    SAME("SELECT id FROM sales.v ORDER BY id", "2;3"); // The view keeps the table it was made for.
    SAME("EXECUTE p (2)", "0");
    // A table of public is not found when public is not in the path.
    for (const char *path : {"SET search_path TO sales", "SET search_path TO ''", "SET search_path TO missing"}) {
        f.ok(path);
        f.refused("SELECT * FROM only_public");
        f.refused("INSERT INTO only_public VALUES (1)");
        f.ok("WITH c AS (SELECT 1 AS one) SELECT one FROM c");
        f.ok("SELECT * FROM public.only_public");
    }
    f.ok("SET search_path TO sales");
    f.refused("DROP TABLE only_public");
    f.ok("SET search_path TO missing");
    f.refused("CREATE TABLE nowhere (id BIGINT)");
    f.ok("SET search_path TO DEFAULT");
    f.ok("CREATE TABLE somewhere (id BIGINT)");
    f.refused("SET other TO 1");

    // It gives no rights.
    SqlSession user;
    sql::QueryResult result;
    CHECK(f.db.execute_sql(f.admin, "CREATE USER reader", result, "ReaderPass-2026!").ok());
    CHECK(f.db.authenticate("reader", "ReaderPass-2026!", user).ok());
    CHECK(f.db.execute_sql(user, "SET search_path TO sales", result).ok());
    CHECK(f.db.execute_sql(user, "SELECT id FROM orders", result).code == UGARIT_ERR_PERMISSION_DENIED);
    f.ok("CREATE ROLE readers");
    f.ok("GRANT SELECT ON sales.orders TO readers");
    f.ok("GRANT readers TO reader");
    CHECK(f.db.execute_sql(user, "SELECT id FROM orders", result).ok() && result.rows.size() == 2U);
    SAME("SELECT id FROM orders", "1"); // Another session has its own path.
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"distinct_order", distinct_order},
                                 {"insert_calculations", insert_calculations},
                                 {"binary_values", binary_values},
                                 {"copy_to_client", copy_to_client},
                                 {"drop_cascade", drop_cascade},
                                 {"union_and_division", union_and_division},
                                 {"search_path", search_path},
                                 {"result_kinds", result_kinds},
                                 {"deep_cascades", deep_cascades}});
}
