// Column tables in compressed blocks: every way to store a column, and the same results as a row table
#include "audit_fixture.hpp"

#include "../src/cpp/column_blocks.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <random>
#include <set>

namespace {

namespace blocks = ugarit::dbms::column_blocks;
using fw::ColumnType;
using sql::BinaryOp;
using sql::Value;
using ugarit::dbms::sql_planner::Filter;

constexpr BinaryOp kOps[] = {BinaryOp::Eq, BinaryOp::Ne, BinaryOp::Lt, BinaryOp::Le, BinaryOp::Gt, BinaryOp::Ge};

bool same(const Value &a, const Value &b) {
    const auto *x = std::get_if<double>(&a);
    const auto *y = std::get_if<double>(&b);
    if (x != nullptr && y != nullptr) return std::bit_cast<std::uint64_t>(*x) == std::bit_cast<std::uint64_t>(*y);
    return a == b;
}

// Values of every kind come back, filters find the same rows as on the values, and damage never crashes.
void encodings(Fixture &) {
    std::mt19937_64 random(7);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    std::set<std::pair<ColumnType, blocks::Encoding>> seen;
    std::size_t skipped = 0, refused = 0;
    for (int round = 0; round < 1500; ++round) {
        const auto type = std::array{ColumnType::INT64, ColumnType::DOUBLE, ColumnType::BOOL, ColumnType::TEXT, ColumnType::BLOB}[below(5)];
        const std::size_t rows = 1U + below(round % 10 == 0 ? 3000U : 60U);
        const auto different = 1U + below(rows * 2U);
        const auto repeat = 1U + below(20U);
        const bool nulls = below(3) == 0, all_null = below(40) == 0, wide = below(2) == 0;
        const auto make = [&]() -> Value {
            const auto n = below(different);
            switch (type) {
            case ColumnType::BOOL: return n % 2U == 0U;
            case ColumnType::INT64:
                if (wide && n % 5U == 0U) return n % 2U == 0U ? std::numeric_limits<std::int64_t>::min() : std::numeric_limits<std::int64_t>::max();
                return static_cast<std::int64_t>(n * (wide ? 0x123456789ULL : 1U)) - 50;
            case ColumnType::DOUBLE:
                if (wide && n % 7U == 0U) return std::array{0.0, -0.0, std::numeric_limits<double>::infinity(), std::nan("")}[below(4)];
                return static_cast<double>(n) / 3.0 - 5.0;
            default: {
                std::string text = std::to_string(n * 7919U);
                if (wide) text.insert(0, n % 90U, 'p');
                if (n % 11U == 0U) text.clear();
                if (n % 13U == 0U) text += std::string("\0\xff", 2U);
                return text;
            }
            }
        };
        std::vector<Value> values;
        while (values.size() < rows) {
            const auto value = all_null || (nulls && below(3) == 0) ? Value{} : make();
            for (std::size_t i = 1U + below(repeat); i != 0U && values.size() < rows; --i) values.push_back(value);
        }
        blocks::ChunkInfo info;
        const auto bytes = blocks::encode(values, type, info);
        CHECK(info.bytes == bytes.size());
        seen.emplace(type, info.encoding);
        blocks::Bytes described;
        info.append(described);
        blocks::ChunkInfo read;
        blocks::Reader in(described.data(), described.size());
        CHECK(read.read(in, type) && in.left() == 0U && read.raw_bytes == info.raw_bytes && read.nulls == info.nulls);
        blocks::Chunk chunk;
        CHECK(chunk.open(blocks::Bytes(bytes), type, rows));
        for (std::size_t i = 0; i < rows; ++i) CHECK(same(chunk.at(i), values[i]));
        for (int f = 0; f < 12; ++f) {
            const Filter filter{0U, kOps[f % 6], below(20) == 0 ? Value{std::string("5")} : below(2) == 0 ? values[below(rows)] : make()};
            if (std::holds_alternative<std::monostate>(filter.value)) continue;
            std::vector<std::uint8_t> keep(rows, 1U);
            keep[below(rows)] = 0U;
            const auto before = keep;
            chunk.filter(filter, keep);
            bool any = false;
            for (std::size_t i = 0; i < rows; ++i) {
                const bool passes = filter(values[i]);
                any = any || passes;
                CHECK((keep[i] != 0U) == (before[i] != 0U && passes));
            }
            CHECK(!any || read.may_pass(filter));
            if (!read.may_pass(filter)) ++skipped;
        }
        for (int d = 0; d < 20; ++d) {
            auto damaged = bytes;
            if (below(4) == 0) damaged.resize(below(damaged.size()));
            else damaged[below(damaged.size())] ^= static_cast<std::uint8_t>(1U << below(8));
            if (!chunk.open(std::move(damaged), type, rows)) {
                ++refused;
                continue;
            }
            std::vector<std::uint8_t> keep(rows, 1U);
            for (std::size_t i = 0; i < rows; ++i) (void)chunk.at(i);
            chunk.filter({0U, BinaryOp::Lt, make()}, keep);
        }
    }
    CHECK(skipped > 500U && refused > 1000U);
    using enum blocks::Encoding;
    for (const auto encoding : {Nulls, Packed, Runs, Dictionary}) CHECK(seen.contains({ColumnType::INT64, encoding}));
    for (const auto encoding : {Nulls, Packed, Runs}) CHECK(seen.contains({ColumnType::BOOL, encoding}));
    for (const auto encoding : {Nulls, Dictionary, Plain}) {
        CHECK(seen.contains({ColumnType::DOUBLE, encoding}) && seen.contains({ColumnType::TEXT, encoding}));
    }
}

std::vector<std::vector<Value>> sorted(sql::QueryResult result) {
    std::sort(result.rows.begin(), result.rows.end());
    return std::move(result.rows);
}

// The same random statements on a column table and a row table give the same results.
void same_as_rows(Fixture &f, unsigned seed) {
    std::mt19937_64 random(seed);
    const auto below = [&](std::uint64_t n) { return random() % n; };
    const std::string key = std::array{"id INTEGER PRIMARY KEY", "id TEXT PRIMARY KEY", "id INTEGER NOT NULL"}[seed % 3U];
    const bool text_key = seed % 3U == 1U, keyless = seed % 3U == 2U;
    for (const char *table : {"c", "r"}) {
        f.ok(std::string("CREATE ") + (*table == 'c' ? "COLUMN" : "ROW") + " TABLE " + table + " (" + key +
             ", a INTEGER, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2))");
        f.ok(std::string("CREATE INDEX i_") + table + " ON " + table + " (a)");
    }
    const auto id = [&](std::uint64_t n) { return text_key ? "'k" + std::to_string(n) + "'" : std::to_string(n); };
    const auto cells = [&](std::uint64_t n) {
        const auto v = below(50);
        return "(" + id(n) + "," + (v % 7 == 0 ? "NULL" : std::to_string(v)) + "," + (v % 9 == 0 ? "NULL" : std::to_string(v) + ".5") + "," +
               (v % 11 == 0 ? "NULL" : "'t" + std::to_string(below(8)) + "'") + "," + (v % 2 == 0 ? "TRUE" : "FALSE") + "," +
               "'" + std::to_string(v) + ".25')";
    };
    int refused = 0;
    const auto both = [&](const std::string &before, const std::string &after) {
        sql::QueryResult c, r;
        const auto in_columns = f.db.execute_sql(f.admin, before + "c" + after, c);
        const auto in_rows = f.db.execute_sql(f.admin, before + "r" + after, r);
        if (in_columns.code != in_rows.code || c.affected_rows != r.affected_rows) {
            std::cerr << before << "?" << after.substr(0, 200) << "\n" << in_columns.format() << "\n" << in_rows.format() << "\n";
        }
        CHECK(in_columns.code == in_rows.code && c.affected_rows == r.affected_rows);
        if (in_columns.ok()) return;
        if (++refused == 1) std::cout << in_columns.format() << "\n";
        CHECK(in_columns.code == UGARIT_ERR_ALREADY_EXISTS);
    };
    const auto condition = [&]() -> std::string {
        const auto op = std::array{"=", "<>", "<", "<=", ">", ">="}[below(6)];
        switch (below(7)) {
        case 0: return std::string("a ") + op + " " + std::to_string(below(50));
        case 1: return std::string("d ") + op + " " + std::to_string(below(50)) + ".5";
        case 2: return std::string("t ") + op + " 't" + std::to_string(below(8)) + "'";
        case 3: return std::string("b = ") + (below(2) == 0 ? "TRUE" : "FALSE");
        case 4: return std::string("m ") + op + " " + "'" + std::to_string(below(50)) + ".25'";
        case 5: return "a IS NULL";
        default: return "id " + std::string(op) + " " + id(below(9000));
        }
    };
    int merges = 0;
    std::uint64_t next = 0;
    for (int step = 0; step < 45; ++step) {
        switch (step < 4 ? 0U : below(9)) {
        case 0:
        case 1: {
            std::string insert = " VALUES ";
            for (std::uint64_t i = 0, count = step < 4 ? 1500U : 1U + below(200); i < count; ++i) {
                insert += (i == 0U ? "" : ",") + cells(text_key || keyless ? next++ : (next++ * 7919U) % 9001U);
            }
            both("INSERT INTO ", insert);
            break;
        }
        case 2: both("UPDATE ", " SET a = a + 1, t = 'u' WHERE " + condition() + " AND " + condition()); break;
        case 3: both("UPDATE ", " SET t = NULL WHERE a = " + std::to_string(below(50))); break;
        case 4: both("DELETE FROM ", " WHERE a = " + std::to_string(below(50)) + " AND " + condition()); break;
        case 5: both("DELETE FROM ", " WHERE id = " + id(below(9000))); break;
        case 6:
            if (!keyless) both("UPDATE ", " SET id = " + id(below(9000)) + " WHERE id = " + id(below(9000)));
            break;
        default:
            CHECK(f.db.merge_column_table("c").ok());
            ++merges;
            if (below(3) == 0) CHECK(f.db.checkpoint().ok());
            break;
        }
        for (int q = 0; q < 2; ++q) {
            const auto where = " WHERE " + condition() + (below(2) == 0 ? " AND " + condition() : "");
            if (sorted(f.ok("SELECT * FROM c" + where)) != sorted(f.ok("SELECT * FROM r" + where))) {
                std::cerr << "Different rows" << where << "\n";
                std::_Exit(EXIT_FAILURE);
            }
        }
        if (step % 10 == 9) CHECK(sorted(f.ok("SELECT * FROM c")) == sorted(f.ok("SELECT * FROM r")));
    }
    std::cerr << merges << " merges, " << f.number("SELECT count(*) FROM c") << " rows\n";
    CHECK(merges > 3 && f.number("SELECT count(*) FROM c") > 1000);
    const auto stored = f.ok("SELECT sum(stored_bytes), sum(raw_bytes), max(block_count) FROM information_schema.column_storage WHERE table_name = 'c'");
    std::cout << std::get<std::int64_t>(stored.rows[0][0]) << " of " << std::get<std::int64_t>(stored.rows[0][1]) << " bytes, "
              << std::get<std::int64_t>(stored.rows[0][2]) << " blocks\n";
    CHECK(std::get<std::int64_t>(stored.rows[0][0]) * 2 < std::get<std::int64_t>(stored.rows[0][1]));
}

std::int64_t rows_read(Fixture &f, const std::string &query) {
    const auto plan = f.ok("EXPLAIN ANALYZE " + query);
    std::size_t column = 0;
    while (plan.columns[column].name != "rows_read") ++column;
    std::int64_t out = 0;
    for (const auto &row : plan.rows) {
        if (const auto *n = std::get_if<std::int64_t>(&row[column])) out += *n;
    }
    return out;
}

// Blocks that cannot match are not read, and a merge writes only the blocks that changed.
void skipped_blocks(Fixture &f) {
    f.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, day INTEGER, note TEXT)");
    for (int i = 0; i < 30000; i += 1500) {
        std::string insert = "INSERT INTO t VALUES ";
        for (int j = i; j < i + 1500; ++j) insert += (j == i ? "(" : ",(") + std::to_string(j) + "," + std::to_string(j / 100) + ",'n" + std::to_string(j % 10) + "')";
        f.ok(insert);
    }
    CHECK(f.number("SELECT count(*) FROM t WHERE day = 77") == 100 && rows_read(f, "SELECT * FROM t WHERE day = 77") == 30000);
    f.ok("VACUUM t");
    CHECK(f.number("SELECT count(*) FROM t WHERE day = 77") == 100);
    CHECK(rows_read(f, "SELECT * FROM t WHERE day = 77") <= 5120);
    CHECK(rows_read(f, "SELECT * FROM t WHERE day > 1000") == 0);
    CHECK(rows_read(f, "SELECT * FROM t WHERE note = 'n3'") == 30000);
    const auto keys = [&] {
        fw::MvccTransaction tx;
        std::vector<fw::MvccRow> rows;
        CHECK(f.db.begin_transaction(tx).ok() && f.db.store()->scan_prefix(tx, "__colmain/", &rows).ok());
        f.db.abort_transaction(tx);
        std::set<std::string> out;
        for (const auto &row : rows) out.insert(row.key);
        return out;
    };
    const auto before = keys();
    f.ok("UPDATE t SET note = 'changed' WHERE id = 15000");
    f.ok("VACUUM t");
    const auto after = keys();
    std::size_t kept = 0;
    for (const auto &key : before) kept += after.contains(key) ? 1U : 0U;
    CHECK(kept + 5U == before.size() && after.size() == before.size()); // The list and one block of four parts
    CHECK(f.number("SELECT count(*) FROM t WHERE note = 'changed'") == 1);
    // Blocks that became small join.
    f.ok("DELETE FROM t WHERE id >= 2000 AND id < 29000");
    f.ok("VACUUM t");
    CHECK(f.number("SELECT max(block_count) FROM information_schema.column_storage") <= 2);
    CHECK(f.number("SELECT count(*) FROM t") == 3000 && f.number("SELECT sum(id) FROM t") == 1999 * 1000 + (29000 + 29999) * 500);
    f.ok("DELETE FROM t WHERE id >= 0");
    f.ok("VACUUM t");
    CHECK(f.number("SELECT count(*) FROM t") == 0 && f.ok("SELECT * FROM t WHERE day = 5").rows.empty());
}

// The time of a DELETE follows the number of rows. It was the square of it.
void many_deletes(Fixture &f) {
    f.ok("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    f.ok("CREATE TABLE p (id INTEGER PRIMARY KEY, v TEXT)");
    f.ok("CREATE TABLE k (id INTEGER PRIMARY KEY, p INTEGER REFERENCES p(id))");
    for (const char *table : {"t", "p"}) {
        for (int i = 0; i < 6000; i += 2000) {
            std::string insert = std::string("INSERT INTO ") + table + " VALUES ";
            for (int j = i; j < i + 2000; ++j) insert += (j == i ? "(" : ",(") + std::to_string(j) + ",'v" + std::to_string(j) + "')";
            f.ok(insert);
        }
    }
    const auto start = std::chrono::steady_clock::now();
    f.ok("DELETE FROM t WHERE id >= 10");
    f.ok("VACUUM p");
    f.ok("DELETE FROM p WHERE id >= 5000"); // Looks for the rows that refer to each one
    const auto took = std::chrono::steady_clock::now() - start;
    std::cout << std::chrono::duration_cast<std::chrono::milliseconds>(took).count() << " ms\n";
    CHECK(took < std::chrono::seconds(60));
    CHECK(f.number("SELECT count(*) FROM t") == 10 && f.number("SELECT count(*) FROM p") == 5000);
}

// A table that was merged before the conversion of its database
void older_tables(Fixture &) {
    fw::FaultFileSystem fs;
    DatabaseConfig cfg;
    cfg.data_dir = "/old";
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    cfg.storage_format = 1U;
    CHECK(Database::init_fresh(cfg).ok());
    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("operator", "OperatorPass-2026!").ok());
    SqlSession admin;
    CHECK(db.authenticate("operator", "OperatorPass-2026!", admin).ok());
    const auto ok = [&](std::string_view statement) {
        sql::QueryResult result;
        const auto status = db.execute_sql(admin, statement, result);
        if (!status.ok()) std::cerr << statement << "\n -> " << status.format() << "\n";
        CHECK(status.ok());
        return result.rows;
    };
    ok("CREATE COLUMN TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    ok("INSERT INTO t VALUES (1, 'one'), (2, NULL), (3, 'three')");
    CHECK(db.merge_column_table("t").ok());
    ok("UPDATE t SET v = 'two' WHERE id = 2");
    ok("DELETE FROM t WHERE id > 2");
    const auto before = ok("SELECT * FROM t");
    CHECK(before.size() == 2U);
    CHECK(db.merge_column_table("t").ok());
    CHECK(ok("SELECT * FROM t") == before);
    CHECK(std::get<std::int64_t>(ok("SELECT sum(block_count) FROM information_schema.column_storage")[0][0]) == 0);
    CHECK(db.convert_storage().ok());
    CHECK(ok("SELECT * FROM t") == before);
    ok("INSERT INTO t VALUES (4, 'four')");
    ok("VACUUM");
    CHECK(std::get<std::int64_t>(ok("SELECT sum(block_count) FROM information_schema.column_storage")[0][0]) == 2);
    CHECK(ok("SELECT * FROM t").size() == 3U && ok("SELECT * FROM t WHERE v = 'two'").size() == 1U);
    admin = {};
    CHECK(db.close().ok());
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::function<void(Fixture &)>> cases{
        {"encodings", encodings}, {"skipped_blocks", skipped_blocks}, {"many_deletes", many_deletes}, {"older_tables", older_tables}};
    for (unsigned seed = 1; seed <= 3U; ++seed) cases["same_as_rows_" + std::to_string(seed)] = [seed](Fixture &f) { same_as_rows(f, seed); };
    return run_case(argc, argv, cases);
}
