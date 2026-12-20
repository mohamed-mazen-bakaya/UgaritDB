#include "ugarit/dbms/column_store.hpp"
#include "ugarit/dbms/database.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/cpu_features.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace sql = ugarit::dbms::sql;
namespace fw = ugarit::framework;
using ugarit::dbms::ColumnStore;
using ugarit::dbms::Database;
using ugarit::dbms::DatabaseConfig;
using ugarit::dbms::SqlSession;

#define CHECK(expr)                                                                                 \
    do {                                                                                            \
        if (!(expr)) {                                                                              \
            std::cerr << "CHECK FAILED at line " << __LINE__ << ": " << #expr << "\n";              \
            std::exit(1);                                                                           \
        }                                                                                           \
    } while (false)

namespace {

DatabaseConfig make_fault_config(fw::FaultFileSystem &fs, std::string dir) {
    DatabaseConfig cfg;
    cfg.data_dir = std::move(dir);
    cfg.filesystem = &fs;
    cfg.keystore_protection = fw::KeyStoreProtection::FILE_0600;
    return cfg;
}

void check_cross_layout_joins_and_aggregates() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d8_joins_aggs");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());

    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult res;

    // Mix ROW and COLUMN tables
    CHECK(db.execute_sql(admin, "CREATE ROW TABLE customers (id BIGINT PRIMARY KEY, name TEXT, region TEXT)", res).ok());
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE orders (oid BIGINT PRIMARY KEY, cid BIGINT, amount BIGINT, note TEXT)", res).ok());
    CHECK(db.execute_sql(admin,
        "INSERT INTO customers VALUES (1, 'Alice', 'eu'), (2, 'Bob', 'us'), (3, 'Cara', 'eu'), (4, 'Dan', NULL)", res).ok());
    CHECK(db.execute_sql(admin,
        "INSERT INTO orders VALUES (10, 1, 100, 'a'), (11, 1, 50, NULL), (12, 2, 200, 'b'), (13, NULL, 999, 'orphan')", res).ok());
    // Merge orders so we test merged UGCM + post-merge delta together
    CHECK(db.merge_column_table("orders").ok());
    CHECK(db.execute_sql(admin, "INSERT INTO orders VALUES (14, 3, 75, 'delta')", res).ok());

    // 1. Row INNER JOIN Column
    CHECK(db.execute_sql(admin,
        "SELECT c.id, c.name, o.oid, o.amount FROM customers c INNER JOIN orders o ON c.id = o.cid", res).ok());
    CHECK(res.rows.size() == 4);

    // 2. Row LEFT JOIN Column (Dan unmatched -> NULL right cells; orphan oid=13 ignored)
    CHECK(db.execute_sql(admin,
        "SELECT c.id, o.oid FROM customers c LEFT JOIN orders o ON c.id = o.cid", res).ok());
    CHECK(res.rows.size() == 5);
    bool found_dan_null = false;
    for (const auto &r : res.rows) {
        if (std::get<std::int64_t>(r[0]) == 4) {
            CHECK(std::holds_alternative<std::monostate>(r[1]));
            found_dan_null = true;
        }
    }
    CHECK(found_dan_null);

    // 3. Column INNER JOIN Row (reverse direction) + WHERE + LIMIT/OFFSET
    CHECK(db.execute_sql(admin,
        "SELECT o.oid, c.name FROM orders o INNER JOIN customers c ON o.cid = c.id WHERE c.region = 'eu' LIMIT 2 OFFSET 1", res).ok());
    CHECK(res.rows.size() == 2);

    // 4. Aggregates & GROUP BY across Row JOIN Column
    CHECK(db.execute_sql(admin,
        "SELECT c.region, COUNT(*) AS cnt, COUNT(o.note) AS noted, SUM(o.amount) AS total, "
        "MIN(o.amount) AS lo, MAX(o.amount) AS hi, AVG(o.amount) AS avg_amt "
        "FROM customers c INNER JOIN orders o ON c.id = o.cid GROUP BY c.region", res).ok());
    CHECK(res.rows.size() == 2);
    for (const auto &r : res.rows) {
        const auto &reg = std::get<std::string>(r[0]);
        if (reg == "eu") {
            CHECK(std::get<std::int64_t>(r[1]) == 3); // 10, 11, 14
            CHECK(std::get<std::int64_t>(r[2]) == 2); // 11 has NULL note
            CHECK(std::get<std::int64_t>(r[3]) == 225);
            CHECK(std::get<std::int64_t>(r[4]) == 50);
            CHECK(std::get<std::int64_t>(r[5]) == 100);
            CHECK(std::get<double>(r[6]) == 75.0);
        } else {
            CHECK(reg == "us");
            CHECK(std::get<std::int64_t>(r[1]) == 1);
            CHECK(std::get<std::int64_t>(r[3]) == 200);
        }
    }

    // 5. Empty-table ungrouped aggregate returns 1 row
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE empty_t (id BIGINT PRIMARY KEY, v BIGINT)", res).ok());
    CHECK(db.execute_sql(admin, "SELECT COUNT(*), SUM(v), AVG(v) FROM empty_t", res).ok());
    CHECK(res.rows.size() == 1 && std::get<std::int64_t>(res.rows[0][0]) == 0);
    CHECK(std::holds_alternative<std::monostate>(res.rows[0][1]) && std::holds_alternative<std::monostate>(res.rows[0][2]));

    // 6. RBAC on cross-layout JOIN + MVCC snapshot isolation
    CHECK(db.execute_sql(admin, "CREATE USER bob", res, "BobPassw123!").ok());
    CHECK(db.execute_sql(admin, "CREATE ROLE reader", res).ok());
    CHECK(db.execute_sql(admin, "GRANT reader TO bob", res).ok());
    CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE customers TO reader", res).ok());

    SqlSession bob;
    CHECK(db.authenticate("bob", "BobPassw123!", bob).ok());
    // Bob lacks SELECT on right table 'orders'
    CHECK(db.execute_sql(bob, "SELECT c.id FROM customers c INNER JOIN orders o ON c.id = o.cid", res).code == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(db.execute_sql(admin, "GRANT SELECT ON TABLE orders TO reader", res).ok());
    CHECK(db.execute_sql(bob, "SELECT c.id FROM customers c INNER JOIN orders o ON c.id = o.cid", res).ok());

    fw::MvccTransaction snap;
    CHECK(db.begin_transaction(snap).ok());
    CHECK(db.execute_sql(admin, "INSERT INTO orders VALUES (15, 2, 1000, 'new')", res).ok());
    CHECK(db.execute_sql(admin, "INSERT INTO customers VALUES (5, 'Eve', 'eu')", res).ok());
    // Snapshot sees pre-insert SUM(amount) = 425 across all orders with non-null customer
    CHECK(db.execute_dml(snap, "SELECT SUM(o.amount) FROM customers c INNER JOIN orders o ON c.id = o.cid", res).ok());
    CHECK(std::get<std::int64_t>(res.rows[0][0]) == 425);
    db.abort_transaction(snap);

    CHECK(db.close().ok());
}

void check_avx2_filter_parity_and_sql() {
    fw::FaultFileSystem fs;
    const auto cfg = make_fault_config(fs, "/d8_avx2_pilot");
    CHECK(Database::init_fresh(cfg).ok());

    Database db;
    CHECK(db.open(cfg).ok());
    const auto diag = db.native_filter_diagnostics();
    ugarit_cpu_features_t f{};
    CHECK(ugarit_cpu_detect(&f) == UGARIT_OK);
    CHECK(diag.has_avx2 == (f.has_avx2 != 0U));
    CHECK(diag.osxsave_verified == (f.osxsave_verified != 0U));
    CHECK(diag.avx2_selected == (diag.has_avx2 && diag.osxsave_verified));
    CHECK(!diag.selected_routine.empty());
    std::cout << "[D8] Native filter routine: " << diag.selected_routine
              << (diag.fallback_reason.empty() ? "" : (" (" + diag.fallback_reason + ")")) << "\n";

    // Parity test across odd tail sizes, NULL masks hiding target, and INT64_MIN/MAX
    for (const std::size_t n : {0U, 1U, 2U, 3U, 4U, 5U, 7U, 8U, 9U, 15U, 16U, 17U, 31U, 33U, 1027U}) {
        std::vector<std::int64_t> vals(n);
        std::vector<std::uint8_t> mask(n, 1U);
        for (std::size_t i = 0; i < n; ++i) {
            if (i % 7U == 0U) {
                vals[i] = 42;
                mask[i] = 0U; // NULL slot containing target value — must NOT match!
            } else if (i % 5U == 0U) {
                vals[i] = 42;
            } else if (i % 11U == 0U) {
                vals[i] = std::numeric_limits<std::int64_t>::min();
            } else if (i % 13U == 0U) {
                vals[i] = std::numeric_limits<std::int64_t>::max();
            } else {
                vals[i] = static_cast<std::int64_t>(i);
            }
        }
        std::vector<std::uint32_t> avx_idx, scalar_idx;
        CHECK(ColumnStore::filter_eq_i64_with_nulls(vals.data(), mask.data(), n, 42, false, avx_idx).ok());
        CHECK(ColumnStore::filter_eq_i64_with_nulls(vals.data(), mask.data(), n, 42, true, scalar_idx).ok());
        CHECK(avx_idx == scalar_idx);
    }

    // SQL parity between ROW table and COLUMN table (merged + delta + NULLs + tail)
    CHECK(db.bootstrap_admin("admin", "AdminPass123!").ok());
    SqlSession admin;
    CHECK(db.authenticate("admin", "AdminPass123!", admin).ok());
    sql::QueryResult row_res, col_res;
    CHECK(db.execute_sql(admin, "CREATE ROW TABLE row_scores (id BIGINT PRIMARY KEY, score BIGINT)", row_res).ok());
    CHECK(db.execute_sql(admin, "CREATE COLUMN TABLE col_scores (id BIGINT PRIMARY KEY, score BIGINT)", col_res).ok());

    for (std::int64_t i = 1; i <= 37; ++i) {
        std::string val = (i % 6 == 0) ? "NULL" : ((i % 4 == 0) ? "42" : std::to_string(i));
        CHECK(db.execute_sql(admin, "INSERT INTO row_scores VALUES (" + std::to_string(i) + ", " + val + ")", row_res).ok());
        CHECK(db.execute_sql(admin, "INSERT INTO col_scores VALUES (" + std::to_string(i) + ", " + val + ")", col_res).ok());
        if (i == 25) CHECK(db.merge_column_table("col_scores").ok());
    }
    CHECK(db.execute_sql(admin, "SELECT id FROM row_scores WHERE score = 42", row_res).ok());
    CHECK(db.execute_sql(admin, "SELECT id FROM col_scores WHERE score = 42", col_res).ok());
    CHECK(row_res.rows.size() == 6 && col_res.rows.size() == row_res.rows.size());
    CHECK(row_res.rows == col_res.rows);

    // Throughput benchmark (262,144 elements)
    constexpr std::size_t bench_n = 262144U;
    std::vector<std::int64_t> bench_vals(bench_n);
    std::vector<std::uint8_t> bench_mask(bench_n, 1U);
    for (std::size_t i = 0; i < bench_n; ++i) bench_vals[i] = (i % 17U == 0U) ? 777 : static_cast<std::int64_t>(i);
    std::vector<std::uint32_t> out_a, out_s;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(ColumnStore::filter_eq_i64_with_nulls(bench_vals.data(), bench_mask.data(), bench_n, 777, false, out_a).ok());
    const auto t1 = std::chrono::steady_clock::now();
    CHECK(ColumnStore::filter_eq_i64_with_nulls(bench_vals.data(), bench_mask.data(), bench_n, 777, true, out_s).ok());
    const auto t2 = std::chrono::steady_clock::now();
    CHECK(out_a == out_s);
    const auto us_native = std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
    const auto us_scalar = std::chrono::duration_cast<std::chrono::microseconds>(t2 - t1).count();
    std::cout << "[D8] 262144 i64 filter: selected=" << us_native << " us, scalar=" << us_scalar << " us\n";

    CHECK(db.close().ok());
}

} // namespace

int main() {
    check_cross_layout_joins_and_aggregates();
    check_avx2_filter_parity_and_sql();
    std::cout << "D8 analytics and AVX2 pilot checks passed\n";
    return 0;
}
