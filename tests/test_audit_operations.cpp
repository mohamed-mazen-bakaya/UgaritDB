// What an operator sees: versions with known problems, and objects that nobody uses
#include "audit_server.hpp"
#include "dbtest_sql.hpp"
#include "ugarit/framework/bytes.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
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

void write(const std::string &file, const std::string &problems) {
    const auto today = fw::times::to_text({fw::times::now().micros, false}).substr(0U, 10U);
    std::ofstream(file) << "{\"updated\": \"" << today << "\", \"problems\": [" << problems << "]}";
}

void components(Fixture &) {
    const std::string health = "SELECT status FROM information_schema.health WHERE component = 'components'";
    {
        Server s;
        same(s, health, "OK \n");
        same(s, "SELECT name, status, problem_id FROM information_schema.components ORDER BY name", "OpenSSL UNCHECKED NULL \nUgarit-Framwork UNCHECKED NULL \nUgaritDB UNCHECKED NULL \nUgaritScript UNCHECKED NULL \nZstandard UNCHECKED NULL \n");
        CHECK("UgaritDB " + show(s.ok("SELECT version FROM information_schema.components WHERE name = 'UgaritDB'")[0][0]) == show(s.ok("SELECT VERSION()")[0][0]));
    }
    const std::string file = "audit_security_problems.json";
    write(file, R"({"id": "T-1", "component": "OpenSSL", "from": "3.0.0", "severity": "high", "summary": "first"}, {"id": "T-2", "component": "Zstandard", "fixed": "99"})");
    DatabaseConfig with;
    with.security_list = file;
    with.accepted_problems = {"T-2"};
    Server s(with);
    s.load(kDbtestSql);
    const std::string open = "SELECT name, status, problem_id, severity, fixed_in, summary FROM information_schema.components WHERE problem_id IS NOT NULL ORDER BY name";
    same(s, open, "OpenSSL OPEN T-1 high NULL first \nZstandard ACCEPTED T-2 NULL 99 NULL \n");
    same(s, health, "FAILED \n");
    CHECK(lines(s.ok("SHOW HEALTH")).find("open_problems=1 OpenSSL:T-1") != std::string::npos);
    // Without a restart
    write(file, "");
    same(s, health, "OK \n");
    same(s, "SELECT COUNT(*) FROM information_schema.components WHERE status = 'OK'", "5 \n");
    std::filesystem::remove(file);
    same(s, health, "FAILED \n");
}

const std::string never_read = "SELECT object_type, object_name, table_name FROM information_schema.object_usage WHERE needed_for IS NULL AND last_read IS NULL ORDER BY object_type, object_name";

// With DBTEST in full use, the view names exactly what nobody uses.
void use_dbtest(Server &s) {
    for (const std::string view : {"hr.staff", "sales.order_totals", "sales.revenue", "sales.units_by_country", "sales.product_names", "sales.web_orders", "sales.stock_changes"}) s.ok("SELECT * FROM " + view);
    s.ok("CALL customers_in('Germany')");
    s.ok("SELECT with_vat(100.0, 19.0)");
    const std::string by_country = "SELECT name FROM sales.customers WHERE country = 'Germany' AND city = 'Berlin'";
    const std::string near = "SELECT id FROM sales.stores WHERE st_dwithin(place, st_geomfromtext('POINT(13 52)', 4326), 1000)";
    s.uses(by_country, "customers_country");
    s.uses(near, "stores_place");
    s.ok(by_country);
    s.ok(near);
}

void add_unused(Server &s) {
    s.ok("CREATE TABLE sales.old_prices (id BIGINT PRIMARY KEY, price DOUBLE)");
    s.ok("INSERT INTO sales.old_prices VALUES (1, 2.5)");
    s.ok("CREATE INDEX old_prices_price ON sales.old_prices (price)");
    s.ok("CREATE INDEX customers_name ON sales.customers (name)");
    s.ok("CREATE VIEW sales.old_view AS SELECT id FROM sales.customers");
    s.ok("CREATE FUNCTION old_rate () RETURNS DOUBLE LANGUAGE UGARITSCRIPT AS BEGIN RETURN 1.5; END");
}
const std::string the_unused = "FUNCTION old_rate NULL \nINDEX customers_name sales.customers \nINDEX old_prices_price sales.old_prices \nTABLE sales.old_prices NULL \nVIEW sales.old_view NULL \n";

std::string usage(const std::string &columns, const std::string &object) { return "SELECT " + columns + " FROM information_schema.object_usage WHERE object_name = '" + object + "'"; }

void unused(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    add_unused(s);
    use_dbtest(s);
    same(s, never_read, the_unused);
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE last_write IS NOT NULL AND object_name = 'sales.old_prices'", "1 \n");
    // What still needs an object
    same(s, usage("needed_for", "sales.stock_changes"), "trigger products_stock \n");
    same(s, usage("needed_for", "sales.languages"), "table sales.product_names \n");
    same(s, usage("needed_for", "employees_email"), "unique values \n");
    same(s, usage("needed_for", "employees_department"), "foreign key to hr.departments \n");
    s.ok("CREATE VIEW sales.newer_view AS SELECT o.id, old_rate() AS rate FROM sales.old_view o");
    same(s, usage("needed_for", "sales.old_view"), "view sales.newer_view \n");
    same(s, usage("needed_for", "old_rate"), "view sales.newer_view \n");
    s.ok("SELECT * FROM sales.newer_view LIMIT 1");
    // Packages, jobs and triggers for definitions
    s.ok("CREATE PACKAGE old_tools AS BEGIN PROCEDURE clean () BEGIN DELETE FROM sales.old_prices WHERE id < 0; END; PROCEDURE test_clean () BEGIN CALL clean(); END; END");
    same(s, usage("object_type, needed_for", "old_tools"), "PACKAGE NULL \n");
    same(s, usage("needed_for", "sales.old_prices"), "package old_tools \n");
    s.ok("CREATE JOB tidy SCHEDULE EVERY '1 day' AS CALL old_tools.clean()");
    same(s, usage("needed_for", "old_tools"), "job tidy \n");
    s.ok("RUN TESTS");
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE last_read IS NULL AND object_name = 'old_tools'", "1 \n");
    s.ok("CALL old_tools.clean()");
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE last_read IS NOT NULL AND object_name = 'old_tools'", "1 \n");
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE last_read IS NOT NULL AND object_name IN ('sales.newer_view', 'sales.old_view', 'old_rate')", "3 \n");
    // Sizes are those of the last checkpoint.
    same(s, usage("size_bytes", "sales.customers"), "0 \n");
    CHECK(s.db->checkpoint().ok());
    same(s, "SELECT object_name FROM information_schema.object_usage WHERE object_type IN ('TABLE', 'INDEX', 'MATERIALIZED VIEW') AND size_bytes = 0", "sales.stock_changes \n");
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE object_name = 'sales.order_items' AND size_bytes BETWEEN 10000 AND 1000000", "1 \n");
}

void uses(Fixture &) {
    Server s;
    const auto read = [&](const std::string &object) { return show(s.ok(usage("last_read", object))[0][0]) != "NULL"; };
    const auto written = [&](const std::string &object) { return show(s.ok(usage("last_write", object))[0][0]) != "NULL"; };
    s.ok("CREATE ROW TABLE a (id BIGINT PRIMARY KEY, x BIGINT, y BIGINT)");
    s.ok("CREATE COLUMN TABLE b (id BIGINT PRIMARY KEY, x BIGINT, y BIGINT)");
    s.ok("CREATE INDEX a_x ON a (x)");
    s.ok("CREATE INDEX b_x ON b USING BITMAP (x)");
    s.ok("CREATE INDEX b_y ON b USING BITMAP (y)");
    CHECK(!read("a") && !written("a"));
    // Neither a plan nor a check of the quality is a use.
    s.ok("EXPLAIN SELECT * FROM a WHERE x = 1");
    s.ok("CREATE QUALITY RULE has_x ON a CHECK (x IS NOT NULL)");
    s.ok("CHECK QUALITY");
    CHECK(!read("a") && !read("a_x"));
    for (int from = 0; from < 3000; from += 1000) {
        std::string values;
        for (int i = from; i < from + 1000; ++i) values += (values.empty() ? "(" : ", (") + std::to_string(i) + ", " + std::to_string(i % 50) + ", " + std::to_string(i % 7) + ")";
        for (const std::string table : {"a", "b"}) s.ok("INSERT INTO " + table + " VALUES " + values);
    }
    CHECK(written("a") && written("b") && !read("a") && !read("b"));
    s.ok("ANALYZE a");
    s.ok("ANALYZE b");
    CHECK(!read("a") && !read("b"));
    s.ok("SELECT COUNT(*) FROM a");
    CHECK(read("a") && !read("a_x"));
    s.uses("SELECT id FROM b WHERE x = 3 AND y = 4", "b_x");
    s.ok("SELECT id FROM b WHERE x = 3 AND y = 4");
    CHECK(read("b") && read("b_x") && read("b_y"));
    // UPDATE, DELETE and MERGE find their rows with an index too.
    s.ok("DELETE FROM a WHERE x = 3");
    CHECK(read("a_x"));
    s.ok("CREATE INDEX a_xy ON a (x, y)");
    s.ok("UPDATE a SET y = y + 1 WHERE x = 4 AND y = 5 AND id < 100");
    CHECK(read("a_xy"));
    s.ok("CREATE INDEX a_hash ON a USING HASH (y)");
    s.ok("DELETE FROM a WHERE y = 2");
    CHECK(read("a_hash"));
    // The files of COPY and the rows of a trigger are changes too.
    s.ok("CREATE TABLE seen (id BIGINT PRIMARY KEY)");
    s.ok("CREATE TRIGGER a_seen AFTER INSERT ON a FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN INSERT INTO seen VALUES (NEW.id); END");
    CHECK(!written("seen"));
    s.ok("INSERT INTO a VALUES (5000, 1, 1)");
    CHECK(written("seen"));
}

void restart(Fixture &) {
    DatabaseConfig with;
    with.automatic_use_log = true;
    with.use_interval = std::chrono::milliseconds(20);
    Server s(with);
    s.load(kDbtestSql);
    add_unused(s);
    use_dbtest(s);
    const std::string all = "SELECT object_name, table_name, last_read, last_write FROM information_schema.object_usage ORDER BY object_name, table_name";
    const auto watched = [&] {
        for (int i = 0; i < 2000; ++i) {
            if (show(s.ok("SELECT COUNT(*) FROM information_schema.object_usage WHERE known_since IS NULL")[0][0]) == "0") return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return false;
    };
    const auto before = lines(s.ok(all));
    s.restart(true);
    CHECK(lines(s.ok(all)) == before);
    same(s, never_read, the_unused);
    CHECK(watched());
    same(s, "SELECT COUNT(*) FROM information_schema.object_usage WHERE unused_days <> 0 OR unused_days IS NULL", "0 \n");

    // After a crash too, as soon as it was kept
    s.ok("SELECT * FROM sales.old_view");
    std::this_thread::sleep_for(std::chrono::seconds(1));
    s.restart(false);
    same(s, never_read, "FUNCTION old_rate NULL \nINDEX customers_name sales.customers \nINDEX old_prices_price sales.old_prices \nTABLE sales.old_prices NULL \n");

    // A new table with an old name begins again.
    s.ok("SELECT * FROM sales.old_prices");
    s.ok("DROP TABLE sales.old_prices");
    s.restart(true);
    s.ok("CREATE TABLE sales.old_prices (id BIGINT PRIMARY KEY)");
    same(s, usage("last_read", "sales.old_prices"), "NULL \n");
    CHECK(watched());
    CHECK(show(s.ok("SELECT detail FROM information_schema.health WHERE component = 'unused_objects'")[0][0]) == "unused_90_days=0");

    // As if it were 100 days later
    CHECK(s.db->close().ok());
    s.cfg.automatic_use_log = false;
    s.restart(true);
    fw::MvccTransaction tx;
    std::vector<fw::MvccRow> kept;
    auto &store = *s.db->store();
    CHECK(store.begin(&tx).ok() && store.scan_prefix(tx, "__sys/used/", &kept).ok() && kept.size() > 20U);
    for (auto &row : kept) {
        fw::bytes::Bytes old;
        std::size_t pos = 0;
        for (std::uint64_t number = 0; fw::bytes::read_u64(row.value, pos, number);) fw::bytes::write_u64(old, number == 0U ? 0U : number - 100ULL * 86'400U * 1'000'000U);
        CHECK(old.size() == 24U && store.put(tx, row.key, old).ok());
    }
    CHECK(store.commit(tx).ok());
    s.ok("SELECT * FROM sales.customers");
    same(s, "SELECT MIN(unused_days), MAX(unused_days) FROM information_schema.object_usage WHERE object_name <> 'sales.customers'", "100 100 \n");
    same(s, usage("unused_days", "sales.customers"), "0 \n");
    const auto count = show(s.ok("SELECT COUNT(*) FROM information_schema.object_usage WHERE unused_days >= 90 AND needed_for IS NULL")[0][0]);
    s.cfg.automatic_use_log = true;
    s.restart(true);
    for (int i = 0; i < 2000 && show(s.ok("SELECT detail FROM information_schema.health WHERE component = 'unused_objects'")[0][0]) != "unused_90_days=" + count; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    same(s, "SELECT status, detail FROM information_schema.health WHERE component = 'unused_objects'", "OK unused_90_days=" + count + " \n");
}

} // namespace

int main(int argc, char **argv) { return run_case(argc, argv, {{"components", components}, {"unused", unused}, {"uses", uses}, {"restart", restart}}); }
