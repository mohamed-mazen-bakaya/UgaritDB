// Data domains with an owner, guardrails, and the levels of maturity
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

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

SqlSession sign_in(Server &s, const std::string &name) {
    SqlSession out;
    CHECK(s.db->authenticate(name, "ReaderPass-2026!", out).ok());
    return out;
}

void add_user(Server &s, const std::string &name, const std::string &role) {
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER " + name, result, "ReaderPass-2026!").ok());
    s.ok("GRANT " + role + " TO " + name);
}

constexpr auto invalid = UGARIT_ERR_INVALID_ARG;
constexpr auto denied = UGARIT_ERR_PERMISSION_DENIED;
const std::string report = "SELECT table_name, principle, status, detail FROM information_schema.governance ORDER BY table_name, principle";
const std::string level = "SELECT level, level_name, next_level, missing FROM information_schema.data_maturity";
const std::vector<std::string> customer_columns{"id", "name", "email", "country", "city", "created_at"};

void domains(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    same(s, report, "");
    s.ok("CREATE ROLE sales_owners");
    fails(s, "CREATE DATA DOMAIN customer_data OWNER nobody", UGARIT_ERR_NOT_FOUND, {"nobody"});
    fails(s, "CREATE DATA DOMAIN customer_data PURPOSE 'x'", invalid);
    fails(s, "CREATE DATA DOMAIN customer_data OWNER sales_owners OWNER sales_owners", invalid);
    fails(s, "CREATE DATA DOMAIN customer_data OWNER sales_owners REQUIRE (LOVE)", invalid);
    fails(s, "CREATE DATA DOMAIN customer_data OWNER sales_owners GUARD (ROWS -1)", invalid);
    s.ok("CREATE DATA DOMAIN customer_data OWNER sales_owners PURPOSE 'Orders and the support of customers' REQUIRE (KEY, QUALITY 95, LABELS, AUDIT)");
    fails(s, "CREATE DATA DOMAIN customer_data OWNER sales_owners", UGARIT_ERR_ALREADY_EXISTS);
    same(s, "SELECT domain_name, owner_role, purpose, requirements, guardrails FROM information_schema.data_domains", "customer_data sales_owners Orders and the support of customers (KEY, QUALITY 95, LABELS, AUDIT) NONE \n");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN customer_data");
    fails(s, "ALTER TABLE sales.customers SET DATA DOMAIN other", UGARIT_ERR_NOT_FOUND);
    fails(s, "ALTER TABLE sales.nothing SET DATA DOMAIN customer_data", UGARIT_ERR_NOT_FOUND);
    CHECK(s.ok("SELECT * FROM information_schema.health WHERE component = 'governance' AND status = 'FAILED'").size() == 1U);

    // Each line becomes good by the statement that it asks for.
    const auto count = [&] { return std::get<std::int64_t>(s.ok("SELECT COUNT(*) FROM information_schema.governance WHERE status = 'MISSING'")[0][0]); };
    CHECK(count() == 4); // The key is there.
    add_user(s, "layla", "sales_owners");
    CHECK(count() == 3);
    for (const auto &column : customer_columns) s.ok("LABEL ON COLUMN sales.customers." + column + " IS " + (column == "email" ? "'confidential'" : "'public'"));
    CHECK(count() == 2);
    s.ok("CREATE AUDIT POLICY customers ON sales.customers");
    CHECK(count() == 1);
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) AT LEAST 90 PERCENT");
    CHECK(count() == 1);
    s.ok("CHECK QUALITY");
    CHECK(count() == 0);
    s.ok("UPDATE sales.customers SET email = NULL WHERE id <= 5");
    s.ok("CHECK QUALITY");
    same(s, "SELECT principle, detail FROM information_schema.governance WHERE status = 'MISSING'", "Quality has_email has 93.5 percent. 95 percent are needed \n");
    s.ok("ALTER DATA DOMAIN customer_data REQUIRE (KEY, QUALITY 93, LABELS)");
    CHECK(count() == 0);
    CHECK(s.ok("SELECT * FROM information_schema.health WHERE component = 'governance' AND status = 'OK'").size() == 1U);
    // Retention needs a table with ranges.
    s.ok("ALTER DATA DOMAIN customer_data REQUIRE (RETENTION)");
    same(s, "SELECT principle, status, detail FROM information_schema.governance WHERE table_name IS NOT NULL", "Retention MISSING No retention \n");
    s.ok("ALTER DATA DOMAIN customer_data REQUIRE NONE PURPOSE 'It''s new'");
    same(s, "SELECT purpose, requirements FROM information_schema.data_domains", "It's new NONE \n");

    // It follows its tables, and a role that owns a domain stays.
    s.ok("ALTER TABLE sales.customers RENAME TO clients");
    same(s, "SELECT table_name FROM information_schema.data_domain_tables", "sales.clients \n");
    fails(s, "DROP ROLE sales_owners", invalid, {"customer_data"});
    s.ok("CREATE ROLE others");
    s.ok("ALTER DATA DOMAIN customer_data OWNER others");
    s.ok("DROP ROLE sales_owners");
    s.ok("ALTER TABLE sales.clients SET DATA DOMAIN NULL");
    same(s, "SELECT COUNT(*) FROM information_schema.data_domain_tables", "0 \n");
    s.ok("ALTER TABLE sales.clients SET DATA DOMAIN customer_data");
    s.ok("DROP DATA DOMAIN customer_data");
    same(s, "SELECT COUNT(*) FROM information_schema.data_domain_tables", "0 \n");
    fails(s, "DROP DATA DOMAIN customer_data", UGARIT_ERR_NOT_FOUND);
    fails(s, "ALTER DATA DOMAIN customer_data REQUIRE NONE", UGARIT_ERR_NOT_FOUND);
    s.ok("DROP ROLE others");
}

void rights(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROLE sales_owners");
    s.ok("CREATE ROLE hr_owners");
    s.ok("CREATE DATA DOMAIN customer_data OWNER sales_owners");
    s.ok("CREATE DATA DOMAIN people OWNER hr_owners");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN customer_data");
    s.ok("ALTER TABLE sales.orders SET DATA DOMAIN customer_data");
    s.ok("ALTER TABLE hr.employees SET DATA DOMAIN people");
    s.ok("CREATE QUALITY RULE paid ON hr.employees CHECK (salary > 0)");
    add_user(s, "layla", "sales_owners");
    auto layla = sign_in(s, "layla");
    const std::string has_email = "CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL)";
    fails(s, layla, has_email, denied); // Without SELECT the score would tell something.
    s.ok("GRANT SELECT ON sales.customers TO sales_owners");
    sql::QueryResult result;
    CHECK(s.db->execute_sql(layla, has_email, result).ok());
    CHECK(s.db->execute_sql(layla, "CREATE QUALITY RULE one ON sales.customers UNIQUE (email)", result).ok());
    CHECK(s.db->execute_sql(layla, "CHECK QUALITY sales.customers", result).ok() && result.rows.size() == 2U);
    CHECK(s.db->execute_sql(layla, "SELECT DISTINCT table_name FROM information_schema.quality_rules", result).ok() && lines(result.rows) == "sales.customers \n");
    CHECK(s.db->execute_sql(layla, "SELECT domain_name FROM information_schema.data_domains", result).ok() && lines(result.rows) == "customer_data \n");
    CHECK(s.db->execute_sql(layla, "SELECT DISTINCT domain_name FROM information_schema.governance", result).ok() && lines(result.rows) == "customer_data \n");
    CHECK(s.db->execute_sql(layla, "SELECT domain_name FROM information_schema.data_maturity", result).ok() && lines(result.rows) == "customer_data \n");
    CHECK(s.db->execute_sql(layla, "DROP QUALITY RULE one ON sales.customers", result).ok());
    // Functions need EXECUTE.
    s.ok("CREATE FUNCTION good_id (IN p_id BIGINT) RETURNS BIGINT LANGUAGE UGARITSCRIPT AS BEGIN RETURN :p_id; END");
    fails(s, layla, "CREATE QUALITY RULE f ON sales.customers CHECK (good_id(id) > 0)", denied);
    s.ok("GRANT EXECUTE ON FUNCTION good_id TO sales_owners");
    CHECK(s.db->execute_sql(layla, "CREATE QUALITY RULE f ON sales.customers CHECK (good_id(id) > 0)", result).ok());
    for (const std::string statement : {"CREATE QUALITY RULE q ON hr.employees CHECK (id > 0)", "DROP QUALITY RULE paid ON hr.employees", "CHECK QUALITY hr.employees", "CHECK QUALITY",
                                        "CREATE QUALITY RULE q ON sales.orders CHECK (id > 0)", "ALTER DATA DOMAIN customer_data GUARD NONE", "ALTER TABLE hr.employees SET DATA DOMAIN customer_data",
                                        "DROP DATA DOMAIN customer_data", "CREATE DATA DOMAIN mine OWNER sales_owners", "SELECT * FROM information_schema.governance_changes"}) fails(s, layla, statement, denied);
    // A score must not get around a mask or a row policy.
    s.ok("CREATE POLICY berlin ON sales.customers FOR SELECT TO sales_owners USING (city = 'Berlin')");
    fails(s, layla, "CREATE QUALITY RULE spy ON sales.customers CHECK (city <> 'Lyon')", denied, {"row policy"});
    s.ok("REVOKE sales_owners FROM layla");
    fails(s, layla, "CHECK QUALITY sales.customers", denied);
}

void guards(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROLE owners");
    s.ok("CREATE DATA DOMAIN d OWNER owners PURPOSE 'Test' REQUIRE (KEY, QUALITY 90, LABELS, AUDIT) GUARD (REQUIREMENTS, DROP, WHERE, ROWS 50)");
    // A table enters only with all that is required.
    fails(s, "ALTER TABLE sales.customers SET DATA DOMAIN d", denied, {"REQUIREMENTS", "sales.customers"});
    for (const auto &column : customer_columns) s.ok("LABEL ON COLUMN sales.customers." + column + " IS 'public'");
    s.ok("CREATE AUDIT POLICY customers ON sales.customers");
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) AT LEAST 90 PERCENT");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN d");
    const auto before = lines(s.ok("SELECT * FROM sales.customers ORDER BY id"));

    // REQUIREMENTS
    for (const std::string statement : {"DROP QUALITY RULE has_email ON sales.customers", "DROP AUDIT POLICY customers", "ALTER TABLE sales.customers SET DATA DOMAIN NULL",
                                        "DROP DATA DOMAIN d", "ALTER DATA DOMAIN d REQUIRE NONE"}) fails(s, statement, denied, {"REQUIREMENTS", "d"});
    s.ok("CREATE QUALITY RULE second ON sales.customers CHECK (id > 0)");
    s.ok("DROP QUALITY RULE has_email ON sales.customers"); // One is left.
    s.ok("ALTER TABLE sales.customers ADD COLUMN more TEXT"); // Shows up in the report
    same(s, "SELECT detail FROM information_schema.governance WHERE status = 'MISSING' AND principle = 'Protection'", "No label on more \n");
    s.ok("CREATE INDEX customers_more ON sales.customers (more)");
    s.ok("ALTER TABLE sales.customers DROP COLUMN more");
    // DROP
    fails(s, "DROP TABLE sales.customers", denied, {"DROP"});
    // WHERE
    fails(s, "UPDATE sales.customers SET city = 'x'", denied, {"WHERE"});
    fails(s, "DELETE FROM sales.customers", denied, {"WHERE"});
    // ROWS, also inside a transaction
    s.ok("UPDATE sales.customers SET city = city WHERE id <= 50");
    fails(s, "UPDATE sales.customers SET city = 'x' WHERE id <= 51", denied, {"ROWS", "51", "50"});
    fails(s, "DELETE FROM sales.customers WHERE id > 0", UGARIT_ERR_INVALID_ARG); // Orders still need them.
    fails(s, "MERGE INTO sales.customers USING (SELECT id FROM sales.customers) AS n ON customers.id = n.id WHEN MATCHED THEN UPDATE SET city = 'x'", denied, {"ROWS", "200"});
    fails(s, "INSERT INTO sales.customers SELECT * FROM sales.customers ON CONFLICT (id) DO UPDATE SET city = 'x'", denied, {"ROWS"});
    s.ok("BEGIN");
    s.ok("UPDATE sales.customers SET city = 'y' WHERE id = 1");
    s.ok("SAVEPOINT here");
    fails(s, "UPDATE sales.customers SET city = 'x' WHERE id <= 60", denied);
    s.ok("ROLLBACK TO SAVEPOINT here");
    same(s, "SELECT COUNT(*) FROM sales.customers WHERE city IN ('x', 'y')", "1 \n");
    s.ok("ROLLBACK");
    CHECK(lines(s.ok("SELECT * FROM sales.customers ORDER BY id")) == before);
    // New rows are no danger.
    s.ok("INSERT INTO sales.customers SELECT id + 1000, name, email, country, city, created_at FROM sales.customers");
    // Rows that a foreign key takes with it count for their own table.
    for (const std::string kind : {"ROW", "COLUMN"}) {
        s.ok("CREATE " + kind + " TABLE parent (id BIGINT PRIMARY KEY)");
        s.ok("CREATE " + kind + " TABLE child (id BIGINT PRIMARY KEY, p BIGINT REFERENCES parent(id) ON DELETE CASCADE)");
        s.ok("INSERT INTO parent VALUES (1), (2)");
        s.ok("INSERT INTO child SELECT id, 1 FROM sales.customers WHERE id <= 60");
        s.ok("INSERT INTO child VALUES (1000, 2)");
        s.ok("CREATE DATA DOMAIN small OWNER owners GUARD (ROWS 50)");
        s.ok("ALTER TABLE child SET DATA DOMAIN small");
        fails(s, "DELETE FROM parent WHERE id = 1", denied, {"ROWS", "60 rows of child"});
        same(s, "SELECT COUNT(*) FROM child", "61 \n");
        s.ok("DELETE FROM parent WHERE id = 2");
        same(s, "SELECT COUNT(*) FROM child", "60 \n");
        s.ok("DROP TABLE child");
        s.ok("DROP TABLE parent");
        s.ok("DROP DATA DOMAIN small");
    }
    // Partitions
    s.ok("CREATE TABLE days (id BIGINT, d BIGINT) PARTITION BY RANGE (d)");
    s.ok("ALTER TABLE days ADD PARTITION early VALUES FROM (0) TO (10)");
    s.ok("ALTER TABLE days ADD PARTITION late VALUES FROM (10) TO (20)");
    s.ok("CREATE DATA DOMAIN kept OWNER owners GUARD (DROP)");
    s.ok("ALTER TABLE days SET DATA DOMAIN kept");
    fails(s, "ALTER TABLE days DROP PARTITION early", denied, {"DROP"});
    s.ok("DELETE FROM days");
    s.ok("ALTER DATA DOMAIN kept GUARD NONE");
    s.ok("ALTER TABLE days DROP PARTITION early");
    // Without guardrails all works again.
    s.ok("ALTER DATA DOMAIN d GUARD NONE");
    s.ok("UPDATE sales.customers SET city = 'x'");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN NULL");
    s.ok("DROP DATA DOMAIN d");
}

void changes(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROLE owners");
    s.ok("CREATE DATA DOMAIN d OWNER owners PURPOSE 'Test';");
    s.ok("BEGIN");
    s.ok("CREATE QUALITY RULE q ON sales.customers CHECK (id > 0)");
    s.ok("ROLLBACK");
    fails(s, "CREATE QUALITY RULE q ON sales.customers CHECK (wrong > 0)", UGARIT_ERR_NOT_FOUND);
    s.ok("BEGIN");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN d");
    s.ok("ALTER DATA DOMAIN d GUARD (WHERE)");
    s.ok("COMMIT");
    s.ok("CREATE QUALITY RULE q ON sales.customers CHECK (id > 0)");
    s.ok("DROP QUALITY RULE q ON sales.customers");
    same(s, "SELECT username, statement FROM information_schema.governance_changes ORDER BY changed_at",
         "operator CREATE DATA DOMAIN d OWNER owners PURPOSE 'Test' \noperator ALTER TABLE sales.customers SET DATA DOMAIN d \noperator ALTER DATA DOMAIN d GUARD (WHERE) \n"
         "operator CREATE QUALITY RULE q ON sales.customers CHECK (id > 0) \noperator DROP QUALITY RULE q ON sales.customers \n");
}

void maturity(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROLE owners");
    s.ok("CREATE DATA DOMAIN d OWNER owners REQUIRE (KEY, QUALITY 95, LABELS)");
    same(s, level, "0 none Known a user with the role owners, a purpose \n");
    add_user(s, "layla", "owners");
    s.ok("ALTER DATA DOMAIN d PURPOSE 'Customers'");
    same(s, level, "1 Known Managed a table \n");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN d");
    same(s, level, "1 Known Managed a quality rule of sales.customers \n");
    s.ok("CREATE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) AT LEAST 95 PERCENT");
    same(s, level, "2 Managed Defined Quality of sales.customers, Protection of sales.customers \n");
    s.ok("CHECK QUALITY");
    for (const auto &column : customer_columns) s.ok("LABEL ON COLUMN sales.customers." + column + " IS 'public'");
    same(s, level, "3 Defined Measured EVERY for has_email on sales.customers \n");
    s.ok("CREATE OR REPLACE QUALITY RULE has_email ON sales.customers CHECK (email IS NOT NULL) AT LEAST 95 PERCENT EVERY '1 day'");
    same(s, level, "4 Measured Guarded a REFUSE rule of sales.customers, GUARD REQUIREMENTS, GUARD DROP, GUARD WHERE \n");
    s.ok("ALTER DATA DOMAIN d GUARD (REQUIREMENTS, DROP, WHERE)");
    s.ok("CREATE QUALITY RULE known_city ON sales.customers CHECK (city <> '') ON FAILURE REFUSE EVERY '1 day'");
    same(s, level, "2 Managed Defined Quality of sales.customers \n"); // The new rule has no result yet.
    s.ok("CHECK QUALITY");
    same(s, level, "5 Guarded NULL NULL \n");
}

void restart(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    s.ok("CREATE ROLE owners");
    s.ok("CREATE DATA DOMAIN d OWNER owners PURPOSE 'Test' REQUIRE (KEY, QUALITY 97.5) GUARD (DROP, WHERE, ROWS 7)");
    s.ok("ALTER TABLE sales.customers SET DATA DOMAIN d");
    std::vector<std::string> queries{report, level, "SELECT * FROM information_schema.data_domains", "SELECT * FROM information_schema.governance_changes"};
    std::vector<std::string> before;
    for (const auto &query : queries) before.push_back(lines(s.ok(query)));
    for (const bool clean : {true, false}) {
        s.restart(clean);
        for (std::size_t i = 0; i < queries.size(); ++i) same(s, queries[i], before[i]);
        fails(s, "DELETE FROM sales.customers", denied, {"WHERE"});
    }
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"domains", domains}, {"rights", rights}, {"guards", guards}, {"changes", changes}, {"maturity", maturity}, {"restart", restart}});
}
