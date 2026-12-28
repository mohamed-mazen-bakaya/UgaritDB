// The type JSON, and the functions that build, change, search and read documents
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

namespace {

using sql::Value;

void is(Server &s, const std::string &expression, const std::string &wanted) {
    const auto rows = s.ok("SELECT " + expression);
    const auto got = show(rows.at(0).at(0));
    if (got != wanted) std::cerr << expression << " -> " << got << "\n";
    CHECK(got == wanted);
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    std::string got;
    for (const auto &row : s.ok(query)) {
        for (const auto &value : row) got += show(value) + " ";
        got += "\n";
    }
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

void type(Fixture &) {
    for (const std::string kind : {"ROW", "COLUMN"}) {
        Server s;
        s.ok("CREATE " + kind + " TABLE d (id BIGINT PRIMARY KEY, j JSON, t TEXT)");
        s.ok(R"(INSERT INTO d VALUES (1, ' { "a" : 1.50, "b":[1, 2 ], "a": "x" } ', '{"k":1}'), (2, NULL, NULL), (3, '"text"', '7'), (4, 'null', 'no JSON'))");
        same(s, "SELECT j FROM d ORDER BY id", "{\"a\":\"x\",\"b\":[1,2]} \nNULL \n\"text\" \nnull \n");
        s.ok("INSERT INTO d VALUES (5, '12', ''), (6, 'true', '')");
        s.refused("INSERT INTO d VALUES (9, 12, '')", UGARIT_ERR_INVALID_ARG);
        same(s, "SELECT j FROM d WHERE id > 4 ORDER BY id", "12 \ntrue \n");
        for (const char *wrong : {"{", "{a:1}", "[1,]", "01", "text", "", "{\"a\":1} x", "'"}) s.refused("INSERT INTO d (id, j) VALUES (9, '" + std::string(*wrong == '\'' ? "''" : wrong) + "')", UGARIT_ERR_INVALID_ARG);
        s.refused("UPDATE d SET j = 'x' WHERE id = 1", UGARIT_ERR_INVALID_ARG);
        s.ok("UPDATE d SET j = json_set(j, '$.a', 5) WHERE id = 1");
        same(s, "SELECT j -> 'b', j ->> 'a', j -> '$.b[1]', j -> 'b' -> 0, j -> 'b' -> -1, j -> 'none' FROM d WHERE id = 1", "[1,2] 5 2 1 2 NULL \n");
        same(s, "SELECT id FROM d WHERE j ->> 'a' = '5'", "1 \n");
        same(s, "SELECT data_type FROM information_schema.columns WHERE table_name = 'd' AND column_name = 'j'", "JSON \n");
        // Digits stay as they are.
        s.ok("INSERT INTO d VALUES (7, '[12345678901234567890123.4500, 1e300, -0.0]', NULL)");
        same(s, "SELECT j FROM d WHERE id = 7", "[12345678901234567890123.4500,1e300,-0.0] \n");
        s.ok("CREATE INDEX by_a ON d (id)");
        s.ok("ALTER TABLE d ADD COLUMN more JSON DEFAULT '{ }'");
        same(s, "SELECT more FROM d WHERE id = 1", "{} \n");
        s.ok("CREATE VIEW v AS SELECT id, j FROM d");
        same(s, "SELECT json_object(KEY 'inner' VALUE j) FROM v WHERE id = 1", "{\"inner\":{\"a\":5,\"b\":[1,2]}} \n");
        s.restart(true);
        same(s, "SELECT count(*), count(j) FROM d", "7 6 \n");
        sql::QueryResult result;
        CHECK(s.run("SELECT j, j ->> 'a', json_query(t, '$'), max(j) FROM d WHERE id = 1 GROUP BY id", result).ok());
        using sql::LogicalType;
        CHECK(result.kinds[0].type == LogicalType::Json && result.kinds[1].type == LogicalType::Native && result.kinds[2].type == LogicalType::Json);
        s.good("d");
    }
}

void build(Fixture &) {
    Server s;
    is(s, "json_object(KEY 'a' VALUE 1, 'b' VALUE 'x', 'c', 2.5)", R"({"a":1,"b":"x","c":2.5})");
    is(s, "json_object('a', NULL, 'b', TRUE)", R"({"a":null,"b":true})");
    is(s, "json_object('a', NULL, 'b', TRUE ABSENT ON NULL)", R"({"b":true})");
    is(s, "json_object()", "{}");
    is(s, "json_array()", "[]");
    is(s, "json_array(1, NULL, 'q\"\\', FALSE)", R"([1,"q\"\\",false])");
    is(s, "json_array(1, NULL NULL ON NULL)", "[1,null]");
    is(s, "json_array(NULL ON NULL)", "[]");
    is(s, "json_array(json_array(1, 2), '[1]', CAST('[1]' AS JSON), '[ 2 ]'::json)", R"([[1,2],"[1]",[1],[2]])");
    is(s, "json_object('d', (SELECT json_arrayagg(n) FROM generate_series(1, 3) AS n), 'e', coalesce(NULL, json_array(1)))", R"({"d":[1,2,3],"e":[1]})");
    is(s, "json_object('day', '2026-05-01', 'line', 'a' || chr(10) || 'ü')", "{\"day\":\"2026-05-01\",\"line\":\"a\\u000a\xC3\xBC\"}");
    s.ok("CREATE TABLE m (id BIGINT, p DECIMAL(12,2), b BLOB)");
    s.ok("INSERT INTO m VALUES (1, '10.50', NULL), (2, '3.00', NULL)");
    is(s, "json_arrayagg(json_object('id', id, 'price', p) ORDER BY id) FROM m", R"([{"id":1,"price":10.50},{"id":2,"price":3.00}])");
    is(s, "json_objectagg(id || '', p) FROM m WHERE id = 1", R"({"1":10.50})");
    is(s, "json_array(sum(p)) FROM m", "[13.50]");
    is(s, "CAST(5 AS JSON)", "5");
    is(s, "CAST(NULL AS JSON)", "NULL");
    for (const char *wrong : {"json_object('a')", "json_object(NULL, 1)", "json_object('a', 1, 'a', 2)", "json_object(1, 2)", "CAST('x' AS JSON)"}) s.refused("SELECT " + std::string(wrong), UGARIT_ERR_INVALID_ARG);
}

void change(Fixture &) {
    Server s;
    const std::string doc = R"('{"a":{"b":[1,2,3]},"c":null}')";
    is(s, "json_set(" + doc + ", '$.a.b[1]', 'x', '$.d', 4)", R"({"a":{"b":[1,"x",3]},"c":null,"d":4})");
    is(s, "json_set(" + doc + ", '$.a.b[last]', json_array(9), '$.a.b[3]', 4)", R"({"a":{"b":[1,2,[9],4]},"c":null})");
    is(s, "json_set(" + doc + ", '$.x.y', 1)", R"({"a":{"b":[1,2,3]},"c":null})");
    is(s, "json_set(" + doc + ", '$', 1)", "1");
    is(s, "json_insert(" + doc + ", '$.c', 1, '$.e', NULL)", R"({"a":{"b":[1,2,3]},"c":null,"e":null})");
    is(s, "json_replace(" + doc + ", '$.c', 1, '$.e', 2)", R"({"a":{"b":[1,2,3]},"c":1})");
    is(s, "json_remove(" + doc + ", '$.a.b[0]', '$.c', '$.none')", R"({"a":{"b":[2,3]}})");
    is(s, "json_remove('[1,2,3]', '$[last-1]')", "[1,3]");
    is(s, "json_array_append(" + doc + ", '$.a.b', 4, '$.c', 5)", R"({"a":{"b":[1,2,3,4]},"c":[null,5]})");
    is(s, "json_merge_patch('{\"a\":1,\"b\":{\"c\":2,\"d\":3}}', '{\"a\":null,\"b\":{\"c\":9},\"e\":[1]}')", R"({"b":{"c":9,"d":3},"e":[1]})");
    is(s, "json_merge_patch('[1]', '{\"a\":{\"b\":null}}')", R"({"a":{}})");
    is(s, "json_set('{\"two words\":1}', '$.\"two words\"', 2)", R"({"two words":2})");
    is(s, "json_set(NULL, '$.a', 2)", "NULL");
    is(s, "json_pretty('{\"a\":[1,{}],\"b\":[]}')", "{\n  \"a\": [\n    1,\n    {}\n  ],\n  \"b\": []\n}");
    is(s, "json_query(" + doc + ", '$.a.b[*]')", "[1,2,3]");
    is(s, "json_query(" + doc + ", '$.a')", R"({"b":[1,2,3]})");
    is(s, "json_query(" + doc + ", '$.z')", "NULL");
    is(s, "json_value(" + doc + ", '$.a.b[last]' RETURNING BIGINT) + 1", "4");
    is(s, "json_value('{\"a\":1.50}', '$.a')", "1.50");
    is(s, "json_extract(" + doc + ", '$.a.b')", "[1,2,3]");
    is(s, "json_extract('{\"a\":\"[1]\"}', '$.a')", "[1]");
    is(s, "json_exists(" + doc + ", '$.c')", "true");
    is(s, "json_exists(" + doc + ", '$.c.d')", "false");
    is(s, "json_contains(" + doc + ", '{\"a\":{\"b\":[3,1]}}')", "true");
    is(s, "json_contains(" + doc + ", '4', '$.a.b')", "false");
    is(s, "json_contains('[1.0]', 1)", "true");
    is(s, "'[1]' IS JSON", "true");
    is(s, "'[1' IS NOT JSON", "true");
    for (const char *wrong : {"json_set('{', '$.a', 1)", "json_set('{}', 'a', 1)", "json_set('{}', '$.a')", "json_set('{}', '$[*]', 1)", "json_remove('{}', '$')", "json_query('{}', '$.')", "json_value('[1]', '$[*]')",
                              "json_extract('[1]', '$[x]')", "json_set('{}', '$.\"a', 1)", "json_set('[]', '$[99999999999999999999]', 1)"}) {
        s.refused("SELECT " + std::string(wrong), UGARIT_ERR_INVALID_ARG);
    }
    const std::string deep(100000U, '[');
    s.refused("SELECT json_set('" + deep + "', '$', 1)", UGARIT_ERR_INVALID_ARG);
}

void table(Fixture &) {
    Server s;
    const std::string doc = R"('{"items":[{"id":1,"name":"Lamp","price":"10.50","tags":["a","b"]},{"id":2,"price":3},{"id":3,"name":null,"more":{"x":true}}]}')";
    same(s, "SELECT * FROM json_table(" + doc + ", '$.items[*]' COLUMNS (n FOR ORDINALITY, id BIGINT, name TEXT DEFAULT 'none', price DECIMAL(8,2), first TEXT PATH '$.tags[0]', tags JSON, more BOOLEAN EXISTS PATH '$.more.x')) AS t",
         "1 1 Lamp 10.50 a [\"a\",\"b\"] false \n2 2 none 3.00 NULL NULL false \n3 3 NULL NULL NULL NULL true \n");
    same(s, "SELECT v FROM json_table('[1, 2.5, \"x\"]' COLUMNS (v TEXT PATH '$')) AS t", "1 \n2.5 \nx \n");
    same(s, "SELECT count(*) FROM json_table(NULL COLUMNS (v TEXT PATH '$')) AS t", "0 \n");
    s.ok("CREATE TABLE o (id BIGINT PRIMARY KEY, j JSON)");
    s.ok("INSERT INTO o VALUES (1, '[5,6]'), (2, '[]'), (3, '[7]')");
    same(s, "SELECT o.id, t.v FROM o CROSS JOIN json_table(o.j COLUMNS (v BIGINT PATH '$')) AS t ORDER BY 1, 2", "1 5 \n1 6 \n3 7 \n");
    s.refused("SELECT * FROM json_table('[1' COLUMNS (v TEXT PATH '$')) AS t", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM json_table('[\"x\"]' COLUMNS (v BIGINT PATH '$')) AS t", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM json_table('[{}]' COLUMNS (v BIGINT NOT NULL)) AS t", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT * FROM json_table('[1]' COLUMNS (v TEXT PATH 'x')) AS t", UGARIT_ERR_INVALID_ARG);
}

void dbtest(Fixture &) {
    Server s;
    s.load(kDbtestSql);
    same(s, "SELECT details ->> 'color', count(*) FROM sales.products GROUP BY details ->> 'color' ORDER BY 1", "black 40 \ngreen 40 \nwhite 40 \n");
    same(s, "SELECT count(*) FROM sales.products p CROSS JOIN json_table(p.details, '$.tags[*]' COLUMNS (tag TEXT PATH '$')) AS t WHERE t.tag = 'dbtest'", "120 \n");
    same(s, "SELECT json_array_length(json_arrayagg(json_object(KEY 'id' VALUE id, KEY 'price' VALUE price, KEY 'details' VALUE CAST(details AS JSON)) ORDER BY id)) FROM sales.products", "120 \n");
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"type", type}, {"build", build}, {"change", change}, {"table", table}, {"dbtest", dbtest}});
}
