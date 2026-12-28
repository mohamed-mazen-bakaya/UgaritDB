// Models in the ONNX format: the same values as ONNX Runtime, the rights, the rules, and limits of time and memory
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <random>
#include <sstream>

namespace {

namespace fs = std::filesystem;

const fs::path kFiles = fs::path(UGARIT_TEST_SOURCE_DIR) / "onnx"; // make_models.py makes them.

void open(Server &s) {
    s.cfg.onnx_models = true;
    s.cfg.model_dir = kFiles.string();
    s.restart(true);
}

std::vector<std::string> split(const std::string &line) {
    std::vector<std::string> out;
    std::istringstream in(line);
    for (std::string cell; std::getline(in, cell, ',');) out.push_back(cell);
    if (line.ends_with(',')) out.emplace_back();
    return out;
}

bool near(const sql::Value &value, const std::string &wanted) {
    if (const auto *number = std::get_if<double>(&value)) {
        const auto other = std::stod(wanted);
        return std::fabs(*number - other) <= 1e-5 * std::max(1.0, std::fabs(other));
    }
    return show(value) == wanted;
}

std::string message(Server &s, const std::string &statement) {
    sql::QueryResult result;
    return s.run(statement, result).message;
}
bool has(const std::string &text, std::string_view part) {
    if (text.find(part) == std::string::npos) std::cerr << text << "\nwithout " << part << "\n";
    return text.find(part) != std::string::npos;
}

struct Case {
    std::string name, columns, inputs, outputs;
};
const std::vector<Case> kCases{
    {"customers", "age DOUBLE, pay DOUBLE, city TEXT, visits BIGINT", "age, pay, city, visits", "|'output_label'|'output_probability', 'no'|'output_probability', 'yes'"},
    {"forest", "a DOUBLE, b DOUBLE, c DOUBLE, d DOUBLE", "a, b, c, d", "|'output_probability', '0'|'output_probability', '1'|'output_probability', '2'"},
    {"boosted", "a DOUBLE, b DOUBLE, c DOUBLE, d DOUBLE", "a, b, c, d", "|"},
    {"missing", "a DOUBLE, b DOUBLE, c DOUBLE, d DOUBLE", "a, b, c, d", "|'output_probability', '0'|'output_probability', 2"},
    {"network", "a DOUBLE, b DOUBLE, c DOUBLE, d DOUBLE", "a, b, c, d", "|'probabilities', 1|'probabilities', 2|'probabilities', 3"},
};

void same_as_onnxruntime(Fixture &) {
    Server s;
    open(s);
    for (const auto &one : kCases) {
        for (const std::string kind : {"ROW", "COLUMN"}) {
            const auto table = one.name + "_" + kind;
            s.ok("CREATE " + kind + " TABLE " + table + " (id BIGINT PRIMARY KEY, " + one.columns + ")");
            s.ok("CREATE OR REPLACE MODEL " + one.name + " FROM '" + one.name + ".onnx'");
            std::ifstream file(kFiles / (one.name + ".csv"));
            std::vector<std::vector<std::string>> wanted;
            for (std::string line; std::getline(file, line);) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                const auto cells = split(line);
                std::string values = std::to_string(wanted.size());
                for (std::size_t i = 0; i < 4U; ++i) values += "," + (cells[i].empty() ? "NULL" : one.name == "customers" && i == 2U ? "'" + cells[i] + "'" : cells[i]);
                s.ok("INSERT INTO " + table + " VALUES (" + values + ")");
                wanted.emplace_back(cells.begin() + 4, cells.end());
            }
            CHECK(wanted.size() >= 60U);
            std::string query = "SELECT id";
            std::size_t outputs = 0;
            std::istringstream list(one.outputs);
            for (std::string output; std::getline(list, output, '|') || outputs == 0U; ++outputs) {
                if (outputs == 1U && one.name == "customers") continue; // The first output again, by its name
                query += ", PREDICT(" + one.name + (output.empty() ? "" : ", " + output) + " USING " + one.inputs + ")";
            }
            const auto rows = s.ok(query + " FROM " + table + " ORDER BY id");
            CHECK(rows.size() == wanted.size());
            for (std::size_t r = 0; r < rows.size(); ++r) {
                for (std::size_t c = 1; c < rows[r].size(); ++c) {
                    if (!near(rows[r][c], wanted[r][c - 1U])) std::cerr << table << " row " << r << " value " << c << ": " << show(rows[r][c]) << " and " << wanted[r][c - 1U] << "\n";
                    CHECK(near(rows[r][c], wanted[r][c - 1U]));
                }
                CHECK(rows[r].size() == std::min<std::size_t>(wanted[r].size(), one.name == "missing" ? 3U : 4U) + 1U);
            }
        }
    }
    // All values of an output together
    const auto json = s.ok("SELECT JSON_EXTRACT(PREDICT(customers, 'output_probability' USING age, pay, city, visits), '$.yes'), PREDICT(customers, 'output_probability', 'yes' USING age, pay, city, visits) FROM customers_ROW");
    for (const auto &row : json) CHECK(near(row[1], show(row[0])));
    CHECK(s.ok("SELECT JSON_ARRAY_LENGTH(PREDICT(network, 'probabilities' USING 1, 2, 3, 4))") == (Rows{{std::int64_t{3}}}));
    // In every part of a query
    const auto yes = s.ok("SELECT COUNT(*) FROM customers_ROW WHERE PREDICT(customers USING age, pay, city, visits) = 'yes'");
    CHECK(s.ok("SELECT n FROM (SELECT PREDICT(customers USING age, pay, city, visits) AS answer, COUNT(*) AS n FROM customers_COLUMN GROUP BY PREDICT(customers USING age, pay, city, visits)) x WHERE answer = 'yes'") == yes);
    s.ok("CREATE VIEW answers AS SELECT id, PREDICT(customers, 'output_probability', 'yes' USING age, pay, city, visits) AS chance FROM customers_ROW");
    CHECK(s.ok("SELECT id FROM answers ORDER BY chance DESC, id LIMIT 5").size() == 5U);
}

// networks.txt has small networks with the operators for pictures, sound and texts.
void networks(Fixture &) {
    Server s;
    open(s);
    std::ifstream file(kFiles / "networks.txt");
    std::size_t count = 0;
    for (std::string line; std::getline(file, line); ++count) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::vector<std::string> parts;
        std::istringstream in(line);
        for (std::string part; std::getline(in, part, '|');) parts.push_back(part);
        CHECK(parts.size() == 4U);
        const auto made = message(s, "CREATE OR REPLACE MODEL net AS SELECT X'" + parts[1] + "'");
        if (!made.empty()) std::cerr << parts[0] << ": " << made << "\n";
        CHECK(made.empty());
        const auto rows = s.ok("SELECT w.k, w.v, g.v FROM JSON_TABLE('" + parts[3] + "', '$[*]' COLUMNS (k FOR ORDINALITY, v DOUBLE PATH '$')) w LEFT JOIN JSON_TABLE(PREDICT(net USING '" + parts[2] +
                               "'), '$[*]' COLUMNS (k FOR ORDINALITY, v DOUBLE PATH '$')) g ON g.k = w.k ORDER BY w.k");
        CHECK(!rows.empty());
        bool good = true;
        for (const auto &row : rows) good = good && std::holds_alternative<double>(row[2]) && std::fabs(std::get<double>(row[1]) - std::get<double>(row[2])) < 2e-5 * std::max(1.0, std::fabs(std::get<double>(row[1])));
        if (!good) std::cerr << parts[0] << ": " << show(s.ok("SELECT PREDICT(net USING '" + parts[2] + "')")[0][0]) << "\nand not " << parts[3] << "\n";
        CHECK(good);
    }
    CHECK(count == 49U);
    s.refused("SELECT PREDICT(net USING '[1, 2]')", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT PREDICT(net USING '[1, {}]')", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT PREDICT(net USING '[1, 2')", UGARIT_ERR_INVALID_ARG);
}

double number(const Rows &rows) { return std::get<double>(rows.at(0).at(0)); }

void training(Fixture &) {
    Server s;
    open(s);
    s.ok("CREATE TABLE t (id BIGINT PRIMARY KEY, a DOUBLE, b BIGINT, city TEXT, y DOUBLE, big BOOLEAN, kind TEXT, n BIGINT)");
    std::mt19937_64 random(43);
    std::string values;
    for (int i = 0; i < 2000; ++i) {
        const double a = static_cast<double>(random() % 2000U) / 100.0;
        const auto b = static_cast<std::int64_t>(random() % 50U);
        const auto place = random() % 3U;
        const double y = 2.0 * a - 3.0 * static_cast<double>(b) + (place == 1U ? 40.0 : 0.0) + 7.0;
        const std::string kind = y > 10.0 ? "high" : y < -60.0 ? "low" : "it's";
        values += (i == 0 ? "" : ", ") + ("(" + std::to_string(i) + ", " + std::to_string(a)) + ", " + std::to_string(b) + ", '" + std::vector<std::string>{"Aleppo", "Homs", "Hama"}[place] + "', " + std::to_string(y) + ", " +
                  (y > 0.0 ? "TRUE" : "FALSE") + ", '" + (kind == "it's" ? "it''s" : kind) + "', " + std::to_string(y > 0.0 ? 7 : -7) + ")";
    }
    s.ok("INSERT INTO t VALUES " + values);
    const std::string columns = "a, b, city", train = " AS SELECT a, b, city, ", odd = " FROM t WHERE id % 2 = 1", even = " FROM t WHERE id % 2 = 0";

    // A number: the mean mistake with rows that the model has not seen
    const auto mistake = [&](const std::string &how) {
        s.ok("CREATE OR REPLACE MODEL m TRAIN " + how + " TARGET y" + train + "y" + odd);
        return number(s.ok("SELECT AVG(ABS(PREDICT(m USING " + columns + ") - y))" + even));
    };
    CHECK(mistake("linear_regression") < 1e-6);
    CHECK(mistake("decision_tree (depth = 12)") < 8.0);
    CHECK(mistake("random_forest (trees = 30, seed = 5)") < 8.0);
    CHECK(mistake("boosted_trees") < 3.0);
    // The same rows and the same seed give the same model.
    const auto one = s.ok("SELECT PREDICT(m USING a, b, city) FROM t ORDER BY id LIMIT 50");
    CHECK(mistake("boosted_trees") < 3.0);
    CHECK(s.ok("SELECT PREDICT(m USING a, b, city) FROM t ORDER BY id LIMIT 50") == one);

    // Classes: how many of the other rows are right
    const auto right = [&](const std::string &how, const std::string &target) {
        s.ok("CREATE OR REPLACE MODEL m TRAIN " + how + " TARGET " + target + train + target + odd);
        return number(s.ok("SELECT AVG(CASE WHEN PREDICT(m USING " + columns + ") = " + target + " THEN 1.0 ELSE 0.0 END)" + even));
    };
    for (const std::string how : {"logistic_regression", "decision_tree (depth = 10)", "random_forest (trees = 30)", "boosted_trees (trees = 50)"}) {
        for (const std::string target : {"kind", "big"}) {
            const double part = right(how, target);
            if (part < 0.9) std::cerr << how << " " << target << ": " << part << "\n";
            CHECK(part > 0.9);
        }
        const auto chances = s.ok("SELECT PREDICT(m, 'probabilities', 'true' USING a, b, city), PREDICT(m, 'probabilities', 'false' USING a, b, city), PREDICT(m USING a, b, city) FROM t LIMIT 100");
        for (const auto &row : chances) {
            const double yes = std::get<double>(row[0]), no = std::get<double>(row[1]);
            CHECK(yes >= 0.0 && no >= 0.0 && std::fabs(yes + no - 1.0) < 1e-5 && row[2] == (sql::Value{yes > no}));
        }
    }
    // Whole numbers are amounts for trees, or classes when the statement says so.
    CHECK(right("random_forest (trees = 10, classes = TRUE)", "n") > 0.9);
    CHECK(s.ok("SELECT DISTINCT ABS(PREDICT(m USING a, b, city)) FROM t") == (Rows{{std::int64_t{7}}}));

    // Groups
    s.ok("CREATE TABLE p (id BIGINT, x DOUBLE, y DOUBLE)");
    for (int i = 0; i < 300; ++i) s.ok("INSERT INTO p VALUES (" + std::to_string(i % 3) + ", " + std::to_string(i % 3 * 10 + static_cast<int>(random() % 3U)) + ", " + std::to_string(i % 2 + (i % 3 == 1 ? 50 : 0)) + ")");
    s.ok("CREATE MODEL groups TRAIN k_means (clusters = 3) AS SELECT x, y FROM p");
    CHECK(s.ok("SELECT COUNT(DISTINCT PREDICT(groups USING x, y)) FROM p GROUP BY id ORDER BY id") == (Rows{{std::int64_t{1}}, {std::int64_t{1}}, {std::int64_t{1}}}));
    CHECK(s.ok("SELECT COUNT(DISTINCT PREDICT(groups USING x, y)) FROM p") == (Rows{{std::int64_t{3}}}));

    // NULL and texts that were not there before
    s.ok("INSERT INTO t VALUES (9001, NULL, 5, 'Homs', 5, TRUE, NULL, 1), (9002, 3, NULL, NULL, 5, NULL, 'high', NULL), (9003, 3, 4, 'Homs', NULL, NULL, NULL, NULL)");
    s.ok("CREATE OR REPLACE MODEL m TRAIN boosted_trees (trees = 20) TARGET kind AS SELECT a, b, city, kind FROM t");
    CHECK(s.ok("SELECT PREDICT(m USING NULL, NULL, NULL) IS NOT NULL, PREDICT(m USING 1, 2, 'Rome') IS NOT NULL") == (Rows{{true, true}}));

    for (const auto &[statement, wanted] : std::vector<std::pair<std::string, std::string>>{
             {"CREATE MODEL x TRAIN magic TARGET y AS SELECT a, y FROM t", "Unknown kind"}, {"CREATE MODEL x TRAIN decision_tree (trees = 5) TARGET y AS SELECT a, y FROM t", "option"},
             {"CREATE MODEL x TRAIN decision_tree (depth = 0) TARGET y AS SELECT a, y FROM t", "cannot have this value"}, {"CREATE MODEL x TRAIN decision_tree AS SELECT a, y FROM t", "TARGET"},
             {"CREATE MODEL x TRAIN decision_tree TARGET z AS SELECT a, y FROM t", "z"}, {"CREATE MODEL x TRAIN decision_tree TARGET y AS SELECT y FROM t", "column"},
             {"CREATE MODEL x TRAIN decision_tree TARGET y AS SELECT a, y FROM t WHERE id < 0", "rows"}, {"CREATE MODEL x TRAIN k_means TARGET y AS SELECT a, y FROM t", "TARGET"},
             {"CREATE MODEL x TRAIN linear_regression TARGET kind AS SELECT a, kind FROM t", "number"}, {"CREATE MODEL m TRAIN k_means AS SELECT x FROM p", "already exists"}}) {
        CHECK(has(message(s, statement), wanted));
    }
    // The statement is cancelled at its limits, and leaves nothing.
    s.cfg.statement_timeout = std::chrono::milliseconds(300);
    s.restart(true);
    s.refused("CREATE MODEL x TRAIN boosted_trees (trees = 5000, depth = 10) TARGET y AS SELECT a, b, city, y FROM t", UGARIT_ERR_LIMIT_EXCEEDED);
    CHECK(s.ok("SELECT COUNT(*) FROM information_schema.models WHERE model_name = 'x'") == (Rows{{std::int64_t{0}}}));
}

void dbtest(Fixture &) {
    Server s;
    open(s);
    std::istringstream script(kDbtestSql);
    for (std::string line; std::getline(script, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ';')) line.pop_back();
        if (!line.empty() && !line.starts_with("--")) s.ok(line);
    }
    s.ok("CREATE MODEL line FROM 'line.onnx'"); // 2 a + 3 b + 1
    CHECK(s.ok("SELECT COUNT(*) FROM sales.order_items WHERE ABS(PREDICT(line USING quantity, unit_price) - (2 * quantity + 3 * CAST(unit_price AS DOUBLE) + 1)) > 0.000001") == (Rows{{std::int64_t{0}}}));
    const auto model = s.ok("SELECT product_id, SUM(PREDICT(line USING quantity, unit_price)) FROM sales.order_items GROUP BY product_id ORDER BY product_id");
    const auto plain = s.ok("SELECT product_id, SUM(2 * quantity + 3 * CAST(unit_price AS DOUBLE) + 1) FROM sales.order_items GROUP BY product_id ORDER BY product_id");
    CHECK(model.size() > 100U && model.size() == plain.size());
    for (std::size_t r = 0; r < model.size(); ++r) CHECK(model[r][0] == plain[r][0] && std::fabs(std::get<double>(model[r][1]) - std::get<double>(plain[r][1])) < 1e-6);
}

void rules(Fixture &) {
    Server s;
    CHECK(has(message(s, "CREATE MODEL line FROM 'line.onnx'"), "switched off"));
    open(s);
    s.ok("CREATE MODEL line FROM 'line.onnx'");
    s.ok("CREATE MODEL customers FROM 'customers.onnx'");
    CHECK(s.ok("SELECT PREDICT(line USING 2, 10)") == (Rows{{35.0}}));
    CHECK(s.ok("SELECT PREDICT(line, 'y' USING 2, '10.5'), PREDICT(line, NULL, 1 USING true, 0)") == (Rows{{36.5, 3.0}}));
    CHECK(s.ok("SELECT PREDICT(line USING 2, NULL)") == (Rows{{sql::Value{}}})); // Not a number
    CHECK(s.ok("SELECT PREDICT(customers USING 40, 3000, NULL, 2)") == (Rows{{sql::Value{}}}));
    CHECK(s.ok("SELECT model_name, inputs, outputs, size_bytes FROM information_schema.models ORDER BY model_name") ==
          (Rows{{std::string("customers"), std::string("age FLOAT, pay FLOAT, city STRING, visits INT64"), std::string("output_label STRING, output_probability FLOAT[2] (no, yes)"),
                 static_cast<std::int64_t>(fs::file_size(kFiles / "customers.onnx"))},
                {std::string("line"), std::string("a DOUBLE, b DOUBLE"), std::string("y DOUBLE"), static_cast<std::int64_t>(fs::file_size(kFiles / "line.onnx"))}}));

    // Clients see the types, also before there are rows.
    s.ok("CREATE TABLE p (id BIGINT PRIMARY KEY, a DOUBLE, city TEXT)");
    sql::QueryResult typed;
    CHECK(s.run("SELECT PREDICT(line USING a, a), PREDICT(customers USING a, a, city, id), PREDICT(customers, 'output_probability', 'no' USING a, a, city, id), PREDICT(customers, 'output_probability' USING a, a, city, id) FROM p", typed).ok());
    const std::vector types{fw::ColumnType::DOUBLE, fw::ColumnType::TEXT, fw::ColumnType::DOUBLE, fw::ColumnType::TEXT};
    for (std::size_t i = 0; i < types.size(); ++i) CHECK(typed.columns[i].type == types[i]);

    for (const auto &[statement, wanted] : std::vector<std::pair<std::string, std::string>>{
             {"SELECT PREDICT(line USING 1)", "needs 2 values"}, {"SELECT PREDICT(line USING 1, 2, 3)", "needs 2 values"}, {"SELECT PREDICT(line USING 1, 'x')", "needs a number"},
             {"SELECT PREDICT(line, 'z' USING 1, 2)", "no output with this name"}, {"SELECT PREDICT(line, 'y', 2 USING 1, 2)", "positions 1 to 1"}, {"SELECT PREDICT(line, 'y', 'a' USING 1, 2)", "have no names"},
             {"SELECT PREDICT(customers, 'output_probability', 'perhaps' USING 1, 2, 'x', 3)", "no class with this name"}, {"SELECT PREDICT(customers USING 1, 2, 'x', 1.5)", "whole number"},
             {"SELECT PREDICT(customers USING 1, 2, 3, 1)", "needs a text"}, {"SELECT PREDICT(nothing USING 1)", "Unknown model"}, {"SELECT PREDICT(line)", "using"}, {"SELECT PREDICT(line, 1 USING 1, 2)", "in quotes"},
             {"CREATE MODEL x FROM 'other.onnx'", "Det is not supported"}, {"CREATE MODEL x FROM 'customers.csv'", "ONNX"}, {"CREATE MODEL x FROM 'none.onnx'", "no file"}, {"CREATE MODEL x FROM '../test_audit_models.cpp'", "no file"},
             {"CREATE MODEL x AS SELECT 1", "one BLOB"}, {"CREATE MODEL x AS SELECT X''", "ONNX"}, {"CREATE MODEL line FROM 'line.onnx'", "already exists"}, {"DROP MODEL x", "Unknown model"},
             {"CREATE MATERIALIZED VIEW w CONTINUOUS AS SELECT PREDICT(line USING a, a) AS y, COUNT(*) AS n FROM p GROUP BY PREDICT(line USING a, a)", "predict"}}) {
        CHECK(has(message(s, statement), wanted));
    }

    // From a value of a table
    std::ifstream file(kFiles / "boosted.onnx", std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(file)), {});
    std::string hex;
    for (const char byte : bytes) {
        hex += "0123456789abcdef"[static_cast<unsigned char>(byte) >> 4U];
        hex += "0123456789abcdef"[static_cast<unsigned char>(byte) & 15U];
    }
    s.ok("CREATE TABLE uploads (id BIGINT PRIMARY KEY, file BLOB)");
    s.ok("INSERT INTO uploads VALUES (1, X'" + hex + "')");
    s.ok("CREATE MODEL loaded AS SELECT file FROM uploads WHERE id = 1");
    s.ok("CREATE MODEL direct FROM 'boosted.onnx'");
    CHECK(s.ok("SELECT PREDICT(loaded USING 1, 2, 3, 4) = PREDICT(direct USING 1, 2, 3, 4)") == (Rows{{true}}));

    // Changes in a transaction that does not end well, and another model with the same name
    s.ok("BEGIN");
    s.ok("CREATE OR REPLACE MODEL line FROM 'boosted.onnx'");
    s.ok("SELECT PREDICT(line USING 1, 2, 3, 4)");
    s.ok("ROLLBACK");
    CHECK(s.ok("SELECT PREDICT(line USING 2, 10)") == (Rows{{35.0}}));
    s.ok("CREATE OR REPLACE MODEL direct FROM 'line.onnx'");
    CHECK(s.ok("SELECT PREDICT(direct USING 2, 10)") == (Rows{{35.0}}));
    s.ok("DROP MODEL loaded");
    s.restart(false);
    CHECK(s.ok("SELECT PREDICT(direct USING 2, 10), PREDICT(line USING 2, 10)") == (Rows{{35.0, 35.0}}));
    CHECK(has(message(s, "SELECT PREDICT(loaded USING 1, 2, 3, 4)"), "Unknown model"));
    CHECK(s.db->reclaim_dropped_tables(1000U).ok()); // Also the files of models
    fw::MvccTransaction tx;
    std::vector<fw::MvccRow> parts;
    CHECK(s.db->begin_transaction(tx).ok() && s.db->store()->scan_prefix(tx, "__model/", &parts).ok() && parts.size() == 3U);
    s.db->abort_transaction(tx);

    // The right to use a model
    s.ok("CREATE ROLE clerk");
    sql::QueryResult result;
    CHECK(s.db->execute_sql(s.admin, "CREATE USER ann", result, "AnnaPassword-1").ok());
    s.ok("GRANT clerk TO ann");
    SqlSession ann;
    CHECK(s.db->authenticate("ann", "AnnaPassword-1", ann).ok());
    const auto as_ann = [&](const std::string &statement, sql::QueryResult &out) { return s.db->execute_sql(ann, statement, out).code; };
    CHECK(as_ann("SELECT PREDICT(line USING 1, 2)", result) == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as_ann("CREATE MODEL mine FROM 'line.onnx'", result) == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as_ann("SELECT * FROM information_schema.models", result) == UGARIT_OK && result.rows.empty());
    s.ok("GRANT USAGE ON MODEL line TO clerk");
    CHECK(as_ann("SELECT PREDICT(line USING 1, 2)", result) == UGARIT_OK && result.rows == (Rows{{9.0}}));
    CHECK(as_ann("SELECT PREDICT(direct USING 1, 2)", result) == UGARIT_ERR_PERMISSION_DENIED);
    CHECK(as_ann("SELECT model_name FROM information_schema.models", result) == UGARIT_OK && result.rows == (Rows{{std::string("line")}}));
    CHECK(as_ann("DROP MODEL line", result) == UGARIT_ERR_PERMISSION_DENIED);
    s.ok("REVOKE USAGE ON MODEL line FROM clerk");
    CHECK(as_ann("SELECT PREDICT(line USING 1, 2)", result) == UGARIT_ERR_PERMISSION_DENIED);
    s.ok("GRANT USAGE ON MODEL line TO clerk");
    s.ok("DROP MODEL line"); // With its rights
    s.ok("CREATE MODEL line FROM 'line.onnx'");
    CHECK(as_ann("SELECT PREDICT(line USING 1, 2)", result) == UGARIT_ERR_PERMISSION_DENIED);

    // Switched off again
    s.cfg.onnx_models = false;
    s.restart(true);
    CHECK(has(message(s, "SELECT PREDICT(line USING 2, 10)"), "switched off"));
    s.ok("DROP MODEL line");
}

void limits(Fixture &) {
    using Clock = std::chrono::steady_clock;
    Server s;
    s.cfg.statement_timeout = std::chrono::milliseconds(700);
    open(s);
    const auto start = Clock::now();
    s.refused("CREATE MODEL work FROM 'work.onnx'", UGARIT_ERR_LIMIT_EXCEEDED); // It would take minutes.
    CHECK(Clock::now() - start < std::chrono::seconds(20));
    s.cfg.statement_timeout = std::chrono::minutes(5);
    s.cfg.max_statement_memory_bytes = 8U * 1024U * 1024U;
    s.restart(true);
    CHECK(has(message(s, "CREATE MODEL work FROM 'work.onnx'"), "memory"));
    s.ok("CREATE MODEL forest FROM 'forest.onnx'");
    CHECK(s.ok("SELECT PREDICT(forest USING 1, 2, 3, 4)").size() == 1U);

    // Files with mistakes never do harm.
    std::ifstream file(kFiles / "customers.onnx", std::ios::binary);
    const std::string good((std::istreambuf_iterator<char>(file)), {});
    std::mt19937 random(43);
    std::size_t accepted = 0;
    for (int i = 0; i < 300; ++i) {
        auto bytes = good;
        for (std::uint32_t n = 0; n <= random() % 3U; ++n) bytes[random() % bytes.size()] = static_cast<char>(random());
        if (i % 10 == 0) bytes.resize(random() % bytes.size());
        std::string hex;
        for (const char byte : bytes) {
            hex += "0123456789abcdef"[static_cast<unsigned char>(byte) >> 4U];
            hex += "0123456789abcdef"[static_cast<unsigned char>(byte) & 15U];
        }
        sql::QueryResult result;
        if (!s.run("CREATE OR REPLACE MODEL m AS SELECT X'" + hex + "'", result).ok()) continue;
        ++accepted;
        (void)s.run("SELECT PREDICT(m USING 40, 3000, 'Homs', 2), PREDICT(m, 'output_probability' USING 40, 3000, 'Homs', 2)", result);
        CHECK(s.ok("SELECT 1").size() == 1U);
    }
    CHECK(accepted > 10U && accepted < 300U);
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"same_as_onnxruntime", same_as_onnxruntime}, {"networks", networks}, {"training", training}, {"dbtest", dbtest}, {"rules", rules}, {"limits", limits}});
}
