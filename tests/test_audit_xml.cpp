// XML: the same answers to XPath as libxml2, the functions of SQL/XML, XMLTABLE, and documents that attack
#include "audit_server.hpp"

#include "../src/cpp/xml.hpp"

#include <chrono>
#include <cmath>
#include <fstream>

namespace {

using sql::Value;
namespace xml = ugarit::dbms::xml;

void is(Server &s, const std::string &expression, const Value &value) {
    const auto rows = s.ok("SELECT " + expression);
    if (rows != Rows{{value}}) std::cerr << expression << " -> " << show(rows.at(0).at(0)) << "\n";
    CHECK((rows == Rows{{value}}));
}

std::string lines(const Rows &rows) {
    std::string out;
    for (const auto &row : rows) {
        for (const auto &value : row) out += show(value) + "|";
        out += "\n";
    }
    return out;
}

void same(Server &s, const std::string &query, const std::string &wanted) {
    const auto got = lines(s.ok(query));
    if (got != wanted) std::cerr << query << "\n" << got << "instead of\n" << wanted;
    CHECK(got == wanted);
}

// tests/xpath_cases.txt has random documents and expressions with the answers of libxml2 2.14.6.
void same_as_libxml(Fixture &) {
    std::ifstream file(UGARIT_TEST_SOURCE_DIR "/xpath_cases.txt", std::ios::binary);
    std::string line, text;
    std::unique_ptr<xml::Document> document;
    std::size_t count = 0, wrong = 0;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto tab = line.find('\t');
        if (line.starts_with("D\t")) {
            text = line.substr(2);
            document = std::make_unique<xml::Document>();
            CHECK(document->parse(text, true).ok());
            continue;
        }
        const auto expression = line.substr(0, tab), kind = line.substr(tab + 1U, 1U), wanted = line.substr(tab + 3U);
        xml::Path path;
        xml::Result result;
        auto status = path.parse("declare namespace p = 'urn:p'; " + expression);
        if (status.ok()) status = path.run(*document, 1U, result);
        bool good = status.ok();
        std::string got = status.message;
        if (good && kind == "B") {
            const auto *yes = std::get_if<bool>(&result);
            good = yes && *yes == (wanted == "1");
        } else if (good && kind == "N") {
            const auto *number = std::get_if<double>(&result);
            const double expected = wanted == "NaN" ? std::nan("") : wanted == "Infinity" ? HUGE_VAL : wanted == "-Infinity" ? -HUGE_VAL : std::stod(wanted);
            good = number && (std::isnan(expected) ? std::isnan(*number) : *number == expected);
        } else if (good && kind == "S") {
            const auto *found = std::get_if<std::string>(&result);
            good = found && *found == wanted;
        } else if (good) {
            const auto *nodes = std::get_if<xml::Nodes>(&result);
            std::string all;
            for (std::size_t i = 0; nodes && i < nodes->size(); ++i) all += (i == 0U ? "" : "\x1f") + std::string(document->nodes()[(*nodes)[i]].name) + ":" + document->value_of((*nodes)[i]);
            good = nodes && all == wanted;
            got = all;
        }
        if (status.ok() && kind != "L") got = xml::to_text(*document, result);
        ++count;
        if (!good && ++wrong < 15U) std::cerr << text << "\n  " << expression << "\n  -> " << got << "\n  not " << wanted << "\n";
    }
    CHECK(count == 3000U && wrong == 0U);
}

void functions(Fixture &) {
    Server s;
    const auto text = [](const char *value) { return Value{std::string(value)}; };
    const Value null{std::monostate{}};
    is(s, "xmlelement(name a)", text("<a/>"));
    is(s, "xmlelement(name a, xmlattributes(1 AS x, 'q\"<' AS y, NULL AS z), 'a & b', 2, xmlelement(name \"B c\", true))", text("<a x=\"1\" y=\"q&quot;&lt;\">a &amp; b2<B_x0020_c>true</B_x0020_c></a>"));
    is(s, "xmlforest(1 AS a, NULL AS b, '<' AS c)", text("<a>1</a><c>&lt;</c>"));
    is(s, "xmlconcat('<a/>', NULL, xmlcomment('hi'), xmlpi(name go, 'now'))", text("<a/><!--hi--><?go now?>"));
    is(s, "xmlconcat('<?xml version=\"1.0\"?><a/>', '<b/>')", text("<a/><b/>"));
    is(s, "xmlserialize(document xmlparse(content '<a> x </a>') AS text)", text("<a> x </a>"));
    is(s, "xmlelement(name a, cast('<b/>' AS xml), '<b/>', coalesce(NULL, xmlcomment('c')), CASE WHEN 1 = 1 THEN xmlpi(name p) END)", text("<a><b/>&lt;b/&gt;<!--c--><?p?></a>"));
    is(s, "xmlquery('//b' PASSING '<a><b>1</b><c><b x=\"2\"/></c></a>' RETURNING CONTENT)", text("<b>1</b><b x=\"2\"/>"));
    is(s, "xmlquery('//z' PASSING '<a/>')", null);
    is(s, "xmlquery('declare namespace q = \"u\"; /q:a/q:b' PASSING '<p:a xmlns:p=\"u\" xmlns=\"v\"><p:b><c/></p:b></p:a>')", text("<p:b xmlns:p=\"u\" xmlns=\"v\"><c/></p:b>"));
    is(s, "xmlquery('declare default element namespace \"v\"; //c/@k' PASSING '<a xmlns=\"v\"><c k=\"1 &lt; 2\"/></a>')", text("1 &lt; 2"));
    is(s, "xmlexists('//b[. > 5]' PASSING BY REF '<a><b>1</b><b>7</b></a>')", Value{true});
    is(s, "xmlexists('//b[. > 9]' PASSING '<a><b>1</b><b>7</b></a>')", Value{false});
    is(s, "xmlexists('//b' PASSING NULL)", null);
    is(s, "xpath_string('<a><b>x</b></a>', 'concat(//b, \"!\")')", text("x!"));
    is(s, "xpath_number('<a><b>1.5</b><b>2</b></a>', 'sum(//b)')", Value{3.5});
    is(s, "xpath_boolean('<a><b/></a>', '/a/b')", Value{true});
    is(s, "xml_is_well_formed('<a>')", Value{false});
    is(s, "xml_is_well_formed('text<a/>')", Value{true});
    is(s, "xml_is_well_formed_document('text<a/>')", Value{false});
    for (const char *wrong : {"xmlparse(document '<a/><b/>')", "xmlparse(content '<a')", "cast('<a>&nbsp;</a>' AS xml)", "xmlcomment('a--b')", "xmlpi(name xml, 'x')", "xmlpi(name a, 'x?>y')",
                              "xmlquery('//p:b' PASSING '<a/>')", "xmlquery('//b[' PASSING '<a/>')", "xmlquery('id(1)' PASSING '<a/>')", "xmlelement(name a, xmlattributes(1 + 1))", "xmlparse('<a/>')",
                              "xmlserialize(content '<a/>' AS bigint)"}) {
        s.refused("SELECT " + std::string(wrong), UGARIT_ERR_INVALID_ARG);
    }

    // A column of XML, and XMLAGG
    s.ok("CREATE ROW TABLE staff (id BIGINT PRIMARY KEY, dept BIGINT, name TEXT, pay DECIMAL(8,2), doc XML)");
    s.ok("INSERT INTO staff VALUES (1, 10, 'Ann & Co', '10.00', '<p><s>1</s></p>'), (2, 10, 'Bo', '9.50', NULL), (3, 20, 'Cy', '7.25', '<p><s>2</s><s>3</s></p>')");
    s.refused("INSERT INTO staff VALUES (4, 20, 'Di', NULL, '<p>')", UGARIT_ERR_INVALID_ARG);
    s.refused("INSERT INTO staff VALUES (4, 20, 'Di', NULL, 5)", UGARIT_ERR_INVALID_ARG);
    is(s, "data_type FROM information_schema.columns WHERE table_name = 'staff' AND column_name = 'doc'", text("XML"));
    same(s, "SELECT dept, xmlagg(xmlelement(name n, name) ORDER BY pay) FROM staff GROUP BY dept ORDER BY dept", "10|<n>Bo</n><n>Ann &amp; Co</n>|\n20|<n>Cy</n>|\n");
    same(s, "SELECT xmlagg(doc ORDER BY id DESC) FROM staff", "<p><s>2</s><s>3</s></p><p><s>1</s></p>|\n");
    same(s, "SELECT xmlagg(doc) FROM staff WHERE id > 5", "NULL|\n");
    same(s, "SELECT xmlelement(name all, (SELECT xmlagg(xmlforest(id, name) ORDER BY id) FROM staff WHERE dept = 20)), xmlelement(name one, (SELECT doc FROM staff WHERE id = 1), doc) FROM staff WHERE id = 3",
         "<all><id>3</id><name>Cy</name></all>|<one><p><s>1</s></p><p><s>2</s><s>3</s></p></one>|\n");
    same(s, "SELECT xmlelement(name x, d) FROM (SELECT xmlconcat(doc) AS d FROM staff WHERE id = 1) q", "<x><p><s>1</s></p></x>|\n");
    s.refused("SELECT xmlagg(name) FROM staff", UGARIT_ERR_INVALID_ARG);
    s.ok("CREATE VIEW v AS SELECT id, doc FROM staff");
    same(s, "SELECT xmlelement(name x, doc) FROM v WHERE id = 1", "<x><p><s>1</s></p></x>|\n");
    // The same with many rows, in threads
    s.ok("CREATE TABLE many (id BIGINT PRIMARY KEY, g BIGINT)");
    s.ok("INSERT INTO many SELECT n, n % 3 FROM generate_series(1, 30000) AS n");
    same(s, "SELECT g, length(x), xpath_number(x, 'count(i)'), xpath_string(x, 'i[last()]') FROM (SELECT g, xmlagg(xmlelement(name i, id) ORDER BY id) AS x FROM many GROUP BY g) q ORDER BY g",
         "0|116298|10000.000000|30000|\n1|116298|10000.000000|29998|\n2|116298|10000.000000|29999|\n");
}

void table_function(Fixture &) {
    Server s;
    const std::string orders = "'<o:orders xmlns:o=\"urn:o\"><o:order nr=\"7\"><o:day> 2026-05-01</o:day><o:sum>12.5</o:sum><o:item>A</o:item><o:item>B</o:item></o:order>"
                               "<o:order nr=\"8\"><o:sum>3</o:sum></o:order></o:orders>'";
    same(s, "SELECT * FROM xmltable(xmlnamespaces('urn:o' AS o), '/o:orders/o:order' PASSING " + orders +
                " COLUMNS n FOR ORDINALITY, nr BIGINT PATH '@nr', total DECIMAL(8,2) PATH 'o:sum', big DOUBLE PATH 'o:sum * 2', items XML PATH 'o:item', "
                "count BIGINT PATH 'count(o:item)', day TEXT PATH 'normalize-space(o:day)', none TEXT PATH 'o:x' DEFAULT 'no') AS t",
         "1|7|12.50|25.000000|<o:item xmlns:o=\"urn:o\">A</o:item><o:item xmlns:o=\"urn:o\">B</o:item>|2|2026-05-01|no|\n2|8|3.00|6.000000|NULL|0||no|\n");
    same(s, "SELECT a, k FROM xmltable(xmlnamespaces(DEFAULT 'u'), '/r/a' PASSING '<r xmlns=\"u\"><a k=\"1\">x</a></r>' COLUMNS a TEXT PATH '.', k BIGINT PATH '@k') AS q", "x|1|\n");
    s.ok("CREATE ROW TABLE docs (id BIGINT PRIMARY KEY, doc XML)");
    s.ok("INSERT INTO docs VALUES (1, '<r><v>5</v><v>6</v></r>'), (2, '<r/>'), (3, NULL)");
    same(s, "SELECT d.id, v FROM docs d, xmltable('//v' PASSING d.doc COLUMNS v BIGINT PATH '.') x WHERE v > 5", "1|6|\n");
    same(s, "SELECT d.id, x.w FROM docs d LEFT JOIN xmltable('//v' PASSING d.doc COLUMNS v BIGINT PATH '.') AS x(w) ON true ORDER BY d.id, x.w", "1|5|\n1|6|\n2|NULL|\n3|NULL|\n");
    same(s, "SELECT xmlelement(name y, x) FROM xmltable('//v[1]' PASSING '<r><v>5</v></r>' COLUMNS x XML PATH '.')", "<y><v>5</v></y>|\n");
    const auto wrong = [&](const std::string &rest) { s.refused("SELECT * FROM xmltable(" + rest + ") AS t", UGARIT_ERR_INVALID_ARG); };
    wrong("'//v' PASSING '<r><v>5</v><v>x</v></r>' COLUMNS v BIGINT PATH '.'");
    wrong("'/r' PASSING '<r><v>5</v><v>6</v></r>' COLUMNS v BIGINT PATH 'v'");
    wrong("'/r' PASSING '<r/>' COLUMNS v BIGINT PATH 'v' NOT NULL");
    wrong("'1 + 1' PASSING '<r/>' COLUMNS v BIGINT PATH 'v'");
    wrong("'/r' PASSING '<r/>' COLUMNS v BIGINT, v BIGINT");
    wrong("'/r' PASSING '<r>' COLUMNS v BIGINT");
}

// Files, addresses and entities stay out, and small documents cannot take much time or memory.
void attacks(Fixture &) {
    Server s;
    const auto begin = std::chrono::steady_clock::now();
    const auto refused = [&](const std::string &document) { s.refused("SELECT xpath_string('" + document + "', '/')", UGARIT_ERR_INVALID_ARG); };
    refused("<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>");
    refused("<!DOCTYPE a SYSTEM \"http://127.0.0.1/x.dtd\"><a/>");
    refused("<!DOCTYPE a [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;\">]><a>&b;</a>");
    refused("<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY % p SYSTEM \"file:///c:/x\"> %p;]><a/>");
    refused("<a>&x;</a>");
    refused("<a>&#0;</a>");
    refused("<a>&#xD800;</a>");
    refused("<a>&#99999999999;</a>");
    refused("<a b=\"1\" b=\"2\"/>");
    refused("<a xmlns:p=\"u\" xmlns:q=\"u\" p:b=\"1\" q:b=\"2\"/>");
    refused("<a b=\"<\"/>");
    refused("<a></b>");
    refused("<a/><!--");
    refused("<a><![CDATA[x</a>");
    refused("<p:a/>");
    refused("<a>]]></a>");
    refused("<A><a></A></a>");
    // XInclude is an element like any other.
    is(s, "xpath_string('<a><i xmlns=\"http://www.w3.org/2001/XInclude\" href=\"file:///etc/passwd\" parse=\"text\"/></a>', '/')", Value{std::string{}});
    // Deep, wide, and with many names of spaces
    std::string deep, many = "<a", spaces = "<a";
    for (int i = 0; i < 200000; ++i) deep += "<a>";
    s.refused("SELECT xpath_string('" + deep + "', '/')", UGARIT_ERR_LIMIT_EXCEEDED);
    for (int i = 0; i < 50000; ++i) many += " a" + std::to_string(i) + "=\"\"";
    is(s, "xpath_number('" + many + "/>', 'count(/a/@*)')", Value{50000.0});
    for (int i = 0; i < 20000; ++i) spaces += " xmlns:a" + std::to_string(i) + "=\"u\"";
    spaces += ">";
    for (int i = 0; i < 20000; ++i) spaces += "<a1:b/>";
    is(s, "xpath_number('" + spaces + "</a>', 'count(//*)')", Value{20001.0});
    // Expressions
    s.refused("SELECT xpath_string('<a/>', '" + std::string(100000, '(') + "')", UGARIT_ERR_INVALID_ARG);
    s.refused("SELECT xpath_string('<a/>', '" + std::string(100000, '-') + "')", UGARIT_ERR_INVALID_ARG);
    std::string sum = "1";
    for (int i = 0; i < 100000; ++i) sum += "+1";
    s.refused("SELECT xpath_string('<a/>', '" + sum + "')", UGARIT_ERR_INVALID_ARG);
    CHECK(std::chrono::steady_clock::now() - begin < std::chrono::seconds(60));

    // A search that would take hours stops at the time limit of the statement.
    std::string wide = "<a>";
    for (int i = 0; i < 20000; ++i) wide += "<b>1</b>";
    s.cfg.statement_timeout = std::chrono::milliseconds(1000);
    s.restart(true);
    const auto start = std::chrono::steady_clock::now();
    sql::QueryResult result;
    CHECK(!s.run("SELECT xpath_number('" + wide + "</a>', 'count(//b[count(//b[. = //b/following::b]) > 1])')", result).ok());
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(20));
}

} // namespace

int main(int argc, char **argv) {
    return run_case(argc, argv, {{"same_as_libxml", same_as_libxml}, {"functions", functions}, {"table_function", table_function}, {"attacks", attacks}});
}
