// What an operator sees: versions with known problems
#include "audit_server.hpp"
#include "dbtest_sql.hpp"

#include <filesystem>
#include <fstream>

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
        same(s, "SELECT name, status, problem_id FROM information_schema.components ORDER BY name", "OpenSSL UNCHECKED NULL \nUgarit-Framwork UNCHECKED NULL \nUgaritDB UNCHECKED NULL \nZstandard UNCHECKED NULL \n");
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
    same(s, "SELECT COUNT(*) FROM information_schema.components WHERE status = 'OK'", "4 \n");
    std::filesystem::remove(file);
    same(s, health, "FAILED \n");
}

} // namespace

int main(int argc, char **argv) { return run_case(argc, argv, {{"components", components}}); }
