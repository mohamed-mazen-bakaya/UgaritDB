#include "governance.hpp"

#include "ugarit/dbms/sql.hpp"
#include "ugarit/libugarit.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <optional>
#include <vector>

namespace {

namespace sql = ugarit::dbms::sql;

using Row = std::vector<std::optional<std::string>>;
// Runs one statement. Without success the text is the error.
using Run = std::function<bool(const std::string &statement, std::vector<Row> &rows, std::string &error)>;

template <typename Number> bool parse_number(std::string_view text, Number &out) {
    const auto end = text.data() + text.size();
    const auto done = std::from_chars(text.data(), end, out);
    return done.ec == std::errc{} && done.ptr == end;
}

std::string quoted(const std::string &name) {
    std::string out = "\"";
    for (const char c : name) out.append(c == '"' ? 2U : 1U, c);
    return out + "\"";
}

std::string quoted_table(const std::string &name) {
    const auto dot = name.find('.');
    return dot == std::string::npos ? quoted(name) : quoted(name.substr(0U, dot)) + "." + quoted(name.substr(dot + 1U));
}

std::string json(const std::optional<std::string> &text) {
    if (!text) return "null";
    std::string out = "\"";
    for (const char c : *text) {
        const auto byte = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') out += '\\';
        if (byte >= 0x20U) {
            out += c;
            continue;
        }
        std::array<char, 8> code{};
        (void)std::snprintf(code.data(), code.size(), "\\u%04x", static_cast<unsigned>(byte));
        out += code.data();
    }
    return out + "\"";
}

struct Statement {
    std::string text;
    std::size_t line = 0;
};

// Semicolons in quotes and comments are no end.
std::vector<Statement> split(const std::string &script) {
    std::vector<Statement> out;
    std::string text;
    std::size_t line = 1, first = 0;
    const auto finish = [&] {
        if (first != 0U) out.push_back({text, first});
        text.clear();
        first = 0;
    };
    for (std::size_t i = 0; i < script.size();) {
        auto end = i + 1U;
        const auto rest = std::string_view(script).substr(i);
        bool comment = false;
        if (rest.starts_with("--")) {
            comment = true;
            end = std::min(script.find('\n', i), script.size());
        } else if (rest.starts_with("/*")) {
            comment = true;
            const auto close = script.find("*/", i + 2U);
            end = close == std::string::npos ? script.size() : close + 2U;
        } else if (script[i] == '\'' || script[i] == '"') { // A doubled quote is the end of one text and the begin of the next.
            const auto close = script.find(script[i], i + 1U);
            end = close == std::string::npos ? script.size() : close + 1U;
        }
        const auto part = script.substr(i, end - i);
        const bool space = part.find_first_not_of(" \t\r\n") == std::string::npos;
        if (part == ";") {
            finish();
        } else {
            if (first == 0U && !comment && !space) {
                first = line;
                text.clear(); // Comments before the statement
            }
            text += part;
        }
        line += static_cast<std::size_t>(std::count(part.begin(), part.end(), '\n'));
        i = end;
    }
    finish();
    return out;
}

bool of_governance(const sql::Statement &statement) {
    return std::holds_alternative<sql::CreateQualityRule>(statement) || std::holds_alternative<sql::DropQualityRule>(statement) || std::holds_alternative<sql::DefineDomain>(statement) ||
           std::holds_alternative<sql::DropDomain>(statement) || std::holds_alternative<sql::SetTableDomain>(statement);
}

class Tool {
public:
    Tool(const GovernanceOptions &options, Run run) : options_(options), run_(std::move(run)) {}

    int run(std::string_view action) {
        if (action == "report") return report();
        if (action == "check") return check();
        if (action == "unused") return unused();
        if (action == "export") return write_export();
        return apply();
    }

private:
    bool ok(const std::string &statement, std::vector<Row> &rows) {
        std::string error;
        rows.clear();
        if (run_(statement, rows, error)) return true;
        std::cerr << "ERROR: " << error << '\n';
        return false;
    }

    bool levels(std::vector<Row> &rows) { return ok("SELECT domain_name, level, level_name, next_level, missing FROM information_schema.data_maturity ORDER BY domain_name", rows); }

    // Objects that nobody used for so many days, and that nothing else needs
    int unused() {
        std::vector<Row> rows;
        const auto days = std::to_string(options_.days.value_or(90));
        if (!ok("SELECT object_type, object_name, table_name, size_bytes, unused_days, last_read, last_write FROM information_schema.object_usage "
                "WHERE needed_for IS NULL AND unused_days >= " + days + " ORDER BY size_bytes DESC, object_type, object_name, table_name", rows)) return 1;
        if (options_.json) std::cout << "{\"days\": " << days << ", \"objects\": [";
        const char *next = "\n  ";
        for (const auto &row : rows) {
            if (options_.json) {
                std::cout << next << "{\"type\": " << json(row[0]) << ", \"name\": " << json(row[1]) << ", \"table\": " << json(row[2]) << ", \"size_bytes\": " << row[3].value_or("null")
                          << ", \"unused_days\": " << row[4].value_or("null") << ", \"last_read\": " << json(row[5]) << ", \"last_write\": " << json(row[6]) << "}";
                next = ",\n  ";
                continue;
            }
            std::cout << *row[0] << '\t' << *row[1] << (row[2] ? " on " + *row[2] : std::string()) << '\t' << row[3].value_or("-") << " bytes\tunused for " << row[4].value_or("-") << " days\n";
        }
        if (options_.json) std::cout << "\n]}\n";
        else if (rows.empty()) std::cout << "Nothing was unused for " << days << " days\n";
        return 0;
    }

    int report() {
        std::vector<Row> domains, lines;
        if (!levels(domains) || !ok("SELECT domain_name, table_name, principle, status, detail FROM information_schema.governance ORDER BY domain_name, table_name, principle", lines)) return 1;
        if (options_.json) std::cout << "{\"domains\": [";
        bool next = false;
        for (const auto &domain : domains) {
            if (options_.json) {
                std::cout << (next ? ",\n  " : "\n  ") << "{\"name\": " << json(domain[0]) << ", \"level\": " << *domain[1] << ", \"level_name\": " << json(domain[2])
                          << ", \"next_level\": " << json(domain[3]) << ", \"missing\": " << json(domain[4]) << ", \"requirements\": [";
            } else {
                std::cout << *domain[0] << ": level " << *domain[1] << " (" << *domain[2] << ")\n";
                if (domain[3]) std::cout << "  For " << *domain[3] << " it needs " << domain[4].value_or("") << ".\n";
            }
            next = true;
            bool more = false;
            for (const auto &line : lines) {
                if (line[0] != domain[0]) continue;
                if (options_.json) {
                    std::cout << (more ? ",\n    " : "\n    ") << "{\"table\": " << json(line[1]) << ", \"principle\": " << json(line[2]) << ", \"status\": " << json(line[3]) << ", \"detail\": " << json(line[4]) << "}";
                } else {
                    std::cout << "  " << *line[3] << "\t" << line[1].value_or("-") << "\t" << *line[2] << (line[4] ? "\t" + *line[4] : "") << '\n';
                }
                more = true;
            }
            if (options_.json) std::cout << "]}";
        }
        if (options_.json) std::cout << "\n]}\n";
        else if (domains.empty()) std::cout << "No data domain\n";
        return 0;
    }

    int check() {
        std::vector<Row> rows;
        if (options_.run_quality && !ok("CHECK QUALITY", rows)) return 1;
        if (!levels(rows)) return 1;
        const int wanted = options_.min_level == 0 ? 3 : options_.min_level;
        bool any = false, good = true;
        for (const auto &row : rows) {
            if (!options_.domain.empty() && row[0] != options_.domain) continue;
            any = true;
            int level = 0;
            const bool enough = parse_number(*row[1], level) && level >= wanted;
            good = good && enough;
            std::cout << (enough ? "OK" : "FAILED") << '\t' << *row[0] << "\tlevel " << *row[1] << " (" << *row[2] << ")";
            if (!enough) std::cout << ", level " << wanted << " is needed. For " << row[3].value_or("") << " it needs " << row[4].value_or("");
            std::cout << '\n';
        }
        if (!any) std::cerr << "ERROR: " << (options_.domain.empty() ? "No data domain" : "Unknown data domain " + options_.domain) << '\n';
        return any && good ? 0 : 1;
    }

    // In an order that also works for domains with guardrails: these come last.
    bool definitions(std::vector<std::string> &out) {
        std::vector<Row> rows;
        out.clear();
        if (!ok("SELECT definition FROM information_schema.data_domains ORDER BY domain_name", rows)) return false;
        for (const auto &row : rows) out.push_back(*row[0]);
        if (!ok("SELECT definition FROM information_schema.quality_rules ORDER BY table_name, rule_name", rows)) return false;
        for (const auto &row : rows) out.push_back(*row[0]);
        if (!ok("SELECT table_name, domain_name FROM information_schema.data_domain_tables ORDER BY table_name", rows)) return false;
        for (const auto &row : rows) out.push_back("ALTER TABLE " + quoted_table(*row[0]) + " SET DATA DOMAIN " + quoted(*row[1]));
        if (!ok("SELECT domain_name, guardrails FROM information_schema.data_domains WHERE guardrails <> 'NONE' ORDER BY domain_name", rows)) return false;
        for (const auto &row : rows) out.push_back("ALTER DATA DOMAIN " + quoted(*row[0]) + " GUARD " + *row[1]);
        return true;
    }

    int write_export() {
        std::vector<std::string> statements;
        if (!definitions(statements)) return 1;
        std::ofstream file;
        if (!options_.out_file.empty()) file.open(options_.out_file, std::ios::binary);
        std::ostream &out = options_.out_file.empty() ? std::cout : file;
        out << "-- Data domains, quality rules and guardrails of UgaritDB. The roles must exist before: ugarit-admin governance apply\n";
        for (const auto &statement : statements) out << statement << ";\n";
        out.flush();
        if (out) return 0;
        std::cerr << "ERROR: cannot write " << options_.out_file << '\n';
        return 1;
    }

    int apply() {
        std::ifstream file(options_.file, std::ios::binary);
        std::string script{std::istreambuf_iterator<char>(file), {}};
        if (!file) {
            std::cerr << "ERROR: cannot read " << options_.file << '\n';
            return 1;
        }
        if (script.starts_with("\xEF\xBB\xBF")) script.erase(0U, 3U);
        const auto statements = split(script);
        for (const auto &one : statements) {
            sql::Statement parsed;
            const auto status = sql::parse(one.text, parsed);
            if (status.ok() && of_governance(parsed)) continue;
            std::cerr << "ERROR: " << options_.file << " line " << one.line << ": "
                      << (status.ok() ? "Only statements for data domains and quality rules are allowed here" : status.message) << '\n';
            return 1;
        }
        std::vector<Row> rows;
        std::vector<std::string> before, after;
        if (!definitions(before) || !ok("BEGIN", rows)) return 1;
        const auto back = [&] {
            std::string ignored;
            (void)run_("ROLLBACK", rows, ignored);
            return 1;
        };
        for (const auto &one : statements) {
            std::string error;
            if (run_(one.text, rows, error)) continue;
            std::cerr << "ERROR: " << options_.file << " line " << one.line << ": " << error << "\nNothing was changed\n";
            return back();
        }
        if (!definitions(after)) return back();
        const auto show = [](char sign, const std::vector<std::string> &from, const std::vector<std::string> &other) {
            for (const auto &one : from) if (std::find(other.begin(), other.end(), one) == other.end()) std::cout << sign << ' ' << one << '\n';
        };
        show('-', before, after);
        show('+', after, before);
        const bool same = before == after;
        if (!ok(same || options_.dry_run ? "ROLLBACK" : "COMMIT", rows)) return back();
        std::cout << (same ? "No changes\n" : options_.dry_run ? "Dry run, nothing was changed\n" : "APPLY OK\n");
        return 0;
    }

    const GovernanceOptions &options_;
    Run run_;
};

template <typename Number> std::string number_text(Number number) {
    std::array<char, 64> text{};
    return {text.data(), std::to_chars(text.data(), text.data() + text.size(), number).ptr};
}

} // namespace

bool GovernanceOptions::take(int &place, int argc, char **argv) {
    const std::string_view arg = argv[place];
    const auto text = [&](std::string &out) {
        if (place + 1 >= argc) return false;
        out = argv[++place];
        return !out.empty();
    };
    const auto number = [&](auto &out, auto least, auto most) {
        std::string given;
        return text(given) && parse_number(given, out) && out >= least && out <= most;
    };
    if (arg == "--json") return json = true;
    if (arg == "--dry-run") return dry_run = true;
    if (arg == "--run-quality") return run_quality = true;
    if (arg == "--min-level") return number(min_level, 1, 5);
    if (arg == "--days") return number(days.emplace(), 0, 100'000);
    if (arg == "--domain") return text(domain);
    if (arg == "--host") return text(host);
    if (arg == "--port") return number(port, std::uint16_t{1}, std::uint16_t{65535});
    if (arg == "--timeout-ms") return number(timeout_ms, std::uint32_t{1}, UINT32_MAX);
    if (arg == "--ca") return text(ca_file);
    if (arg == "--cert") return text(cert_file);
    if (arg == "--key") return text(key_file);
    if (arg.starts_with("-") || !file.empty()) return false;
    file = arg;
    return !file.empty();
}

bool GovernanceOptions::fits(std::string_view action) const {
    if (days && action != "unused") return false;
    if (action != "unused" && action != "report" && action != "check" && action != "export" && action != "apply") return false;
    if ((json && action != "report" && action != "unused") || (dry_run && action != "apply") || ((run_quality || min_level != 0 || !domain.empty()) && action != "check")) return false;
    if (file.empty() == (action == "apply") || (port != 0U && ca_file.empty())) return false;
    return cert_file.empty() == key_file.empty();
}

int run_governance(std::string_view action, const GovernanceOptions &options, const std::string &user, const std::string &password) {
    ugarit_connect_options_t connect{};
    connect.host = options.host.c_str();
    connect.port = options.port;
    connect.ca_file = options.ca_file.c_str();
    connect.client_cert_file = options.cert_file.empty() ? nullptr : options.cert_file.c_str();
    connect.client_key_file = options.key_file.empty() ? nullptr : options.key_file.c_str();
    connect.username = user.c_str();
    connect.password = password.c_str();
    connect.io_timeout_ms = options.timeout_ms;
    ugarit_client_t *client = nullptr;
    if (const auto status = ugarit_client_connect(&connect, &client); status != UGARIT_OK || client == nullptr) {
        std::cerr << "ERROR: could not connect, code=" << status << '\n';
        return 1;
    }
    Tool tool(options, [&](const std::string &statement, std::vector<Row> &rows, std::string &error) {
        ugarit_result_t *result = nullptr;
        if (ugarit_client_execute(client, statement.data(), statement.size(), &result) != UGARIT_OK) {
            std::uint32_t detail = 0;
            std::array<char, 1025> message{};
            (void)ugarit_client_last_error(client, &detail, message.data(), message.size());
            error = message.data();
            return false;
        }
        for (std::size_t r = 0; r < ugarit_result_row_count(result); ++r) {
            auto &row = rows.emplace_back();
            for (std::size_t c = 0; c < ugarit_result_column_count(result); ++c) {
                auto &value = row.emplace_back();
                const auto type = ugarit_result_value_type(result, r, c);
                if (type == UGARIT_VAL_TEXT) {
                    const char *text = nullptr;
                    std::size_t length = 0;
                    if (ugarit_result_get_text(result, r, c, &text, &length) == UGARIT_OK) value.emplace(text, length);
                } else if (type == UGARIT_VAL_INT64) {
                    std::int64_t number = 0;
                    if (ugarit_result_get_int64(result, r, c, &number) == UGARIT_OK) value = number_text(number);
                }
            }
        }
        ugarit_result_free(result);
        return true;
    });
    const int code = tool.run(action);
    ugarit_client_close(client);
    return code;
}

int run_governance(std::string_view action, const GovernanceOptions &options, const ugarit::dbms::DatabaseConfig &config, std::uint64_t epoch,
                   const std::string &user, const std::string &password) {
    ugarit::dbms::Database db;
    const auto failed = [](const ugarit::framework::Status &status) {
        std::cerr << "ERROR: " << status.message << '\n';
        return 1;
    };
    auto status = db.open(config, nullptr, epoch);
    if (!status.ok()) return failed(status);
    int code = 1;
    {
        ugarit::dbms::SqlSession session;
        status = db.authenticate(user, password, session);
        if (status.ok()) {
            Tool tool(options, [&](const std::string &statement, std::vector<Row> &rows, std::string &error) {
                sql::QueryResult result;
                const auto done = db.execute_sql(session, statement, result);
                error = done.message;
                for (const auto &from : result.rows) {
                    auto &row = rows.emplace_back();
                    for (const auto &value : from) {
                        auto &to = row.emplace_back();
                        if (const auto *text = std::get_if<std::string>(&value)) to = *text;
                        else if (const auto *number = std::get_if<std::int64_t>(&value)) to = number_text(*number);
                    }
                }
                return done.ok();
            });
            code = tool.run(action);
        }
    }
    const auto closed = db.close();
    if (!status.ok()) return failed(status);
    return closed.ok() ? code : failed(closed);
}
