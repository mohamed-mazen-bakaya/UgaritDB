#include "pg_session.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>
#include <unordered_map>

namespace ugarit::connectors::pgproxy {

namespace {

std::string trim_copy(std::string_view sv) {
    std::size_t b = 0;
    while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
    std::size_t e = sv.size();
    while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(b, e - b));
}

std::string lower_copy(std::string_view sv) {
    std::string out(sv);
    for (char &c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string strip_leading_comments(std::string_view sv) {
    std::size_t pos = 0;
    while (pos < sv.size()) {
        while (pos < sv.size() && std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
        if (pos + 1 < sv.size() && sv[pos] == '-' && sv[pos + 1] == '-') {
            pos += 2;
            while (pos < sv.size() && sv[pos] != '\n') ++pos;
            continue;
        }
        if (pos + 1 < sv.size() && sv[pos] == '/' && sv[pos + 1] == '*') {
            pos += 2;
            while (pos + 1 < sv.size() && !(sv[pos] == '*' && sv[pos + 1] == '/')) ++pos;
            pos = (pos + 1 < sv.size()) ? (pos + 2) : sv.size();
            continue;
        }
        break;
    }
    return trim_copy(sv.substr(pos));
}

std::string unquote_ident(std::string_view sv) {
    std::string s = trim_copy(sv);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        return s.substr(1, s.size() - 2);
    }
    return lower_copy(s);
}

std::vector<std::string> split_sql_statements(std::string_view sql) {
    std::vector<std::string> out;
    std::string cur;
    bool in_sq = false;
    bool in_dq = false;
    int begin_depth = 0;

    auto upper_word_at = [&](std::size_t i) -> std::string {
        if (i > 0 && (std::isalnum(static_cast<unsigned char>(sql[i - 1])) || sql[i - 1] == '_')) return "";
        std::size_t j = i;
        while (j < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[j])) || sql[j] == '_')) ++j;
        if (j == i) return "";
        std::string w(sql.substr(i, j - i));
        for (char &c : w) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return w;
    };

    for (std::size_t i = 0; i < sql.size(); ++i) {
        const char ch = sql[i];
        if (in_sq) {
            cur.push_back(ch);
            if (ch == '\'' && i + 1 < sql.size() && sql[i + 1] == '\'') {
                cur.push_back(sql[++i]);
            } else if (ch == '\'') {
                in_sq = false;
            }
            continue;
        }
        if (in_dq) {
            cur.push_back(ch);
            if (ch == '"') in_dq = false;
            continue;
        }
        if (ch == '\'') {
            in_sq = true;
            cur.push_back(ch);
            continue;
        }
        if (ch == '"') {
            in_dq = true;
            cur.push_back(ch);
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(ch))) {
            const std::string w = upper_word_at(i);
            if (w == "BEGIN") {
                ++begin_depth;
            } else if (w == "END" && begin_depth > 0) {
                --begin_depth;
            }
        }
        if (ch == ';' && begin_depth == 0) {
            std::string trimmed = strip_leading_comments(cur);
            if (!trimmed.empty()) out.push_back(std::move(trimmed));
            cur.clear();
            continue;
        }
        cur.push_back(ch);
    }
    std::string tail = strip_leading_comments(cur);
    if (!tail.empty()) out.push_back(std::move(tail));
    return out;
}

std::optional<TableMeta> try_parse_create_table(std::string_view stmt) {
    const std::string low = lower_copy(stmt);
    std::size_t pos = 0;
    auto next_tok = [&](std::string &tok) -> bool {
        while (pos < low.size() && std::isspace(static_cast<unsigned char>(low[pos]))) ++pos;
        if (pos >= low.size()) return false;
        const std::size_t b = pos;
        while (pos < low.size() && !std::isspace(static_cast<unsigned char>(low[pos])) && low[pos] != '(') ++pos;
        tok = std::string(stmt.substr(b, pos - b));
        return !tok.empty();
    };
    std::string t0, t1;
    if (!next_tok(t0) || lower_copy(t0) != "create") return std::nullopt;
    if (!next_tok(t1)) return std::nullopt;

    std::string kind = "COLUMN";
    std::string t2;
    if (lower_copy(t1) == "row" || lower_copy(t1) == "column") {
        kind = (lower_copy(t1) == "row") ? "ROW" : "COLUMN";
        if (!next_tok(t2) || lower_copy(t2) != "table") return std::nullopt;
    } else if (lower_copy(t1) != "table") {
        return std::nullopt;
    }

    std::string tname;
    if (!next_tok(tname)) return std::nullopt;
    if (lower_copy(tname) == "if") {
        std::string n1, n2;
        if (!next_tok(n1) || !next_tok(n2) || !next_tok(tname)) return std::nullopt;
    }

    const std::size_t lp = stmt.find('(', pos);
    const std::size_t rp = stmt.rfind(')');
    if (lp == std::string_view::npos || rp == std::string_view::npos || rp <= lp) return std::nullopt;

    TableMeta meta;
    meta.name = unquote_ident(tname);
    meta.storage_kind = kind;

    std::string_view body = stmt.substr(lp + 1, rp - lp - 1);
    std::size_t cur = 0;
    int paren = 0;
    bool in_sq = false;
    for (std::size_t i = 0; i <= body.size(); ++i) {
        const bool at_end = (i == body.size());
        const char ch = at_end ? ',' : body[i];
        if (!at_end) {
            if (ch == '\'') in_sq = !in_sq;
            else if (!in_sq && ch == '(') ++paren;
            else if (!in_sq && ch == ')' && paren > 0) --paren;
        }
        if ((ch == ',' && !in_sq && paren == 0) || at_end) {
            std::string item = trim_copy(body.substr(cur, i - cur));
            cur = i + 1;
            if (item.empty()) continue;
            std::istringstream iss(item);
            std::string cname, ctype;
            iss >> cname >> ctype;
            const std::string clow = lower_copy(cname);
            if (clow == "primary" || clow == "constraint" || clow == "unique" || clow == "foreign" || clow == "check") {
                continue;
            }
            const std::string tlow = lower_copy(ctype);
            TableColumnMeta col;
            col.name = unquote_ident(cname);
            col.data_type = tlow.empty() ? "text" : tlow;
            if (tlow.find("int") != std::string::npos) {
                col.pg_oid = 20;
                col.pg_len = 8;
            } else if (tlow.find("double") != std::string::npos || tlow.find("float") != std::string::npos || tlow.find("real") != std::string::npos) {
                col.pg_oid = 701;
                col.pg_len = 8;
            } else if (tlow.find("bool") != std::string::npos) {
                col.pg_oid = 16;
                col.pg_len = 1;
            } else {
                col.pg_oid = 25;
                col.pg_len = -1;
            }
            meta.columns.push_back(std::move(col));
        }
    }
    return meta;
}

std::optional<std::string> try_parse_drop_table(std::string_view stmt) {
    std::istringstream iss{std::string(stmt)};
    std::string a, b, c;
    iss >> a >> b >> c;
    if (lower_copy(a) == "drop" && lower_copy(b) == "table" && !c.empty()) {
        if (lower_copy(c) == "if") {
            std::string d, e;
            iss >> d >> e;
            if (!e.empty()) return unquote_ident(e);
            return std::nullopt;
        }
        return unquote_ident(c);
    }
    return std::nullopt;
}

std::string format_param_literal(const std::optional<std::string> &val) {
    if (!val.has_value()) return "NULL";
    const std::string &s = *val;
    bool is_num = !s.empty();
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char ch = s[i];
        if (i == 0 && (ch == '-' || ch == '+')) {
            if (s.size() == 1) is_num = false;
            continue;
        }
        if (!std::isdigit(static_cast<unsigned char>(ch)) && ch != '.') {
            is_num = false;
            break;
        }
    }
    if (is_num) return s;
    std::string out = "'";
    for (char ch : s) {
        if (ch == '\'') out += "''";
        else out.push_back(ch);
    }
    out.push_back('\'');
    return out;
}

std::string substitute_pg_params(std::string_view sql, const std::vector<std::optional<std::string>> &params) {
    std::string out;
    out.reserve(sql.size() + 32);
    bool in_sq = false;
    for (std::size_t i = 0; i < sql.size(); ++i) {
        const char ch = sql[i];
        if (in_sq) {
            out.push_back(ch);
            if (ch == '\'' && i + 1 < sql.size() && sql[i + 1] == '\'') out.push_back(sql[++i]);
            else if (ch == '\'') in_sq = false;
            continue;
        }
        if (ch == '\'') {
            in_sq = true;
            out.push_back(ch);
            continue;
        }
        if (ch == '$' && i + 1 < sql.size() && std::isdigit(static_cast<unsigned char>(sql[i + 1]))) {
            std::size_t j = i + 1;
            std::size_t idx = 0;
            while (j < sql.size() && std::isdigit(static_cast<unsigned char>(sql[j]))) {
                idx = idx * 10 + static_cast<std::size_t>(sql[j] - '0');
                ++j;
            }
            if (idx >= 1 && idx <= params.size()) {
                out += format_param_literal(params[idx - 1]);
                i = j - 1;
                continue;
            }
        }
        out.push_back(ch);
    }
    return out;
}

struct PreparedStmt {
    std::string sql;
    std::vector<std::uint32_t> param_oids;
};

struct Portal {
    std::string bound_sql;
};

bool read_startup_packet(SocketHandle sock, std::map<std::string, std::string> &params) {
    for (;;) {
        std::uint8_t len_buf[4]{};
        if (!recv_all(sock, len_buf, 4)) return false;
        const std::uint32_t len = read_u32_be(len_buf);
        if (len < 8 || len > kMaxPgMessageBytes) return false;
        std::vector<std::uint8_t> body(len - 4);
        if (!recv_all(sock, body.data(), body.size())) return false;
        const std::uint32_t code = read_u32_be(body.data());
        if (code == 80877103U) { // SSLRequest
            const std::uint8_t no_ssl = 'N';
            if (!send_all(sock, &no_ssl, 1)) return false;
            continue;
        }
        if (code == 80877102U) { // CancelRequest
            return false;
        }
        if (code != 196608U) { // Protocol 3.0
            return false;
        }
        std::size_t pos = 4;
        while (pos < body.size()) {
            const char *k = reinterpret_cast<const char *>(body.data() + pos);
            const std::size_t klen = strnlen(k, body.size() - pos);
            pos += klen + 1;
            if (klen == 0 || pos >= body.size()) break;
            const char *v = reinterpret_cast<const char *>(body.data() + pos);
            const std::size_t vlen = strnlen(v, body.size() - pos);
            pos += vlen + 1;
            params[std::string(k, klen)] = std::string(v, vlen);
        }
        return true;
    }
}

bool read_frontend_message(SocketHandle sock, char &out_tag, std::vector<std::uint8_t> &out_body) {
    std::uint8_t hdr[5]{};
    if (!recv_all(sock, hdr, 5)) return false;
    out_tag = static_cast<char>(hdr[0]);
    const std::uint32_t len = read_u32_be(hdr + 1);
    if (len < 4 || len > kMaxPgMessageBytes) return false;
    out_body.resize(len - 4);
    if (!out_body.empty() && !recv_all(sock, out_body.data(), out_body.size())) return false;
    return true;
}

std::string read_cstr_at(const std::vector<std::uint8_t> &buf, std::size_t &pos) {
    if (pos >= buf.size()) return {};
    const char *p = reinterpret_cast<const char *>(buf.data() + pos);
    const std::size_t n = strnlen(p, buf.size() - pos);
    std::string s(p, n);
    pos += (n < buf.size() - pos) ? (n + 1) : n;
    return s;
}

} // namespace

void MetadataCache::record_create_table(const TableMeta &tbl) {
    std::lock_guard<std::mutex> lk(mu_);
    tables_[tbl.name] = tbl;
}

void MetadataCache::record_drop_table(const std::string &name) {
    std::lock_guard<std::mutex> lk(mu_);
    tables_.erase(name);
}

std::vector<TableMeta> MetadataCache::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<TableMeta> out;
    out.reserve(tables_.size());
    for (const auto &kv : tables_) out.push_back(kv.second);
    return out;
}

namespace {

class SessionRunner {
public:
    SessionRunner(SocketHandle sock, ugarit_client_t *client, std::string user, std::string db, MetadataCache &meta)
        : sock_(sock), client_(client), user_(std::move(user)), db_(std::move(db)), meta_(meta) {}

    bool execute_statement(std::string_view raw_stmt, bool send_row_desc, bool send_cmd_tag, bool &ok_out) {
        ok_out = true;
        const std::string stmt = strip_leading_comments(raw_stmt);
        if (stmt.empty()) {
            return send_empty_query(sock_);
        }
        const std::string low = lower_copy(stmt);

        if (low.rfind("set ", 0) == 0 || low.rfind("reset ", 0) == 0 ||
            low.rfind("discard ", 0) == 0 || low.rfind("deallocate ", 0) == 0 ||
            low.rfind("unlisten ", 0) == 0) {
            return send_cmd_tag ? send_command_complete(sock_, "SET") : true;
        }
        std::string exec_stmt = stmt;
        const std::string command = low.substr(0, low.find_first_not_of("abcdefghijklmnopqrstuvwxyz_"));
        const bool is_begin = (command == "begin" || command == "start");
        const bool is_commit = (command == "commit" || command == "end");
        const bool is_rollback_to = (command == "rollback" && low.find(" to ") != std::string::npos);
        const bool is_rollback = (!is_rollback_to && (command == "rollback" || command == "abort"));
        const bool is_savepoint = (command == "savepoint");
        const bool is_release = (command == "release");
        if (command == "end") exec_stmt = "COMMIT";
        else if (command == "abort") exec_stmt = "ROLLBACK";

        if (low.rfind("show ", 0) == 0) {
            const std::string param = trim_copy(low.substr(5));
            std::string val = "on";
            if (param == "server_version") val = "16.0 (Ugarit-DBMS v1.0.0)";
            else if (param == "server_version_num") val = "160000";
            else if (param == "search_path") val = "public";
            else if (param == "transaction_isolation" || param == "default_transaction_isolation") val = "repeatable read";
            else if (param == "client_encoding" || param == "server_encoding") val = "UTF8";
            else if (param == "max_identifier_length") val = "63";
            if (send_row_desc && !send_row_description(sock_, {{param, 25, -1}})) return false;
            if (!send_data_row(sock_, {val})) return false;
            return send_cmd_tag ? send_command_complete(sock_, "SELECT 1") : true;
        }

        if (low.find(" from ") == std::string::npos && low.rfind("select ", 0) == 0) {
            if (low.find("version()") != std::string::npos) {
                return emit_single_row("version", "PostgreSQL 16.0 (Ugarit-DBMS v1.0.0)", 25, -1, send_row_desc, send_cmd_tag);
            }
            if (low.find("current_database()") != std::string::npos) {
                return emit_single_row("current_database", db_, 25, -1, send_row_desc, send_cmd_tag);
            }
            if (low.find("current_schema") != std::string::npos) {
                return emit_single_row("current_schema", "public", 25, -1, send_row_desc, send_cmd_tag);
            }
            if (low.find("current_user") != std::string::npos || low.find("session_user") != std::string::npos) {
                return emit_single_row("current_user", user_, 25, -1, send_row_desc, send_cmd_tag);
            }
            if (low == "select 1" || low == "select 1 as ok") {
                return emit_single_row("ok", "1", 20, 8, send_row_desc, send_cmd_tag);
            }
        }

        if (low.find("pg_catalog") != std::string::npos ||
            low.find("pg_database") != std::string::npos ||
            low.find("pg_namespace") != std::string::npos ||
            low.find("pg_class") != std::string::npos ||
            low.find("pg_attribute") != std::string::npos ||
            low.find("pg_type") != std::string::npos ||
            low.find("pg_roles") != std::string::npos ||
            low.find("pg_settings") != std::string::npos ||
            low.find("information_schema") != std::string::npos) {
            return handle_metadata_query(low, send_row_desc, send_cmd_tag);
        }

        ugarit_result_t *res = nullptr;
        const ugarit_status_t st = ugarit_client_execute(client_, exec_stmt.c_str(), exec_stmt.size(), &res);
        if (st != UGARIT_OK) {
            ok_out = false;
            if (is_commit || is_rollback) {
                tx_status_ = 'I';
            } else if (tx_status_ == 'T') {
                tx_status_ = 'E';
            }
            std::uint32_t detail = 0;
            char err_buf[512]{};
            ugarit_client_last_error(client_, &detail, err_buf, sizeof(err_buf));
            std::string msg = err_buf[0] ? std::string(err_buf) : ("Ugarit error code " + std::to_string(st));
            if (res) ugarit_result_free(res);
            return send_error_response(sock_, "ERROR", map_ugarit_status_to_sqlstate(st), msg);
        }
        if (is_begin || is_rollback_to) tx_status_ = 'T';
        else if (is_commit || is_rollback) tx_status_ = 'I';

        if (auto ct = try_parse_create_table(stmt)) {
            meta_.record_create_table(*ct);
        } else if (auto dt = try_parse_drop_table(stmt)) {
            meta_.record_drop_table(*dt);
        }

        const std::size_t ncols = res ? ugarit_result_column_count(res) : 0;
        const std::size_t nrows = res ? ugarit_result_row_count(res) : 0;
        const std::uint64_t affected = res ? ugarit_result_affected_rows(res) : 0;

        bool io_ok = true;
        if (ncols > 0) {
            if (send_row_desc) {
                std::vector<PgColumnDesc> cols;
                cols.reserve(ncols);
                for (std::size_t c = 0; c < ncols; ++c) {
                    const char *cname = ugarit_result_column_name(res, c);
                    const PgOidInfo oi = map_ugarit_col_to_pg(ugarit_result_column_type(res, c));
                    cols.push_back({cname ? cname : ("col_" + std::to_string(c)), oi.oid, oi.size});
                }
                io_ok = send_row_description(sock_, cols);
            }
            for (std::size_t r = 0; io_ok && r < nrows; ++r) {
                std::vector<std::optional<std::string>> fields;
                fields.reserve(ncols);
                for (std::size_t c = 0; c < ncols; ++c) {
                    const std::uint8_t vt = ugarit_result_value_type(res, r, c);
                    if (vt == UGARIT_VAL_NULL) {
                        fields.push_back(std::nullopt);
                    } else if (vt == UGARIT_VAL_INT64) {
                        std::int64_t iv = 0;
                        ugarit_result_get_int64(res, r, c, &iv);
                        fields.push_back(std::to_string(iv));
                    } else if (vt == UGARIT_VAL_DOUBLE) {
                        double dv = 0.0;
                        ugarit_result_get_double(res, r, c, &dv);
                        std::ostringstream oss;
                        oss << dv;
                        fields.push_back(oss.str());
                    } else if (vt == UGARIT_VAL_BOOL) {
                        int bv = 0;
                        ugarit_result_get_bool(res, r, c, &bv);
                        fields.push_back(bv ? "t" : "f");
                    } else {
                        const char *txt = nullptr;
                        std::size_t tlen = 0;
                        ugarit_result_get_text(res, r, c, &txt, &tlen);
                        fields.push_back(txt ? std::string(txt, tlen) : std::string());
                    }
                }
                io_ok = send_data_row(sock_, fields);
            }
            if (io_ok && send_cmd_tag) {
                io_ok = send_command_complete(sock_, "SELECT " + std::to_string(nrows));
            }
        } else {
            if (send_cmd_tag) {
                std::string tag = "OK";
                if (is_begin) tag = "BEGIN";
                else if (is_commit) tag = "COMMIT";
                else if (is_rollback || is_rollback_to) tag = "ROLLBACK";
                else if (is_savepoint) tag = "SAVEPOINT";
                else if (is_release) tag = "RELEASE";
                else if (low.rfind("insert ", 0) == 0) tag = "INSERT 0 " + std::to_string(affected);
                else if (low.rfind("update ", 0) == 0) tag = "UPDATE " + std::to_string(affected);
                else if (low.rfind("delete ", 0) == 0) tag = "DELETE " + std::to_string(affected);
                else if (low.rfind("create ", 0) == 0) tag = "CREATE";
                else if (low.rfind("drop ", 0) == 0) tag = "DROP";
                else if (low.rfind("alter ", 0) == 0) tag = "ALTER";
                io_ok = send_command_complete(sock_, tag);
            }
        }
        if (res) ugarit_result_free(res);
        return io_ok;
    }

    char tx_status() const noexcept { return tx_status_; }

private:
    bool emit_single_row(std::string col, std::string val, std::uint32_t oid, std::int16_t sz,
                         bool send_row_desc, bool send_cmd_tag) {
        if (send_row_desc && !send_row_description(sock_, {{std::move(col), oid, sz}})) return false;
        if (!send_data_row(sock_, {std::move(val)})) return false;
        return send_cmd_tag ? send_command_complete(sock_, "SELECT 1") : true;
    }

    bool handle_metadata_query(const std::string &low, bool send_row_desc, bool send_cmd_tag) {
        std::vector<PgColumnDesc> cols;
        std::vector<std::vector<std::optional<std::string>>> rows;

        if (low.find("information_schema.schemata") != std::string::npos) {
            cols = {{"catalog_name", 25, -1}, {"schema_name", 25, -1}, {"schema_owner", 25, -1}};
            rows = {{db_, std::string("public"), user_}};
        } else if (low.find("pg_namespace") != std::string::npos) {
            cols = {{"oid", 20, 8}, {"nspname", 25, -1}, {"nspowner", 20, 8}};
            rows = {{std::string("2200"), std::string("public"), std::string("10")}};
        } else if (low.find("pg_database") != std::string::npos) {
            cols = {{"oid", 20, 8}, {"datname", 25, -1}, {"encoding", 20, 8}, {"datcollate", 25, -1}};
            rows = {{std::string("1"), db_, std::string("6"), std::string("en_US.UTF-8")}};
        } else if (low.find("information_schema.tables") != std::string::npos) {
            cols = {
                {"table_catalog", 25, -1}, {"table_schema", 25, -1},
                {"table_name", 25, -1}, {"table_type", 25, -1},
            };
            for (const auto &t : meta_.snapshot()) {
                rows.push_back({db_, std::string("public"), t.name, std::string("BASE TABLE")});
            }
        } else if (low.find("information_schema.columns") != std::string::npos) {
            cols = {
                {"table_catalog", 25, -1}, {"table_schema", 25, -1},
                {"table_name", 25, -1}, {"column_name", 25, -1},
                {"ordinal_position", 20, 8}, {"data_type", 25, -1},
            };
            for (const auto &t : meta_.snapshot()) {
                for (std::size_t i = 0; i < t.columns.size(); ++i) {
                    rows.push_back({db_, std::string("public"), t.name, t.columns[i].name, std::to_string(i + 1), t.columns[i].data_type});
                }
            }
        } else if (low.find("pg_class") != std::string::npos) {
            cols = {{"oid", 20, 8}, {"relname", 25, -1}, {"relnamespace", 20, 8}, {"relkind", 25, -1}};
            const auto tbls = meta_.snapshot();
            for (std::size_t i = 0; i < tbls.size(); ++i) {
                rows.push_back({std::to_string(16384 + i), tbls[i].name, std::string("2200"), std::string("r")});
            }
        } else {
            cols = {{"name", 25, -1}, {"value", 25, -1}};
        }

        if (send_row_desc && !send_row_description(sock_, cols)) return false;
        for (const auto &r : rows) {
            if (!send_data_row(sock_, r)) return false;
        }
        return send_cmd_tag ? send_command_complete(sock_, "SELECT " + std::to_string(rows.size())) : true;
    }

    SocketHandle sock_;
    ugarit_client_t *client_;
    std::string user_;
    std::string db_;
    MetadataCache &meta_;
    char tx_status_ = 'I';
};

} // namespace

void handle_pg_client(SocketHandle sock, const UpstreamConfig &upstream, MetadataCache &meta_cache, std::uint32_t conn_id) {
    std::map<std::string, std::string> startup;
    if (!read_startup_packet(sock, startup)) {
        close_socket(sock);
        return;
    }

    const std::string user = startup.count("user") ? startup["user"] : "operator";
    const std::string db = startup.count("database") ? startup["database"] : "ugarit";

    if (!send_auth_cleartext(sock)) {
        close_socket(sock);
        return;
    }

    char tag = 0;
    std::vector<std::uint8_t> body;
    if (!read_frontend_message(sock, tag, body) || tag != 'p') {
        send_error_response(sock, "FATAL", "28P01", "Expected PasswordMessage");
        close_socket(sock);
        return;
    }
    std::size_t ppos = 0;
    std::string password = read_cstr_at(body, ppos);

    ugarit_connect_options_t opts{};
    opts.host = upstream.host.c_str();
    opts.port = upstream.port;
    opts.ca_file = upstream.ca_file.c_str();
    opts.client_cert_file = upstream.client_cert_file.empty() ? nullptr : upstream.client_cert_file.c_str();
    opts.client_key_file = upstream.client_key_file.empty() ? nullptr : upstream.client_key_file.c_str();
    opts.username = user.c_str();
    opts.password = password.c_str();
    opts.alpn_protocol = upstream.alpn_protocol.c_str();

    ugarit_client_t *client = nullptr;
    const ugarit_status_t cst = ugarit_client_connect(&opts, &client);
    std::fill(password.begin(), password.end(), '\0');
    password.clear();

    if (cst != UGARIT_OK || client == nullptr) {
        std::string msg = "Authentication or TLS connection to Ugarit-DBMS failed (code=" + std::to_string(cst) + ")";
        if (client != nullptr) {
            std::uint32_t detail = 0;
            char err_buf[512]{};
            ugarit_client_last_error(client, &detail, err_buf, sizeof(err_buf));
            if (err_buf[0] != '\0') {
                msg += ": ";
                msg += err_buf;
            }
            ugarit_client_close(client);
        }
        send_error_response(sock, "FATAL", "28P01", msg);
        close_socket(sock);
        return;
    }

    bool ok = send_auth_ok(sock) &&
              send_parameter_status(sock, "server_version", "16.0 (Ugarit-DBMS v1.0.0)") &&
              send_parameter_status(sock, "server_encoding", "UTF8") &&
              send_parameter_status(sock, "client_encoding", "UTF8") &&
              send_parameter_status(sock, "DateStyle", "ISO, MDY") &&
              send_parameter_status(sock, "TimeZone", "UTC") &&
              send_parameter_status(sock, "standard_conforming_strings", "on") &&
              send_parameter_status(sock, "integer_datetimes", "on") &&
              send_backend_key_data(sock, conn_id, 0x55474152U) &&
              send_ready_for_query(sock, 'I');

    SessionRunner runner(sock, client, user, db, meta_cache);
    std::unordered_map<std::string, PreparedStmt> stmts;
    std::unordered_map<std::string, Portal> portals;

    bool discard_until_sync = false;
    while (ok && read_frontend_message(sock, tag, body)) {
        if (tag == 'X') {
            break;
        }
        if (discard_until_sync && tag != 'S') continue;
        if (tag == 'Q') {
            std::size_t pos = 0;
            const std::string qsql = read_cstr_at(body, pos);
            const auto parts = split_sql_statements(qsql);
            if (parts.empty()) {
                ok = send_empty_query(sock) && send_ready_for_query(sock, runner.tx_status());
            } else {
                for (const auto &part : parts) {
                    bool stmt_ok = true;
                    if (!runner.execute_statement(part, true, true, stmt_ok)) {
                        ok = false;
                        break;
                    }
                    if (!stmt_ok) break;
                }
                if (ok) ok = send_ready_for_query(sock, runner.tx_status());
            }
        } else if (tag == 'P') {
            std::size_t pos = 0;
            const std::string sname = read_cstr_at(body, pos);
            const std::string psql = read_cstr_at(body, pos);
            std::vector<std::uint32_t> oids;
            if (pos + 2 <= body.size()) {
                const std::uint16_t np = read_u16_be(body.data() + pos);
                pos += 2;
                for (std::uint16_t i = 0; i < np && pos + 4 <= body.size(); ++i) {
                    oids.push_back(read_u32_be(body.data() + pos));
                    pos += 4;
                }
            }
            stmts[sname] = PreparedStmt{psql, std::move(oids)};
            ok = send_parse_complete(sock);
        } else if (tag == 'B') {
            std::size_t pos = 0;
            const std::string pname = read_cstr_at(body, pos);
            const std::string sname = read_cstr_at(body, pos);
            if (pos + 2 <= body.size()) {
                const std::uint16_t nf = read_u16_be(body.data() + pos);
                pos += 2 + static_cast<std::size_t>(nf) * 2;
            }
            std::vector<std::optional<std::string>> params;
            if (pos + 2 <= body.size()) {
                const std::uint16_t np = read_u16_be(body.data() + pos);
                pos += 2;
                for (std::uint16_t i = 0; i < np && pos + 4 <= body.size(); ++i) {
                    const std::int32_t plen = read_i32_be(body.data() + pos);
                    pos += 4;
                    if (plen < 0) {
                        params.push_back(std::nullopt);
                    } else if (pos + static_cast<std::size_t>(plen) <= body.size()) {
                        params.push_back(std::string(reinterpret_cast<const char *>(body.data() + pos), static_cast<std::size_t>(plen)));
                        pos += static_cast<std::size_t>(plen);
                    }
                }
            }
            auto it = stmts.find(sname);
            if (it == stmts.end()) {
                ok = send_error_response(sock, "ERROR", "26000", "Prepared statement not found: " + sname);
            } else {
                portals[pname] = Portal{substitute_pg_params(it->second.sql, params)};
                ok = send_bind_complete(sock);
            }
        } else if (tag == 'D') {
            std::size_t pos = 0;
            const char kind = (pos < body.size()) ? static_cast<char>(body[pos++]) : 'S';
            const std::string name = read_cstr_at(body, pos);
            if (kind == 'S') {
                auto it = stmts.find(name);
                if (it == stmts.end()) {
                    ok = send_error_response(sock, "ERROR", "26000", "Prepared statement not found: " + name);
                } else {
                    ok = send_parameter_description(sock, it->second.param_oids) && send_no_data(sock);
                }
            } else {
                ok = send_no_data(sock);
            }
        } else if (tag == 'E') {
            std::size_t pos = 0;
            const std::string pname = read_cstr_at(body, pos);
            auto it = portals.find(pname);
            if (it == portals.end()) {
                ok = send_error_response(sock, "ERROR", "34000", "Portal not found: " + pname);
            } else {
                bool stmt_ok = true;
                ok = runner.execute_statement(it->second.bound_sql, true, true, stmt_ok);
                discard_until_sync = !stmt_ok;
            }
        } else if (tag == 'C') {
            std::size_t pos = 0;
            const char kind = (pos < body.size()) ? static_cast<char>(body[pos++]) : 'S';
            const std::string name = read_cstr_at(body, pos);
            if (kind == 'S') stmts.erase(name);
            else portals.erase(name);
            ok = send_close_complete(sock);
        } else if (tag == 'H') {
            // Flush: responses are already sent synchronously.
        } else if (tag == 'S') {
            discard_until_sync = false;
            ok = send_ready_for_query(sock, runner.tx_status());
        } else {
            ok = send_error_response(sock, "ERROR", "0A000", "Unsupported PGWire frontend message");
        }
    }

    ugarit_client_close(client);
    close_socket(sock);
}

} // namespace ugarit::connectors::pgproxy
