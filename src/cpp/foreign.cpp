#include "foreign.hpp"

#include "csv.hpp"
#include "ugarit/framework/network.hpp"
#include "parquet.hpp"
#include "sql_table_meta.hpp"
#include "text_functions.hpp"

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>

namespace ugarit::dbms::foreign {
namespace {

using framework::ColumnType;
using framework::Status;
using sql::Value;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t format_version = 1U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status invalid(std::string message) { return error(UGARIT_ERR_INVALID_ARG, std::move(message)); }

void write_options(Bytes &out, const ForeignOptions &options) {
    sql_meta::write_u32(out, static_cast<std::uint32_t>(options.size()));
    for (const auto &[name, value] : options) {
        sql_meta::write_str(out, name);
        sql_meta::write_str(out, value);
    }
}

bool read_options(const Bytes &in, std::size_t &at, ForeignOptions &out) {
    std::uint32_t count = 0;
    if (!sql_meta::read_u32(in, at, count)) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        std::string name, value;
        if (!sql_meta::read_str(in, at, name) || !sql_meta::read_str(in, at, value)) return false;
        out.emplace_back(std::move(name), std::move(value));
    }
    return true;
}

Status damaged() { return error(UGARIT_ERR_CORRUPTION, "Invalid definition of a foreign table or server"); }

template <typename T>
Status load_entry(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &key, const std::string &missing, T &out) {
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, key, &found, &bytes);
    if (!status.ok()) return status;
    return found ? decode(bytes, out) : error(UGARIT_ERR_NOT_FOUND, missing);
}

struct Known {
    std::string_view name;
    bool required = false;
};

Status check_options(const ForeignOptions &options, std::span<const Known> known, std::string_view what) {
    for (std::size_t i = 0; i < options.size(); ++i) {
        const auto &name = options[i].first;
        if (std::ranges::find(known, name, &Known::name) == known.end()) {
            std::string names;
            for (const auto &one : known) names += (names.empty() ? "" : ", ") + std::string(one.name);
            return invalid(std::string(what) + " has no option " + name + (names.empty() ? "" : ". It has " + names));
        }
        if (std::any_of(options.begin(), options.begin() + static_cast<std::ptrdiff_t>(i), [&](const auto &other) { return other.first == name; })) return invalid("The option " + name + " is there twice");
    }
    for (const auto &one : known) {
        if (const auto *value = find(options, one.name); one.required && (value == nullptr || value->empty())) return invalid(std::string(what) + " needs the option " + std::string(one.name));
    }
    return Status::Ok();
}

bool is_file(std::string_view source) { return source == "csv" || source == "parquet"; }

bool is_true(const std::string *value) { return value != nullptr && (*value == "true" || *value == "on" || *value == "yes" || *value == "1"); }
bool is_choice(const std::string *value) { return value == nullptr || is_true(value) || *value == "false" || *value == "off" || *value == "no" || *value == "0"; }

Status resolve(const Settings &settings, const Table &table, std::filesystem::path &out) {
    return file_below("foreign_dir", settings.directory, *find(table.options, "filename"), out);
}

// A value that already has a type
Status from_value(const Request &request, std::size_t column, Value &&value, Value &out) {
    const auto &definition = request.schema.columns[column];
    const auto wrong = [&] { return invalid("The column " + definition.name + " of the foreign table has another type than its source"); };
    if (std::holds_alternative<std::monostate>(value)) {
        out = std::monostate{};
        return definition.nullable ? Status::Ok() : invalid("The column " + definition.name + " of the foreign table is NOT NULL, but its source has a NULL");
    }
    const auto logical = column < request.types.size() ? request.types[column].logical_type : sql::LogicalType::Native;
    switch (definition.type) {
    case ColumnType::INT64:
        if (!std::holds_alternative<std::int64_t>(value)) return wrong();
        break;
    case ColumnType::DOUBLE:
        if (const auto *whole = std::get_if<std::int64_t>(&value)) value = static_cast<double>(*whole);
        if (!std::holds_alternative<double>(value)) return wrong();
        break;
    case ColumnType::BOOL:
        if (!std::holds_alternative<bool>(value)) return wrong();
        break;
    case ColumnType::TEXT:
        if (logical == sql::LogicalType::Decimal && !std::holds_alternative<bool>(value)) break;
        if (const auto *text = std::get_if<std::string>(&value); text == nullptr) return wrong();
        else if (!framework::text::valid_utf8(*text)) return invalid("The column " + definition.name + " of the foreign table is no UTF-8 text");
        break;
    case ColumnType::BLOB:
        if (!std::holds_alternative<std::string>(value)) return wrong();
        break;
    }
    if (logical == sql::LogicalType::Native) {
        out = std::move(value);
        return Status::Ok();
    }
    const auto status = sql_meta::normalize_logical_value(request.types[column], value, out);
    if (auto *time = std::get_if<std::string>(&out); status.ok() && logical == sql::LogicalType::Timestamp && time != nullptr && time->find('.') != std::string::npos) {
        // The same moment is the same text from every source.
        time->erase(time->find_last_not_of('0') + 1U);
        if (time->ends_with('.')) time->pop_back();
    }
    return status.ok() ? status : error(status.code, "The column " + definition.name + " of the foreign table: " + status.message);
}

Status read_csv(const Settings &settings, const Request &request, const RowVisitor &visit) {
    std::filesystem::path path;
    auto status = resolve(settings, request.table, path);
    if (!status.ok()) return status;
    std::ifstream file(path, std::ios::binary);
    if (!file) return error(UGARIT_ERR_IO, "Cannot open the file " + *find(request.table.options, "filename"));
    const auto *delimiter = find(request.table.options, "delimiter");
    const auto *null = find(request.table.options, "null");
    const auto reader = std::make_unique<csv::Reader>(file, delimiter != nullptr ? (*delimiter)[0] : ',');
    std::vector<csv::Field> record;
    std::uint64_t number = 0;
    const auto next = [&](bool &end) -> Status {
        ++number;
        const auto at = " in record " + std::to_string(number) + " of the CSV file";
        switch (reader->next(record)) {
        case csv::Reader::Result::Record: end = false; return Status::Ok();
        case csv::Reader::Result::End: end = true; return Status::Ok();
        case csv::Reader::Result::OpenQuote: return invalid("A quote is not closed" + at);
        case csv::Reader::Result::TooLong: return error(UGARIT_ERR_LIMIT_EXCEEDED, "More than 64 MiB" + at);
        case csv::Reader::Result::Failed: break;
        }
        return error(UGARIT_ERR_IO, "Cannot read the CSV file");
    };

    const auto &names = request.table.columns;
    std::vector<std::size_t> place(names.size()); // Where a column stands in a record
    for (std::size_t c = 0; c < names.size(); ++c) place[c] = c;
    std::size_t width = names.size();
    bool end = false;
    if (is_true(find(request.table.options, "header"))) {
        status = next(end);
        if (!status.ok() || end) return status;
        width = record.size();
        for (std::size_t c = 0; c < names.size(); ++c) {
            const auto field = std::ranges::find(record, names[c], &csv::Field::text);
            if (field == record.end()) return error(UGARIT_ERR_NOT_FOUND, "The CSV file has no column " + names[c]);
            place[c] = static_cast<std::size_t>(field - record.begin());
        }
    }
    for (bool done = false; !done;) {
        if ((number & 255U) == 0U && !(status = statement_limits.check_now()).ok()) return status;
        status = next(end);
        if (!status.ok() || end) return status;
        if (record.size() != width) return invalid("Record " + std::to_string(number) + " of the CSV file has " + std::to_string(record.size()) + " fields, not " + std::to_string(width));
        Row row(names.size());
        for (std::size_t c = 0; c < names.size(); ++c) {
            if (!request.wants(c)) continue;
            auto &field = record[place[c]];
            const bool missing = !field.quoted && (null != nullptr ? field.text == *null : field.text.empty());
            status = missing ? from_value(request, c, std::monostate{}, row[c]) : from_text(request, c, std::string(field.text), row[c]);
            if (!status.ok()) return error(status.code, status.message + " (record " + std::to_string(number) + ")");
        }
        status = visit(std::move(row), done);
        if (!status.ok()) return status;
    }
    return status;
}

Status read_parquet(const Settings &settings, const Request &request, const RowVisitor &visit) {
    std::filesystem::path path;
    const auto status = resolve(settings, request.table, path);
    if (!status.ok()) return status;
    auto names = request.table.columns;
    for (std::size_t c = 0; c < names.size(); ++c) {
        if (!request.wants(c)) names[c].clear();
    }
    return parquet::read(path, names, [&](Row &&row, bool &done) -> Status {
        for (std::size_t c = 0; c < row.size(); ++c) {
            if (names[c].empty()) continue;
            Value value;
            const auto converted = from_value(request, c, std::move(row[c]), value);
            if (!converted.ok()) return converted;
            row[c] = std::move(value);
        }
        return visit(std::move(row), done);
    });
}

std::string as_identifier(std::string_view name, std::string_view quote) {
    std::string out(quote);
    for (const char c : name) {
        if (quote.size() == 1U && c == quote[0]) out += c;
        out += c;
    }
    return out += quote;
}

} // namespace

Status file_below(std::string_view setting, const std::string &folder, const std::string &name, std::filesystem::path &out) {
    namespace fs = std::filesystem;
    if (folder.empty()) return error(UGARIT_ERR_PERMISSION_DENIED, "Files can only be read after " + std::string(setting) + " is set in the configuration of the server");
    std::error_code problem;
    const auto as_path = [](const std::string &text) { return fs::path(std::u8string(text.begin(), text.end())); };
    const auto root = fs::canonical(as_path(folder), problem);
    if (problem) return error(UGARIT_ERR_IO, "The folder " + std::string(setting) + " cannot be read");
    out = fs::canonical(root / as_path(name), problem);
    if (problem || std::mismatch(root.begin(), root.end(), out.begin(), out.end()).first != root.end() || !fs::is_regular_file(out, problem)) {
        return error(UGARIT_ERR_NOT_FOUND, "There is no file " + name + " in " + std::string(setting));
    }
    return Status::Ok();
}

Status Settings::allow(std::string_view source) const {
    if (std::ranges::find(sources, source) != sources.end()) return Status::Ok();
    return error(UGARIT_ERR_PERMISSION_DENIED, "Foreign tables from " + std::string(source) + " are switched off. The configuration of the server switches them on with foreign_sources");
}

Bytes encode(const Server &server) {
    Bytes out{format_version};
    sql_meta::write_str(out, server.source);
    write_options(out, server.options);
    return out;
}

Bytes encode(const Table &table) {
    Bytes out{format_version};
    sql_meta::write_str(out, table.server);
    write_options(out, table.options);
    sql_meta::write_u32(out, static_cast<std::uint32_t>(table.columns.size()));
    for (const auto &column : table.columns) sql_meta::write_str(out, column);
    return out;
}

Status decode(const Bytes &bytes, Server &out) {
    out = {};
    std::size_t at = 1;
    const bool good = !bytes.empty() && bytes[0] == format_version && sql_meta::read_str(bytes, at, out.source) && read_options(bytes, at, out.options) && at == bytes.size();
    return good ? Status::Ok() : damaged();
}

Status decode(const Bytes &bytes, Table &out) {
    out = {};
    std::size_t at = 1;
    std::uint32_t count = 0;
    if (bytes.empty() || bytes[0] != format_version || !sql_meta::read_str(bytes, at, out.server) || !read_options(bytes, at, out.options) || !sql_meta::read_u32(bytes, at, count)) return damaged();
    for (std::uint32_t i = 0; i < count; ++i) {
        if (!sql_meta::read_str(bytes, at, out.columns.emplace_back())) return damaged();
    }
    return at == bytes.size() ? Status::Ok() : damaged();
}

Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &name, Server &out) {
    return load_entry(store, tx, server_key(name), "Foreign server not found: " + name, out);
}

Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &name, Table &out) {
    return load_entry(store, tx, table_key(name), "Foreign table not found: " + name, out);
}

Status server_of(const framework::MvccStore &store, const framework::MvccTransaction &tx, std::string_view table, std::string &out) {
    out.clear();
    bool found = false;
    Bytes bytes;
    auto status = store.get(tx, table_key(table), &found, &bytes);
    if (!status.ok() || !found) return status;
    Table entry;
    status = decode(bytes, entry);
    out = std::move(entry.server);
    return status;
}

const std::string *find(const ForeignOptions &options, std::string_view name) {
    const auto option = std::ranges::find(options, name, &ForeignOptions::value_type::first);
    return option == options.end() ? nullptr : &option->second;
}

std::string to_text(const ForeignOptions &options) {
    std::string out;
    for (const auto &[name, value] : options) {
        const bool secret = name == "password" || name == "connection";
        std::string shown;
        text::replace(secret ? "***" : value, "'", "''", shown);
        out += (out.empty() ? "" : ", ") + name + " '" + shown + "'";
    }
    return out;
}

Status check(const Server &server) {
    static constexpr std::array<Known, 7> postgres{{{"host", true}, {"port"}, {"dbname", true}, {"user", true}, {"password"}, {"tls"}, {"ca_file"}}};
    static constexpr std::array<Known, 1> odbc{{{"connection", true}}};
    static constexpr std::array<Known, 6> kafka{{{"brokers", true}, {"user"}, {"password"}, {"login"}, {"tls"}, {"ca_file"}}};
    if (is_file(server.source)) return check_options(server.options, {}, "A server for " + server.source);
    if (server.source == "odbc") return check_options(server.options, odbc, "A server for odbc");
    const bool topics = server.source == "kafka";
    if (!topics && server.source != "postgresql") return invalid("FOREIGN DATA WRAPPER is csv, parquet, postgresql, odbc or kafka");
    const auto status = topics ? check_options(server.options, kafka, "A server for kafka") : check_options(server.options, postgres, "A server for postgresql");
    if (!status.ok()) return status;
    if (const auto *port = find(server.options, "port")) {
        unsigned number = 0;
        const auto read = std::from_chars(port->data(), port->data() + port->size(), number);
        if (read.ec != std::errc{} || read.ptr != port->data() + port->size() || number == 0U || number > 65535U) return invalid("The option port is a number up to 65535");
    }
    if (const auto *login = find(server.options, "login"); login != nullptr && *login != "scram" && *login != "plain") return invalid("The option login is scram or plain");
    if (!is_choice(find(server.options, "tls"))) return invalid("The option tls is on or off");
    for (const auto &[name, value] : server.options) {
        if (value.find('\0') != std::string::npos) return invalid("The option " + name + " has a zero byte");
    }
    return Status::Ok();
}

Status check(const Server &server, const Table &table) {
    static constexpr std::array<Known, 4> csv{{{"filename", true}, {"header"}, {"delimiter"}, {"null"}}};
    static constexpr std::array<Known, 1> parquet{{{"filename", true}}};
    static constexpr std::array<Known, 2> database{{{"schema_name"}, {"table_name", true}}};
    if (server.source == "kafka") return invalid("A topic of Kafka comes into a table with CREATE PIPE");
    const auto what = "A foreign table from " + server.source;
    auto status = server.source == "csv" ? check_options(table.options, csv, what) : server.source == "parquet" ? check_options(table.options, parquet, what) : check_options(table.options, database, what);
    if (!status.ok()) return status;
    if (const auto *delimiter = find(table.options, "delimiter"); delimiter != nullptr && (delimiter->size() != 1U || *delimiter == "\"" || *delimiter == "\n" || *delimiter == "\r")) {
        return invalid("The option delimiter is one character");
    }
    if (!is_choice(find(table.options, "header"))) return invalid("The option header is true or false");
    for (const auto &name : table.columns) {
        if (name.empty() || name.find('\0') != std::string::npos) return invalid("A column needs a name at its source");
    }
    return Status::Ok();
}

Status columns_of(const Settings &settings, const Server &server, sql::CreateForeignTable &table) {
    if (server.source != "parquet") return invalid("CREATE FOREIGN TABLE needs the columns. Only a Parquet file knows them itself");
    std::filesystem::path path;
    auto status = resolve(settings, Table{{}, table.options, {}}, path);
    std::vector<parquet::Column> columns;
    if (status.ok()) status = parquet::columns(path, columns);
    if (!status.ok()) return status;
    std::string definitions;
    for (const auto &column : columns) {
        if (!column.readable) return invalid("The column " + column.name + " needs " + column.type + ", which UgaritDB does not read. Name the other columns in CREATE FOREIGN TABLE");
        std::string name;
        for (const char c : column.name) name += c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        definitions += (definitions.empty() ? "" : ", ") + as_identifier(name, "\"") + " " + column.type;
        table.source_columns.push_back(column.name);
    }
    sql::Statement parsed;
    status = sql::parse("CREATE TABLE columns_of_file (" + definitions + ")", parsed);
    if (!status.ok()) return invalid("The columns of the file cannot be used as they are (" + status.message + "). Name them in CREATE FOREIGN TABLE");
    auto &made = std::get<sql::CreateTable>(parsed);
    table.table.columns = std::move(made.columns);
    table.table.column_ext = std::move(made.column_ext);
    return Status::Ok();
}

Status from_text(const Request &request, std::size_t column, std::string &&text, Value &out) {
    const auto &definition = request.schema.columns[column];
    const auto wrong = [&](const char *type) { return invalid("The column " + definition.name + " of the foreign table has a value that is no " + type); };
    const auto number = [&](auto &value) {
        const auto read = std::from_chars(text.data(), text.data() + text.size(), value);
        return read.ec == std::errc{} && read.ptr == text.data() + text.size();
    };
    switch (definition.type) {
    case ColumnType::INT64: {
        std::int64_t value = 0;
        if (!number(value)) return wrong("BIGINT");
        out = value;
        return Status::Ok();
    }
    case ColumnType::DOUBLE: {
        double value = 0.0;
        if (!number(value)) return wrong("DOUBLE");
        out = value;
        return Status::Ok();
    }
    case ColumnType::BOOL:
        if (text == "t" || text == "true" || text == "TRUE" || text == "True" || text == "1") out = true;
        else if (text == "f" || text == "false" || text == "FALSE" || text == "False" || text == "0") out = false;
        else return wrong("BOOLEAN");
        return Status::Ok();
    case ColumnType::BLOB: {
        if (!text.starts_with("\\x")) {
            out = std::move(text);
            return Status::Ok();
        }
        std::string bytes;
        if (!framework::text::from_hex(std::string_view(text).substr(2U), bytes)) return wrong("BLOB");
        out = std::move(bytes);
        return Status::Ok();
    }
    case ColumnType::TEXT: break;
    }
    if (column < request.types.size() && request.types[column].logical_type == sql::LogicalType::Timestamp) {
        // A date is its first moment, and a time with a zone is in UTC here.
        if (text.size() == 10U) text += " 00:00:00";
        else if (text.ends_with("+00:00")) text.resize(text.size() - 6U);
        else if (text.ends_with("+00")) text.resize(text.size() - 3U);
        else if (text.ends_with('Z')) text.pop_back();
    }
    return from_value(request, column, std::move(text), out);
}

std::string query(const Request &request, std::string_view quote, bool with_filters) {
    std::string out;
    for (std::size_t c = 0; c < request.table.columns.size(); ++c) {
        if (request.wants(c)) out += (out.empty() ? "" : ", ") + as_identifier(request.table.columns[c], quote);
    }
    out = "SELECT " + (out.empty() ? "1" : out) + " FROM ";
    if (const auto *schema = find(request.table.options, "schema_name")) out += as_identifier(*schema, quote) + ".";
    out += as_identifier(*find(request.table.options, "table_name"), quote);
    const char *word = " WHERE ";
    for (const auto &filter : request.filters) {
        // Only whole numbers compare the same way everywhere.
        const auto *value = std::get_if<std::int64_t>(&filter.value);
        if (!with_filters || value == nullptr || request.schema.columns[filter.column].type != ColumnType::INT64) continue;
        const char *op = nullptr;
        switch (filter.op) {
        case sql::BinaryOp::Eq: op = "="; break;
        case sql::BinaryOp::Lt: op = "<"; break;
        case sql::BinaryOp::Le: op = "<="; break;
        case sql::BinaryOp::Gt: op = ">"; break;
        case sql::BinaryOp::Ge: op = ">="; break;
        default: break;
        }
        if (op == nullptr) continue;
        out += word + as_identifier(request.table.columns[filter.column], quote) + " " + op + " " + std::to_string(*value);
        word = " AND ";
    }
    return out;
}

Status read(const Settings &settings, const Request &request, const RowVisitor &visit) {
    const auto status = settings.allow(request.server.source);
    if (!status.ok()) return status;
    if (request.server.source == "csv") return read_csv(settings, request, visit);
    if (request.server.source == "parquet") return read_parquet(settings, request, visit);
    if (request.server.source == "odbc") return read_odbc(request, visit);
    return read_postgres(request, visit);
}

} // namespace ugarit::dbms::foreign
