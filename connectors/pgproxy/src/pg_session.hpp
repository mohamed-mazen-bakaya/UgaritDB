#pragma once

#include "pg_wire.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace ugarit::connectors::pgproxy {

struct UpstreamConfig {
    std::string host = "127.0.0.1";
    std::uint16_t port = 5433;
    std::string ca_file;
    std::string client_cert_file;
    std::string client_key_file;
    std::string alpn_protocol = "ugarit-dbms-v1";
};

struct TableColumnMeta {
    std::string name;
    std::string data_type;
    std::uint32_t pg_oid = 25;
    std::int16_t pg_len = -1;
};

struct TableMeta {
    std::string name;
    std::string storage_kind = "COLUMN";
    std::vector<TableColumnMeta> columns;
};

class MetadataCache {
public:
    void record_create_table(const TableMeta &tbl);
    void record_drop_table(const std::string &name);
    std::vector<TableMeta> snapshot() const;

private:
    mutable std::mutex mu_;
    std::map<std::string, TableMeta> tables_;
};

void handle_pg_client(SocketHandle sock, const UpstreamConfig &upstream, MetadataCache &meta_cache, std::uint32_t conn_id);

} // namespace ugarit::connectors::pgproxy
