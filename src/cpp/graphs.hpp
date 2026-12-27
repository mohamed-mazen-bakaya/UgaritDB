#pragma once

// Property graphs over stored tables. GRAPH_TABLE becomes a SELECT with joins, so the
// rights, indexes and threads of any other query also serve it.

#include "row_set.hpp"
#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/catalog.hpp"

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ugarit::dbms::graphs {

inline constexpr std::string_view root = "__sys/graphs/";
[[nodiscard]] inline std::string key_of(std::string_view name) { return std::string(root) + std::string(name); }

// Adds what the statement left out, such as keys and properties, and checks the rest.
[[nodiscard]] framework::Status complete(const framework::MvccStore &store, const framework::MvccTransaction &tx,
                                         const framework::Catalog &catalog, sql::CreateGraph &graph);
// The statement that makes the graph. This is what the database keeps.
[[nodiscard]] std::string to_text(const sql::CreateGraph &graph);
[[nodiscard]] framework::Status load(const framework::MvccStore &store, const framework::MvccTransaction &tx, const sql::Name &name,
                                     sql::CreateGraph &out);

// The name of a graph that uses a column, or nothing
[[nodiscard]] framework::Status find_reader(const framework::MvccStore &store, const framework::MvccTransaction &tx, const std::string &table,
                                            const std::string &column, std::string &out);

// The query without GRAPH_TABLE. It reads only stored tables, never names of the query around it.
[[nodiscard]] framework::Status expand(const framework::MvccStore &store, const framework::MvccTransaction &tx,
                                       const framework::Catalog &catalog, const sql::GraphTable &query, sql::Select &out);

// The edges that paths can take, in memory
class Edges {
public:
    explicit Edges(const sql::TableFunction &function) : function_(function) {}
    // Rows with the keys of both ends, and the values that the query computes along a path
    [[nodiscard]] framework::Status add(const sql::PathEdges &from, const RowSet &rows);
    [[nodiscard]] framework::Status paths(const Row &start, const RowVisitor &visit) const;

private:
    static constexpr std::uint32_t none = 0xFFFFFFFFU;
    struct Vertex {
        std::size_t table;
        Row key;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> next; // Row of the edge, and vertex
    };
    struct Step { // One edge of a path
        std::uint32_t vertex, edge;
        std::uint32_t before; // Number of the step before it
        std::uint32_t length;
    };
    [[nodiscard]] std::uint32_t vertex(std::size_t table, Row &&key);
    [[nodiscard]] framework::Status shortest(std::uint32_t start, const RowVisitor &visit) const;
    [[nodiscard]] framework::Status all(std::uint32_t start, const RowVisitor &visit) const;
    [[nodiscard]] framework::Status result(const Vertex &end, const std::vector<std::uint32_t> &edges, std::size_t length,
                                           const RowVisitor &visit, bool &done) const;

    const sql::TableFunction &function_;
    std::unordered_map<std::string, std::uint32_t> numbers_;
    std::vector<Vertex> vertices_;
    std::vector<Row> values_; // Of each edge
    MemoryHold held_;
};

} // namespace ugarit::dbms::graphs
