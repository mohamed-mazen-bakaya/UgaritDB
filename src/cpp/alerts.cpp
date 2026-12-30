#include "ugarit/dbms/alerts.hpp"

namespace ugarit::dbms {
namespace {

constexpr const char *program = "UgaritDB";

framework::Reading read(const Database &db) {
    framework::Reading out;
    const auto queries = db.monitor().snapshot();
    out.counters = {{"queries_total", static_cast<double>(queries.queries_total)},
                    {"errors_total", static_cast<double>(queries.errors_total)},
                    {"tx_commits", static_cast<double>(queries.tx_commits)},
                    {"tx_rollbacks", static_cast<double>(queries.tx_rollbacks)},
                    {"slow_queries_total", static_cast<double>(queries.slow_queries_total)}};
    out.numbers["active_snapshots"] = static_cast<double>(db.stats().active_snapshots);
    for (const auto &row : db.health().rows) {
        const auto &state = std::get<std::string>(row[1]);
        out.parts.push_back({std::get<std::string>(row[0]), state == "OK", state, std::get<std::string>(row[2])});
    }
    return out;
}

} // namespace

framework::Status AlertManager::start(const Database &db, AlertConfig config) {
    config.program = program;
    return alerts_.start([&db] { return read(db); }, std::move(config));
}

framework::Status AlertManager::test(const std::vector<AlertChannel> &channels) { return framework::AlertManager::test(channels, program); }

} // namespace ugarit::dbms
