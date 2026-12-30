#pragma once

// ugarit-admin governance: the Governance & Maturity sub-framework as a tool for scripts and pipelines

#include "ugarit/dbms/database.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

struct GovernanceOptions {
    // Of the server. Without a port the tool opens the data folder itself.
    std::string host = "127.0.0.1", ca_file, cert_file, key_file;
    std::uint16_t port = 0;
    std::uint32_t timeout_ms = 30000U;

    bool json = false, dry_run = false, run_quality = false;
    int min_level = 0; // 0: not given
    std::optional<int> days; // Of unused
    std::string domain, file, out_file;

    // Takes the argument at this place, and its value.
    [[nodiscard]] bool take(int &place, int argc, char **argv);
    [[nodiscard]] bool fits(std::string_view action) const;
};

// These return the exit code of the program.
[[nodiscard]] int run_governance(std::string_view action, const GovernanceOptions &options, const std::string &user, const std::string &password);
[[nodiscard]] int run_governance(std::string_view action, const GovernanceOptions &options, const ugarit::dbms::DatabaseConfig &config, std::uint64_t epoch,
                                 const std::string &user, const std::string &password);
