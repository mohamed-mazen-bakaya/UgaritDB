#pragma once

// Transactions that PREPARE TRANSACTION has made ready. Another program decides whether they are
// committed together with the changes of other systems. Until then their changes are stored here,
// and their locks are held, also after a crash and by the next main server of a cluster.
//   __sys/prepared/t/<name>       -> who, when and how much
//   __sys/prepared/c/<name>/<n>   -> changes and locks
//   __sys/prepared/d/<name>/...   -> it was committed. The commit itself adds this.
// The name is in hexadecimal digits.

#include "ugarit/framework/mvcc.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::prepared {

using framework::MvccStore;
using framework::MvccTransaction;
using framework::Status;

inline constexpr std::string_view root = "__sys/prepared/t/";
inline constexpr std::string_view changes_root = "__sys/prepared/c/";
inline constexpr std::string_view done_root = "__sys/prepared/d/";
inline constexpr std::size_t max_name = 200, max_transactions = 1000;

// Values for the ends of lists. The store makes their keys at the commit, and no transaction sees its own.
struct Appended {
    std::string prefix;
    std::vector<std::uint8_t> value;
};

struct Entry {
    std::string name, owner;
    std::int64_t micros = 0; // Since 1970
    std::uint64_t changes = 0;
};

// Stores what the transaction has changed and locked. It goes on and holds its locks.
[[nodiscard]] Status save(MvccStore &store, const MvccTransaction &tx, const Entry &entry, const std::vector<Appended> &appended);
// Without those that were committed already
[[nodiscard]] Status list(const MvccStore &store, const MvccTransaction &tx, std::vector<Entry> &out);
// Makes the transaction again from what is stored.
[[nodiscard]] Status restore(MvccStore &store, const Entry &entry, MvccTransaction &out);
[[nodiscard]] Status commit(MvccStore &store, std::string_view name, MvccTransaction &tx);
[[nodiscard]] Status remove(MvccStore &store, std::string_view name);

} // namespace ugarit::dbms::prepared
