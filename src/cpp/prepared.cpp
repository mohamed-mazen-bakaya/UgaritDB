#include "ugarit/framework/cluster.hpp"
#include "ugarit/dbms/database.hpp"

namespace ugarit::dbms {

using framework::MvccTransaction;
using framework::Status;

Status Database::load_prepared_locked() { return prepared_.load(*store_, cluster_ ? cluster_->writable_term() : 1U); }

Status Database::prepare_locked(MvccTransaction &tx, const std::string &name, const std::string &owner, const std::vector<framework::prepared::Appended> &appended) {
    const auto status = load_prepared_locked();
    return status.ok() ? prepared_.prepare(*store_, tx, name, owner, appended) : status;
}

Status Database::finish_prepared_locked(const std::string &name, const std::string &user, bool admin, bool commits) {
    auto status = load_prepared_locked();
    if (status.ok()) status = prepared_.finish(*store_, name, user, admin, commits);
    if (status.ok() && commits) schema_epoch_.fetch_add(1U, std::memory_order_release);
    return status;
}

} // namespace ugarit::dbms
