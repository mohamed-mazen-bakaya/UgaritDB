#include "models.hpp"

#include "change_streams.hpp"
#include "statement_context.hpp"
#include "storage_reclamation.hpp"

#include <algorithm>

namespace ugarit::dbms::models {
namespace {

using framework::ColumnType;
using sql::Value;

constexpr std::size_t part_bytes = 64U * 1024U;

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status refuse(std::string message) { return error(UGARIT_ERR_INVALID_ARG, std::move(message)); }
Status corruption() { return error(UGARIT_ERR_CORRUPTION, "Damaged entry of a model"); }

std::string part_key(std::uint64_t number, std::size_t part) {
    auto digits = std::to_string(part);
    return "__model/" + std::to_string(number) + "/" + std::string(6U - std::min<std::size_t>(digits.size(), 6U), '0') + digits;
}

const Value *constant_of(const sql::Expr &call, std::size_t i) {
    return i < call.args.size() && call.args[i] && call.args[i]->kind == sql::Expr::Kind::Literal ? &call.args[i]->literal.value : nullptr;
}

Status output_of(const Entry &entry, const sql::Expr &call, std::size_t &out) {
    const auto *name = constant_of(call, 1);
    if (name == nullptr) return refuse("PREDICT needs the syntax PREDICT(model [, output [, class]] USING value, ...)");
    return framework::models::output_of(entry, *name, out);
}

} // namespace

Status load(const MvccStore &store, const MvccTransaction &tx, std::string_view name, Entry &out) {
    bool found = false;
    Bytes bytes;
    const auto status = store.get(tx, std::string(root) + std::string(name), &found, &bytes);
    if (!status.ok()) return status;
    return found ? decode(bytes, out) : error(UGARIT_ERR_NOT_FOUND, "Unknown model " + std::string(name));
}

Status create(MvccStore &store, MvccTransaction &tx, const std::string &name, std::span<const std::uint8_t> file, bool replace) {
    if (file.size() > max_file_bytes) return error(UGARIT_ERR_LIMIT_EXCEEDED, "A model can have at most " + std::to_string(max_file_bytes / 1024U / 1024U) + " MiB");
    Entry entry;
    auto status = load(store, tx, name, entry);
    if (status.ok() && !replace) return error(UGARIT_ERR_ALREADY_EXISTS, "Model already exists: " + name);
    if (!status.ok() && status.code != UGARIT_ERR_NOT_FOUND) return status;
    if (status.ok()) status = store.put(tx, std::string(storage::retired_models) + std::to_string(entry.number), {1});
    else status = Status::Ok();
    if (!status.ok()) return status;

    status = framework::models::describe(file, entry);
    if (!status.ok()) return status;
    status = streams::new_number(store, tx, entry.number);
    for (std::size_t at = 0; at < file.size() && status.ok(); at += part_bytes) {
        const auto part = file.subspan(at, std::min(part_bytes, file.size() - at));
        status = store.put(tx, part_key(entry.number, at / part_bytes), Bytes(part.begin(), part.end()));
        if (status.ok()) status = statement_limits.check();
    }
    return status.ok() ? store.put(tx, std::string(root) + name, framework::models::encode(entry)) : status;
}

Status drop(MvccStore &store, MvccTransaction &tx, const std::string &name) {
    Entry entry;
    auto status = load(store, tx, name, entry);
    if (status.ok()) status = store.del(tx, std::string(root) + name);
    if (status.ok()) status = store.put(tx, std::string(storage::retired_models) + std::to_string(entry.number), {1});
    std::vector<framework::MvccRow> grants;
    if (status.ok()) status = store.scan_prefix(tx, std::string(grants_root) + name + "/", &grants);
    for (const auto &grant : grants) {
        if (status.ok()) status = store.del(tx, grant.key);
    }
    return status;
}

Status open(const MvccStore &store, const MvccTransaction &tx, const Entry &entry, Cache &cache, std::shared_ptr<const onnx::Model> &out) {
    out = cache.find(entry.hash);
    if (out) return Status::Ok();
    if (entry.size > max_file_bytes) return corruption();
    Bytes file;
    file.reserve(static_cast<std::size_t>(entry.size));
    for (std::size_t part = 0; file.size() < entry.size; ++part) {
        bool found = false;
        Bytes bytes;
        const auto status = store.get(tx, part_key(entry.number, part), &found, &bytes);
        if (!status.ok()) return status;
        if (!found || bytes.empty()) return corruption();
        file.insert(file.end(), bytes.begin(), bytes.end());
    }
    const auto status = onnx::Model::load(file, framework::models::limits_now(), out);
    if (!status.ok()) return status;
    if (out->inputs().size() != entry.inputs.size() || out->outputs().size() != entry.outputs.size()) return corruption();
    cache.add(entry.hash, out);
    return status;
}

Status type_of(const Entry &entry, const sql::Expr &call, ColumnType &out) {
    std::size_t output = 0;
    const auto status = output_of(entry, call, output);
    if (!status.ok()) return status;
    const auto *place = constant_of(call, 2);
    out = framework::models::type_of(entry, output, place != nullptr && !std::holds_alternative<std::monostate>(*place));
    return Status::Ok();
}

Status predict(const Entry &entry, const onnx::Model &model, const sql::Expr &call, const std::vector<Value> &inputs, Value &out) {
    std::size_t output = 0;
    const auto status = output_of(entry, call, output);
    return status.ok() ? framework::models::predict(entry, model, output, constant_of(call, 2), inputs, out) : status;
}

} // namespace ugarit::dbms::models
