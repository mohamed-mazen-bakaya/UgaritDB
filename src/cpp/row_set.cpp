#include "row_set.hpp"

#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <limits>
#include <queue>

namespace ugarit::dbms {

using framework::Status;
using framework::StatusDetail;
using sql::Value;

namespace {

Status error(ugarit_status_t code, std::string message) { return Status::Error(code, StatusDetail::NONE, std::move(message)); }

std::array<std::uint8_t, 12> nonce_of(std::uint64_t chunk) {
    std::array<std::uint8_t, 12> nonce{}; // Each file has its own key.
    std::memcpy(nonce.data(), &chunk, sizeof chunk);
    return nonce;
}

// Small limits get small chunks, because a statement writes many files at once.
std::size_t chunk_bytes() {
    constexpr std::size_t largest = 256U * 1024U;
    const auto limit = statement_limits.max_memory;
    return limit == 0U ? largest : std::clamp<std::size_t>(limit / 512U, 4096U, largest);
}

template <typename T>
void put(std::vector<std::uint8_t> &out, T value) {
    const auto at = out.size();
    out.resize(at + sizeof value);
    std::memcpy(out.data() + at, &value, sizeof value);
}

void put_row(std::vector<std::uint8_t> &out, const Row &row) {
    put(out, static_cast<std::uint32_t>(row.size()));
    for (const auto &value : row) {
        out.push_back(static_cast<std::uint8_t>(value.index()));
        if (const auto *whole = std::get_if<std::int64_t>(&value)) put(out, *whole);
        else if (const auto *real = std::get_if<double>(&value)) put(out, *real);
        else if (const auto *truth = std::get_if<bool>(&value)) out.push_back(*truth ? 1U : 0U);
        else if (const auto *text = std::get_if<std::string>(&value)) {
            put(out, static_cast<std::uint64_t>(text->size()));
            out.insert(out.end(), text->begin(), text->end());
        }
    }
}

// The data was written by this process and its checksum was right.
template <typename T>
T take(const std::vector<std::uint8_t> &data, std::size_t &at) {
    T value;
    std::memcpy(&value, data.data() + at, sizeof value);
    at += sizeof value;
    return value;
}

void take_row(const std::vector<std::uint8_t> &data, std::size_t &at, Row &row) {
    row.clear();
    const auto count = take<std::uint32_t>(data, at);
    row.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::size_t kind = data[at++];
        if (kind == Value{std::int64_t{0}}.index()) row.emplace_back(take<std::int64_t>(data, at));
        else if (kind == Value{0.0}.index()) row.emplace_back(take<double>(data, at));
        else if (kind == Value{false}.index()) row.emplace_back(data[at++] != 0U);
        else if (kind == Value{std::string{}}.index()) {
            const auto size = static_cast<std::size_t>(take<std::uint64_t>(data, at));
            row.emplace_back(std::string(reinterpret_cast<const char *>(data.data()) + at, size));
            at += size;
        } else row.emplace_back(std::monostate{});
    }
}

} // namespace

SpillSpace::SpillSpace(framework::FileSystem &fs, std::string folder, std::uint64_t max_bytes)
    : fs_(fs), folder_(std::move(folder)), max_bytes_(max_bytes) {
    if (max_bytes_ == 0U) {
        // The folder is made when the first file is needed.
        std::error_code failed;
        auto place = std::filesystem::path(std::u8string(folder_.begin(), folder_.end()));
        while (!std::filesystem::exists(place, failed) && place.has_parent_path() && place != place.parent_path()) place = place.parent_path();
        const auto space = std::filesystem::space(place, failed);
        max_bytes_ = failed ? 1ULL << 30U : space.available / 4U;
    }
    std::vector<std::string> names;
    if (fs_.list_dir(folder_, &names).ok()) {
        for (const auto &name : names) {
            if (name.starts_with("rows-") && name.ends_with(".tmp")) (void)fs_.remove_file(folder_ + "/" + name);
        }
    }
}

SpillFile::~SpillFile() {
    if (file_) {
        (void)file_->close();
        (void)space_.fs_.remove_file(path_);
    }
    space_.used_ -= size_;
    ugarit_crypto_cleanse(key_.data(), key_.size());
}

Status SpillFile::append(const std::vector<std::uint8_t> &chunk) {
    if (!file_) {
        auto status = space_.fs_.create_directories(space_.folder_);
        if (!status.ok()) return status;
        if (const auto code = ugarit_crypto_random_bytes(key_.data(), key_.size()); code != UGARIT_OK) return error(code, "No random key for a temporary file");
        path_ = space_.folder_ + "/rows-" + std::to_string(space_.next_file_++) + ".tmp";
        status = space_.fs_.open(path_, {true, true, true, true}, &file_);
        if (!status.ok()) return status;
    }
    if (space_.used_ + chunk.size() > space_.max_bytes_) {
        return error(UGARIT_ERR_LIMIT_EXCEEDED, "The temporary files of all statements would need more than their limit of " +
                                                    std::to_string(space_.max_bytes_) + " bytes");
    }
    Chunk entry;
    entry.offset = size_;
    entry.size = static_cast<std::uint32_t>(chunk.size());
    std::vector<std::uint8_t> sealed(chunk.size());
    const auto nonce = nonce_of(chunks_.size());
    const auto code = ugarit_crypto_aes256_gcm_encrypt(key_.data(), nonce.data(), nullptr, 0U, chunk.data(), chunk.size(), sealed.data(), entry.tag.data());
    if (code != UGARIT_OK) return error(code, "Could not encrypt a temporary file");
    size_ += chunk.size();
    space_.used_ += chunk.size();
    space_.written_ += chunk.size();
    std::size_t written = 0;
    const auto status = file_->pwrite(entry.offset, sealed.data(), sealed.size(), &written);
    if (!status.ok()) return status;
    if (written != sealed.size()) return error(UGARIT_ERR_IO, "A temporary file was not written whole");
    chunks_.push_back(entry);
    return Status::Ok();
}

Status SpillFile::read(std::size_t chunk, std::vector<std::uint8_t> &out) const {
    const auto &entry = chunks_[chunk];
    std::vector<std::uint8_t> sealed(entry.size);
    std::size_t count = 0;
    const auto status = file_->pread(entry.offset, sealed.data(), sealed.size(), &count);
    if (!status.ok()) return status;
    out.resize(entry.size);
    const auto nonce = nonce_of(chunk);
    if (count != sealed.size() || ugarit_crypto_aes256_gcm_decrypt(key_.data(), nonce.data(), nullptr, 0U, sealed.data(), sealed.size(),
                                                                   entry.tag.data(), out.data()) != UGARIT_OK) {
        return error(UGARIT_ERR_CORRUPTION, "A temporary file is damaged");
    }
    return Status::Ok();
}

void RowSet::swap(RowSet &other) noexcept {
    std::swap(on_disk_, other.on_disk_);
    std::swap(size_, other.size_);
    std::swap(bytes_, other.bytes_);
    kinds_.swap(other.kinds_);
    rows_.swap(other.rows_);
    file_.swap(other.file_);
    tail_.swap(other.tail_);
    held_.swap(other.held_);
}

std::size_t RowSet::least_spilled() { return 2U * chunk_bytes(); }

Status RowSet::write(const Row &row) {
    const auto chunk = chunk_bytes();
    if (!file_) {
        if (statement_limits.spill == nullptr) return error(UGARIT_ERR_LIMIT_EXCEEDED, "This database has no temporary files");
        file_ = std::make_unique<SpillFile>(*statement_limits.spill);
    }
    put_row(tail_, row);
    if (tail_.size() < chunk) return statement_limits.check();
    const auto status = file_->append(tail_);
    tail_.clear();
    if (tail_.capacity() > 2U * chunk) tail_.shrink_to_fit();
    return status.ok() ? statement_limits.check_now() : status;
}

Status RowSet::add(Row &&row) {
    const auto bytes = row_bytes(row);
    if (kinds_.size() < row.size()) kinds_.resize(row.size());
    for (std::size_t i = 0; i < row.size(); ++i) kinds_[i] |= 1U << row[i].index();
    ++size_;
    bytes_ += bytes;
    // Moving only a few rows would not help.
    if (!on_disk_ && statement_limits.tight(bytes) && held_.bytes() + bytes >= RowSet::least_spilled()) {
        const auto status = spill();
        if (!status.ok()) return status;
    }
    if (on_disk_) return write(row);
    rows_.push_back(std::move(row));
    return held_.add(bytes);
}

void RowSet::hold(std::vector<Row> &&rows, MemoryHold &held) {
    rows_ = std::move(rows);
    size_ = rows_.size();
    bytes_ = held.bytes();
    held_.swap(held);
}

Status RowSet::spill() {
    if (on_disk_) return Status::Ok();
    on_disk_ = true;
    for (auto &row : rows_) {
        const auto status = write(row);
        if (!status.ok()) return status;
        row = {};
    }
    rows_ = {};
    held_.release();
    return Status::Ok();
}

Status RowSet::append(RowSet &&other) {
    if (size_ == 0U && !on_disk_) {
        *this = std::move(other);
        return Status::Ok();
    }
    if (on_disk_ || other.on_disk_ || statement_limits.tight(0U)) return other.drain([&](Row &&row, bool &) { return add(std::move(row)); });
    if (kinds_.size() < other.kinds_.size()) kinds_.resize(other.kinds_.size());
    for (std::size_t i = 0; i < other.kinds_.size(); ++i) kinds_[i] |= other.kinds_[i];
    size_ += other.size_;
    bytes_ += other.bytes_;
    rows_.insert(rows_.end(), std::move_iterator(other.rows_.begin()), std::move_iterator(other.rows_.end()));
    held_.take(other.held_);
    other = {};
    return Status::Ok();
}

Status OrderedRows::add(std::uint64_t number, RowSet &&rows) {
    const std::lock_guard lock(mu_);
    waiting_.emplace(number, std::move(rows));
    for (auto it = waiting_.begin(); it != waiting_.end() && it->first == next_; it = waiting_.erase(it), ++next_) {
        const auto status = rows_.append(std::move(it->second));
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status RowSet::load() {
    if (!on_disk_ || statement_limits.tight(bytes_)) return Status::Ok();
    RowSet loaded;
    const auto status = drain([&](Row &&row, bool &) {
        const auto bytes = row_bytes(row);
        loaded.rows_.push_back(std::move(row));
        ++loaded.size_;
        loaded.bytes_ += bytes;
        return loaded.held_.add(bytes);
    });
    loaded.kinds_ = std::move(kinds_);
    if (status.ok()) *this = std::move(loaded);
    return status;
}

Status RowSet::read(const RowVisitor &visit) const {
    RowReader reader(*this);
    bool done = false;
    while (!done) {
        Row row;
        bool end = false;
        auto status = reader.next(row, end);
        if (!status.ok() || end) return status;
        status = visit(std::move(row), done);
        if (!status.ok()) return status;
    }
    return Status::Ok();
}

Status RowSet::drain(const RowVisitor &visit) {
    RowSet all;
    swap(all);
    kinds_ = all.kinds_;
    if (all.on_disk_) return all.read(visit);
    bool done = false;
    for (auto &row : all.rows_) {
        all.held_.give_back(row_bytes(row));
        const auto status = visit(std::exchange(row, {}), done);
        if (!status.ok() || done) return status;
    }
    return Status::Ok();
}

Status RowReader::next(Row &row, bool &end) {
    if (!rows_->on_disk_) {
        end = at_ == rows_->rows_.size();
        if (!end) row = rows_->rows_[at_++];
        return Status::Ok();
    }
    const std::size_t chunks = rows_->file_ ? rows_->file_->chunks() : 0U;
    if (at_ == data_.size() && chunk_ < chunks) {
        const auto status = rows_->file_->read(chunk_++, data_);
        if (!status.ok()) return status;
        at_ = 0;
    } else if (at_ == data_.size() && chunk_ == chunks) {
        ++chunk_;
        data_ = rows_->tail_;
        at_ = 0;
    }
    end = at_ == data_.size();
    if (!end) take_row(data_, at_, row);
    return Status::Ok();
}

void RowSorter::sort_rows() {
    std::stable_sort(rows_.begin(), rows_.end(), [&](const Row &a, const Row &b) { return compare_(a, b) < 0; });
    if (top_ && rows_.size() > *top_) {
        for (std::size_t i = *top_; i < rows_.size(); ++i) held_.give_back(row_bytes(rows_[i]));
        rows_.resize(*top_);
    }
}

Status RowSorter::add(Row &&row) {
    if (top_ == 0U) return Status::Ok();
    const auto bytes = row_bytes(row);
    if (statement_limits.tight(bytes) && held_.bytes() + bytes >= RowSet::least_spilled()) {
        const auto status = end_run();
        if (!status.ok()) return status;
    }
    rows_.push_back(std::move(row));
    if (top_ && rows_.size() >= 1024U && rows_.size() / 2U >= *top_) sort_rows();
    return held_.add(bytes);
}

Status RowSorter::end_run() {
    constexpr std::size_t most_runs = 64U; // Each needs memory for a chunk when they are merged.
    sort_rows();
    RowSet run(RowSet::Place::Disk);
    for (auto &row : rows_) {
        const auto status = run.add(std::exchange(row, {}));
        if (!status.ok()) return status;
    }
    rows_.clear();
    held_.release();
    runs_.push_back(std::move(run));
    if (runs_.size() < most_runs) return Status::Ok();
    RowSet merged(RowSet::Place::Disk);
    const auto status = merge([&](Row &&row, bool &) { return merged.add(std::move(row)); });
    runs_.clear();
    runs_.push_back(std::move(merged));
    return status;
}

Status RowSorter::merge(const RowVisitor &visit) {
    struct Source {
        RowReader reader;
        Row row;
        bool end = false;
    };
    std::vector<Source> sources;
    for (const auto &run : runs_) sources.push_back({RowReader(run), {}});
    const auto after = [&](std::size_t a, std::size_t b) {
        const int order = compare_(sources[a].row, sources[b].row);
        return order != 0 ? order > 0 : a > b; // The earlier run has the earlier rows.
    };
    std::priority_queue<std::size_t, std::vector<std::size_t>, decltype(after)> next(after);
    for (std::size_t i = 0; i < sources.size(); ++i) {
        const auto status = sources[i].reader.next(sources[i].row, sources[i].end);
        if (!status.ok()) return status;
        if (!sources[i].end) next.push(i);
    }
    bool done = false;
    for (std::size_t count = 0; !next.empty() && !done && (!top_ || count < *top_); ++count) {
        const auto i = next.top();
        next.pop();
        auto status = visit(std::move(sources[i].row), done);
        if (status.ok()) status = sources[i].reader.next(sources[i].row, sources[i].end);
        if (!status.ok()) return status;
        if (!sources[i].end) next.push(i);
    }
    return Status::Ok();
}

Status RowSorter::prepare() {
    if (rows_.empty()) return Status::Ok();
    if (!runs_.empty()) return end_run();
    sort_rows();
    auto &run = runs_.emplace_back();
    run.hold(std::move(rows_), held_);
    rows_.clear();
    return Status::Ok();
}

void RowSorter::take(RowSorter &&other) { std::move(other.runs_.begin(), other.runs_.end(), std::back_inserter(runs_)); }

Status RowSorter::finish(const RowVisitor &visit) {
    if (!runs_.empty()) {
        if (!rows_.empty()) {
            const auto status = end_run();
            if (!status.ok()) return status;
        }
        return merge(visit);
    }
    sort_rows();
    bool done = false;
    for (auto &row : rows_) {
        held_.give_back(row_bytes(row));
        const auto status = visit(std::exchange(row, {}), done);
        if (!status.ok() || done) return status;
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
