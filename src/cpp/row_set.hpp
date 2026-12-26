#pragma once

// Rows that a statement works on. They stay in memory while there is room for
// them. Otherwise they go to a temporary file, encrypted with a key that only
// memory holds.

#include "statement_context.hpp"

#include "ugarit/dbms/sql.hpp"
#include "ugarit/framework/filesystem.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms {

using Row = std::vector<sql::Value>;
using RowVisitor = std::function<framework::Status(Row &&row, bool &done)>;

// The folder for temporary files, and how much they may take together.
class SpillSpace {
public:
    // max_bytes 0 = a quarter of what is free now. Deletes what an earlier run left.
    SpillSpace(framework::FileSystem &fs, std::string folder, std::uint64_t max_bytes);

    [[nodiscard]] std::uint64_t used() const { return used_; }
    [[nodiscard]] std::uint64_t max_bytes() const { return max_bytes_; }
    [[nodiscard]] std::uint64_t written() const { return written_; } // Since the start

private:
    friend class SpillFile;
    framework::FileSystem &fs_;
    std::string folder_;
    std::uint64_t max_bytes_ = 0;
    std::atomic<std::uint64_t> used_ = 0, written_ = 0, next_file_ = 0;
};

class SpillFile {
public:
    explicit SpillFile(SpillSpace &space) : space_(space) {}
    ~SpillFile();
    SpillFile(const SpillFile &) = delete;
    SpillFile &operator=(const SpillFile &) = delete;

    [[nodiscard]] framework::Status append(const std::vector<std::uint8_t> &chunk);
    [[nodiscard]] framework::Status read(std::size_t chunk, std::vector<std::uint8_t> &out) const;
    [[nodiscard]] std::size_t chunks() const { return chunks_.size(); }

private:
    struct Chunk {
        std::uint64_t offset = 0;
        std::uint32_t size = 0;
        std::array<std::uint8_t, 16> tag{};
    };
    SpillSpace &space_;
    std::string path_;
    std::unique_ptr<framework::FileHandle> file_;
    std::array<std::uint8_t, 32> key_{};
    std::vector<Chunk> chunks_;
    std::uint64_t size_ = 0;
};

// Rows in the order in which they were added. Only one thread uses a set, but
// several can read one that no longer changes.
class RowSet {
public:
    enum class Place { Memory, Disk };

    RowSet() = default;
    explicit RowSet(Place place) : on_disk_(place == Place::Disk) {}
    RowSet(RowSet &&other) noexcept { swap(other); }
    RowSet &operator=(RowSet &&other) noexcept {
        RowSet old(std::move(other));
        swap(old);
        return *this;
    }

    [[nodiscard]] framework::Status add(Row &&row);
    [[nodiscard]] framework::Status spill();
    // Moves the rows of another set to the end of this one.
    [[nodiscard]] framework::Status append(RowSet &&other);
    // Brings rows from disk back to memory if they fit.
    [[nodiscard]] framework::Status load();

    [[nodiscard]] std::size_t size() const { return size_; }
    [[nodiscard]] bool empty() const { return size_ == 0U; }
    [[nodiscard]] std::size_t bytes() const { return bytes_; } // That they need in memory
    [[nodiscard]] bool on_disk() const { return on_disk_; }
    [[nodiscard]] std::vector<Row> &rows() { return rows_; } // Those in memory
    [[nodiscard]] const std::vector<Row> &rows() const { return rows_; }
    // One bit for each alternative of Value that a column holds
    [[nodiscard]] unsigned kinds(std::size_t column) const { return column < kinds_.size() ? kinds_[column] : 0U; }

    // Fewer bytes than this stay in memory.
    [[nodiscard]] static std::size_t least_spilled();
    [[nodiscard]] static bool worth_spilling(std::size_t more_bytes) {
        return more_bytes >= least_spilled() && statement_limits.tight(more_bytes);
    }

    [[nodiscard]] framework::Status read(const RowVisitor &visit) const;
    // Leaves the set empty, and gives memory back while it reads.
    [[nodiscard]] framework::Status drain(const RowVisitor &visit);

private:
    friend class RowReader;
    friend class RowSorter;
    void hold(std::vector<Row> &&rows, MemoryHold &held);
    void swap(RowSet &other) noexcept;
    [[nodiscard]] framework::Status write(const Row &row);

    bool on_disk_ = false;
    std::size_t size_ = 0, bytes_ = 0;
    std::vector<unsigned> kinds_;
    std::vector<Row> rows_;
    std::unique_ptr<SpillFile> file_;
    std::vector<std::uint8_t> tail_; // Rows after the last chunk of the file
    MemoryHold held_;
};

// Puts sets that threads made together, in the order of their numbers from 0 on.
class OrderedRows {
public:
    [[nodiscard]] framework::Status add(std::uint64_t number, RowSet &&rows);
    [[nodiscard]] RowSet &rows() { return rows_; } // When all threads are done

private:
    std::mutex mu_;
    std::uint64_t next_ = 0;
    std::map<std::uint64_t, RowSet> waiting_;
    RowSet rows_;
};

// Reads one row after the other.
class RowReader {
public:
    explicit RowReader(const RowSet &rows) : rows_(&rows) {}
    [[nodiscard]] framework::Status next(Row &row, bool &end);

private:
    const RowSet *rows_;
    std::size_t at_ = 0; // Row in memory, or byte of the chunk
    std::size_t chunk_ = 0;
    std::vector<std::uint8_t> data_;
};

// Sorts any number of rows. Rows that are equal keep their order.
class RowSorter {
public:
    using Before = std::function<int(const Row &a, const Row &b)>; // < 0: a comes first

    // top: only so many of the first rows are needed.
    RowSorter(Before compare, std::optional<std::size_t> top) : compare_(std::move(compare)), top_(top) {}
    [[nodiscard]] framework::Status add(Row &&row);
    [[nodiscard]] framework::Status finish(const RowVisitor &visit);
    // Sorts what is in memory. After that, finish only merges.
    [[nodiscard]] framework::Status prepare();
    // Takes the rows of another one with the same order, after both were prepared.
    void take(RowSorter &&other);

private:
    void sort_rows();
    [[nodiscard]] framework::Status end_run();
    [[nodiscard]] framework::Status merge(const RowVisitor &visit);

    Before compare_;
    std::optional<std::size_t> top_;
    std::vector<Row> rows_;
    MemoryHold held_;
    std::vector<RowSet> runs_;
};

} // namespace ugarit::dbms
