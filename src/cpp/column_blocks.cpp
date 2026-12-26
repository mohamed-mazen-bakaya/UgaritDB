#include "column_blocks.hpp"

#include <algorithm>
#include <type_traits>
#include <cstring>
#include <bit>
#include <cmath>
#include <map>
#include <unordered_map>

namespace ugarit::dbms::column_blocks {

namespace {

using framework::ColumnType;
using sql::BinaryOp;
using sql::Value;
using sql_planner::Filter;

constexpr std::uint8_t chunk_version = 1;
constexpr std::uint64_t sign = 1ULL << 63U;
constexpr std::size_t max_bound = 32; // Bytes of a text that serves as a bound

bool is_null_value(const Value &value) { return std::holds_alternative<std::monostate>(value); }
bool is_text(ColumnType type) { return type == ColumnType::TEXT || type == ColumnType::BLOB; }
bool is_whole(ColumnType type) { return type == ColumnType::INT64 || type == ColumnType::BOOL; }

// In the same order as the values
std::uint64_t to_number(const Value &value) {
    if (const auto *boolean = std::get_if<bool>(&value)) return *boolean ? 1U : 0U;
    return std::bit_cast<std::uint64_t>(std::get<std::int64_t>(value)) ^ sign;
}

std::size_t pack_bytes(std::size_t count, unsigned width) { return (count * width + 7U) / 8U; }

void append_pack(Bytes &out, const std::vector<std::uint64_t> &values) {
    const auto [low, high] = std::minmax_element(values.begin(), values.end());
    const std::uint64_t base = values.empty() ? 0U : *low;
    const auto width = values.empty() ? 0U : static_cast<unsigned>(std::bit_width(*high - *low));
    append_u64(out, base);
    out.push_back(static_cast<std::uint8_t>(width));
    const auto start = out.size();
    out.resize(start + pack_bytes(values.size(), width));
    std::size_t bit = 0;
    for (const auto value : values) {
        auto rest = value - base;
        for (unsigned left = width; left != 0U;) {
            const auto offset = static_cast<unsigned>(bit % 8U);
            const auto part = std::min(left, 8U - offset);
            out[start + bit / 8U] |= static_cast<std::uint8_t>((rest & ((1U << part) - 1U)) << offset);
            rest >>= part;
            bit += part;
            left -= part;
        }
    }
}

// The shorter one of packed numbers and runs. Returns whether it is runs.
bool append_numbers(Bytes &out, const std::vector<std::uint64_t> &values) {
    Bytes packed;
    append_pack(packed, values);
    std::vector<std::uint64_t> run_values, run_ends;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i == 0U || values[i] != values[i - 1U]) {
            run_values.push_back(values[i]);
            run_ends.push_back(i);
        }
        run_ends.back() = i + 1U;
        if (run_values.size() * 2U > values.size()) break;
    }
    if (run_values.size() * 2U <= values.size()) {
        Bytes runs;
        append_u32(runs, static_cast<std::uint32_t>(run_values.size()));
        append_pack(runs, run_values);
        append_pack(runs, run_ends);
        if (runs.size() < packed.size()) {
            out.push_back(1);
            out.insert(out.end(), runs.begin(), runs.end());
            return true;
        }
    }
    out.push_back(0);
    out.insert(out.end(), packed.begin(), packed.end());
    return false;
}

void append_texts(Bytes &out, const std::vector<std::string_view> &texts) {
    std::vector<std::uint64_t> ends;
    ends.reserve(texts.size());
    std::uint64_t end = 0;
    for (const auto text : texts) ends.push_back(end += text.size());
    append_numbers(out, ends);
    for (const auto text : texts) out.insert(out.end(), text.begin(), text.end());
}

void append_value(Bytes &out, const Value &value) {
    if (const auto *text = std::get_if<std::string>(&value)) {
        append_u64(out, text->size());
        out.insert(out.end(), text->begin(), text->end());
    } else if (const auto *number = std::get_if<double>(&value)) {
        append_u64(out, std::bit_cast<std::uint64_t>(*number));
    } else {
        append_u64(out, to_number(value));
    }
}

Value whole_value(ColumnType type, std::uint64_t number) {
    if (type == ColumnType::BOOL) return number != 0U;
    return std::bit_cast<std::int64_t>(number ^ sign);
}

bool read_value(Reader &in, ColumnType type, Value &out) {
    if (is_text(type)) return in.text(out.emplace<std::string>());
    std::uint64_t raw = 0;
    if (!in.u64(raw)) return false;
    if (type == ColumnType::DOUBLE) out = std::bit_cast<double>(raw);
    else out = whole_value(type, raw);
    return true;
}

// The different values with their place in the dictionary, in order. Empty when there are too many.
template <typename Key, typename Get>
std::map<Key, std::uint64_t> find_dictionary(std::size_t count, Get get) {
    std::map<Key, std::uint64_t> found;
    for (std::size_t i = 0; i < count; ++i) {
        found.emplace(get(i), 0U);
        if (found.size() > 64U && found.size() * 2U > count) return {};
    }
    std::uint64_t next = 0;
    for (auto &[key, place] : found) place = next++;
    return found;
}

} // namespace

void append_u32(Bytes &out, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32U; shift += 8U) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

void append_u64(Bytes &out, std::uint64_t value) {
    for (unsigned shift = 0; shift < 64U; shift += 8U) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

bool Reader::bytes(std::uint64_t size, const std::uint8_t *&out) {
    if (size > left()) {
        at_ = size_;
        return false;
    }
    out = data_ + at_;
    at_ += static_cast<std::size_t>(size);
    return true;
}

bool Reader::u8(std::uint8_t &out) {
    const std::uint8_t *data = nullptr;
    if (!bytes(1U, data)) return false;
    out = *data;
    return true;
}

bool Reader::u32(std::uint32_t &out) {
    const std::uint8_t *data = nullptr;
    if (!bytes(4U, data)) return false;
    out = 0;
    for (unsigned i = 0; i < 4U; ++i) out |= static_cast<std::uint32_t>(data[i]) << (8U * i);
    return true;
}

bool Reader::u64(std::uint64_t &out) {
    const std::uint8_t *data = nullptr;
    if (!bytes(8U, data)) return false;
    out = 0;
    for (unsigned i = 0; i < 8U; ++i) out |= static_cast<std::uint64_t>(data[i]) << (8U * i);
    return true;
}

bool Reader::text(std::string &out) {
    std::uint64_t size = 0;
    const std::uint8_t *data = nullptr;
    if (!u64(size) || !bytes(size, data)) return false;
    out.assign(data, data + size);
    return true;
}

const char *name_of(Encoding encoding) {
    switch (encoding) {
    case Encoding::Nulls: return "NULLS";
    case Encoding::Packed: return "PACKED";
    case Encoding::Runs: return "RUNS";
    case Encoding::Dictionary: return "DICTIONARY";
    case Encoding::Plain: return "PLAIN";
    }
    return "";
}

// ---- Numbers ----

bool Numbers::open_pack(Reader &in, std::size_t count, Pack &out) {
    std::uint8_t width = 0;
    if (!in.u64(out.base) || !in.u8(width) || width > 64U) return false;
    out.width = width;
    return in.bytes(pack_bytes(count, width), out.data);
}

std::uint64_t Numbers::packed(const Pack &pack, std::size_t i) {
    if (pack.width == 0U) return pack.base;
    const std::size_t bit = i * pack.width;
    const auto *from = pack.data + bit / 8U;
    const auto offset = static_cast<unsigned>(bit % 8U);
    const auto bytes = (offset + pack.width + 7U) / 8U;
    std::uint64_t value = 0;
    for (unsigned b = 0; b < std::min(bytes, 8U); ++b) value |= static_cast<std::uint64_t>(from[b]) << (8U * b);
    value >>= offset;
    if (bytes > 8U) value |= static_cast<std::uint64_t>(from[8]) << (64U - offset);
    if (pack.width < 64U) value &= (1ULL << pack.width) - 1U;
    return pack.base + value;
}

bool Numbers::open(Reader &in, std::size_t count) {
    std::uint8_t kind = 0;
    count_ = count;
    if (!in.u8(kind) || kind > 1U) return false;
    runs_ = kind == 1U;
    if (!runs_) return open_pack(in, count, values_);
    std::uint32_t runs = 0;
    if (!in.u32(runs) || runs > count || (runs == 0U) != (count == 0U)) return false;
    run_count_ = runs;
    if (!open_pack(in, runs, values_) || !open_pack(in, runs, ends_)) return false;
    std::uint64_t before = 0;
    for (std::size_t r = 0; r < run_count_; ++r) {
        const auto end = packed(ends_, r);
        if (end <= before || end > count) return false;
        before = end;
    }
    return before == count;
}

std::uint64_t Numbers::at(std::size_t i) const {
    if (!runs_) return packed(values_, i);
    std::size_t low = 0, high = run_count_;
    while (low < high) {
        const auto middle = (low + high) / 2U;
        if (packed(ends_, middle) <= i) low = middle + 1U;
        else high = middle;
    }
    return packed(values_, low);
}

std::uint64_t Numbers::highest() const {
    std::uint64_t out = 0;
    each([&](std::size_t, std::size_t, std::uint64_t value) { out = std::max(out, value); });
    return out;
}

void Numbers::read(std::vector<std::uint64_t> &out) const {
    out.resize(count_);
    std::size_t i = 0;
    if (!runs_ && values_.width > 0U && values_.width <= 56U) {
        // Eight bytes at a time, as long as they are inside the data
        const auto bytes = pack_bytes(count_, values_.width);
        const std::uint64_t mask = (1ULL << values_.width) - 1U;
        for (; i < count_ && i * values_.width / 8U + 8U <= bytes; ++i) {
            const std::size_t bit = i * values_.width;
            std::uint64_t raw = 0;
            std::memcpy(&raw, values_.data + bit / 8U, sizeof raw);
            if constexpr (std::endian::native == std::endian::big) raw = __builtin_bswap64(raw);
            out[i] = values_.base + (raw >> (bit % 8U) & mask);
        }
        for (; i < count_; ++i) out[i] = packed(values_, i);
        return;
    }
    each([&](std::size_t from, std::size_t to, std::uint64_t value) {
        std::fill(out.begin() + static_cast<std::ptrdiff_t>(from), out.begin() + static_cast<std::ptrdiff_t>(to), value);
    });
}

// ---- What is known of a chunk ----

bool ChunkInfo::may_pass(const Filter &filter) const {
    if (encoding == Encoding::Nulls) return false;
    if (!low || low->index() != filter.value.index()) return true; // No text or number is known
    switch (filter.op) {
    case BinaryOp::Eq: return *low <= filter.value && (!high || *high >= filter.value);
    case BinaryOp::Ne: return !low_exact || !high || *low != filter.value || *high != filter.value;
    case BinaryOp::Lt: return *low < filter.value;
    case BinaryOp::Le: return *low <= filter.value;
    case BinaryOp::Gt: return !high || *high > filter.value;
    case BinaryOp::Ge: return !high || *high >= filter.value;
    default: return true;
    }
}

void ChunkInfo::append(Bytes &out) const {
    out.push_back(static_cast<std::uint8_t>(encoding));
    append_u32(out, bytes);
    append_u64(out, raw_bytes);
    append_u32(out, nulls);
    out.push_back(static_cast<std::uint8_t>((low ? 1U : 0U) | (high ? 2U : 0U) | (low_exact ? 4U : 0U)));
    if (low) append_value(out, *low);
    if (high) append_value(out, *high);
}

bool ChunkInfo::read(Reader &in, ColumnType type) {
    std::uint8_t kind = 0, known = 0;
    if (!in.u8(kind) || kind > static_cast<std::uint8_t>(Encoding::Plain) || !in.u32(bytes) || !in.u64(raw_bytes) || !in.u32(nulls) ||
        !in.u8(known) || known > 7U) return false;
    encoding = static_cast<Encoding>(kind);
    low_exact = (known & 4U) != 0U;
    low.reset();
    high.reset();
    return ((known & 1U) == 0U || read_value(in, type, low.emplace())) && ((known & 2U) == 0U || read_value(in, type, high.emplace()));
}

// ---- Chunks ----

Bytes encode(const std::vector<Value> &values, ColumnType type, ChunkInfo &info) {
    info = {};
    const std::size_t rows = values.size();
    // A NULL stands as the value before it, which makes runs longer.
    std::vector<const Value *> filled(rows);
    const Value *last = nullptr;
    for (const auto &value : values) {
        if (is_null_value(value)) ++info.nulls;
        else if (last == nullptr) last = &value;
        const auto *text = std::get_if<std::string>(&value);
        info.raw_bytes += is_null_value(value) ? 1U : text != nullptr ? 9U + text->size() : type == ColumnType::BOOL ? 2U : 9U;
    }
    Bytes out{chunk_version, 0, info.nulls != 0U && last != nullptr ? std::uint8_t{1} : std::uint8_t{0}};
    const auto finish = [&](Encoding encoding) {
        out[1] = static_cast<std::uint8_t>(encoding);
        info.encoding = encoding;
        info.bytes = static_cast<std::uint32_t>(out.size());
        return out;
    };
    if (last == nullptr) return finish(Encoding::Nulls);
    if (info.nulls != 0U) {
        const auto start = out.size();
        out.resize(start + (rows + 7U) / 8U);
        for (std::size_t i = 0; i < rows; ++i) {
            if (is_null_value(values[i])) out[start + i / 8U] |= static_cast<std::uint8_t>(1U << (i % 8U));
        }
    }
    const Value *low = last, *high = last;
    bool ordered = type != ColumnType::BLOB;
    for (std::size_t i = 0; i < rows; ++i) {
        if (!is_null_value(values[i])) {
            last = &values[i];
            if (*last < *low) low = last;
            if (*high < *last) high = last;
            if (const auto *number = std::get_if<double>(last)) ordered = ordered && !std::isnan(*number);
        }
        filled[i] = last;
    }
    if (ordered) {
        info.low = *low;
        if (auto *text = std::get_if<std::string>(&*info.low); text != nullptr && text->size() > max_bound) {
            text->resize(max_bound);
            info.low_exact = false;
        }
        const auto *text = std::get_if<std::string>(high);
        if (text == nullptr || text->size() <= max_bound) info.high = *high;
    }

    if (is_whole(type)) {
        std::vector<std::uint64_t> numbers(rows);
        for (std::size_t i = 0; i < rows; ++i) numbers[i] = to_number(*filled[i]);
        Bytes direct;
        const bool runs = append_numbers(direct, numbers);
        const auto places = find_dictionary<std::uint64_t>(rows, [&](std::size_t i) { return numbers[i]; });
        if (!places.empty() && !runs) {
            std::vector<std::uint64_t> entries;
            for (const auto &[number, place] : places) entries.push_back(number);
            for (auto &number : numbers) number = places.at(number);
            Bytes listed;
            append_u32(listed, static_cast<std::uint32_t>(entries.size()));
            append_numbers(listed, entries);
            append_numbers(listed, numbers);
            if (listed.size() < direct.size()) {
                out.insert(out.end(), listed.begin(), listed.end());
                return finish(Encoding::Dictionary);
            }
        }
        out.insert(out.end(), direct.begin(), direct.end());
        return finish(runs ? Encoding::Runs : Encoding::Packed);
    }

    std::vector<std::uint64_t> numbers(rows);
    Bytes listed, direct;
    if (type == ColumnType::DOUBLE) {
        const auto bits = [&](std::size_t i) { return std::bit_cast<std::uint64_t>(std::get<double>(*filled[i])); };
        for (std::size_t i = 0; i < rows; ++i) append_u64(direct, bits(i));
        if (const auto places = find_dictionary<std::uint64_t>(rows, bits); !places.empty()) {
            append_u32(listed, static_cast<std::uint32_t>(places.size()));
            for (const auto &[number, place] : places) append_u64(listed, number);
            for (std::size_t i = 0; i < rows; ++i) numbers[i] = places.at(bits(i));
            append_numbers(listed, numbers);
        }
    } else {
        const auto text = [&](std::size_t i) { return std::string_view(std::get<std::string>(*filled[i])); };
        std::vector<std::string_view> texts(rows);
        for (std::size_t i = 0; i < rows; ++i) texts[i] = is_null_value(values[i]) ? std::string_view{} : text(i);
        append_texts(direct, texts);
        if (const auto places = find_dictionary<std::string_view>(rows, text); !places.empty()) {
            append_u32(listed, static_cast<std::uint32_t>(places.size()));
            texts.clear();
            for (const auto &[entry, place] : places) texts.push_back(entry);
            append_texts(listed, texts);
            for (std::size_t i = 0; i < rows; ++i) numbers[i] = places.at(text(i));
            append_numbers(listed, numbers);
        }
    }
    const bool use_dictionary = !listed.empty() && listed.size() < direct.size();
    const auto &body = use_dictionary ? listed : direct;
    out.insert(out.end(), body.begin(), body.end());
    return finish(use_dictionary ? Encoding::Dictionary : Encoding::Plain);
}

bool Chunk::open(Bytes &&bytes, ColumnType type, std::size_t rows) {
    bytes_ = std::move(bytes);
    type_ = type;
    rows_ = rows;
    nulls_ = nullptr;
    dictionary_.clear();
    Reader in(bytes_.data(), bytes_.size());
    std::uint8_t version = 0, encoding = 0, has_nulls = 0;
    if (!in.u8(version) || version != chunk_version || !in.u8(encoding) || encoding > static_cast<std::uint8_t>(Encoding::Plain) ||
        !in.u8(has_nulls) || has_nulls > 1U) return false;
    encoding_ = static_cast<Encoding>(encoding);
    if (encoding_ == Encoding::Nulls) return in.left() == 0U;
    if (has_nulls == 1U && !in.bytes((rows + 7U) / 8U, nulls_)) return false;

    // Texts one after another, with the ends of all of them in front
    const auto open_texts = [&](std::size_t count, Numbers &ends) {
        if (!ends.open(in, count)) return false;
        std::uint64_t before = 0;
        bool rising = true;
        ends.each([&](std::size_t, std::size_t, std::uint64_t end) {
            rising = rising && end >= before;
            before = end;
        });
        return rising && in.bytes(before, data_);
    };
    switch (encoding_) {
    case Encoding::Packed:
    case Encoding::Runs:
        if (!is_whole(type) || !numbers_.open(in, rows)) return false;
        break;
    case Encoding::Plain:
        if (is_text(type)) {
            if (!open_texts(rows, numbers_)) return false;
        } else if (type != ColumnType::DOUBLE || !in.bytes(rows * 8U, data_)) {
            return false;
        }
        break;
    case Encoding::Dictionary: {
        std::uint32_t count = 0;
        if (!in.u32(count) || count == 0U || count > rows) return false;
        dictionary_.reserve(count);
        if (type == ColumnType::DOUBLE) {
            for (std::uint32_t i = 0; i < count; ++i) {
                if (!read_value(in, type, dictionary_.emplace_back())) return false;
            }
        } else {
            Numbers entries;
            if (is_text(type) ? !open_texts(count, entries) : !entries.open(in, count)) return false;
            std::uint64_t before = 0;
            for (std::uint32_t i = 0; i < count; ++i) {
                const auto entry = entries.at(i);
                if (is_text(type)) dictionary_.emplace_back(std::string(data_ + before, data_ + entry));
                else dictionary_.push_back(from_number(entry));
                before = entry;
            }
        }
        if (!numbers_.open(in, rows) || numbers_.highest() >= count) return false;
        break;
    }
    case Encoding::Nulls: break;
    }
    return in.left() == 0U;
}

Value Chunk::from_number(std::uint64_t number) const { return whole_value(type_, number); }

std::string_view Chunk::plain_text(std::size_t row) const {
    const auto from = row == 0U ? 0U : numbers_.at(row - 1U);
    return {reinterpret_cast<const char *>(data_) + from, static_cast<std::size_t>(numbers_.at(row) - from)};
}

Value Chunk::at(std::size_t row) const {
    if (encoding_ == Encoding::Nulls || is_null(row)) return std::monostate{};
    switch (encoding_) {
    case Encoding::Dictionary: return dictionary_[static_cast<std::size_t>(numbers_.at(row))];
    case Encoding::Plain: {
        if (is_text(type_)) return std::string(plain_text(row));
        std::uint64_t raw = 0;
        Reader in(data_ + row * 8U, 8U);
        (void)in.u64(raw);
        return std::bit_cast<double>(raw);
    }
    default: return from_number(numbers_.at(row));
    }
}

void Chunk::read(batches::Vector &out) const {
    using batches::Kind;
    if (encoding_ == Encoding::Nulls) {
        out.start(Kind::Null, rows_);
        return;
    }
    out.start(is_text(type_) ? Kind::Text : type_ == ColumnType::DOUBLE ? Kind::Real : type_ == ColumnType::BOOL ? Kind::Bool : Kind::Whole, rows_);
    if (nulls_ != nullptr) {
        out.nulls.resize(rows_);
        for (std::size_t i = 0; i < rows_; ++i) out.nulls[i] = nulls_[i / 8U] >> (i % 8U) & 1U;
    }
    std::vector<std::uint64_t> numbers;
    if (encoding_ == Encoding::Plain) {
        if (is_text(type_)) {
            std::uint64_t before = 0;
            numbers_.read(numbers);
            for (std::size_t i = 0; i < rows_; ++i) {
                out.text[i] = {reinterpret_cast<const char *>(data_) + before, static_cast<std::size_t>(numbers[i] - before)};
                before = numbers[i];
            }
        } else {
            for (std::size_t i = 0; i < rows_; ++i) {
                std::uint64_t raw = 0;
                std::memcpy(&raw, data_ + i * 8U, sizeof raw);
                if constexpr (std::endian::native == std::endian::big) raw = __builtin_bswap64(raw);
                out.real[i] = std::bit_cast<double>(raw);
            }
        }
        return;
    }
    numbers_.read(numbers);
    if (encoding_ != Encoding::Dictionary) {
        if (type_ == ColumnType::BOOL) {
            for (std::size_t i = 0; i < rows_; ++i) out.truth[i] = numbers[i] != 0U ? 1U : 0U;
        } else {
            for (std::size_t i = 0; i < rows_; ++i) out.whole[i] = std::bit_cast<std::int64_t>(numbers[i] ^ sign);
        }
        return;
    }
    const auto look_up = [&](auto &to, const auto &get) {
        std::remove_reference_t<decltype(to)> entries;
        entries.reserve(dictionary_.size());
        for (const auto &value : dictionary_) entries.push_back(get(value));
        for (std::size_t i = 0; i < rows_; ++i) to[i] = entries[static_cast<std::size_t>(numbers[i])];
    };
    switch (out.kind) {
    case Kind::Bool: look_up(out.truth, [](const Value &value) { return std::get<bool>(value) ? std::uint8_t{1} : std::uint8_t{0}; }); break;
    case Kind::Whole: look_up(out.whole, [](const Value &value) { return std::get<std::int64_t>(value); }); break;
    case Kind::Real: look_up(out.real, [](const Value &value) { return std::get<double>(value); }); break;
    default: look_up(out.text, [](const Value &value) { return std::string_view(std::get<std::string>(value)); });
    }
}

void Chunk::filter(const Filter &filter, std::vector<std::uint8_t> &keep) const {
    const auto drop = [&](std::size_t from, std::size_t to) {
        std::fill(keep.begin() + static_cast<std::ptrdiff_t>(from), keep.begin() + static_cast<std::ptrdiff_t>(to), std::uint8_t{0});
    };
    if (encoding_ == Encoding::Nulls) {
        drop(0U, rows_);
        return;
    }
    if (nulls_ != nullptr) {
        for (std::size_t i = 0; i < rows_; ++i) {
            if (is_null(i)) keep[i] = 0U;
        }
    }
    if (encoding_ == Encoding::Dictionary) { // Each different value is tested once.
        std::vector<std::uint8_t> passes(dictionary_.size());
        for (std::size_t i = 0; i < passes.size(); ++i) passes[i] = filter(dictionary_[i]) ? 1U : 0U;
        numbers_.each([&](std::size_t from, std::size_t to, std::uint64_t place) {
            if (passes[static_cast<std::size_t>(place)] == 0U) drop(from, to);
        });
        return;
    }
    if (encoding_ == Encoding::Plain) {
        if (is_text(type_)) {
            const auto *wanted = std::get_if<std::string>(&filter.value);
            std::uint64_t before = 0;
            numbers_.each([&](std::size_t from, std::size_t to, std::uint64_t end) {
                for (std::size_t i = from; i < to; ++i) {
                    const std::string_view text(reinterpret_cast<const char *>(data_) + before, static_cast<std::size_t>(end - before));
                    before = end;
                    if (wanted == nullptr || !sql_planner::compares(text <=> std::string_view(*wanted), filter.op)) keep[i] = 0U;
                }
            });
            return;
        }
        for (std::size_t i = 0; i < rows_; ++i) {
            if (keep[i] != 0U && !filter(at(i))) keep[i] = 0U;
        }
        return;
    }
    const bool same_type = type_ == ColumnType::BOOL ? std::holds_alternative<bool>(filter.value) : std::holds_alternative<std::int64_t>(filter.value);
    const auto wanted = same_type ? to_number(filter.value) : 0U;
    if (encoding_ == Encoding::Packed && type_ == ColumnType::INT64) {
        batches::Vector values;
        read(values);
        batches::filter(values, filter, keep);
        return;
    }
    numbers_.each([&](std::size_t from, std::size_t to, std::uint64_t number) {
        if (same_type && sql_planner::compares(number <=> wanted, filter.op)) return;
        if (to == from + 1U) keep[from] = 0U;
        else drop(from, to);
    });
}

} // namespace ugarit::dbms::column_blocks
