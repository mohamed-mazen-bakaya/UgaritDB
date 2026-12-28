#include "parquet.hpp"

#include "sql_table_meta.hpp"
#include "statement_context.hpp"
#include "text_functions.hpp"
#include "time_series.hpp"
#include "ugarit/framework/zstd.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <fstream>
#include <optional>
#include <span>

namespace ugarit::dbms::parquet {
namespace {

using framework::Status;
using sql::Value;
using Bytes = std::span<const std::uint8_t>;

Status failure(ugarit_status_t code, std::string message) { return Status::Error(code, framework::StatusDetail::NONE, std::move(message)); }
Status damaged(const char *what) { return failure(UGARIT_ERR_CORRUPTION, std::string("The Parquet file is damaged: ") + what); }
Status unsupported(std::string what) { return failure(UGARIT_ERR_INVALID_ARG, "The Parquet file needs " + std::move(what) + ", which UgaritDB does not read"); }

constexpr std::size_t max_page = 1ULL << 30U;
constexpr std::int64_t max_days = 4'000'000; // More than between the years 1 and 9999

template <typename T>
T little(const std::uint8_t *from) {
    T value{};
    std::memcpy(&value, from, sizeof(T));
    return value;
}

// ---- Thrift, the compact protocol ----

class Thrift {
public:
    explicit Thrift(Bytes bytes) : bytes_(bytes) {}

    [[nodiscard]] bool good() const { return good_; }
    [[nodiscard]] std::size_t position() const { return at_; }

    std::uint64_t unsigned_number() {
        std::uint64_t value = 0;
        for (unsigned shift = 0; shift < 64U; shift += 7U) {
            const auto next = byte();
            value |= static_cast<std::uint64_t>(next & 0x7FU) << shift;
            if (next < 0x80U) return value;
        }
        good_ = false;
        return 0;
    }
    std::int64_t number() {
        const auto value = unsigned_number();
        return static_cast<std::int64_t>(value >> 1U) ^ -static_cast<std::int64_t>(value & 1U);
    }
    std::string text() {
        const auto size = unsigned_number();
        if (!good_ || size > bytes_.size() - at_) {
            good_ = false;
            return {};
        }
        const auto *from = reinterpret_cast<const char *>(bytes_.data() + at_);
        at_ += size;
        return {from, static_cast<std::size_t>(size)};
    }
    // Calls visit(field, type) for each field. It reads the value or returns false.
    template <typename Visit>
    void structure(const Visit &visit) {
        if (++depth_ > 64U) good_ = false;
        std::int64_t field = 0;
        while (good_) {
            const auto head = byte();
            const auto type = static_cast<unsigned>(head & 15U);
            if (type == 0U) break;
            field = (head >> 4U) != 0U ? field + (head >> 4U) : number();
            if (!visit(field, type)) skip(type);
        }
        --depth_;
    }
    // Calls visit(type) for each element, which has to read it.
    template <typename Visit>
    void list(const Visit &visit) {
        const auto head = byte();
        std::uint64_t size = head >> 4U;
        if (size == 15U) size = unsigned_number();
        if (size > bytes_.size()) good_ = false; // Each element needs a byte.
        for (std::uint64_t i = 0; i < size && good_; ++i) visit(static_cast<unsigned>(head & 15U));
    }

private:
    std::uint8_t byte() {
        if (at_ >= bytes_.size()) {
            good_ = false;
            return 0;
        }
        return bytes_[at_++];
    }
    void skip(unsigned type, bool in_list = false) {
        switch (type) {
        case 1:
        case 2:
            if (in_list) (void)byte();
            break;
        case 3: (void)byte(); break;
        case 4:
        case 5:
        case 6: (void)unsigned_number(); break;
        case 7:
            for (int i = 0; i < 8; ++i) (void)byte();
            break;
        case 8: (void)text(); break;
        case 9:
        case 10:
            if (++depth_ > 64U) good_ = false;
            list([&](unsigned element) { skip(element, true); });
            --depth_;
            break;
        case 11: {
            const auto size = unsigned_number();
            if (size > bytes_.size()) good_ = false;
            const auto types = size != 0U ? byte() : std::uint8_t{0};
            if (++depth_ > 64U) good_ = false;
            for (std::uint64_t i = 0; i < size && good_; ++i) {
                skip(types >> 4U, true);
                skip(types & 15U, true);
            }
            --depth_;
            break;
        }
        case 12: structure([](std::int64_t, unsigned) { return false; }); break;
        default: good_ = false;
        }
    }

    Bytes bytes_;
    std::size_t at_ = 0;
    unsigned depth_ = 0;
    bool good_ = true;
};

// ---- The description of the file ----

enum class Physical { Boolean, Int32, Int64, Int96, Float, Double, Binary, Fixed };
enum class Meaning { None, Text, Decimal, Date, Millis, Micros, Nanos, Unsigned, Other };

struct Field {
    std::string name;
    std::int64_t physical = -1, length = 0, repetition = 0, children = 0, converted = -1, scale = 0, precision = 0;
    Meaning meaning = Meaning::None;
    std::string problem{};
};

struct Chunk {
    std::vector<std::string> path{};
    std::int64_t codec = 0, values = 0, bytes = 0, data = 0, dictionary = 0;
};

struct Group {
    std::int64_t rows = 0;
    std::vector<Chunk> chunks{};
};

struct Description {
    std::vector<Field> fields{}; // The flat ones, others with a problem
    std::vector<Group> groups{};
};

void read_logical_type(Thrift &in, Field &field) {
    in.structure([&](std::int64_t kind, unsigned type) {
        if (type != 12U) return false;
        if (kind == 1 || kind == 4 || kind == 12) field.meaning = Meaning::Text;
        else if (kind == 5) field.meaning = Meaning::Decimal;
        else if (kind == 6) field.meaning = Meaning::Date;
        else if (kind == 8) field.meaning = Meaning::Micros;
        else if (kind == 7 || kind == 13 || kind == 14 || kind == 15) field.meaning = Meaning::Other;
        in.structure([&](std::int64_t part, unsigned part_type) {
            if (kind == 5 && part_type == 5U) {
                (part == 1 ? field.scale : field.precision) = in.number();
                return true;
            }
            if (kind == 8 && part == 2 && part_type == 12U) {
                in.structure([&](std::int64_t unit, unsigned) {
                    field.meaning = unit == 1 ? Meaning::Millis : unit == 2 ? Meaning::Micros : Meaning::Nanos;
                    return false;
                });
                return true;
            }
            if (kind == 10 && part == 2) {
                if (part_type == 2U) field.meaning = Meaning::Unsigned;
                return true; // The type is the value.
            }
            return false;
        });
        return true;
    });
}

Field read_field(Thrift &in) {
    Field field;
    in.structure([&](std::int64_t id, unsigned type) {
        if (id == 4 && type == 8U) field.name = in.text();
        else if (id == 10 && type == 12U) read_logical_type(in, field);
        else if (type != 5U) return false;
        else if (id == 1) field.physical = in.number();
        else if (id == 2) field.length = in.number();
        else if (id == 3) field.repetition = in.number();
        else if (id == 5) field.children = in.number();
        else if (id == 6) field.converted = in.number();
        else if (id == 7) field.scale = in.number();
        else if (id == 8) field.precision = in.number();
        else return false;
        return true;
    });
    if (field.meaning == Meaning::None) {
        switch (field.converted) {
        case 0:
        case 4:
        case 19: field.meaning = Meaning::Text; break;
        case 5: field.meaning = Meaning::Decimal; break;
        case 6: field.meaning = Meaning::Date; break;
        case 9: field.meaning = Meaning::Millis; break;
        case 10: field.meaning = Meaning::Micros; break;
        case 11:
        case 12:
        case 13:
        case 14: field.meaning = Meaning::Unsigned; break;
        case 7:
        case 8:
        case 20:
        case 21: field.meaning = Meaning::Other; break;
        default: break;
        }
    }
    const bool whole = field.physical == 1 || field.physical == 2, bytes = field.physical == 6 || field.physical == 7;
    if (field.meaning == Meaning::Other) field.problem = "a type that SQL does not have here";
    else if (field.physical < 0 || field.physical > 7) field.problem = "an unknown type";
    else if (field.physical == 7 && (field.length <= 0 || field.length > 1024 * 1024)) field.problem = "an unknown type";
    else if (field.meaning == Meaning::Decimal && ((!whole && !bytes) || field.scale < 0 || field.scale > 38)) field.problem = "an unknown DECIMAL";
    else if ((field.meaning == Meaning::Date && field.physical != 1) || (field.meaning == Meaning::Unsigned && !whole) ||
             ((field.meaning == Meaning::Millis || field.meaning == Meaning::Micros || field.meaning == Meaning::Nanos) && field.physical != 2)) field.problem = "an unknown type";
    return field;
}

Chunk read_chunk(Thrift &in) {
    Chunk chunk;
    in.structure([&](std::int64_t id, unsigned type) {
        if (id != 3 || type != 12U) return false;
        in.structure([&](std::int64_t part, unsigned part_type) {
            if (part == 3 && part_type == 9U) {
                in.list([&](unsigned) { chunk.path.push_back(in.text()); });
                return true;
            }
            if (part_type != 5U && part_type != 6U) return false;
            const auto value = in.number();
            if (part == 4) chunk.codec = value;
            else if (part == 5) chunk.values = value;
            else if (part == 7) chunk.bytes = value;
            else if (part == 9) chunk.data = value;
            else if (part == 11) chunk.dictionary = value;
            return true;
        });
        return true;
    });
    return chunk;
}

class File {
public:
    Status open(const std::filesystem::path &path) {
        in_.open(path, std::ios::binary);
        if (!in_) return failure(UGARIT_ERR_IO, "Cannot open the Parquet file " + path.filename().string());
        in_.seekg(0, std::ios::end);
        size_ = static_cast<std::uint64_t>(in_.tellg());
        std::vector<std::uint8_t> end;
        if (size_ < 12U || !read(size_ - 8U, 8U, end)) return damaged("it is too short");
        if (std::memcmp(end.data() + 4, "PARE", 4) == 0) return unsupported("the key of an encrypted file");
        if (std::memcmp(end.data() + 4, "PAR1", 4) != 0) return damaged("it does not end like a Parquet file");
        const std::uint64_t length = little<std::uint32_t>(end.data());
        if (length > size_ - 12U || length > max_page || !read(size_ - 8U - length, static_cast<std::size_t>(length), end)) return damaged("its description");
        return describe(end);
    }
    bool read(std::uint64_t offset, std::size_t count, std::vector<std::uint8_t> &out) {
        if (offset > size_ || count > size_ - offset) return false;
        out.resize(count);
        in_.clear();
        in_.seekg(static_cast<std::streamoff>(offset));
        in_.read(reinterpret_cast<char *>(out.data()), static_cast<std::streamsize>(count));
        return static_cast<std::size_t>(in_.gcount()) == count;
    }
    [[nodiscard]] std::uint64_t size() const { return size_; }
    [[nodiscard]] const Description &description() const { return description_; }

private:
    Status describe(const std::vector<std::uint8_t> &bytes) {
        Thrift in{Bytes(bytes)};
        std::vector<Field> all;
        in.structure([&](std::int64_t id, unsigned type) {
            if (type != 9U) return false;
            if (id == 2) in.list([&](unsigned) { all.push_back(read_field(in)); });
            else if (id == 4) {
                in.list([&](unsigned) {
                    auto &group = description_.groups.emplace_back();
                    in.structure([&](std::int64_t part, unsigned part_type) {
                        if (part == 1 && part_type == 9U) in.list([&](unsigned) { group.chunks.push_back(read_chunk(in)); });
                        else if (part == 3 && part_type == 6U) group.rows = in.number();
                        else return false;
                        return true;
                    });
                });
            } else return false;
            return true;
        });
        if (!in.good() || all.empty()) return damaged("its description");
        // The fields are a tree in the order of a walk through it.
        std::size_t at = 1;
        for (std::int64_t i = 0; i < all[0].children; ++i) {
            if (at >= all.size()) return damaged("its columns");
            auto field = all[at];
            std::int64_t open = 1;
            for (; open > 0; ++at, --open) {
                if (at >= all.size() || all[at].children < 0 || all[at].children > static_cast<std::int64_t>(all.size())) return damaged("its columns");
                open += all[at].children;
            }
            if (field.children != 0 || field.repetition == 2) field.problem = "lists or structures inside a column";
            description_.fields.push_back(std::move(field));
        }
        return Status::Ok();
    }

    std::ifstream in_;
    std::uint64_t size_ = 0;
    Description description_;
};

// ---- Compression ----

bool unpack_snappy(Bytes in, std::vector<std::uint8_t> &out) {
    std::size_t at = 0, size = 0;
    for (unsigned shift = 0;; shift += 7U) {
        if (at >= in.size() || shift > 28U) return false;
        size |= static_cast<std::size_t>(in[at] & 0x7FU) << shift;
        if (in[at++] < 0x80U) break;
    }
    if (size != out.size()) return false;
    std::size_t to = 0;
    while (at < in.size()) {
        const unsigned tag = in[at++];
        std::size_t length = 0, back = 0;
        if ((tag & 3U) == 0U) {
            length = tag >> 2U;
            if (length >= 60U) {
                const auto bytes = length - 59U;
                if (bytes > in.size() - at) return false;
                length = 0;
                for (std::size_t i = 0; i < bytes; ++i) length |= static_cast<std::size_t>(in[at++]) << (8U * i);
            }
            ++length;
            if (length > in.size() - at || length > out.size() - to) return false;
            std::memcpy(out.data() + to, in.data() + at, length);
            at += length;
            to += length;
            continue;
        }
        const std::size_t bytes = (tag & 3U) == 3U ? 4U : tag & 3U;
        if (bytes > in.size() - at) return false;
        if (bytes == 1U) {
            length = 4U + ((tag >> 2U) & 7U);
            back = ((tag >> 5U) << 8U) | in[at];
        } else {
            length = (tag >> 2U) + 1U;
            for (std::size_t i = 0; i < bytes; ++i) back |= static_cast<std::size_t>(in[at + i]) << (8U * i);
        }
        at += bytes;
        if (back == 0U || back > to || length > out.size() - to) return false;
        for (; length != 0U; --length, ++to) out[to] = out[to - back];
    }
    return to == out.size();
}

bool unpack_lz4(Bytes in, std::span<std::uint8_t> out) {
    std::size_t at = 0, to = 0;
    const auto longer = [&](std::size_t &length) {
        if (length != 15U) return true;
        std::uint8_t next = 255U;
        while (next == 255U) {
            if (at >= in.size() || length > out.size()) return false;
            next = in[at++];
            length += next;
        }
        return true;
    };
    while (at < in.size()) {
        const unsigned token = in[at++];
        std::size_t length = token >> 4U;
        if (!longer(length) || length > in.size() - at || length > out.size() - to) return false;
        if (length != 0U) std::memcpy(out.data() + to, in.data() + at, length);
        at += length;
        to += length;
        if (at == in.size()) break; // The last part has only bytes as they are.
        if (in.size() - at < 2U) return false;
        const std::size_t back = little<std::uint16_t>(in.data() + at);
        at += 2U;
        length = token & 15U;
        if (!longer(length)) return false;
        length += 4U;
        if (back == 0U || back > to || length > out.size() - to) return false;
        for (; length != 0U; --length, ++to) out[to] = out[to - back];
    }
    return to == out.size();
}

// Of Hadoop: parts with their sizes before them, the high byte first
bool unpack_hadoop_lz4(Bytes in, std::span<std::uint8_t> out) {
    const auto big = [&](std::size_t at) { return (std::size_t{in[at]} << 24U) | (std::size_t{in[at + 1U]} << 16U) | (std::size_t{in[at + 2U]} << 8U) | in[at + 3U]; };
    std::size_t at = 0, to = 0;
    while (in.size() - at >= 8U) {
        const auto size = big(at), packed = big(at + 4U);
        at += 8U;
        if (packed > in.size() - at || size > out.size() - to || !unpack_lz4(in.subspan(at, packed), out.subspan(to, size))) return false;
        at += packed;
        to += size;
    }
    return at == in.size() && to == out.size();
}

class Inflate {
public:
    Inflate(Bytes in, std::vector<std::uint8_t> &out) : in_(in), out_(out) {}

    bool gzip() {
        // One member after the other
        while (at_ < in_.size()) {
            if (in_.size() - at_ < 18U || in_[at_] != 0x1FU || in_[at_ + 1U] != 0x8BU || in_[at_ + 2U] != 8U) return false;
            const unsigned flags = in_[at_ + 3U];
            at_ += 10U;
            if ((flags & 4U) != 0U) {
                if (in_.size() - at_ < 2U) return false;
                at_ += 2U + std::size_t{little<std::uint16_t>(in_.data() + at_)};
            }
            for (const unsigned flag : {8U, 16U}) {
                if ((flags & flag) == 0U) continue;
                while (at_ < in_.size() && in_[at_] != 0U) ++at_;
                ++at_;
            }
            if ((flags & 2U) != 0U) at_ += 2U;
            if (at_ > in_.size() || !blocks()) return false;
            held_ = count_ = 0;
            if (in_.size() - at_ < 8U) return false;
            at_ += 8U;
        }
        return to_ == out_.size();
    }

private:
    struct Codes {
        std::array<std::uint16_t, 16> count{};
        std::array<std::uint16_t, 320> symbol{};
    };

    bool bits(unsigned wanted, unsigned &value) {
        while (count_ < wanted) {
            if (at_ >= in_.size()) return false;
            held_ |= static_cast<std::uint32_t>(in_[at_++]) << count_;
            count_ += 8U;
        }
        value = held_ & ((1U << wanted) - 1U);
        held_ >>= wanted;
        count_ -= wanted;
        return true;
    }
    static bool make(std::span<const std::uint8_t> lengths, Codes &codes) {
        codes = {};
        for (const auto length : lengths) ++codes.count[length];
        codes.count[0] = 0;
        std::array<std::uint16_t, 16> first{};
        int left = 1;
        for (std::size_t i = 1; i < 16U; ++i) {
            left = 2 * left - codes.count[i];
            if (left < 0) return false;
            first[i] = static_cast<std::uint16_t>(first[i - 1U] + codes.count[i - 1U]);
        }
        for (std::size_t s = 0; s < lengths.size(); ++s) {
            if (lengths[s] != 0U) codes.symbol[first[lengths[s]]++] = static_cast<std::uint16_t>(s);
        }
        return true;
    }
    bool symbol(const Codes &codes, unsigned &value) {
        int code = 0, first = 0, index = 0;
        for (std::size_t length = 1; length < 16U; ++length) {
            unsigned bit = 0;
            if (!bits(1U, bit)) return false;
            code |= static_cast<int>(bit);
            const int count = codes.count[length];
            if (code - count < first) {
                value = codes.symbol[static_cast<std::size_t>(index + code - first)];
                return true;
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        return false;
    }
    bool blocks() {
        unsigned last = 0;
        while (last == 0U) {
            unsigned kind = 0;
            if (!bits(1U, last) || !bits(2U, kind)) return false;
            if (kind == 0U) {
                held_ = count_ = 0;
                if (in_.size() - at_ < 4U) return false;
                const std::size_t size = little<std::uint16_t>(in_.data() + at_);
                at_ += 4U;
                if (size > in_.size() - at_ || size > out_.size() - to_) return false;
                if (size != 0U) std::memcpy(out_.data() + to_, in_.data() + at_, size);
                at_ += size;
                to_ += size;
            } else if (kind == 3U || !(kind == 1U ? fixed() : dynamic())) {
                return false;
            }
        }
        return true;
    }
    bool fixed() {
        std::array<std::uint8_t, 288> lengths{};
        for (std::size_t i = 0; i < lengths.size(); ++i) lengths[i] = i < 144U ? 8U : i < 256U ? 9U : i < 280U ? 7U : 8U;
        std::array<std::uint8_t, 30> distances{};
        distances.fill(5U);
        Codes literal, distance;
        return make(lengths, literal) && make(distances, distance) && body(literal, distance);
    }
    bool dynamic() {
        unsigned literals = 0, distances = 0, codes = 0;
        if (!bits(5U, literals) || !bits(5U, distances) || !bits(4U, codes)) return false;
        literals += 257U;
        distances += 1U;
        if (literals > 286U || distances > 30U) return false;
        constexpr std::array<std::uint8_t, 19> order{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
        std::array<std::uint8_t, 320> lengths{};
        for (std::size_t i = 0; i < codes + 4U; ++i) {
            unsigned length = 0;
            if (!bits(3U, length)) return false;
            lengths[order[i]] = static_cast<std::uint8_t>(length);
        }
        Codes literal, distance;
        if (!make(std::span(lengths).first(19U), literal)) return false;
        lengths.fill(0U);
        for (std::size_t at = 0; at < literals + distances;) {
            unsigned next = 0, repeat = 0;
            if (!symbol(literal, next)) return false;
            if (next < 16U) {
                lengths[at++] = static_cast<std::uint8_t>(next);
                continue;
            }
            std::uint8_t value = 0;
            if (next == 16U) {
                if (at == 0U) return false;
                value = lengths[at - 1U];
            }
            if (!bits(next == 16U ? 2U : next == 17U ? 3U : 7U, repeat)) return false;
            repeat += next == 18U ? 11U : 3U;
            if (at + repeat > literals + distances) return false;
            for (; repeat != 0U; --repeat) lengths[at++] = value;
        }
        const auto all = std::span<const std::uint8_t>(lengths);
        return lengths[256] != 0U && make(all.first(literals), literal) && make(all.subspan(literals, distances), distance) && body(literal, distance);
    }
    bool body(const Codes &literal, const Codes &distance) {
        constexpr std::array<std::uint16_t, 29> base{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
        constexpr std::array<std::uint8_t, 29> extra{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
        constexpr std::array<std::uint16_t, 30> far{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
        while (true) {
            unsigned next = 0, more = 0;
            if (!symbol(literal, next)) return false;
            if (next == 256U) return true;
            if (next < 256U) {
                if (to_ == out_.size()) return false;
                out_[to_++] = static_cast<std::uint8_t>(next);
                continue;
            }
            next -= 257U;
            if (next >= base.size() || !bits(extra[next], more)) return false;
            std::size_t length = base[next] + more;
            if (!symbol(distance, next) || next >= far.size() || !bits(next < 2U ? 0U : next / 2U - 1U, more)) return false;
            const std::size_t back = far[next] + more;
            if (back > to_ || length > out_.size() - to_) return false;
            for (; length != 0U; --length, ++to_) out_[to_] = out_[to_ - back];
        }
    }

    Bytes in_;
    std::vector<std::uint8_t> &out_;
    std::size_t at_ = 0, to_ = 0;
    std::uint32_t held_ = 0;
    unsigned count_ = 0;
};

Status unpack(std::int64_t codec, Bytes in, std::vector<std::uint8_t> &out) {
    bool good = false;
    switch (codec) {
    case 0:
        good = in.size() == out.size();
        if (good && !in.empty()) std::memcpy(out.data(), in.data(), in.size());
        break;
    case 1: good = unpack_snappy(in, out); break;
    case 2: good = Inflate(in, out).gzip(); break;
    case 5: good = unpack_hadoop_lz4(in, out) || unpack_lz4(in, out); break;
    case 7: good = unpack_lz4(in, out); break;
    case 3: return unsupported("the compression LZO");
    case 4: return unsupported("the compression Brotli");
    case 6: {
        const auto size = out.size();
        good = framework::zstd_decompress(in, size, &out) && out.size() == size;
        break;
    }
    default: return unsupported("an unknown compression");
    }
    return good ? Status::Ok() : damaged("a compressed page");
}

// ---- Encodings ----

// Numbers with few bits, as runs or packed
class Runs {
public:
    Runs() = default;
    Runs(Bytes bytes, unsigned width) : bytes_(bytes), width_(width) {}

    bool next(std::uint32_t &value) {
        if (left_ == 0U && !start()) return false;
        --left_;
        if (!packed_) {
            value = value_;
            return true;
        }
        std::uint64_t bits = 0;
        const auto first = bit_ / 8U;
        const auto count = std::min<std::size_t>(8U, bytes_.size() - std::min(first, bytes_.size()));
        if (width_ != 0U && count == 0U) return false;
        if (count != 0U) std::memcpy(&bits, bytes_.data() + first, count);
        if (bit_ + width_ > bytes_.size() * 8U) return false;
        value = static_cast<std::uint32_t>((bits >> (bit_ % 8U)) & ((1ULL << width_) - 1U));
        bit_ += width_;
        if (left_ == 0U) at_ = end_;
        return true;
    }

private:
    bool start() {
        std::uint64_t head = 0;
        for (unsigned shift = 0;; shift += 7U) {
            if (at_ >= bytes_.size() || shift > 28U) return false;
            head |= static_cast<std::uint64_t>(bytes_[at_] & 0x7FU) << shift;
            if (bytes_[at_++] < 0x80U) break;
        }
        packed_ = (head & 1U) != 0U;
        if (packed_) {
            left_ = (head >> 1U) * 8U;
            bit_ = at_ * 8U;
            end_ = at_ + static_cast<std::size_t>(head >> 1U) * width_;
        } else {
            left_ = head >> 1U;
            const std::size_t bytes = (width_ + 7U) / 8U;
            if (bytes > bytes_.size() - at_) return false;
            value_ = 0;
            for (std::size_t i = 0; i < bytes; ++i) value_ |= static_cast<std::uint32_t>(bytes_[at_++]) << (8U * i);
        }
        return left_ != 0U;
    }

    Bytes bytes_{};
    unsigned width_ = 0;
    std::size_t at_ = 0, bit_ = 0, end_ = 0;
    std::uint64_t left_ = 0;
    std::uint32_t value_ = 0;
    bool packed_ = false;
};

bool read_deltas(Bytes bytes, std::size_t limit, std::vector<std::int64_t> &out, std::size_t &used) {
    std::size_t at = 0;
    const auto number = [&](std::uint64_t &value) {
        value = 0;
        for (unsigned shift = 0; shift < 64U; shift += 7U) {
            if (at >= bytes.size()) return false;
            const auto next = bytes[at++];
            value |= static_cast<std::uint64_t>(next & 0x7FU) << shift;
            if (next < 0x80U) return true;
        }
        return false;
    };
    const auto zigzag = [](std::uint64_t value) { return (value >> 1U) ^ (0U - (value & 1U)); };
    std::uint64_t block = 0, parts = 0, total = 0, value = 0;
    if (!number(block) || !number(parts) || !number(total) || !number(value)) return false;
    if (block == 0U || block % 128U != 0U || block > 1U << 20U || parts == 0U || block % parts != 0U || (block / parts) % 32U != 0U || total > limit) return false;
    value = zigzag(value);
    if (total != 0U) out.push_back(static_cast<std::int64_t>(value));
    while (out.size() < total) {
        std::uint64_t least = 0;
        if (!number(least) || parts > bytes.size() - at) return false;
        least = zigzag(least);
        const auto widths = bytes.subspan(at, parts);
        at += parts;
        for (std::uint64_t p = 0; p < parts && out.size() < total; ++p) {
            const unsigned width = widths[p];
            const std::size_t size = block / parts / 8U * width;
            if (width > 64U || size > bytes.size() - at) return false;
            std::size_t bit = at * 8U;
            for (std::uint64_t i = 0; i < block / parts && out.size() < total; ++i) {
                std::uint64_t delta = 0;
                for (unsigned done = 0; done < width;) {
                    const unsigned inside = bit % 8U, take = std::min(8U - inside, width - done);
                    delta |= static_cast<std::uint64_t>((bytes[bit / 8U] >> inside) & ((1U << take) - 1U)) << done;
                    done += take;
                    bit += take;
                }
                value += least + delta;
                out.push_back(static_cast<std::int64_t>(value));
            }
            at += size;
        }
    }
    used = at;
    return true;
}

// ---- Columns ----

class ColumnReader {
public:
    ColumnReader(File &file, const Field &field) : file_(file), field_(field) {}

    Status start(const Chunk &chunk) {
        if (chunk.data < 0 || chunk.dictionary < 0 || chunk.bytes < 0 || chunk.values < 0) return damaged("a column");
        at_ = static_cast<std::uint64_t>(chunk.dictionary > 0 ? std::min(chunk.dictionary, chunk.data) : chunk.data);
        end_ = at_ + static_cast<std::uint64_t>(chunk.bytes);
        if (end_ > file_.size()) return damaged("a column");
        codec_ = chunk.codec;
        dictionary_.clear();
        return use({}, 0U);
    }

    Status next(Value &out) {
        while (row_ == page_.size()) {
            const auto status = next_page();
            if (!status.ok()) return status;
        }
        out = std::move(page_[row_++]);
        return Status::Ok();
    }

private:
    struct Header {
        std::int64_t type = -1, unpacked = -1, packed = -1, values = 0, encoding = 0, levels = 3, level_bytes = 0, repeat_bytes = 0;
        bool compressed = true;
    };

    Status use(std::vector<Value> &&page, std::size_t bytes) {
        held_.release();
        page_ = std::move(page);
        row_ = 0;
        return held_.add(bytes);
    }

    Status read_header(Header &header) {
        std::vector<std::uint8_t> bytes;
        for (std::size_t size = 1024U;; size *= 8U) {
            const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(size, end_ - at_));
            if (count == 0U || !file_.read(at_, count, bytes)) return damaged("a column ends too early");
            header = {};
            Thrift in{Bytes(bytes)};
            in.structure([&](std::int64_t id, unsigned type) {
                if (type == 5U && id >= 1 && id <= 3) {
                    (id == 1 ? header.type : id == 2 ? header.unpacked : header.packed) = in.number();
                    return true;
                }
                if (type != 12U || (id != 5 && id != 7 && id != 8)) return false;
                in.structure([&](std::int64_t part, unsigned part_type) {
                    if (id == 8 && part == 7) {
                        header.compressed = part_type == 1U;
                        return true;
                    }
                    if (part_type != 5U) return false;
                    const auto value = in.number();
                    if (part == 1) header.values = value;
                    else if (part == (id == 8 ? 4 : 2)) header.encoding = value;
                    else if (id == 5 && part == 3) header.levels = value;
                    else if (id == 8 && part == 5) header.level_bytes = value;
                    else if (id == 8 && part == 6) header.repeat_bytes = value;
                    return true;
                });
                return true;
            });
            if (in.good()) {
                at_ += in.position();
                break;
            }
            if (count == end_ - at_ || size > 16U * 1024U * 1024U) return damaged("the beginning of a page");
        }
        if (header.unpacked < 0 || header.packed < 0 || header.values < 0 || header.values > 0x7FFFFFFF || static_cast<std::uint64_t>(header.unpacked) > max_page ||
            static_cast<std::uint64_t>(header.packed) > end_ - at_) return damaged("the size of a page");
        return Status::Ok();
    }

    Status next_page() {
        auto status = statement_limits.check();
        if (!status.ok()) return status;
        Header header;
        status = read_header(header);
        if (!status.ok()) return status;
        MemoryHold held;
        status = held.add(static_cast<std::size_t>(header.packed + header.unpacked));
        std::vector<std::uint8_t> packed;
        if (status.ok() && !file_.read(at_, static_cast<std::size_t>(header.packed), packed)) return damaged("a page");
        at_ += static_cast<std::uint64_t>(header.packed);
        if (!status.ok() || header.type == 1) return status; // An index
        if (header.type != 0 && header.type != 2 && header.type != 3) return damaged("a page of an unknown kind");

        // The levels of a new page are before its compressed part.
        const bool newer = header.type == 3;
        const auto before = newer ? header.level_bytes + header.repeat_bytes : 0;
        if (header.level_bytes < 0 || header.repeat_bytes < 0 || before > header.packed || before > header.unpacked) return damaged("the levels of a page");
        const auto levels_new = Bytes(packed).subspan(static_cast<std::size_t>(header.repeat_bytes), static_cast<std::size_t>(header.level_bytes));
        const auto rest = Bytes(packed).subspan(static_cast<std::size_t>(before));
        std::vector<std::uint8_t> plain(static_cast<std::size_t>(header.unpacked - before));
        if (newer && !header.compressed) status = unpack(0, rest, plain);
        else if (plain.empty()) status = Status::Ok();
        else status = unpack(codec_, rest, plain);
        if (!status.ok()) return status;
        Bytes bytes(plain);

        const auto count = static_cast<std::size_t>(header.values);
        if (header.type == 2) {
            std::vector<Value> values;
            status = decode(0, bytes, count, values);
            if (status.ok()) dictionary_ = std::move(values);
            dictionary_held_.release();
            return status.ok() ? dictionary_held_.add(count * sizeof(Value) + plain.size()) : status;
        }
        std::vector<bool> there;
        std::size_t present = count;
        if (field_.repetition == 1) {
            Bytes levels = levels_new;
            if (!newer) {
                if (header.levels != 3) return unsupported("an old encoding of missing values");
                if (bytes.size() < 4U) return damaged("the levels of a page");
                const std::size_t size = little<std::uint32_t>(bytes.data());
                if (size > bytes.size() - 4U) return damaged("the levels of a page");
                levels = bytes.subspan(4U, size);
                bytes = bytes.subspan(4U + size);
            }
            status = held.add(count / 8U + 1U);
            if (!status.ok()) return status;
            there.reserve(count);
            Runs runs(levels, 1U);
            present = 0;
            for (std::size_t i = 0; i < count; ++i) {
                std::uint32_t level = 0;
                if (!runs.next(level)) return damaged("the levels of a page");
                there.push_back(level != 0U);
                present += level;
            }
        }
        status = held.add(count * sizeof(Value));
        if (!status.ok()) return status;
        std::vector<Value> values;
        status = decode(header.encoding, bytes, present, values);
        if (!status.ok()) return status;
        if (present != count) {
            std::vector<Value> all(count);
            std::size_t from = 0;
            for (std::size_t i = 0; i < count; ++i) {
                if (there[i]) all[i] = std::move(values[from++]);
            }
            values = std::move(all);
        }
        const auto size = held.bytes();
        held.release();
        return use(std::move(values), size);
    }

    [[nodiscard]] std::size_t width() const {
        switch (static_cast<Physical>(field_.physical)) {
        case Physical::Int32:
        case Physical::Float: return 4U;
        case Physical::Int64:
        case Physical::Double: return 8U;
        case Physical::Int96: return 12U;
        case Physical::Fixed: return static_cast<std::size_t>(field_.length);
        default: return 0U;
        }
    }

    Status decode(std::int64_t encoding, Bytes bytes, std::size_t count, std::vector<Value> &out) {
        const auto physical = static_cast<Physical>(field_.physical);
        const auto too_short = [] { return damaged("a page has too few values"); };
        Value value;
        const auto add = [&](Bytes raw) {
            const auto status = convert(raw, value);
            if (status.ok()) out.push_back(std::move(value));
            return status;
        };
        if (encoding == 2 || encoding == 8) { // Numbers in the dictionary
            if (count == 0U) return Status::Ok();
            if (bytes.empty() || bytes[0] > 32U) return too_short();
            Runs runs(bytes.subspan(1U), bytes[0]);
            out.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                std::uint32_t index = 0;
                if (!runs.next(index)) return too_short();
                if (index >= dictionary_.size()) return damaged("a number that is not in the dictionary");
                out.push_back(dictionary_[index]);
            }
            return Status::Ok();
        }
        if (physical == Physical::Boolean) {
            if (encoding != 0 && encoding != 3) return unsupported("an encoding for BOOLEAN");
            if (encoding == 3) {
                if (bytes.size() < 4U) return count == 0U ? Status::Ok() : too_short();
                bytes = bytes.subspan(4U);
            } else if (count > bytes.size() * 8U) return too_short();
            Runs runs(bytes, 1U);
            out.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                std::uint32_t bit = 0;
                if (encoding == 0) bit = (bytes[i / 8U] >> (i % 8U)) & 1U;
                else if (!runs.next(bit)) return too_short();
                out.emplace_back(bit != 0U);
            }
            return Status::Ok();
        }
        if (encoding == 0) {
            const auto size = width();
            if (physical != Physical::Binary && count > bytes.size() / size) return too_short();
            for (std::size_t i = 0; i < count; ++i) {
                std::size_t length = size;
                if (physical == Physical::Binary) {
                    if (bytes.size() < 4U) return too_short();
                    length = little<std::uint32_t>(bytes.data());
                    bytes = bytes.subspan(4U);
                }
                if (length > bytes.size()) return too_short();
                const auto status = add(bytes.first(length));
                if (!status.ok()) return status;
                bytes = bytes.subspan(length);
            }
            return Status::Ok();
        }
        if (encoding == 9) { // The first bytes of all values, then the second ones
            const auto size = width();
            if (size == 0U) return unsupported("an encoding for this type");
            if (count > bytes.size() / size) return too_short();
            std::vector<std::uint8_t> raw(size);
            for (std::size_t i = 0; i < count; ++i) {
                for (std::size_t b = 0; b < size; ++b) raw[b] = bytes[b * count + i];
                const auto status = add(raw);
                if (!status.ok()) return status;
            }
            return Status::Ok();
        }
        if (encoding == 5 && (physical == Physical::Int32 || physical == Physical::Int64)) {
            std::vector<std::int64_t> numbers;
            std::size_t used = 0;
            if (count == 0U && bytes.empty()) return Status::Ok();
            if (!read_deltas(bytes, count, numbers, used) || numbers.size() < count) return too_short();
            for (const auto number : numbers) {
                std::array<std::uint8_t, 8> raw{};
                std::memcpy(raw.data(), &number, sizeof(number));
                const auto status = add(Bytes(raw).first(width()));
                if (!status.ok()) return status;
            }
            return Status::Ok();
        }
        if ((encoding == 6 && physical == Physical::Binary) || (encoding == 7 && (physical == Physical::Binary || physical == Physical::Fixed))) {
            if (count == 0U) return Status::Ok();
            std::vector<std::int64_t> shared(encoding == 6 ? count : 0U), lengths;
            std::size_t used = 0;
            if (encoding == 7) {
                if (!read_deltas(bytes, count, shared, used) || shared.size() < count) return too_short();
                bytes = bytes.subspan(used);
            }
            if (!read_deltas(bytes, count, lengths, used) || lengths.size() < count) return too_short();
            bytes = bytes.subspan(used);
            std::vector<std::uint8_t> raw;
            std::size_t total = 0;
            for (std::size_t i = 0; i < count; ++i) {
                if (shared[i] < 0 || static_cast<std::uint64_t>(shared[i]) > raw.size() || lengths[i] < 0 || static_cast<std::uint64_t>(lengths[i]) > bytes.size()) return too_short();
                raw.resize(static_cast<std::size_t>(shared[i]));
                const auto length = static_cast<std::size_t>(lengths[i]);
                raw.insert(raw.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(length));
                bytes = bytes.subspan(length);
                if (physical == Physical::Fixed && raw.size() != width()) return too_short();
                total += raw.size();
                if (total > max_page) return damaged("the size of a page"); // Beginnings that are shared can make a small page very large.
                const auto status = add(raw);
                if (!status.ok()) return status;
            }
            return Status::Ok();
        }
        return unsupported("the encoding " + std::to_string(encoding));
    }

    Status convert(Bytes raw, Value &out) const {
        const auto physical = static_cast<Physical>(field_.physical);
        std::int64_t whole = 0;
        switch (physical) {
        case Physical::Int32: whole = little<std::int32_t>(raw.data()); break;
        case Physical::Int64: whole = little<std::int64_t>(raw.data()); break;
        case Physical::Float: out = static_cast<double>(little<float>(raw.data())); return Status::Ok();
        case Physical::Double: out = little<double>(raw.data()); return Status::Ok();
        case Physical::Int96: { // Nanoseconds of the day, and the day in the calendar of Julius Caesar
            const auto days = static_cast<std::int64_t>(little<std::uint32_t>(raw.data() + 8)) - 2440588;
            if (days > max_days) return moment(INT64_MAX, false, out);
            return moment(days * 86'400'000'000 + static_cast<std::int64_t>(little<std::uint64_t>(raw.data()) / 1000U % 86'400'000'000U), false, out);
        }
        case Physical::Boolean: return Status::Ok();
        case Physical::Binary:
        case Physical::Fixed:
            if (field_.meaning == Meaning::Decimal) {
                if (raw.empty() || raw.size() > 16U) return failure(UGARIT_ERR_INVALID_ARG, "A DECIMAL in the Parquet file is too large");
                auto number = static_cast<sql_meta::u128>((raw[0] & 0x80U) != 0U ? -1 : 0);
                for (const auto byte : raw) number = (number << 8U) | byte;
                return decimal(static_cast<sql_meta::i128>(number), out);
            }
            out = std::string(reinterpret_cast<const char *>(raw.data()), raw.size());
            return Status::Ok();
        }
        switch (field_.meaning) {
        case Meaning::Decimal: return decimal(whole, out);
        case Meaning::Date: return moment(std::abs(whole) > max_days ? INT64_MAX : whole * 86'400'000'000, true, out);
        case Meaning::Millis: return whole > INT64_MAX / 1000 || whole < INT64_MIN / 1000 ? damaged("a time") : moment(whole * 1000, false, out);
        case Meaning::Micros: return moment(whole, false, out);
        case Meaning::Nanos: return moment(whole >= 0 ? whole / 1000 : -((-(whole + 1)) / 1000 + 1), false, out);
        case Meaning::Unsigned:
            if (physical == Physical::Int32) whole = static_cast<std::int64_t>(static_cast<std::uint32_t>(whole));
            else if (whole < 0) return failure(UGARIT_ERR_INVALID_ARG, "A number in the Parquet file is too large for BIGINT");
            break;
        default: break;
        }
        out = whole;
        return Status::Ok();
    }

    Status decimal(sql_meta::i128 number, Value &out) const {
        out = sql_meta::format_decimal(number, static_cast<std::uint8_t>(field_.scale));
        return Status::Ok();
    }

    static Status moment(std::int64_t micros, bool only_date, Value &out) {
        constexpr std::int64_t first = -62'135'596'800'000'000, last = 253'402'300'800'000'000; // The years 1 to 9999
        if (micros < first || micros >= last) return failure(UGARIT_ERR_INVALID_ARG, "A date in the Parquet file is outside of the years 1 to 9999");
        out = times::to_text({micros, only_date});
        return Status::Ok();
    }

    File &file_;
    const Field &field_;
    std::uint64_t at_ = 0, end_ = 0;
    std::int64_t codec_ = 0;
    std::vector<Value> dictionary_, page_;
    std::size_t row_ = 0;
    MemoryHold held_, dictionary_held_;
};

std::string type_name(const Field &field) {
    if (!field.problem.empty()) return field.problem;
    switch (field.meaning) {
    case Meaning::Text: return "TEXT";
    case Meaning::Decimal: return field.precision > 0 && field.precision <= 18 ? "DECIMAL(" + std::to_string(field.precision) + "," + std::to_string(field.scale) + ")" : "TEXT";
    case Meaning::Date: return "DATE";
    case Meaning::Millis:
    case Meaning::Micros:
    case Meaning::Nanos: return "TIMESTAMP";
    default: break;
    }
    switch (static_cast<Physical>(field.physical)) {
    case Physical::Boolean: return "BOOLEAN";
    case Physical::Int32:
    case Physical::Int64: return "BIGINT";
    case Physical::Int96: return "TIMESTAMP";
    case Physical::Float:
    case Physical::Double: return "DOUBLE";
    default: return "BLOB";
    }
}

} // namespace

Status columns(const std::filesystem::path &path, std::vector<Column> &out) {
    File file;
    const auto status = file.open(path);
    if (!status.ok()) return status;
    out.clear();
    for (const auto &field : file.description().fields) out.push_back({field.name, type_name(field), field.problem.empty()});
    return Status::Ok();
}

Status read(const std::filesystem::path &path, const std::vector<std::string> &names, const RowVisitor &visit) {
    File file;
    auto status = file.open(path);
    if (!status.ok()) return status;
    std::vector<std::unique_ptr<ColumnReader>> readers;
    for (const auto &name : names) {
        auto &reader = readers.emplace_back();
        if (name.empty()) continue;
        const auto &fields = file.description().fields;
        const auto field = std::ranges::find(fields, name, &Field::name);
        if (field == fields.end()) return failure(UGARIT_ERR_NOT_FOUND, "The Parquet file has no column " + name);
        if (!field->problem.empty()) return unsupported(field->problem + " (column " + name + ")");
        reader = std::make_unique<ColumnReader>(file, *field);
    }
    bool done = false;
    for (const auto &group : file.description().groups) {
        for (std::size_t c = 0; c < names.size(); ++c) {
            if (!readers[c]) continue;
            const auto chunk = std::ranges::find_if(group.chunks, [&](const auto &one) { return one.path.size() == 1U && one.path[0] == names[c]; });
            if (chunk == group.chunks.end() || chunk->values != group.rows) return damaged("a column is missing");
            status = readers[c]->start(*chunk);
            if (!status.ok()) return status;
        }
        for (std::int64_t r = 0; r < group.rows && !done; ++r) {
            Row row(names.size());
            for (std::size_t c = 0; c < names.size(); ++c) {
                if (readers[c]) status = readers[c]->next(row[c]);
                if (!status.ok()) return status;
            }
            status = visit(std::move(row), done);
            if (!status.ok()) return status;
        }
        if (done) break;
    }
    return Status::Ok();
}

bool unpack_snappy(Bytes in, std::size_t most, std::string &out) {
    std::size_t size = 0;
    for (std::size_t i = 0;; ++i) {
        if (i == in.size() || i > 4U) return false;
        size |= static_cast<std::size_t>(in[i] & 0x7FU) << (7U * i);
        if (in[i] < 0x80U) break;
    }
    if (size > most) return false;
    std::vector<std::uint8_t> bytes(size);
    if (!unpack_snappy(in, bytes)) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

bool unpack_gzip(Bytes in, std::size_t most, std::string &out) {
    if (in.size() < 18U) return false;
    const std::size_t size = little<std::uint32_t>(in.data() + in.size() - 4U); // Of the only member
    if (size > most) return false;
    std::vector<std::uint8_t> bytes(size);
    if (!Inflate(in, bytes).gzip()) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

} // namespace ugarit::dbms::parquet
