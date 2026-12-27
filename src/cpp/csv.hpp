#pragma once

// Records of a CSV file (RFC 4180), one after the other

#include <array>
#include <cstddef>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace ugarit::dbms::csv {

struct Field {
    bool quoted = false;
    std::string text{};
};

class Reader {
public:
    enum class Result { Record, End, OpenQuote, TooLong, Failed };

    explicit Reader(std::ifstream &in, char delimiter = ',') : in_(in), delimiter_(delimiter) {
        // A mark for UTF-8 at the start is no text.
        if (peek() == 0xEF && left_ >= 3U && buffer_[1] == '\xBB' && buffer_[2] == '\xBF') {
            at_ += 3U;
            left_ -= 3U;
        }
    }

    // Skips empty lines.
    Result next(std::vector<Field> &record) {
        while (true) {
            record.clear();
            const auto result = line(record);
            if (result != Result::Record || record.size() != 1U || record[0].quoted || !record[0].text.empty()) return result;
        }
    }

private:
    static constexpr std::size_t max_record = 64U * 1024U * 1024U;

    int peek() {
        if (left_ == 0U) {
            in_.read(buffer_.data(), static_cast<std::streamsize>(buffer_.size()));
            left_ = static_cast<std::size_t>(in_.gcount());
            at_ = 0;
            if (left_ == 0U) return -1;
        }
        return static_cast<unsigned char>(buffer_[at_]);
    }
    int take() {
        const auto next = peek();
        if (next >= 0) {
            ++at_;
            --left_;
        }
        return next;
    }
    Result line(std::vector<Field> &record) {
        if (peek() < 0) return in_.bad() ? Result::Failed : Result::End;
        std::size_t size = 0;
        Field field;
        bool quotes = false, start = true;
        while (true) {
            const auto next = take();
            if (next < 0) {
                if (in_.bad()) return Result::Failed;
                if (quotes) return Result::OpenQuote;
                record.push_back(std::move(field));
                return Result::Record;
            }
            const auto c = static_cast<char>(next);
            if (++size > max_record) return Result::TooLong;
            if (quotes) {
                if (c != '"') field.text.push_back(c);
                else if (peek() == '"') field.text.push_back(static_cast<char>(take()));
                else quotes = false;
            } else if (start && c == '"') {
                quotes = field.quoted = true;
                start = false;
            } else if (c == delimiter_) {
                record.push_back(std::exchange(field, {}));
                start = true;
            } else if (c == '\r' || c == '\n') {
                if (c == '\r' && peek() == '\n') (void)take();
                record.push_back(std::move(field));
                return Result::Record;
            } else {
                field.text.push_back(c);
                start = false;
            }
        }
    }

    std::ifstream &in_;
    char delimiter_;
    std::array<char, 65536> buffer_{};
    std::size_t at_ = 0, left_ = 0;
};

} // namespace ugarit::dbms::csv
