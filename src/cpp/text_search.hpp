#pragma once

// Words of a text, and queries about them. The function TEXT_MATCH and the
// full-text indexes share this, so both find the same rows.

#include "ugarit/framework/status.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::text_search {

// Decides which forms of a word are the same one.
enum class Language : std::uint8_t { Simple, English, German, Arabic };

std::optional<Language> find_language(std::string_view name);
std::string_view name_of(Language language);

// Longer words are cut, in texts and in queries.
inline constexpr std::size_t max_word_bytes = 64U;

// Calls visit(word, number) for each word, with its number in the text. A word is
// in lower case, without accents, and reduced to its stem.
void split(std::string_view text, Language language, const std::function<void(std::string &&word, std::uint32_t number)> &visit);

struct Term {
    std::string word;
    bool prefix = false; // Also the words that start with it
    std::string start;   // As it was typed, for prefix

    [[nodiscard]] bool matches(std::string_view other) const { return other == word || (prefix && other.starts_with(start)); }
};

// Words that follow each other. A single word is a phrase of one.
struct Phrase {
    std::vector<std::size_t> terms;
    bool excluded = false;
};

// Matches when all phrases of any group do.
struct Query {
    std::vector<Term> terms;
    std::vector<std::vector<Phrase>> groups;

    // Whether every row that matches has at least one of the terms.
    [[nodiscard]] bool indexable() const;
};

// All words must be there: storm sea. Others: "in this order", one OR other, -without, begin*.
Query parse(std::string_view text, Language language);

// Where each term is in a text, as numbers of words in ascending order
struct Places {
    std::vector<std::vector<std::uint32_t>> terms;
    std::uint32_t words = 0; // In the text
};

Places find(const Query &query, std::string_view text, Language language);
// How often the phrase is there.
std::size_t count(const Phrase &phrase, const Places &places);
bool matches(const Query &query, const Places &places);
// 0 when the text does not match. More for more matches and for shorter texts, and less than 1.
double rank(const Query &query, const Places &places);

} // namespace ugarit::dbms::text_search
