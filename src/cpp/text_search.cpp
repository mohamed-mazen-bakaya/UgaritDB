#include "text_search.hpp"

#include "text_functions.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <span>
#include <unordered_map>
#include <utility>

namespace ugarit::dbms::text_search {
namespace {

using Point = char32_t;

constexpr Point invalid = 0xFFFFFFFFU;

Point decode(std::string_view s, std::size_t pos, std::size_t size) {
    const auto byte = [&](std::size_t i) { return static_cast<Point>(static_cast<unsigned char>(s[pos + i])); };
    switch (size) {
    case 1: return byte(0) < 0x80U ? byte(0) : invalid;
    case 2: return ((byte(0) & 0x1FU) << 6U) | (byte(1) & 0x3FU);
    case 3: return ((byte(0) & 0x0FU) << 12U) | ((byte(1) & 0x3FU) << 6U) | (byte(2) & 0x3FU);
    default: return ((byte(0) & 0x07U) << 18U) | ((byte(1) & 0x3FU) << 12U) | ((byte(2) & 0x3FU) << 6U) | (byte(3) & 0x3FU);
    }
}

void append(std::string &out, Point c) {
    if (c < 0x80U) {
        out.push_back(static_cast<char>(c));
    } else if (c < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (c >> 6U)));
        out.push_back(static_cast<char>(0x80U | (c & 0x3FU)));
    } else if (c < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (c >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((c >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (c & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (c >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((c >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((c >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (c & 0x3FU)));
    }
}

bool between(Point c, Point first, Point last) { return c >= first && c <= last; }

// Marks that belong to the letter before them, and characters without a width
bool is_ignored(Point c) {
    return c == 0xADU || between(c, 0x300U, 0x36FU) || between(c, 0x610U, 0x61AU) || c == 0x640U || between(c, 0x64BU, 0x65FU) ||
           c == 0x670U || c == 0x93CU || c == 0x9BCU || between(c, 0x6D6U, 0x6DCU) || between(c, 0x6DFU, 0x6E8U) || between(c, 0x6EAU, 0x6EDU) ||
           between(c, 0x200BU, 0x200FU) || between(c, 0x202AU, 0x202EU) || between(c, 0x2060U, 0x2069U) || between(c, 0xFE00U, 0xFE0FU) || c == 0xFEFFU;
}

bool is_letter(Point c) {
    if (c < 0x80U) return between(c, '0', '9') || between(c, 'a', 'z') || between(c, 'A', 'Z');
    if (c < 0xC0U) return c == 0xAAU || c == 0xB5U || c == 0xBAU;
    if (c == 0xD7U || c == 0xF7U || c == invalid) return false;
    if (between(c, 0x600U, 0x61FU) || between(c, 0x66AU, 0x66DU) || c == 0x6D4U) return false;
    if (c == 0x964U || c == 0x965U || c == 0x970U) return false; // Full stops of Hindi and Bengali
    if (between(c, 0x2000U, 0x2BFFU) || between(c, 0x2E00U, 0x2E7FU) || between(c, 0x3000U, 0x3004U) || between(c, 0x3008U, 0x3020U) || c == 0x30FBU) return false;
    if (between(c, 0xE000U, 0xF8FFU) || between(c, 0xFE10U, 0xFE6FU) || between(c, 0xFF00U, 0xFF0FU) || between(c, 0xFF1AU, 0xFF20U) ||
        between(c, 0xFF3BU, 0xFF40U) || between(c, 0xFF5BU, 0xFF65U) || between(c, 0xFFE0U, 0xFFFFU)) return false;
    return !between(c, 0x1F000U, 0x1FAFFU); // Pictures
}

// Languages without spaces between words. Each character counts as one word.
bool is_alone(Point c) {
    return between(c, 0x3005U, 0x3007U) || between(c, 0x3040U, 0x30FFU) || between(c, 0x3400U, 0x4DBFU) || between(c, 0x4E00U, 0x9FFFU) ||
           between(c, 0xF900U, 0xFAFFU) || between(c, 0x20000U, 0x3FFFFU);
}

// Appends the letter in lower case and without accents. German keeps the difference
// between a and ä for its stems, as the letters A, O and W for ä, ö and ü.
void fold(Point c, Language language, std::string &out) {
    if (c < 0x80U) {
        out.push_back(static_cast<char>(between(c, 'A', 'Z') ? c + 32U : c));
        return;
    }
    if (between(c, 0xFF10U, 0xFF5AU)) return fold(c - 0xFEE0U, language, out);
    if (language == Language::German) {
        switch (c) {
        case 0xC4U: case 0xE4U: out.push_back('A'); return;
        case 0xD6U: case 0xF6U: out.push_back('O'); return;
        case 0xDCU: case 0xFCU: out.push_back('W'); return;
        default: break;
        }
    }
    switch (c) {
    case 0xAAU: out.push_back('a'); return;
    case 0xBAU: out.push_back('o'); return;
    case 0xB5U: append(out, 0x3BCU); return;
    case 0xC6U: case 0xE6U: out += "ae"; return;
    case 0xDEU: case 0xFEU: out += "th"; return;
    case 0xDFU: case 0x1E9EU: out += "ss"; return;
    case 0x132U: case 0x133U: out += "ij"; return;
    case 0x152U: case 0x153U: out += "oe"; return;
    default: break;
    }
    if (between(c, 0xC0U, 0xFFU)) {
        static constexpr std::string_view base = "aaaaaaaceeeeiiiidnooooo_ouuuuy__aaaaaaaceeeeiiiidnooooo_ouuuuy_y";
        out.push_back(base[c - 0xC0U]);
        return;
    }
    if (between(c, 0x100U, 0x17FU)) {
        static constexpr std::string_view base =
            "aaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiii__jjkkkllllllllllnnnnnnnnnoooooo__rrrrrrssssssssttttttuuuuuuuuuuuuwwyyyzzzzzzs";
        static_assert(base.size() == 128U);
        out.push_back(base[c - 0x100U]);
        return;
    }
    if (between(c, 0x370U, 0x3FFU)) { // Greek
        if (between(c, 0x391U, 0x3A9U)) c += 0x20U;
        switch (c) {
        case 0x386U: case 0x3ACU: c = 0x3B1U; break;
        case 0x388U: case 0x3ADU: c = 0x3B5U; break;
        case 0x389U: case 0x3AEU: c = 0x3B7U; break;
        case 0x38AU: case 0x3AFU: case 0x390U: case 0x3AAU: case 0x3CAU: c = 0x3B9U; break;
        case 0x38CU: case 0x3CCU: c = 0x3BFU; break;
        case 0x38EU: case 0x3CDU: case 0x3B0U: case 0x3ABU: case 0x3CBU: c = 0x3C5U; break;
        case 0x38FU: case 0x3CEU: c = 0x3C9U; break;
        case 0x3C2U: c = 0x3C3U; break;
        default: break;
        }
    } else if (between(c, 0x400U, 0x40FU)) { // Cyrillic
        c += 0x50U;
    } else if (between(c, 0x410U, 0x42FU)) {
        c += 0x20U;
    } else if (between(c, 0x600U, 0x6FFU)) { // Arabic
        if (between(c, 0x660U, 0x669U)) c = '0' + (c - 0x660U);
        else if (between(c, 0x6F0U, 0x6F9U)) c = '0' + (c - 0x6F0U);
        else if (between(c, 0x622U, 0x623U) || c == 0x625U || c == 0x671U) c = 0x627U; // Forms of alef
        else if (c == 0x649U || c == 0x6CCU) c = 0x64AU;                               // Yeh
        else if (c == 0x629U || between(c, 0x6C1U, 0x6C3U)) c = 0x647U;                // Teh marbuta, and heh in Urdu
        else if (c == 0x6A9U) c = 0x643U;                                              // Kaf
    }
    // Hindi and Bengali: digits, and letters with a dot, which can also be written as two characters
    if (between(c, 0x966U, 0x96FU)) c = '0' + (c - 0x966U);
    else if (between(c, 0x9E6U, 0x9EFU)) c = '0' + (c - 0x9E6U);
    else if (between(c, 0x958U, 0x95FU)) c = std::array<Point, 8>{0x915U, 0x916U, 0x917U, 0x91CU, 0x921U, 0x922U, 0x92BU, 0x92FU}[c - 0x958U];
    else if (c == 0x9DCU || c == 0x9DDU) c -= 0x3BU;
    else if (c == 0x9DFU) c = 0x9AFU;
    if (c == 0x451U) c = 0x435U;
    append(out, c);
}

struct Rule {
    std::string_view ending, instead;
};

bool any_of(char c, std::string_view set) { return set.find(c) != std::string_view::npos; }

// Where the part after the first consonant behind a vowel starts.
template <typename IsVowel>
std::size_t region(std::string_view word, std::size_t from, IsVowel vowel) {
    for (std::size_t i = from + 1U; i < word.size(); ++i) {
        if (!vowel(word[i]) && vowel(word[i - 1U])) return i + 1U;
    }
    return word.size();
}

// The English stemmer of Snowball (Porter 2). Y stands for a y that is a consonant.
void stem_english(std::string &word) {
    static const std::unordered_map<std::string_view, std::string_view> special{
        {"skis", "ski"}, {"skies", "sky"}, {"dying", "die"}, {"lying", "lie"}, {"tying", "tie"}, {"idly", "idl"},
        {"gently", "gentl"}, {"ugly", "ugli"}, {"early", "earli"}, {"only", "onli"}, {"singly", "singl"}, {"sky", "sky"},
        {"news", "news"}, {"howe", "howe"}, {"atlas", "atlas"}, {"cosmos", "cosmos"}, {"bias", "bias"}, {"andes", "andes"}};
    if (word.size() <= 2U) return;
    if (const auto found = special.find(word); found != special.end()) {
        word = found->second;
        return;
    }
    const auto vowel = [](char c) { return any_of(c, "aeiouy"); };
    for (std::size_t i = 0; i < word.size(); ++i) {
        if (word[i] == 'y' && (i == 0U || vowel(word[i - 1U]))) word[i] = 'Y';
    }
    std::size_t r1 = 0;
    for (const std::string_view start : {"gener", "commun", "arsen"}) {
        if (word.starts_with(start)) r1 = start.size();
    }
    if (r1 == 0U) r1 = region(word, 0U, vowel);
    const std::size_t r2 = r1 < word.size() ? region(word, r1, vowel) : word.size();

    const auto ends = [&](std::string_view ending) { return word.ends_with(ending); };
    const auto cut = [&](std::size_t count) { word.resize(word.size() - count); };
    const auto in = [&](std::size_t start, std::string_view ending) { return word.size() >= start + ending.size(); };
    const auto has_vowel = [&](std::size_t until) { return std::any_of(word.begin(), word.begin() + static_cast<std::ptrdiff_t>(until), vowel); };
    const auto short_end = [&](std::size_t n) { // Of the first n letters
        if (n == 2U) return vowel(word[0]) && !vowel(word[1]);
        return n > 2U && !vowel(word[n - 1U]) && !any_of(word[n - 1U], "wxY") && vowel(word[n - 2U]) && !vowel(word[n - 3U]);
    };
    // Replaces the longest ending, if it is behind the start of a region.
    const auto replace = [&](std::span<const Rule> rules, std::size_t start) {
        const Rule *best = nullptr;
        for (const auto &rule : rules) {
            if (ends(rule.ending) && (!best || rule.ending.size() > best->ending.size())) best = &rule;
        }
        if (!best || !in(start, best->ending)) return;
        cut(best->ending.size());
        word += best->instead;
    };

    if (ends("sses")) cut(2U);
    else if (ends("ied") || ends("ies")) cut(word.size() > 4U ? 2U : 1U);
    else if (ends("s") && !ends("us") && !ends("ss") && has_vowel(word.size() - 2U)) cut(1U);
    for (const std::string_view whole : {"inning", "outing", "canning", "herring", "earring", "proceed", "exceed", "succeed"}) {
        if (word == whole) return;
    }

    if (ends("eed") || ends("eedly")) {
        const std::string_view ending = ends("eed") ? "eed" : "eedly";
        if (in(r1, ending)) cut(ending.size() - 2U);
    } else {
        for (const std::string_view ending : {"ingly", "edly", "ing", "ed"}) {
            if (!ends(ending)) continue;
            if (!has_vowel(word.size() - ending.size())) break;
            cut(ending.size());
            const auto n = word.size();
            if (ends("at") || ends("bl") || ends("iz")) word.push_back('e');
            else if (n >= 2U && word[n - 1U] == word[n - 2U] && any_of(word[n - 1U], "bdfgmnprt")) cut(1U);
            else if (r1 >= n && short_end(n)) word.push_back('e');
            break;
        }
    }
    if (word.size() > 2U && any_of(word.back(), "yY") && !vowel(word[word.size() - 2U])) word.back() = 'i';

    static constexpr std::array<Rule, 22> second{{{"tional", "tion"}, {"enci", "ence"}, {"anci", "ance"}, {"abli", "able"}, {"entli", "ent"},
        {"izer", "ize"}, {"ization", "ize"}, {"ational", "ate"}, {"ation", "ate"}, {"ator", "ate"}, {"alism", "al"}, {"aliti", "al"},
        {"alli", "al"}, {"fulness", "ful"}, {"ousli", "ous"}, {"ousness", "ous"}, {"iveness", "ive"}, {"iviti", "ive"}, {"biliti", "ble"},
        {"bli", "ble"}, {"fulli", "ful"}, {"lessli", "less"}}};
    const auto before = word.size();
    if (std::any_of(second.begin(), second.end(), [&](const Rule &rule) { return ends(rule.ending); })) replace(second, r1);
    else if (ends("logi") && in(r1, "ogi")) cut(1U);
    else if (ends("li") && in(r1, "li") && before > 2U && any_of(word[before - 3U], "cdeghkmnrt")) cut(2U);

    static constexpr std::array<Rule, 9> third{{{"tional", "tion"}, {"ational", "ate"}, {"alize", "al"}, {"icate", "ic"}, {"iciti", "ic"},
        {"ical", "ic"}, {"ful", ""}, {"ness", ""}, {"ative", "ative"}}};
    if (ends("ative")) {
        if (in(r2, "ative")) cut(5U);
    } else {
        replace(third, r1);
    }

    static constexpr std::array<Rule, 18> fourth{{{"al", ""}, {"ance", ""}, {"ence", ""}, {"er", ""}, {"ic", ""}, {"able", ""}, {"ible", ""},
        {"ant", ""}, {"ement", ""}, {"ment", ""}, {"ent", ""}, {"ism", ""}, {"ate", ""}, {"iti", ""}, {"ous", ""}, {"ive", ""}, {"ize", ""},
        {"ion", ""}}};
    if (!ends("ion") || ends("sion") || ends("tion")) replace(fourth, r2);

    if (ends("e") && (in(r2, "e") || (in(r1, "e") && !short_end(word.size() - 1U)))) cut(1U);
    else if (ends("ll") && in(r2, "l")) cut(1U);
    for (char &c : word) c = c == 'Y' ? 'y' : c;
}

bool german_vowel(char c) { return any_of(c, "aeiouyAOW"); }

// A, O and W stand for ae, oe and ue.
void join_umlauts(std::string &word) {
    std::string plain;
    for (std::size_t i = 0; i < word.size(); ++i) {
        const bool umlaut = i + 1U < word.size() && word[i + 1U] == 'e' && any_of(word[i], "aou");
        if (umlaut && (plain.empty() || (!german_vowel(plain.back()) && plain.back() != 'q'))) {
            plain.push_back(word[i] == 'a' ? 'A' : word[i] == 'o' ? 'O' : 'W');
            ++i;
        } else {
            plain.push_back(word[i]);
        }
    }
    word = std::move(plain);
}

void split_umlauts(std::string &word) {
    for (char &c : word) c = c == 'A' ? 'a' : c == 'O' ? 'o' : c == 'W' || c == 'U' ? 'u' : c == 'Y' ? 'y' : c;
}

// The German stemmer of Snowball, with ae, oe and ue for umlauts. U and Y stand for
// u and y that are consonants.
void stem_german(std::string &word) {
    const auto vowel = german_vowel;
    join_umlauts(word);
    for (std::size_t i = 1; i + 1U < word.size(); ++i) {
        if (any_of(word[i], "uy") && vowel(word[i - 1U]) && vowel(word[i + 1U])) word[i] = word[i] == 'u' ? 'U' : 'Y';
    }
    const std::size_t first = region(word, 0U, vowel);
    const std::size_t r2 = first < word.size() ? region(word, first, vowel) : word.size();
    const std::size_t r1 = std::max<std::size_t>(first, 3U);

    const auto ends = [&](std::string_view ending) { return word.ends_with(ending); };
    const auto cut = [&](std::size_t start, std::string_view ending) {
        if (!ends(ending) || word.size() < start + ending.size()) return false;
        word.resize(word.size() - ending.size());
        return true;
    };
    const auto letter = [&](std::size_t from_end) { return word.size() >= from_end ? word[word.size() - from_end] : '\0'; };
    const auto longest = [&](std::initializer_list<std::string_view> endings) {
        std::string_view best;
        for (const auto ending : endings) {
            if (ends(ending) && ending.size() > best.size()) best = ending;
        }
        return best;
    };

    if (const auto ending = longest({"em", "ern", "er", "e", "en", "es", "s"}); ending == "s") {
        if (word.size() > 1U && any_of(letter(2U), "bdfghklmnrt")) (void)cut(r1, "s");
    } else if (!ending.empty()) {
        if (cut(r1, ending) && (ending == "e" || ending == "en" || ending == "es") && ends("niss")) word.pop_back();
    }
    if (const auto ending = longest({"en", "er", "est", "st"}); ending == "st") {
        if (word.size() >= 6U && any_of(letter(3U), "bdfghklmnt")) (void)cut(r1, "st");
    } else if (!ending.empty()) {
        (void)cut(r1, ending);
    }
    if (const auto ending = longest({"end", "ung", "ig", "ik", "isch", "lich", "heit", "keit"}); ending == "end" || ending == "ung") {
        if (cut(r2, ending) && ends("ig") && letter(3U) != 'e') (void)cut(r2, "ig");
    } else if (ending == "ig" || ending == "ik" || ending == "isch") {
        if (letter(ending.size() + 1U) != 'e') (void)cut(r2, ending);
    } else if (ending == "lich" || ending == "heit") {
        if (cut(r2, ending) && !cut(r1, "er")) (void)cut(r1, "en");
    } else if (ending == "keit") {
        if (cut(r2, ending) && !cut(r2, "lich")) (void)cut(r2, "ig");
    }
    split_umlauts(word);
}

// Light stemming: takes away articles, and and the most usual endings. Every
// letter has two bytes. Broken plurals stay words of their own.
void stem_arabic(std::string &word) {
    constexpr std::size_t letter = 2U;
    if (word.size() % letter != 0U || word.empty() || (static_cast<unsigned char>(word.front()) & 0xFCU) != 0xD8U) return;
    for (const std::string_view article : {"\u0627\u0644", "\u0648\u0627\u0644", "\u0628\u0627\u0644", "\u0643\u0627\u0644", "\u0641\u0627\u0644", "\u0644\u0644", "\u0648"}) {
        const std::size_t least = article.size() == letter ? 3U : 2U; // Letters that stay
        if (!word.starts_with(article) || word.size() < article.size() + least * letter) continue;
        word.erase(0, article.size());
        break;
    }
    for (const std::string_view ending : {"\u0647\u0627", "\u0627\u0646", "\u0627\u062A", "\u0648\u0646", "\u064A\u0646", "\u064A\u0647", "\u0647", "\u064A"}) {
        if (word.ends_with(ending) && word.size() >= ending.size() + 2U * letter) word.resize(word.size() - ending.size());
    }
}

void shorten(std::string &word) {
    if (word.size() <= max_word_bytes) return;
    std::size_t end = max_word_bytes;
    while (end > 0U && (static_cast<unsigned char>(word[end]) & 0xC0U) == 0x80U) --end;
    word.resize(end);
}

void stem(std::string &word, Language language) {
    const bool latin = std::all_of(word.begin(), word.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; });
    if (language == Language::English && latin) stem_english(word);
    else if (language == Language::German && latin) stem_german(word);
    else if (language == Language::Arabic) stem_arabic(word);
    shorten(word);
}

// Calls visit(folded word, where it ends in the text) without looking for its stem.
template <typename Visit>
void split_folded(std::string_view text, Language language, Visit visit) {
    std::string word;
    const auto finish = [&](std::size_t end) {
        if (!word.empty()) visit(std::exchange(word, {}), end);
    };
    for (std::size_t pos = 0; pos < text.size();) {
        const auto size = text::char_size(text, pos);
        const auto c = decode(text, pos, size);
        const auto next = pos + size;
        if (is_ignored(c)) {
        } else if (is_alone(c)) {
            finish(pos);
            append(word, c);
            finish(next);
        } else if (is_letter(c)) {
            if (word.size() <= 4U * max_word_bytes) fold(c, language, word);
        } else if (language == Language::English && (c == '\'' || c == 0x2019U) && !word.empty() && next < text.size() &&
                   std::isalpha(static_cast<unsigned char>(text[next])) != 0) {
            // The end of father's says nothing, and don't is one word.
            const bool owner = any_of(text[next], "sS") && (next + 1U == text.size() || !is_letter(decode(text, next + 1U, text::char_size(text, next + 1U))));
            if (owner) {
                finish(pos);
                pos = next + 1U;
                continue;
            }
        } else {
            finish(pos);
        }
        pos = next;
    }
    finish(text.size());
}

} // namespace

std::optional<Language> find_language(std::string_view name) {
    for (const auto language : {Language::Simple, Language::English, Language::German, Language::Arabic}) {
        const auto other = name_of(language);
        if (std::equal(name.begin(), name.end(), other.begin(), other.end(),
                       [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; })) return language;
    }
    return std::nullopt;
}

std::string_view name_of(Language language) {
    switch (language) {
    case Language::Simple: return "simple";
    case Language::English: return "english";
    case Language::German: return "german";
    case Language::Arabic: return "arabic";
    }
    return "simple";
}

void split(std::string_view text, Language language, const std::function<void(std::string &&word, std::uint32_t number)> &visit) {
    std::uint32_t number = 0;
    split_folded(text, language, [&](std::string &&word, std::size_t) {
        stem(word, language);
        if (!word.empty()) visit(std::move(word), number++);
    });
}

bool Query::indexable() const {
    return !groups.empty() && std::all_of(groups.begin(), groups.end(), [](const auto &group) {
        return std::any_of(group.begin(), group.end(), [](const Phrase &phrase) { return !phrase.excluded; });
    });
}

Query parse(std::string_view text, Language language) {
    Query out;
    out.groups.emplace_back();
    const auto is_space = [](char c) { return c == ' ' || (c >= '\t' && c <= '\r'); };
    for (std::size_t pos = 0; pos < text.size();) {
        if (is_space(text[pos])) {
            ++pos;
            continue;
        }
        Phrase phrase;
        if (text[pos] == '-') {
            phrase.excluded = true;
            ++pos;
        }
        const bool quoted = pos < text.size() && text[pos] == '"';
        if (quoted) ++pos;
        const std::size_t begin = pos;
        while (pos < text.size() && (quoted ? text[pos] != '"' : !is_space(text[pos]) && text[pos] != '"')) ++pos;
        const auto part = text.substr(begin, pos - begin);
        if (quoted && pos < text.size()) ++pos;
        if (!quoted && !phrase.excluded && part == "OR") {
            if (!out.groups.back().empty()) out.groups.emplace_back();
            continue;
        }
        split_folded(part, language, [&](std::string &&word, std::size_t end) {
            Term term;
            term.prefix = end < part.size() && part[end] == '*';
            term.start = word;
            stem(word, language);
            if (language == Language::German) { // As in the stems
                join_umlauts(term.start);
                split_umlauts(term.start);
            }
            shorten(term.start);
            term.word = std::move(word);
            const auto known = std::find_if(out.terms.begin(), out.terms.end(), [&](const Term &other) {
                return other.word == term.word && other.prefix == term.prefix && (!term.prefix || other.start == term.start);
            });
            phrase.terms.push_back(static_cast<std::size_t>(known - out.terms.begin()));
            if (known == out.terms.end()) out.terms.push_back(std::move(term));
        });
        if (!phrase.terms.empty()) out.groups.back().push_back(std::move(phrase));
    }
    std::erase_if(out.groups, [](const auto &group) { return group.empty(); });
    return out;
}

Places find(const Query &query, std::string_view text, Language language) {
    Places out;
    out.terms.resize(query.terms.size());
    split(text, language, [&](std::string &&word, std::uint32_t number) {
        for (std::size_t t = 0; t < query.terms.size(); ++t) {
            if (query.terms[t].matches(word)) out.terms[t].push_back(number);
        }
        out.words = number + 1U;
    });
    return out;
}

std::size_t count(const Phrase &phrase, const Places &places) {
    const auto &first = places.terms[phrase.terms.front()];
    if (phrase.terms.size() == 1U) return first.size();
    return static_cast<std::size_t>(std::count_if(first.begin(), first.end(), [&](std::uint32_t start) {
        for (std::size_t i = 1; i < phrase.terms.size(); ++i) {
            const auto &other = places.terms[phrase.terms[i]];
            if (!std::binary_search(other.begin(), other.end(), start + static_cast<std::uint32_t>(i))) return false;
        }
        return true;
    }));
}

namespace {

bool group_matches(const std::vector<Phrase> &group, const Places &places) {
    return std::all_of(group.begin(), group.end(), [&](const Phrase &phrase) { return (count(phrase, places) > 0U) != phrase.excluded; });
}

} // namespace

bool matches(const Query &query, const Places &places) {
    return std::any_of(query.groups.begin(), query.groups.end(), [&](const auto &group) { return group_matches(group, places); });
}

double rank(const Query &query, const Places &places) {
    if (!matches(query, places)) return 0.0;
    double score = 0.0;
    std::size_t phrases = 0;
    const double length = 0.5 + static_cast<double>(places.words) / 100.0;
    for (const auto &group : query.groups) {
        for (const auto &phrase : group) {
            if (phrase.excluded) continue;
            ++phrases;
            const auto found = static_cast<double>(count(phrase, places));
            score += found / (found + length);
        }
    }
    return phrases == 0U ? 0.0 : score / static_cast<double>(phrases);
}

} // namespace ugarit::dbms::text_search
