#pragma once

// The side of SCRAM-SHA-256 (RFC 5802 and 7677) that has a password. The server also has to show
// that it knows it.

#include "ugarit/framework/crypto_openssl.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms {

class ScramClient {
public:
    // user: empty where the server knows it already
    [[nodiscard]] bool begin(std::string_view user, std::string &message) {
        std::array<std::uint8_t, 18> random{};
        if (ugarit_crypto_random_bytes(random.data(), random.size()) != UGARIT_OK) return false;
        nonce_ = base64(random.data(), random.size());
        std::string name;
        for (const char c : user) name += c == '=' ? "=3D" : c == ',' ? "=2C" : std::string(1U, c);
        first_ = "n=" + name + ",r=" + nonce_;
        message = "n,," + first_;
        return true;
    }

    [[nodiscard]] bool answer(const std::string &password, const std::string &challenge, std::string &message) {
        std::string both, salt_text, count_text;
        for (std::string_view rest = challenge; !rest.empty();) {
            const auto part = rest.substr(0, rest.find(','));
            if (part.starts_with("r=")) both = part.substr(2U);
            else if (part.starts_with("s=")) salt_text = part.substr(2U);
            else if (part.starts_with("i=")) count_text = part.substr(2U);
            rest.remove_prefix(std::min(rest.size(), part.size() + 1U));
        }
        std::uint32_t count = 0;
        std::vector<std::uint8_t> salt;
        const auto read = std::from_chars(count_text.data(), count_text.data() + count_text.size(), count);
        if (!both.starts_with(nonce_) || both.size() == nonce_.size() || !from_base64(salt_text, salt) || read.ec != std::errc{} || count < 4096U || count > 10'000'000U) return false;
        Key salted{};
        if (ugarit_crypto_pbkdf2_hmac_sha256(password.data(), password.size(), salt.data(), salt.size(), count, salted.data(), salted.size()) != UGARIT_OK) return false;
        auto client = hmac(salted, "Client Key");
        const auto server_key = hmac(salted, "Server Key");
        ugarit_crypto_cleanse(salted.data(), salted.size());
        Key stored{};
        (void)ugarit_crypto_sha256(client.data(), client.size(), stored.data());
        const auto last = "c=biws,r=" + both;
        const auto all = first_ + "," + challenge + "," + last;
        const auto signature = hmac(stored, all);
        for (std::size_t i = 0; i < client.size(); ++i) client[i] = static_cast<std::uint8_t>(client[i] ^ signature[i]);
        message = last + ",p=" + base64(client.data(), client.size());
        const auto expected = hmac(server_key, all);
        expected_ = "v=" + base64(expected.data(), expected.size());
        return true;
    }

    [[nodiscard]] bool proves(std::string_view final) const { return !expected_.empty() && final.substr(0, final.find(',')) == expected_; }

private:
    using Key = std::array<std::uint8_t, 32>;

    static const std::uint8_t *bytes_of(std::string_view text) { return reinterpret_cast<const std::uint8_t *>(text.data()); }
    static std::string base64(const std::uint8_t *data, std::size_t size) {
        std::string out((size + 2U) / 3U * 4U + 1U, '\0');
        out.resize(static_cast<std::size_t>(EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()), data, static_cast<int>(size))));
        return out;
    }
    static bool from_base64(std::string_view text, std::vector<std::uint8_t> &out) {
        if (text.empty() || text.size() % 4U != 0U || text.size() > 4096U) return false;
        out.resize(text.size() / 4U * 3U);
        if (EVP_DecodeBlock(out.data(), bytes_of(text), static_cast<int>(text.size())) < 0) return false;
        for (std::size_t i = 1; i <= 2U && text[text.size() - i] == '='; ++i) out.pop_back();
        return true;
    }
    static Key hmac(const Key &key, std::string_view text) {
        Key out{};
        (void)ugarit_crypto_hmac_sha256(key.data(), key.size(), bytes_of(text), text.size(), out.data());
        return out;
    }

    std::string nonce_, first_, expected_;
};

} // namespace ugarit::dbms
