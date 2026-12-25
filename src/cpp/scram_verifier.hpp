#pragma once

// What the database keeps instead of a password, and its text form in
// CREATE USER ... VERIFIER. Clients send this text, so a new password never
// leaves the machine it was typed on.

#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ugarit::dbms::scram {

inline constexpr std::string_view verifier_prefix = "SCRAM-SHA-256$";
inline constexpr std::size_t min_password_bytes = 12;
inline constexpr std::size_t max_password_bytes = 1024;

struct Verifier {
    std::uint32_t iterations = framework::UGARIT_SCRAM_DEFAULT_ITERATIONS;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 32> stored_key{};
    std::array<std::uint8_t, 32> server_key{};
};

// Fills in both keys from the password, the salt and the iterations.
inline bool derive(std::string_view password, Verifier &out) {
    constexpr std::string_view client_label = "Client Key";
    constexpr std::string_view server_label = "Server Key";
    const auto label = [](std::string_view text) { return reinterpret_cast<const std::uint8_t *>(text.data()); };
    std::array<std::uint8_t, 32> salted{};
    std::array<std::uint8_t, 32> client_key{};
    const bool ok =
        ugarit_crypto_pbkdf2_hmac_sha256(password.data(), password.size(), out.salt.data(), out.salt.size(),
                                        out.iterations, salted.data(), salted.size()) == UGARIT_OK &&
        ugarit_crypto_hmac_sha256(salted.data(), salted.size(), label(client_label), client_label.size(),
                                 client_key.data()) == UGARIT_OK &&
        ugarit_crypto_sha256(client_key.data(), client_key.size(), out.stored_key.data()) == UGARIT_OK &&
        ugarit_crypto_hmac_sha256(salted.data(), salted.size(), label(server_label), server_label.size(),
                                 out.server_key.data()) == UGARIT_OK;
    ugarit_crypto_cleanse(salted.data(), salted.size());
    ugarit_crypto_cleanse(client_key.data(), client_key.size());
    return ok;
}

inline constexpr std::string_view base64_digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

template <std::size_t N>
std::string base64(const std::array<std::uint8_t, N> &bytes) {
    std::string text;
    for (std::size_t i = 0; i < N; i += 3U) {
        const std::size_t count = std::min<std::size_t>(3U, N - i);
        std::uint32_t group = 0;
        for (std::size_t k = 0; k < 3U; ++k) group = (group << 8U) | (k < count ? bytes[i + k] : 0U);
        for (std::size_t k = 0; k < 4U; ++k) {
            text += k <= count ? base64_digits[(group >> (18U - 6U * k)) & 63U] : '=';
        }
    }
    return text;
}

// Accepts only the one text that base64() makes for the bytes.
template <std::size_t N>
bool from_base64(std::string_view text, std::array<std::uint8_t, N> &out) {
    if (text.size() != (N + 2U) / 3U * 4U) return false;
    for (std::size_t i = 0; i < N; ++i) {
        const auto high = base64_digits.find(text[i / 3U * 4U + i % 3U]);
        const auto low = base64_digits.find(text[i / 3U * 4U + i % 3U + 1U]);
        if (high == std::string_view::npos || low == std::string_view::npos) return false;
        const std::size_t shift = 2U * (i % 3U) + 2U;
        out[i] = static_cast<std::uint8_t>((high << shift) | (low >> (6U - shift)));
    }
    return base64(out) == text;
}

inline std::string to_text(const Verifier &verifier) {
    return std::string(verifier_prefix) + std::to_string(verifier.iterations) + ':' + base64(verifier.salt) + '$' +
           base64(verifier.stored_key) + ':' + base64(verifier.server_key);
}

inline bool from_text(std::string_view text, Verifier &out) {
    if (!text.starts_with(verifier_prefix)) return false;
    text.remove_prefix(verifier_prefix.size());
    const auto salt = text.find(':');
    const auto stored = text.find('$');
    if (salt == std::string_view::npos || stored == std::string_view::npos || stored < salt) return false;
    const auto server = text.find(':', stored);
    if (server == std::string_view::npos) return false;
    const auto number = text.substr(0, salt);
    const auto [end, failed] = std::from_chars(number.data(), number.data() + number.size(), out.iterations);
    return failed == std::errc{} && end == number.data() + number.size() && number.front() != '0' &&
           out.iterations >= framework::UGARIT_SCRAM_MIN_ITERATIONS &&
           out.iterations <= framework::UGARIT_SCRAM_CLIENT_MAX_ITERATIONS &&
           from_base64(text.substr(salt + 1U, stored - salt - 1U), out.salt) &&
           from_base64(text.substr(stored + 1U, server - stored - 1U), out.stored_key) &&
           from_base64(text.substr(server + 1U), out.server_key);
}

} // namespace ugarit::dbms::scram
