#pragma once

#include <openssl/evp.h>
#include <openssl/ssl.h>

#include <mutex>
#include <string>
#include <string_view>

namespace ugarit::connectors::mysqlproxy {

// The certificate for TLS with the clients, and the RSA key for a password that comes without TLS.
class ServerKeys {
public:
    ServerKeys() = default;
    ~ServerKeys();
    ServerKeys(const ServerKeys &) = delete;
    ServerKeys &operator=(const ServerKeys &) = delete;

    // With empty names, a certificate is made that lives as long as this program.
    bool open(const std::string &cert_file, const std::string &key_file, std::string &error);
    [[nodiscard]] SSL_CTX *context() const { return context_; }
    // The public RSA key as PEM. The key pair is made at the first call.
    std::string public_key();
    // False when the bytes were not encrypted with this key.
    bool decrypt(std::string_view encrypted, std::string &plain);

private:
    EVP_PKEY *rsa();

    SSL_CTX *context_ = nullptr;
    EVP_PKEY *rsa_ = nullptr;
    std::once_flag once_;
};

} // namespace ugarit::connectors::mysqlproxy
