#include "my_tls.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <memory>

namespace ugarit::connectors::mysqlproxy {

namespace {

const unsigned char *bytes(std::string_view s) { return reinterpret_cast<const unsigned char *>(s.data()); }

bool use_own_certificate(SSL_CTX *context) {
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
    const std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    const std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
    if (!key || !cert || !name) return false;
    std::uint64_t serial = 0;
    if (RAND_bytes(reinterpret_cast<unsigned char *>(&serial), sizeof(serial)) != 1) return false;
    return X509_set_version(cert.get(), X509_VERSION_3) == 1 && ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), serial >> 1U) == 1 &&
           X509_gmtime_adj(X509_getm_notBefore(cert.get()), -86400L) != nullptr && X509_time_adj_ex(X509_getm_notAfter(cert.get()), 3650, 0, nullptr) != nullptr &&
           X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("ugarit-mysqlproxy"), -1, -1, 0) == 1 &&
           X509_set_subject_name(cert.get(), name.get()) == 1 && X509_set_issuer_name(cert.get(), name.get()) == 1 && X509_set_pubkey(cert.get(), key.get()) == 1 && X509_sign(cert.get(), key.get(), EVP_sha256()) != 0 &&
           SSL_CTX_use_certificate(context, cert.get()) == 1 && SSL_CTX_use_PrivateKey(context, key.get()) == 1;
}

} // namespace

ServerKeys::~ServerKeys() {
    SSL_CTX_free(context_);
    EVP_PKEY_free(rsa_);
}

bool ServerKeys::open(const std::string &cert_file, const std::string &key_file, std::string &error) {
    context_ = SSL_CTX_new(TLS_server_method());
    bool ok = context_ != nullptr && SSL_CTX_set_min_proto_version(context_, TLS1_2_VERSION) == 1;
    if (ok && cert_file.empty() && key_file.empty()) {
        ok = use_own_certificate(context_);
    } else if (ok) {
        ok = SSL_CTX_use_certificate_chain_file(context_, cert_file.c_str()) == 1 && SSL_CTX_use_PrivateKey_file(context_, key_file.c_str(), SSL_FILETYPE_PEM) == 1 &&
             SSL_CTX_check_private_key(context_) == 1;
    }
    if (!ok) {
        const char *reason = ERR_reason_error_string(ERR_get_error());
        error = std::string("The certificate for TLS does not work") + (reason != nullptr ? std::string(": ") + reason : "");
    }
    return ok;
}

EVP_PKEY *ServerKeys::rsa() {
    std::call_once(once_, [this] { rsa_ = EVP_RSA_gen(2048); });
    return rsa_;
}

std::string ServerKeys::public_key() {
    const std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
    if (!out || rsa() == nullptr || PEM_write_bio_PUBKEY(out.get(), rsa()) != 1) return {};
    char *data = nullptr;
    const long n = BIO_get_mem_data(out.get(), &data);
    return {data, static_cast<std::size_t>(n)};
}

bool ServerKeys::decrypt(std::string_view encrypted, std::string &plain) {
    if (rsa() == nullptr) return false;
    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> c(EVP_PKEY_CTX_new(rsa(), nullptr), EVP_PKEY_CTX_free);
    std::size_t n = 0;
    if (!c || EVP_PKEY_decrypt_init(c.get()) != 1 || EVP_PKEY_CTX_set_rsa_padding(c.get(), RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_decrypt(c.get(), nullptr, &n, bytes(encrypted), encrypted.size()) != 1)
        return false;
    plain.resize(n);
    if (EVP_PKEY_decrypt(c.get(), reinterpret_cast<unsigned char *>(plain.data()), &n, bytes(encrypted), encrypted.size()) != 1) return false;
    plain.resize(n);
    return true;
}

} // namespace ugarit::connectors::mysqlproxy
