#pragma once

#include "ugarit/framework/keystore.hpp"

#include <iostream>
#include <memory>
#include <string>

// What protects the key store of a database besides the operating system: a file with a key, or
// a key in a device with a PKCS#11 module.
struct KeystoreOptions {
    static constexpr const char *key_id = "keystore";
    std::string key_file;
    std::string pkcs11_uri;
    std::string pkcs11_module_sha256;

    [[nodiscard]] bool given() const { return !key_file.empty() || !pkcs11_uri.empty() || !pkcs11_module_sha256.empty(); }

    // Gives no provider when none of the options is set.
    [[nodiscard]] bool provider(const std::string &data_dir, std::shared_ptr<ugarit::framework::KeyProvider> &out) const {
        namespace fw = ugarit::framework;
        if (!given()) return true;
        if (!key_file.empty()) {
            if (!pkcs11_uri.empty() || !pkcs11_module_sha256.empty()) {
                std::cerr << "ERROR: the key store needs either a key file or a PKCS#11 device, not both\n";
                return false;
            }
            out = std::make_shared<fw::KekFileKeyProvider>(key_file, data_dir);
            return true;
        }
        fw::ParsedPkcs11Uri parsed;
        const auto status = fw::Pkcs11KeyProvider::parse_rfc7512_uri(pkcs11_uri, &parsed);
        if (!status.ok() || parsed.module_path.empty() || pkcs11_module_sha256.empty()) {
            std::cerr << "ERROR: a PKCS#11 device needs a URI with module-path, and the SHA-256 of the module"
                      << (status.ok() ? "" : ": " + status.message) << '\n';
            return false;
        }
        out = std::make_shared<fw::Pkcs11KeyProvider>(pkcs11_uri, std::vector<fw::AllowedPkcs11Module>{{parsed.module_path, pkcs11_module_sha256}});
        return true;
    }
};
