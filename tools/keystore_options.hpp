#pragma once

#include "ugarit/framework/keystore.hpp"

#include <iostream>
#include <memory>
#include <string>

// The options of the programs for the key store. False after a message about what is wrong with them.
struct KeystoreOptions : ugarit::framework::KeystoreOptions {
    [[nodiscard]] bool provider(const std::string &data_dir, std::shared_ptr<ugarit::framework::KeyProvider> &out) const {
        const auto status = ugarit::framework::KeystoreOptions::provider(data_dir, out);
        if (!status.ok()) std::cerr << "ERROR: " << status.message << '\n';
        return status.ok();
    }
};
