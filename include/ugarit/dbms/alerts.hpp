#pragma once

// Messages when the health of a database gets worse, and when it is good again

#include "ugarit/dbms/database.hpp"
#include "ugarit/framework/alerts.hpp"

namespace ugarit::dbms {

using framework::AlertChannel;
using framework::AlertConfig;
using framework::AlertMessage;
using framework::mail_channel;
using framework::MailAccount;
using framework::system_log_channel;
using framework::web_channel;

// Every part of SHOW HEALTH that is not OK is an alert.
class AlertManager {
public:
    // The database must stay open until stop.
    [[nodiscard]] framework::Status start(const Database &db, AlertConfig config);
    void stop() { alerts_.stop(); }
    // One message to each channel, to try the configuration
    [[nodiscard]] static framework::Status test(const std::vector<AlertChannel> &channels);

private:
    framework::AlertManager alerts_;
};

} // namespace ugarit::dbms
