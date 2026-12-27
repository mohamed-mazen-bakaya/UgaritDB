#include "ugarit/dbms/alerts.hpp"

#include "json.hpp"

#ifdef _WIN32
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <condition_variable>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

namespace ugarit::dbms {
namespace {

using framework::Status;
using Clock = std::chrono::steady_clock;

constexpr std::size_t state_bytes = 64U * 1024U;
constexpr std::size_t most_alerts = 64U;

Status invalid(std::string message) { return Status::Error(UGARIT_ERR_INVALID_ARG, framework::StatusDetail::NONE, std::move(message)); }

struct Rule {
    std::string text, metric;
    bool less = false, equal = false;
    double limit = 0.0;
    std::chrono::seconds hold{0};
};

// metric < number, with >, <= or >= as well, and "for seconds" after it
bool parse_rule(const std::string &text, Rule &out) {
    std::vector<std::string> words;
    std::string word;
    const auto end_word = [&] {
        if (!word.empty()) words.push_back(std::exchange(word, {}));
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '<' || c == '>') {
            end_word();
            word = c;
            if (i + 1U < text.size() && text[i + 1U] == '=') word += text[++i];
            end_word();
        } else if (c == ' ' || c == '\t') {
            end_word();
        } else {
            word += c;
        }
    }
    end_word();
    if ((words.size() != 3U && words.size() != 5U) || (words[1][0] != '<' && words[1][0] != '>')) return false;
    out.metric = words[0];
    out.less = words[1][0] == '<';
    out.equal = words[1].size() == 2U;
    const auto &number = words[2];
    const auto read = std::from_chars(number.data(), number.data() + number.size(), out.limit);
    if (read.ec != std::errc{} || read.ptr != number.data() + number.size() || !std::isfinite(out.limit)) return false;
    if (words.size() == 5U) {
        const auto &hold = words[4];
        std::uint32_t seconds = 0;
        const auto end = std::from_chars(hold.data(), hold.data() + hold.size(), seconds);
        if (words[3] != "for" || end.ec != std::errc{} || end.ptr != hold.data() + hold.size()) return false;
        out.hold = std::chrono::seconds(seconds);
    }
    for (const auto &one : words) out.text += (out.text.empty() ? "" : " ") + one;
    return true;
}

struct Alert {
    std::string name, text, end_text;
    std::int64_t began = 0, ended = 0; // 0: not over
    std::set<std::string> told, told_end; // Channels
};

// What is wrong with one cause at the moment
struct Cause {
    bool bad = false;
    std::string text;
};

std::int64_t now_seconds() { return static_cast<std::int64_t>(std::time(nullptr)); }

std::string host_name() {
    std::array<char, 256> name{};
    if (gethostname(name.data(), static_cast<int>(name.size()) - 1) != 0 || name[0] == '\0') return "unknown";
    return name.data();
}

std::string number_text(double value) {
    std::array<char, 40> out{};
    return {out.data(), std::to_chars(out.data(), out.data() + out.size(), value).ptr};
}

} // namespace

struct AlertManager::Impl {
    const Database *db = nullptr;
    AlertConfig config;
    std::vector<Rule> rules;
    std::string host = host_name();
    std::vector<Alert> alerts;
    std::map<std::string, Clock::time_point> bad_since, good_since;
    // The last minute of the counters
    std::vector<std::pair<Clock::time_point, std::map<std::string, double>>> past;
    struct Wait {
        Clock::time_point until{};
        unsigned failures = 0;
    };
    std::vector<Wait> waits;
    std::string saved;
    std::mutex mutex;
    std::condition_variable changed;
    bool stopping = false;
    std::thread thread;

    // The numbers that rules can use, and the parts that are not OK
    void measure(std::map<std::string, double> &numbers, std::map<std::string, Cause> &causes) {
        const auto queries = db->monitor().snapshot();
        std::map<std::string, double> counters{
            {"queries_total", static_cast<double>(queries.queries_total)},   {"errors_total", static_cast<double>(queries.errors_total)},
            {"tx_commits", static_cast<double>(queries.tx_commits)},         {"tx_rollbacks", static_cast<double>(queries.tx_rollbacks)},
            {"slow_queries_total", static_cast<double>(queries.slow_queries_total)}};
        const auto now = Clock::now();
        for (const auto &[name, value] : counters) {
            numbers[name] = value;
            // Less than a minute after the start it is what has happened since then.
            numbers[name + "_per_minute"] = value - (past.empty() ? value : past.front().second.at(name));
        }
        past.emplace_back(now, std::move(counters));
        while (past.size() > 1U && now - past[1].first >= std::chrono::minutes(1)) past.erase(past.begin());
        numbers["active_snapshots"] = static_cast<double>(db->stats().active_snapshots);
        std::error_code ignored;
        const auto space = std::filesystem::space(std::filesystem::path(std::u8string(config.data_dir.begin(), config.data_dir.end())), ignored);
        if (!ignored) numbers["disk_free_mb"] = std::floor(static_cast<double>(space.available) / (1024.0 * 1024.0));

        for (const auto &row : db->health().rows) {
            const auto &part = std::get<std::string>(row[0]);
            const auto &state = std::get<std::string>(row[1]);
            const auto &detail = std::get<std::string>(row[2]);
            // One reason, such as a full disk, stops all three.
            auto &cause = causes[part == "wal" || part == "checkpoints" ? "storage" : part];
            if (state != "OK") {
                cause.bad = true;
                cause.text += (cause.text.empty() ? "" : "; ") + part + " is " + state + (detail.empty() ? "" : " (" + detail + ")");
            }
            for (std::size_t begin = 0; begin < detail.size();) {
                const auto end = std::min(detail.find(' ', begin), detail.size());
                const auto equals = detail.find('=', begin);
                double value = 0.0;
                if (equals < end) {
                    const auto read = std::from_chars(detail.data() + equals + 1U, detail.data() + end, value);
                    if (read.ec == std::errc{} && read.ptr == detail.data() + end) numbers[part + '.' + detail.substr(begin, equals - begin)] = value;
                }
                begin = end + 1U;
            }
        }
    }

    void check() {
        std::map<std::string, double> numbers;
        std::map<std::string, Cause> causes;
        measure(numbers, causes);
        for (const auto &rule : rules) {
            const auto number = numbers.find(rule.metric);
            if (number == numbers.end()) continue; // Not known now, so nothing changes.
            auto &cause = causes[rule.text];
            cause.bad = (rule.less ? number->second < rule.limit : number->second > rule.limit) || (rule.equal && number->second == rule.limit);
            cause.text = rule.metric + " is " + number_text(number->second);
        }
        const auto now = Clock::now();
        for (const auto &[name, cause] : causes) {
            const auto active = std::find_if(alerts.begin(), alerts.end(), [&](const Alert &one) { return one.name == name && one.ended == 0; });
            if (cause.bad) {
                good_since.erase(name);
                const auto since = bad_since.try_emplace(name, now).first->second;
                const auto rule = std::find_if(rules.begin(), rules.end(), [&](const Rule &one) { return one.text == name; });
                if (active != alerts.end() || (rule != rules.end() && now - since < rule->hold)) continue;
                if (alerts.size() >= most_alerts) alerts.erase(alerts.begin());
                alerts.push_back({name, cause.text.substr(0, 400), {}, now_seconds(), 0, {}, {}});
            } else {
                bad_since.erase(name);
                const auto since = good_since.try_emplace(name, now).first->second;
                if (active == alerts.end() || now - since < config.calm) continue;
                active->ended = now_seconds();
                active->end_text = cause.text.empty() ? name + " is OK" : cause.text.substr(0, 400);
            }
        }
    }

    void send() {
        for (std::size_t c = 0; c < config.channels.size(); ++c) {
            const auto &channel = config.channels[c];
            auto &wait = waits[c];
            if (Clock::now() < wait.until) continue;
            const auto tell = [&](const Alert &alert, bool over) {
                Status status;
                try {
                    status = channel.send({alert.name, over, over ? alert.end_text : alert.text, host, over ? alert.ended : alert.began});
                } catch (const std::exception &) {
                    status = invalid("The channel failed");
                }
                if (status.ok()) {
                    wait = {};
                    return true;
                }
                wait.until = Clock::now() + config.retry * (1U << std::min(wait.failures, 6U));
                ++wait.failures;
                return false;
            };
            for (auto &alert : alerts) {
                {
                    const std::lock_guard lock(mutex);
                    if (stopping) return;
                }
                if (!alert.told.contains(channel.name)) {
                    if (!tell(alert, false)) break;
                    alert.told.insert(channel.name);
                    save();
                }
                if (alert.ended != 0 && !alert.told_end.contains(channel.name)) {
                    if (!tell(alert, true)) break;
                    alert.told_end.insert(channel.name);
                    save();
                }
            }
        }
        std::erase_if(alerts, [&](const Alert &alert) {
            return alert.ended != 0 && std::all_of(config.channels.begin(), config.channels.end(), [&](const AlertChannel &one) { return alert.told_end.contains(one.name); });
        });
    }

    void save() {
        const auto names = [](const std::set<std::string> &all) {
            std::string out = "[";
            for (const auto &one : all) out += (out.size() > 1U ? "," : "") + json::quote(one);
            return out + ']';
        };
        std::string text = "{\"alerts\":[";
        bool first = true;
        for (const auto &alert : alerts) {
            text += std::string(std::exchange(first, false) ? "" : ",") + "{\"name\":" + json::quote(alert.name) + ",\"text\":" + json::quote(alert.text) + ",\"end_text\":" +
                    json::quote(alert.end_text) + ",\"began\":" + std::to_string(alert.began) + ",\"ended\":" + std::to_string(alert.ended) +
                    ",\"told\":" + names(alert.told) + ",\"told_end\":" + names(alert.told_end) + '}';
        }
        text += "]}";
        if (config.state_file.empty() || text == saved || text.size() >= state_bytes) return;
        saved = text;
        text.resize(state_bytes - 1U, ' ');
        text += '\n';
        const std::filesystem::path path(std::u8string(config.state_file.begin(), config.state_file.end()));
        std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
        if (!file) file.open(path, std::ios::binary | std::ios::out);
        file.write(text.data(), static_cast<std::streamsize>(text.size()));
        file.flush();
        if (!file) saved.clear(); // The next check tries again.
    }

    void load() {
        const std::filesystem::path path(std::u8string(config.state_file.begin(), config.state_file.end()));
        std::ifstream file(path, std::ios::binary);
        std::string text(state_bytes, '\0');
        file.read(text.data(), static_cast<std::streamsize>(text.size()));
        text.resize(static_cast<std::size_t>(std::max<std::streamsize>(file.gcount(), 0)));
        json::Node root;
        const json::Node *list = json::parse(text, root) ? root.member("alerts") : nullptr;
        for (const auto &one : list != nullptr ? list->arr : std::vector<json::Node>{}) {
            Alert alert;
            const auto text_of = [&](const char *name, std::string &out) { if (const auto *node = one.member(name)) out = node->sval; };
            const auto time_of = [&](const char *name, std::int64_t &out) { if (const auto *node = one.member(name)) out = node->ival; };
            const auto names_of = [&](const char *name, std::set<std::string> &out) {
                if (const auto *node = one.member(name)) {
                    for (const auto &channel : node->arr) out.insert(channel.sval);
                }
            };
            text_of("name", alert.name);
            text_of("text", alert.text);
            text_of("end_text", alert.end_text);
            time_of("began", alert.began);
            time_of("ended", alert.ended);
            names_of("told", alert.told);
            names_of("told_end", alert.told_end);
            // A rule that is not in the configuration any more has no end.
            const bool rule = alert.name.find_first_of("<>") != std::string::npos;
            const bool known = !rule || std::any_of(rules.begin(), rules.end(), [&](const Rule &two) { return two.text == alert.name; });
            if (known && alert.began != 0 && alerts.size() < most_alerts) alerts.push_back(std::move(alert));
        }
    }

    void run() {
        std::unique_lock lock(mutex);
        while (!stopping) {
            lock.unlock();
            try {
                check();
                save(); // First, so that a message that was sent is known to belong to it
                send();
                save();
            } catch (const std::exception &) { // Such as no memory. The next check tries again.
            }
            lock.lock();
            changed.wait_for(lock, config.interval, [&] { return stopping; });
        }
    }
};

AlertManager::AlertManager() = default;
AlertManager::~AlertManager() { stop(); }

Status AlertManager::start(const Database &db, AlertConfig config) {
    if (impl_) return invalid("The alerts are on already");
    auto impl = std::make_unique<Impl>();
    impl->db = &db;
    impl->config = std::move(config);
    impl->waits.resize(impl->config.channels.size());
    std::map<std::string, double> numbers;
    std::map<std::string, Cause> causes;
    impl->measure(numbers, causes);
    for (const auto &text : impl->config.rules) {
        Rule rule;
        if (!parse_rule(text, rule)) return invalid("This alert rule is not like \"disk_free_mb < 1024 for 60\": " + text);
        if (!numbers.contains(rule.metric)) {
            std::string known;
            for (const auto &[name, value] : numbers) known += (known.empty() ? "" : ", ") + name;
            return invalid("This alert rule uses a number that does not exist: " + text + ". These exist: " + known);
        }
        impl->rules.push_back(std::move(rule));
    }
    if (!impl->config.state_file.empty()) impl->load();
    try {
        impl->thread = std::thread([one = impl.get()] { one->run(); });
    } catch (const std::system_error &) {
        return Status::Error(UGARIT_ERR_LIMIT_EXCEEDED, framework::StatusDetail::NONE, "No thread for the alerts");
    }
    impl_ = std::move(impl);
    return Status::Ok();
}

void AlertManager::stop() {
    if (!impl_) return;
    {
        const std::lock_guard lock(impl_->mutex);
        impl_->stopping = true;
    }
    impl_->changed.notify_all();
    impl_->thread.join();
    impl_.reset();
}

Status AlertManager::test(const std::vector<AlertChannel> &channels) {
    for (const auto &channel : channels) {
        const auto status = channel.send({"test", false, "This is a test. Nothing is wrong.", host_name(), now_seconds()});
        if (!status.ok()) return Status::Error(status.code, status.detail, channel.name + ": " + status.message);
    }
    return Status::Ok();
}

} // namespace ugarit::dbms
