// Parts of queries that run on the servers which have the rows

#include "cluster_parts.hpp"
#include "statement_context.hpp"

#include <algorithm>
#include <set>
#include <utility>

namespace ugarit::dbms::cluster {

using namespace std::chrono_literals;
using framework::StatusDetail;

namespace {

constexpr std::size_t most_waiting = 4U; // Parts of a result for which nobody has asked yet

Status error(ugarit_status_t code, std::string text) { return Status::Error(code, StatusDetail::NONE, std::move(text)); }

} // namespace

// ---- On the server that has the rows ------------------------------------------------

std::unique_ptr<Cluster::Running> Cluster::start_fragment(std::string body) {
    auto out = std::make_unique<Running>();
    auto *own = out.get();
    const auto run = [this, own, body = std::move(body)] {
        const auto stopped = [this, own] { return own->stop || stop_; };
        const auto send = [&](std::string &&part) -> Status {
            std::unique_lock lock(own->mu);
            while (own->parts.size() >= most_waiting && !stopped()) (void)own->changed.wait_for(lock, 100ms);
            if (stopped()) return error(UGARIT_ERR_LIMIT_EXCEEDED, "Statement cancelled");
            own->parts.push_back(std::move(part));
            own->changed.notify_all();
            return Status::Ok();
        };
        auto status = host_.run_fragment ? host_.run_fragment(body, send, stopped) : error(UGARIT_ERR_IO, "This server runs no parts of queries");
        // The statement goes on with another server.
        if (!status.ok() && stop_) status = error(UGARIT_ERR_IO, "The server " + config_.name + " stops");
        const std::lock_guard lock(own->mu);
        own->end = std::move(status);
        own->changed.notify_all();
    };
    try {
        out->thread = std::jthread(run);
    } catch (const std::system_error &) {
        out->end = error(UGARIT_ERR_WRITE_BUSY, "The server " + config_.name + " could not start a thread");
    }
    return out;
}

// The next part, the end, or that there is nothing yet
void Cluster::fetch_part(Running &running, Writer &answer) const {
    std::unique_lock lock(running.mu);
    (void)running.changed.wait_for(lock, 200ms, [&] { return !running.parts.empty() || running.end || stop_; });
    if (!running.parts.empty()) {
        answer.number(1U).text(running.parts.front());
        running.parts.pop_front();
        running.changed.notify_all();
    } else if (running.end) {
        answer.number(2U).number(static_cast<std::uint64_t>(running.end->code)).text(running.end->message);
    } else {
        answer.number(0U);
    }
}

// ---- On the server that has the query -------------------------------------------------

class Cluster::Elsewhere final : public RemoteParts {
public:
    Elsewhere(Cluster &of, std::uint64_t snapshot, std::vector<Piece> pieces, std::function<std::string(const std::vector<std::string> &)> body)
        : cluster_(of), snapshot_(snapshot), body_(std::move(body)) {
        const std::lock_guard lock(mu_);
        assign_locked(std::move(pieces), {});
    }
    ~Elsewhere() override {
        {
            const std::lock_guard lock(mu_);
            stop_ = true;
            changed_.notify_all();
        }
        threads_.clear();
    }

    Status next(std::string &part, bool &end) override {
        std::unique_lock lock(mu_);
        for (;;) {
            if (!error_.ok()) return error_;
            if (!parts_.empty()) {
                part = std::move(parts_.front());
                parts_.pop_front();
                changed_.notify_all();
                return Status::Ok();
            }
            end = running_ == 0U;
            if (end) return Status::Ok();
            (void)changed_.wait_for(lock, 50ms);
            const auto status = statement_limits.check_now();
            if (!status.ok()) return status;
        }
    }

private:
    [[nodiscard]] bool stopped() const { return stop_ || cluster_.stop_; }

    // Gives each piece to a server that has it, as evenly as possible.
    void assign_locked(std::vector<Piece> pieces, const std::string &why) {
        std::map<std::string, std::pair<Member, std::vector<Piece>>> work;
        for (auto &piece : pieces) {
            const Member *best = nullptr;
            std::size_t least = 0;
            std::size_t answering = 0;
            const auto holders = cluster_.order_holders(piece.holders, snapshot_, &answering);
            for (std::size_t i = 0; i < holders.size(); ++i) {
                if (i >= answering && best != nullptr) break; // The others do not answer, and waiting for them takes seconds.
                const auto &holder = holders[i];
                const auto name = holder.raft_name();
                if (failed_.contains(name)) continue;
                const auto known = work.find(name);
                const auto has = known == work.end() ? 0U : known->second.second.size();
                if (best != nullptr && has >= least) continue;
                best = &holder;
                least = has;
            }
            if (best == nullptr) {
                error_ = error(UGARIT_ERR_IO, only_on(piece.holders, why));
                changed_.notify_all();
                return;
            }
            auto &to = work[best->raft_name()];
            to.first = *best;
            to.second.push_back(std::move(piece));
        }
        for (auto &[_, to] : work) {
            try {
                threads_.emplace_back([this, member = to.first, own = to.second] { ask(member, own); });
                ++running_;
            } catch (const std::system_error &) {
                error_ = error(UGARIT_ERR_IO, "Could not start a thread for the rows of other servers");
            }
        }
    }

    void ask(const Member &member, const std::vector<Piece> &pieces) {
        std::vector<std::string> prefixes;
        for (const auto &piece : pieces) prefixes.push_back(piece.prefix);
        std::sort(prefixes.begin(), prefixes.end());
        bool began = false;
        auto status = run(member, body_(prefixes), began);
        const std::lock_guard lock(mu_);
        if (!status.ok() && !stopped() && error_.ok()) {
            const bool other = status.code == UGARIT_ERR_IO || status.code == UGARIT_ERR_WRITE_BUSY || status.code == UGARIT_ERR_STALE_SNAPSHOT;
            if (other && !began) {
                failed_.insert(member.raft_name());
                assign_locked(pieces, status.message);
            } else if (other) {
                // Some of its rows are in the result already.
                error_ = error(UGARIT_ERR_WRITE_BUSY, "The server " + member.name + " has stopped while it worked on this statement. Run it again");
            } else {
                error_ = status;
            }
        }
        --running_;
        changed_.notify_all();
    }

    Status run(const Member &member, const std::string &body, bool &began) {
        std::unique_ptr<framework::net::Connection> connection;
        std::string answer;
        auto status = cluster_.ask_with(member, Kind::Run, body, 10s, answer, connection);
        while (status.ok()) {
            if (stopped()) return Status::Ok(); // The connection closes, and with it ends the work.
            status = call(*connection, Kind::Fetch, {}, 10s, answer);
            if (status.ok() && !cluster_.reaches(member.name)) status = connection->failed("cannot be reached");
            if (!status.ok()) break;
            Reader in{answer};
            const auto kind = in.number();
            if (kind == 1U) {
                auto part = in.text();
                std::unique_lock lock(mu_);
                while (parts_.size() >= most_waiting && !stopped()) (void)changed_.wait_for(lock, 100ms);
                began = true;
                parts_.push_back(std::move(part));
                changed_.notify_all();
            } else if (kind == 2U) {
                const auto code = static_cast<ugarit_status_t>(in.number());
                const auto message = in.text();
                if (!in.ended()) return connection->failed("has sent an answer that cannot be read");
                cluster_.give_back(member, std::move(connection));
                return code == UGARIT_OK ? Status::Ok() : error(code, message);
            }
        }
        return status;
    }

    Cluster &cluster_;
    const std::uint64_t snapshot_;
    const std::function<std::string(const std::vector<std::string> &)> body_;
    std::mutex mu_;
    std::condition_variable changed_;
    std::deque<std::string> parts_;
    std::set<std::string> failed_;
    std::size_t running_ = 0;
    Status error_ = Status::Ok();
    std::atomic<bool> stop_{false};
    std::list<std::jthread> threads_;
};

std::unique_ptr<RemoteParts> Cluster::run_elsewhere(std::uint64_t snapshot, std::vector<Piece> pieces, std::function<std::string(const std::vector<std::string> &)> body) {
    return std::make_unique<Elsewhere>(*this, snapshot, std::move(pieces), std::move(body));
}

} // namespace ugarit::dbms::cluster
