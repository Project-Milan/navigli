#include "navigli/nethernet/endpoint.hpp"

#include "navigli/log.hpp"
#include "navigli/nethernet/signal.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <condition_variable>
#include <format>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace navigli::nethernet {

namespace {

constexpr const char* kUserAgent = "libhttpclient/1.0.0.0";
constexpr uint16_t kDefaultPort = 19132;

// The base that answered before, per "host:port".
std::mutex gCacheMutex;
std::map<std::string, JoinEndpoint> gCache;

std::string hostPart(const std::string& host) { return host.find(':') != std::string::npos ? "[" + host + "]" : host; }

// How long an https attempt may take before its http partner is tried: a server whose port answers
// plain HTTP only can hold a TLS handshake open without ever replying.
constexpr std::chrono::milliseconds kHttpsLimit{4000};

struct Candidate {
    std::string base;
    bool https;
};

// Each chain is tried in order (https, then http on the same port); the chains run side by side.
std::vector<std::vector<Candidate>> chains(const std::string& host, uint16_t port) {
    const std::string h = hostPart(host);
    if (port == 0) port = kDefaultPort;
    std::vector<std::vector<Candidate>> out{
        {{std::format("https://{}:{}", h, port), true}, {std::format("http://{}:{}", h, port), false}}};
    if (port == kDefaultPort) out.push_back({{"https://" + h, true}, {"http://" + h, false}});
    return out;
}

void setTimeouts(httplib::Client& cli, std::chrono::milliseconds t) {
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::max(t, std::chrono::milliseconds(1)));
    cli.set_connection_timeout(std::chrono::duration_cast<std::chrono::seconds>(us).count(), us.count() % 1'000'000);
    cli.set_read_timeout(std::chrono::duration_cast<std::chrono::seconds>(us).count(), us.count() % 1'000'000);
    cli.set_write_timeout(std::chrono::duration_cast<std::chrono::seconds>(us).count(), us.count() % 1'000'000);
}

JoinStatus parseStatus(const std::string& body) {
    JoinStatus s;
    if (body.empty()) return s;
    try {
        const nlohmann::json j = nlohmann::json::parse(body);
        s.name = j.value("name", "");
        s.version = j.value("version", "");
        s.level = j.value("level", "");
        s.protocol = j.value("protocol", 0);
        s.players = j.value("players", 0);
        s.maxPlayers = j.value("maxPlayers", 0);
        s.gameType = j.value("gameType", 0);
    } catch (const std::exception& e) {
        PORTA_DEBUG(kLog, "join status is not JSON: {}", e.what());
    }
    return s;
}

// The probes of one join: the first 2xx, or each one's failure.
struct Round {
    std::mutex m;
    std::condition_variable cv;
    size_t pending = 0; // chains still running
    std::optional<JoinEndpoint> found;
    std::string why;
};

// One GET; true when it found the endpoint.
bool probeOne(Round& round, const Candidate& c, std::chrono::milliseconds budget) {
    httplib::Client cli(c.base);
    setTimeouts(cli, budget);
    cli.set_keep_alive(false);
    auto res = cli.Get("/v1/join", {{"User-Agent", kUserAgent}});
    std::lock_guard lock(round.m);
    if (res && res->status >= 200 && res->status < 300) {
        if (!round.found) round.found = JoinEndpoint{c.base, c.https, parseStatus(res->body)};
        return true;
    }
    round.why += std::format("{}{}: {}", round.why.empty() ? "" : "; ", c.base,
                             res ? std::format("HTTP {}", res->status) : httplib::to_string(res.error()));
    return false;
}

void probeChain(std::shared_ptr<Round> round, std::vector<Candidate> chain,
                std::chrono::steady_clock::time_point deadline) {
    for (const Candidate& c : chain) {
        {
            std::lock_guard lock(round->m);
            if (round->found) break;
        }
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left <= std::chrono::milliseconds::zero()) break;
        if (c.https) left = std::min(left, kHttpsLimit);
        if (probeOne(*round, c, left)) break;
    }
    std::lock_guard lock(round->m);
    --round->pending;
    round->cv.notify_all();
}

} // namespace

std::optional<JoinEndpoint> probeJoinEndpoint(const std::string& host, uint16_t port, std::string& why,
                                              std::chrono::milliseconds budget) {
    const std::string key = std::format("{}:{}", host, port);
    std::optional<JoinEndpoint> cached;
    {
        std::lock_guard lock(gCacheMutex);
        if (auto it = gCache.find(key); it != gCache.end()) cached = it->second;
    }
    if (cached) {
        // Asked again (for a fresh status), but only where it answered before.
        Round round;
        if (probeOne(round, {cached->base, cached->https}, budget)) return round.found;
        std::lock_guard lock(gCacheMutex);
        gCache.erase(key);
    }
    const auto deadline = std::chrono::steady_clock::now() + budget;
    auto round = std::make_shared<Round>();
    for (std::vector<Candidate>& chain : chains(host, port)) {
        ++round->pending;
        // Detached: a chain that outlives the budget finishes on its own (its timeouts bound it).
        std::thread(probeChain, round, std::move(chain), deadline).detach();
    }
    std::unique_lock lock(round->m);
    const bool done = round->cv.wait_until(lock, deadline, [&] { return round->found || round->pending == 0; });
    why = round->why;
    if (round->found) {
        PORTA_INFO(kLog, "NetherNet join endpoint {}", round->found->base);
        std::lock_guard cacheLock(gCacheMutex);
        gCache[key] = *round->found;
        return round->found;
    }
    if (!done) why = (why.empty() ? "no answer" : why) + " (timed out)";
    return std::nullopt;
}

OfferResult postOffer(const JoinEndpoint& endpoint, const std::string& networkId, const std::string& offer,
                      std::chrono::milliseconds timeout) {
    OfferResult out;
    httplib::Client cli(endpoint.base);
    setTimeouts(cli, timeout);
    cli.set_keep_alive(false);
    auto res = cli.Post("/v1/join/" + networkId, {{"User-Agent", kUserAgent}}, offer, "application/sdp");
    if (!res) {
        out.error = std::format("POST {}/v1/join: {}", endpoint.base, httplib::to_string(res.error()));
        return out;
    }
    if (res->status < 200 || res->status >= 300) {
        out.error = std::format("POST {}/v1/join: HTTP {}{}{}", endpoint.base, res->status,
                                res->body.empty() ? "" : " ", res->body.substr(0, 200));
        return out;
    }
    if (res->body.empty()) {
        out.error = "the server's answer is empty";
        return out;
    }
    // A bare number instead of an SDP is the server's NetherNet error code.
    if (res->body.find_first_not_of("-0123456789 \r\n") == std::string::npos) {
        out.errorCode = parseErrorCode(res->body);
        if (out.errorCode) return out;
    }
    out.answer = std::move(res->body);
    return out;
}

} // namespace navigli::nethernet
