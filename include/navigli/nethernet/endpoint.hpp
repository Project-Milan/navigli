// The NetherNet HTTP join endpoint: how a client reaches a server by address. GET <base>/v1/join
// answers 2xx (with the server's status as JSON) when the server takes NetherNet; then one POST
// <base>/v1/join/<our network id> carries the whole SDP offer (application/sdp) and its 2xx body is
// the whole answer — or a bare decimal NetherNet error code. No retries: a new attempt is a new POST.
//
// Where <base> is https://host:port, then http://host:port (port 19132 when none is given), and for
// port 19132 also https://host, then http://host. Each pair is its own chain, the chains run side by
// side, and an https attempt gets at most four seconds before its http partner is tried: a port that
// hangs (a TLS handshake to a plain-HTTP server, or dropped packets) holds back only its own chain.
// The first 2xx wins and is remembered for that host and port; none within about six seconds means
// the server doesn't (and RakNet it is).
#pragma once
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

namespace navigli::nethernet {

// The GET's JSON (any field may be missing: an empty body is a valid answer too).
struct JoinStatus {
    std::string name, version, level;
    int protocol = 0, players = 0, maxPlayers = 0, gameType = 0;
};

struct JoinEndpoint {
    std::string base; // "https://host:port"
    bool https = false;
    JoinStatus status;
};

inline constexpr std::chrono::milliseconds kProbeBudget{6000};

// Blocking. Nullopt when no base answered 2xx within `budget`; `why` then says what each said.
std::optional<JoinEndpoint> probeJoinEndpoint(const std::string& host, uint16_t port, std::string& why,
                                              std::chrono::milliseconds budget = kProbeBudget);

struct OfferResult {
    std::optional<std::string> answer; // the SDP answer
    std::optional<int32_t> errorCode;  // the server's NetherNet error code instead
    std::string error;                 // otherwise, what went wrong (HTTP status, transport error)
};
// Blocking: POST the offer, wait up to `timeout` for the answer.
OfferResult postOffer(const JoinEndpoint& endpoint, const std::string& networkId, const std::string& offer,
                      std::chrono::milliseconds timeout = std::chrono::seconds(15));

} // namespace navigli::nethernet
