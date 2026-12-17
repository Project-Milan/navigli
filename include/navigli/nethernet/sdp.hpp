// NetherNet session descriptions: one data-channel application (mid 0, SCTP port 5000, 256 KiB
// messages) in the exact shape the game's offers take, with every ICE candidate inline (the HTTP
// join never trickles) and the identity assertion as a session-level a=identity line before the m=.
#pragma once
#include "navigli/nethernet/identity.hpp"

#include <optional>
#include <string>
#include <vector>

namespace navigli::nethernet {

struct SessionDescription {
    std::string iceUfrag, icePwd;
    std::vector<Fingerprint> fingerprints;
    std::string setup = "actpass";        // the answer's: active / passive
    std::vector<std::string> candidates;  // "<foundation> 1 udp <priority> <addr> <port> typ ..." (no "candidate:")
    std::optional<size_t> maxMessageSize; // a=max-message-size
    std::optional<std::string> identity;  // the a=identity value
    bool endOfCandidates = true;          // every candidate is in it (false: they trickle after it)
};

// Read the parts of an SDP that matter here, session- or media-level. Nullopt when it has no ICE
// credentials or no fingerprint.
std::optional<SessionDescription> parseSdp(const std::string& sdp);

// The offer the game would send for `desc` (CRLF line ends).
std::string buildOffer(const SessionDescription& desc, uint64_t sessionId);

// `sdp` without its a=identity line(s): WebRTC stacks reject the attribute.
std::string stripIdentity(const std::string& sdp);

// A trickled candidate's signal data, as the game writes it: "candidate:<foundation> 1 udp <priority>
// <address> <port> typ <type> [raddr <a> rport <p>] generation 0 ufrag <ufrag> network-id <n>
// network-cost 0". `candidate` is the bare attribute value (with or without "candidate:").
std::string candidateSignalData(const std::string& candidate, const std::string& ufrag, int networkId);

} // namespace navigli::nethernet
