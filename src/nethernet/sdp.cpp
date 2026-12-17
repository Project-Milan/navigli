#include "navigli/nethernet/sdp.hpp"

#include "navigli/nethernet/segments.hpp"
#include "navigli/nethernet/signal.hpp"

#include <format>
#include <string_view>

namespace navigli::nethernet {

namespace {

// Each line of `text` without its line end ("\r\n" or "\n").
std::vector<std::string_view> lines(std::string_view text) {
    std::vector<std::string_view> out;
    while (!text.empty()) {
        size_t end = text.find('\n');
        std::string_view line = text.substr(0, end);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        out.push_back(line);
        if (end == std::string_view::npos) break;
        text.remove_prefix(end + 1);
    }
    return out;
}

// "a=<key>:<value>" -> value, for that key.
std::optional<std::string_view> attribute(std::string_view line, std::string_view key) {
    if (!line.starts_with("a=")) return std::nullopt;
    line.remove_prefix(2);
    if (!line.starts_with(key) || line.size() <= key.size() || line[key.size()] != ':') return std::nullopt;
    return line.substr(key.size() + 1);
}

} // namespace

std::optional<SessionDescription> parseSdp(const std::string& sdp) {
    SessionDescription d;
    for (std::string_view line : lines(sdp)) {
        if (auto v = attribute(line, "ice-ufrag")) d.iceUfrag = *v;
        else if (auto v = attribute(line, "ice-pwd")) d.icePwd = *v;
        else if (auto v = attribute(line, "fingerprint")) {
            const size_t sp = v->find(' ');
            if (sp != std::string_view::npos)
                d.fingerprints.push_back({std::string(v->substr(0, sp)), std::string(v->substr(sp + 1))});
        } else if (auto v = attribute(line, "setup")) d.setup = *v;
        else if (auto v = attribute(line, "candidate")) d.candidates.emplace_back(*v);
        else if (auto v = attribute(line, "max-message-size")) {
            if (auto n = parseDecimalPrefix(*v)) d.maxMessageSize = static_cast<size_t>(*n);
        } else if (auto v = attribute(line, "identity")) d.identity = std::string(*v);
    }
    if (d.iceUfrag.empty() || d.icePwd.empty() || d.fingerprints.empty()) return std::nullopt;
    return d;
}

std::string buildOffer(const SessionDescription& desc, uint64_t sessionId) {
    std::string s;
    auto line = [&](std::string_view l) {
        s += l;
        s += "\r\n";
    };
    line("v=0");
    line(std::format("o=- {} 2 IN IP4 127.0.0.1", sessionId));
    line("s=-");
    line("t=0 0");
    line("a=group:BUNDLE 0");
    line("a=extmap-allow-mixed");
    line("a=msid-semantic: WMS");
    if (desc.identity) line("a=identity:" + *desc.identity);
    line("m=application 9 UDP/DTLS/SCTP webrtc-datachannel");
    line("c=IN IP4 0.0.0.0");
    line("a=ice-ufrag:" + desc.iceUfrag);
    line("a=ice-pwd:" + desc.icePwd);
    line("a=ice-options:trickle"); // present even though this offer carries every candidate
    for (const Fingerprint& f : desc.fingerprints) line(std::format("a=fingerprint:{} {}", f.algorithm, f.digest));
    line("a=setup:" + desc.setup);
    line("a=mid:0");
    line("a=sctp-port:5000");
    line(std::format("a=max-message-size:{}", desc.maxMessageSize.value_or(kMaxMessageSize)));
    for (const std::string& c : desc.candidates) line("a=candidate:" + c);
    if (desc.endOfCandidates) line("a=end-of-candidates");
    return s;
}

std::string candidateSignalData(const std::string& candidate, const std::string& ufrag, int networkId) {
    std::string_view c = candidate;
    if (c.starts_with("a=")) c.remove_prefix(2);
    if (c.starts_with("candidate:")) c.remove_prefix(10);
    // Keep the fields up to the type (and a reflexive / relay one's related address); the game's own
    // extensions follow.
    std::vector<std::string_view> fields;
    while (!c.empty()) {
        const size_t sp = c.find(' ');
        if (sp != 0) fields.push_back(c.substr(0, sp));
        if (sp == std::string_view::npos) break;
        c.remove_prefix(sp + 1);
    }
    std::string out = "candidate:";
    for (size_t i = 0; i < fields.size(); ++i) {
        const std::string_view f = fields[i];
        if (f == "generation" || f == "ufrag" || f == "network-id" || f == "network-cost" || f == "tcptype") break;
        if (i > 0) out += ' ';
        // The transport in lower case, as the game writes it ("udp").
        if (i == 2)
            for (char ch : f) out += static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
        else out += f;
    }
    return out + std::format(" generation 0 ufrag {} network-id {} network-cost 0", ufrag, networkId);
}

std::string stripIdentity(const std::string& sdp) {
    std::string out;
    out.reserve(sdp.size());
    std::string_view rest = sdp;
    while (!rest.empty()) {
        const size_t end = rest.find('\n');
        const std::string_view line = end == std::string_view::npos ? rest : rest.substr(0, end + 1);
        if (!line.starts_with("a=identity:")) out += line;
        rest.remove_prefix(line.size());
    }
    return out;
}

} // namespace navigli::nethernet
