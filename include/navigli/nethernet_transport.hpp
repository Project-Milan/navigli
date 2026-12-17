// The NetherNet transport: the game's WebRTC link, joined by address through the server's HTTP join
// endpoint (nethernet/endpoint.hpp). On its own thread it finds the endpoint, gathers
// every local ICE candidate (host ones only: no STUN / TURN, as the game), sends the offer with our
// identity assertion, checks the server's in the answer (pinning its key on first use when the
// endpoint was plain HTTP), and opens the two data channels the client always creates:
// "ReliableDataChannel" (ordered, reliable: every batch we send) and "UnreliableDataChannel"
// (unordered, no retransmits; the server may use it). Each data-channel message is one batch, or one
// segment of one (nethernet/segments.hpp). DTLS encrypts the link, so the game's own
// packet cipher stays off.
#pragma once
#include "navigli/nethernet/lan.hpp"
#include "navigli/transport.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace navigli {

namespace nethernet {
// A server key not seen before, met over plain HTTP: the player decides whether to trust it.
struct TrustRequest {
    std::string host;
    uint16_t port = 0;
    std::string keyFingerprint; // SHA-256 of the key, colon hex: what to compare out of band
    std::string domain, issuer; // what the server says it is: untrusted display text
};
using TrustPrompt = std::function<bool(const TrustRequest&)>;
} // namespace nethernet

class NetherNetTransport {
public:
    struct Options {
        std::string host;
        uint16_t port = 19132;
        std::string keyPem; // the session key (PKCS#8): the identity's cpk is the key the Login claims
        std::string token;  // the multiplayer token; empty = a self-signed one (offline)
        bool allowIdentitylessServer = false; // accept an answer with no a=identity (custom servers)
        // Asked on the transport's thread; unset = refuse unknown keys.
        nethernet::TrustPrompt onTrustPrompt;
        // Where accepted server keys are kept (nethernet/pin_store.hpp). Empty: nothing is kept, and
        // an unknown key is asked about on every join.
        std::string pinStorePath;
        // A LAN world (from discovery) instead of an address: signals go as discovery messages,
        // candidates trickled after the offer; the host's identity is checked when it sends one,
        // never prompted for.
        std::optional<nethernet::LanTarget> lan;
    };
    explicit NetherNetTransport(Options options);
    ~NetherNetTransport();

    // Starts the join on its own thread: events report how it goes (Unavailable when the server has
    // no join endpoint).
    void start();

    bool poll(TransportEvent& event);
    void send(const std::string& batch);
    void close();
    const char* name() const { return "NetherNet"; }
    bool linkEncrypted() const { return true; }

private:
    struct Impl;
    std::shared_ptr<Impl> mImpl; // shared with the WebRTC callbacks (which hold it weakly)
};

} // namespace navigli
