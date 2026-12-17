// What carries the game-packet batches between the client and a server. The protocol runs over two
// links: RakNet (UDP, its own reliability layer, a batch per 0xFE message) and NetherNet (WebRTC data
// channels, a batch per message). The session above the link — login, compression, the game
// packets — is the same on both; only RakNet's link needs the game's own packet cipher, NetherNet's
// is DTLS.
//
// This library provides the NetherNet transport (nethernet_transport.hpp). A RakNet one, or any
// other, is a type that satisfies the concept below.
//
// Transports share no base class: a session holds the one in use in a std::variant and calls it
// through std::visit (no virtual calls); the concept keeps their shape in step.
#pragma once
#include <concepts>
#include <string>

namespace navigli {

struct TransportEvent {
    enum class Kind {
        Connected,   // the link is up: the session can start
        Batch,       // `data` is one batch from the server
        Closed,      // the link is gone; `data` says why
        Unavailable, // the server doesn't offer this transport (nothing else happened: try another)
    };
    Kind kind = Kind::Closed;
    std::string data;
};

// poll: the next event, if one is waiting (never blocks). send: one batch to the server (in order,
// reliably). close: leave, telling the server when the link is up. linkEncrypted: the link encrypts
// by itself, so the game's packet cipher stays off.
template <class T>
concept Transport = requires(T t, const T ct, TransportEvent& e, const std::string& batch) {
    { t.poll(e) } -> std::same_as<bool>;
    t.send(batch);
    t.close();
    { ct.name() } -> std::convertible_to<const char*>;
    { ct.linkEncrypted() } -> std::same_as<bool>;
};

} // namespace navigli
