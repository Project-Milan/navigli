// NetherNet LAN discovery: UDP packets on port 7551. A client broadcasts a request; each LAN world
// answers with its server data; then both sides exchange signals (offer, answer, ICE candidates)
// addressed by the 64-bit ids they picked for themselves.
//
// A packet is HMAC-SHA256(key, plain) followed by AES-256-ECB(plain, PKCS#7 padding), the key being
// SHA-256 of 0xdeadbeef as a little-endian u64. `plain` is: u16 length (all of plain, itself
// included), u16 packet id, u64 sender id, 8 zero bytes, the body — little-endian throughout.
#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace navigli::nethernet {

inline constexpr uint16_t kDiscoveryPort = 7551;

// What a LAN world advertises (its version-7 layout: varints, length-prefixed strings).
struct ServerData {
    std::string serverName;
    int32_t protocol = 0;
    std::string version;
    std::string levelName;
    int32_t gameType = 0; // 0 survival, 1 creative, 2 adventure
    int32_t playerCount = 0;
    int32_t maxPlayerCount = 0;
    bool editorWorld = false;
    bool hardcore = false;
    bool acceptsOnlineAuth = false;
    bool acceptsSelfSignedAuth = false;
    std::string nonce;
    int32_t connectionType = 0;
};
std::string encodeServerData(const ServerData& d);
std::optional<ServerData> decodeServerData(const std::string& bytes);

struct DiscoveryPacket {
    enum class Id : uint16_t { Request = 0, Response = 1, Message = 2 };
    Id id = Id::Request;
    uint64_t senderId = 0;
    std::string serverData;   // Response: the ServerData bytes (sent hex-encoded)
    uint64_t recipientId = 0; // Message: who it's for
    std::string data;         // Message: a signal's text
};
std::string encodeDiscovery(const DiscoveryPacket& p);
// Nullopt on a bad checksum, an unknown id, or a malformed body.
std::optional<DiscoveryPacket> decodeDiscovery(std::span<const uint8_t> datagram);

} // namespace navigli::nethernet
