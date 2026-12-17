// NetherNet on the LAN: a UDP socket that speaks the discovery packets (discovery.hpp). Clients
// broadcast a request to port 7551 (every couple of seconds while looking); each LAN world answers
// the sender directly with its server data; then signals go back and forth as messages addressed by
// the ids both sides chose.
#pragma once
#include "navigli/nethernet/discovery.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace navigli::nethernet {

// Where a LAN world is: its address and the id it signs its packets with.
struct LanTarget {
    std::string address; // IPv4, dotted
    uint16_t port = kDiscoveryPort;
    uint64_t networkId = 0;
};

struct LanWorld {
    LanTarget target;
    ServerData data;
};

class LanSocket {
public:
    LanSocket();
    ~LanSocket();
    LanSocket(const LanSocket&) = delete;
    LanSocket& operator=(const LanSocket&) = delete;

    // A UDP socket on an ephemeral port, broadcasts allowed. False (and `error`) when it can't be.
    bool open(std::string& error);
    uint64_t id() const { return mId; } // our sender id (random)
    uint16_t port() const;              // the local port it's bound to

    // Answer `to` with our server data (what a LAN world does for a request).
    void sendResponse(const std::string& address, uint16_t port, const ServerData& data);
    void sendMessage(const std::string& address, uint16_t port, uint64_t recipient, const std::string& signalText);

    void broadcastRequest();
    void sendMessage(const LanTarget& to, const std::string& signalText);

    struct Received {
        DiscoveryPacket packet;
        std::string address;
        uint16_t port = 0;
    };
    // The next valid discovery packet within `timeout` (others are dropped).
    std::optional<Received> receive(std::chrono::milliseconds timeout);

private:
    bool sendTo(const std::string& address, uint16_t port, const std::string& datagram);
    int mSocket = -1;
    uint64_t mId = 0;
};

// Broadcast for `wait`, collecting each world that answers (by id; the last answer wins).
std::vector<LanWorld> discoverLanWorlds(std::chrono::milliseconds wait, std::string& error);

} // namespace navigli::nethernet
