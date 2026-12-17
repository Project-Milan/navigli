#include "navigli/nethernet/lan.hpp"

#include "navigli/log.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <map>
#include <random>
#include <span>

namespace navigli::nethernet {

namespace {
constexpr auto kRequestInterval = std::chrono::seconds(2);
}

LanSocket::LanSocket() : mId(std::random_device{}() | static_cast<uint64_t>(std::random_device{}()) << 32) {}

LanSocket::~LanSocket() {
    if (mSocket >= 0) ::close(mSocket);
}

bool LanSocket::open(std::string& error) {
    mSocket = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (mSocket < 0) {
        error = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    int on = 1;
    if (::setsockopt(mSocket, SOL_SOCKET, SO_BROADCAST, &on, sizeof on) != 0) {
        error = std::string("SO_BROADCAST: ") + std::strerror(errno);
        return false;
    }
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = 0;
    if (::bind(mSocket, reinterpret_cast<const sockaddr*>(&local), sizeof local) != 0) {
        error = std::string("bind: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool LanSocket::sendTo(const std::string& address, uint16_t port, const std::string& datagram) {
    if (mSocket < 0 || datagram.empty()) return false;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &to.sin_addr) != 1) return false;
    const ssize_t n =
        ::sendto(mSocket, datagram.data(), datagram.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to);
    if (n < 0) PORTA_DEBUG(kLog, "LAN send to {}:{}: {}", address, port, std::strerror(errno));
    return n == static_cast<ssize_t>(datagram.size());
}

void LanSocket::broadcastRequest() {
    DiscoveryPacket p;
    p.senderId = mId;
    sendTo("255.255.255.255", kDiscoveryPort, encodeDiscovery(p));
}

void LanSocket::sendMessage(const LanTarget& to, const std::string& signalText) {
    sendMessage(to.address, to.port, to.networkId, signalText);
}

void LanSocket::sendMessage(const std::string& address, uint16_t port, uint64_t recipient,
                            const std::string& signalText) {
    DiscoveryPacket p;
    p.id = DiscoveryPacket::Id::Message;
    p.senderId = mId;
    p.recipientId = recipient;
    p.data = signalText;
    sendTo(address, port, encodeDiscovery(p));
}

void LanSocket::sendResponse(const std::string& address, uint16_t port, const ServerData& data) {
    DiscoveryPacket p;
    p.id = DiscoveryPacket::Id::Response;
    p.senderId = mId;
    p.serverData = encodeServerData(data);
    sendTo(address, port, encodeDiscovery(p));
}

uint16_t LanSocket::port() const {
    sockaddr_in local{};
    socklen_t len = sizeof local;
    if (mSocket < 0 || ::getsockname(mSocket, reinterpret_cast<sockaddr*>(&local), &len) != 0) return 0;
    return ntohs(local.sin_port);
}

std::optional<LanSocket::Received> LanSocket::receive(std::chrono::milliseconds timeout) {
    if (mSocket < 0) return std::nullopt;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::array<uint8_t, 65536> buf{};
    for (;;) {
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() < 0) return std::nullopt;
        pollfd pfd{mSocket, POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(left.count())) <= 0) return std::nullopt;
        sockaddr_in from{};
        socklen_t fromLen = sizeof from;
        const ssize_t n = ::recvfrom(mSocket, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &fromLen);
        if (n <= 0) continue;
        auto packet = decodeDiscovery(std::span(buf).first(static_cast<size_t>(n)));
        if (!packet || packet->senderId == mId) continue; // (our own broadcast, looped back)
        std::array<char, INET_ADDRSTRLEN> ip{};
        ::inet_ntop(AF_INET, &from.sin_addr, ip.data(), ip.size());
        return Received{std::move(*packet), std::string(ip.data()), ntohs(from.sin_port)};
    }
}

std::vector<LanWorld> discoverLanWorlds(std::chrono::milliseconds wait, std::string& error) {
    LanSocket socket;
    if (!socket.open(error)) return {};
    std::map<uint64_t, LanWorld> worlds;
    const auto deadline = std::chrono::steady_clock::now() + wait;
    auto nextRequest = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::chrono::steady_clock::now() >= nextRequest) {
            socket.broadcastRequest();
            nextRequest += kRequestInterval;
        }
        const auto until = std::min(deadline, nextRequest);
        auto r = socket.receive(
            std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now()));
        if (!r || r->packet.id != DiscoveryPacket::Id::Response) continue;
        auto data = decodeServerData(r->packet.serverData);
        if (!data) {
            PORTA_DEBUG(kLog, "LAN world {} sent unreadable server data", r->address);
            continue;
        }
        worlds[r->packet.senderId] = LanWorld{{r->address, r->port, r->packet.senderId}, std::move(*data)};
    }
    std::vector<LanWorld> out;
    for (auto& [id, w] : worlds) out.push_back(std::move(w));
    return out;
}

} // namespace navigli::nethernet
