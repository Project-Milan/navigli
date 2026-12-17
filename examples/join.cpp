// An example: join a server, stay a while, and report what happened.
//
//   navigli-join <host> [port] [--name <name>] [--credentials <file>] [--seconds <n>]
//
// It logs in offline under --name, or online with a credentials file, prints each state the session
// passes through, and ends with a count of the packets the server sent, by name. The server must
// take NetherNet: this program brings no RakNet transport. Resource packs are not downloaded.
#include "navigli/credentials.hpp"
#include "navigli/packet_ids.hpp"
#include "navigli/session.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

struct Arguments {
    std::string host;
    uint16_t port = 19132;
    std::string name = "Player";
    std::string credentialsPath;
    int seconds = 10;
};

bool parseArguments(int argc, char** argv, Arguments& out) {
    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        const bool hasValue = i + 1 < argc;

        if (argument == "--name" && hasValue) out.name = argv[++i];
        else if (argument == "--credentials" && hasValue) out.credentialsPath = argv[++i];
        else if (argument == "--seconds" && hasValue) out.seconds = std::atoi(argv[++i]);
        else if (argument.starts_with("--")) return false;
        else if (out.host.empty()) out.host = argument;
        else out.port = static_cast<uint16_t>(std::atoi(argument.c_str()));
    }

    return !out.host.empty() && out.seconds > 0;
}

// Asked when a server's key is met for the first time over plain HTTP: this example trusts it for
// the one session and says so.
bool trustFirstMeeting(const navigli::nethernet::TrustRequest&) {
    std::printf("trusting the server's key for this session (first meeting, not kept)\n");
    return true;
}

void printPacketCounts(const std::map<navigli::PacketId, int>& counts) {
    std::vector<std::pair<navigli::PacketId, int>> sorted(counts.begin(), counts.end());
    std::sort(sorted.begin(), sorted.end(), [](const auto& lhs, const auto& rhs) { return lhs.second > rhs.second; });

    std::printf("packets received:\n");
    for (const auto& [id, count] : sorted) std::printf("  %6d  %s\n", count, navigli::packetName(id));
}

} // namespace

int main(int argc, char** argv) {
    Arguments arguments;
    if (!parseArguments(argc, argv, arguments)) {
        std::fprintf(stderr, "usage: %s <host> [port] [--name <name>] [--credentials <file>] [--seconds <n>]\n",
                     argv[0]);
        return 2;
    }

    navigli::Session::Config config;
    config.host = arguments.host;
    config.port = arguments.port;
    config.displayName = arguments.name;
    config.onTrustPrompt = trustFirstMeeting;
    if (!arguments.credentialsPath.empty()) {
        std::optional<navigli::Credentials> credentials = navigli::Credentials::load(arguments.credentialsPath);
        if (!credentials) {
            std::fprintf(stderr, "%s: not a readable credentials file\n", arguments.credentialsPath.c_str());
            return 2;
        }
        config.credentials = std::make_shared<const navigli::Credentials>(std::move(*credentials));
    }

    navigli::Session session;
    std::map<navigli::PacketId, int> counts;
    session.onStateChange = [](navigli::Session::State state) {
        std::printf("state: %s\n", navigli::Session::stateName(state));
    };
    session.onPacket = [&](navigli::Session::Packet& packet) { ++counts[packet.id]; };
    session.connect(config);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(arguments.seconds);
    while (std::chrono::steady_clock::now() < deadline && session.state() != navigli::Session::State::Disconnected) {
        session.update();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const bool wasInGame = session.state() == navigli::Session::State::InGame;
    session.disconnect();
    printPacketCounts(counts);
    std::printf("ended: %s (over %s)\n", session.disconnectReason().c_str(), session.transportName());
    return wasInGame ? 0 : 1;
}
