// Writes a starting corpus for the fuzz targets: make_seeds <dir> creates <dir>/<target>/ with a few
// well-formed inputs each, so the fuzzers start past the framing (packet ids, compression byte, NBT
// tags) instead of discovering it byte by byte.
#include "navigli/batch.hpp"
#include "navigli/crypto.hpp"
#include "navigli/nethernet/discovery.hpp"
#include "navigli/nethernet/identity.hpp"
#include "navigli/nethernet/segments.hpp"
#include "navigli/packet_ids.hpp"
#include "porta/binary_stream.hpp"

#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

void write(const std::filesystem::path& dir, const std::string& name, const std::string& bytes) {
    std::filesystem::create_directories(dir);
    std::ofstream(dir / name, std::ios::binary) << bytes;
}

std::string batchOf(const std::vector<std::string>& packets) {
    porta::BinaryStream s;
    for (const std::string& packet : packets) s.writeString(packet);
    return s.take();
}

// Network NBT: {name: "minecraft:stone", states: {}, version: 1}.
std::string networkNbtBlockState() {
    enum Tag : uint8_t { End = 0, Int = 3, String = 8, Compound = 10 };

    porta::BinaryStream s;
    s.writeByte(Compound);
    s.writeString("");
    s.writeByte(String);
    s.writeString("name");
    s.writeString("minecraft:stone");
    s.writeByte(Compound);
    s.writeString("states");
    s.writeByte(End);
    s.writeByte(Int);
    s.writeString("version");
    s.writeVarInt(1);
    s.writeByte(End);
    return s.take();
}

// The packets a session handles itself, empty and as a run of zero bytes (a zero count or a false
// flag for most fields).
void writeSessionSeeds(const std::filesystem::path& dir) {
    using navigli::PacketId;
    constexpr std::array kHandled = {
        PacketId::NetworkSettings,      PacketId::ServerToClientHandshake,
        PacketId::PlayStatus,           PacketId::ResourcePacksInfo,
        PacketId::ResourcePackDataInfo, PacketId::ResourcePackChunkData,
        PacketId::ResourcePackStack,    PacketId::StartGame,
        PacketId::NetworkStackLatency,  PacketId::Disconnect,
    };

    for (const PacketId id : kHandled) {
        const std::string name = navigli::packetName(id);
        write(dir, name + "_empty", batchOf({navigli::makePacket(id, "")}));
        write(dir, name + "_zeros", batchOf({navigli::makePacket(id, std::string(48, '\0'))}));
    }
}

void writeBatchSeeds(const std::filesystem::path& dir) {
    using navigli::PacketId;

    navigli::BatchCodec deflating;
    deflating.enableCompression(navigli::CompressionAlgorithm::ZLib, 1);
    write(dir, "deflated", deflating.encode({navigli::makePacket(PacketId::Text, std::string(64, 'a'))}));

    navigli::BatchCodec storing;
    storing.enableCompression(navigli::CompressionAlgorithm::ZLib, 0); // threshold 0: never deflate
    write(dir, "stored", storing.encode({navigli::makePacket(PacketId::SetTime, "\x02")}));
}

// One seed per reader (the first byte picks it, fuzz_nethernet.cpp).
void writeNetherNetSeeds(const std::filesystem::path& dir) {
    namespace nn = navigli::nethernet;

    std::string parts;
    for (const std::string& message : nn::splitMessage(std::string(40, 'b'), 16))
        parts += static_cast<char>(message.size()) + message;
    write(dir, "segments", std::string(1, '\0') + parts);

    nn::DiscoveryPacket response;
    response.id = nn::DiscoveryPacket::Id::Response;
    response.senderId = 7;
    response.serverData = nn::encodeServerData({"server", navigli::kNetworkProtocolVersion, "1.0.0", "world"});
    write(dir, "discovery_response", std::string(1, '\1') + nn::encodeDiscovery(response));

    write(dir, "signal", "\2CANDIDATEADD 5 candidate:1 1 udp 2130706431 10.0.0.2 5000 typ host");
    write(dir, "sdp",
          "\3v=0\r\na=identity:eyJ\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:x\r\n"
          "a=ice-pwd:y\r\na=fingerprint:sha-256 AA:BB\r\na=setup:active\r\na=max-message-size:262144\r\n"
          "a=candidate:1 1 udp 2130706431 10.0.0.50 23456 typ host\r\n");

    const navigli::EcKey key = navigli::EcKey::generate();
    const std::string token = navigli::signJwt(key, {{"alg", "ES384"}}, {{"cpk", key.publicDerBase64()}});
    write(dir, "identity", "\4" + nn::makeIdentity(key, token, "self", {{"sha-256", "AA:BB"}}));
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <corpus dir>\n", argv[0]);
        return 2;
    }

    const std::filesystem::path root = argv[1];
    writeSessionSeeds(root / "session");
    writeBatchSeeds(root / "batch");
    write(root / "nbt", "block_state", networkNbtBlockState());
    writeNetherNetSeeds(root / "nethernet");

    std::printf("seeds written under %s\n", root.string().c_str());
    return 0;
}
