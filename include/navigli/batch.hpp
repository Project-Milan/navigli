// The game-packet batch: what rides inside RakNet's 0xFE message (the
// Encrypted -> Compressed -> Batched peer stack). Outermost is the packet cipher (once the
// handshake enables it); inside, after NetworkSettings, one compression-algorithm byte
// (PacketCompressionAlgorithm: 0 zlib = raw deflate, 1 snappy, 0xFF none — payloads under the
// threshold go uncompressed); inside that, packets as unsignedVarInt length + body. Each body starts
// with its unsignedVarInt header: packet id | senderSubClient << 10 | targetSubClient << 12.
#pragma once
#include "navigli/crypto.hpp"
#include "navigli/packet_ids.hpp"
#include "porta/binary_stream.hpp"

#include <optional>
#include <string>
#include <vector>

namespace navigli {

enum class CompressionAlgorithm : uint16_t { ZLib = 0, Snappy = 1, None = 0xFFFF };

// Raw deflate (zlib windowBits -15), Bedrock's "ZLib".
std::string deflateRaw(const std::string& data, int level = 7);
std::optional<std::string> inflateRaw(const std::string& data);

// A packet body with its header: id + payload.
std::string makePacket(PacketId id, const std::string& payload);
// Split a packet into its id and payload (nullopt on a malformed header).
std::optional<std::pair<PacketId, std::string>> splitPacket(const std::string& packet);

class BatchCodec {
public:
    // NetworkSettings: from now on every batch carries the algorithm byte.
    void enableCompression(CompressionAlgorithm algo, uint16_t threshold) {
        mCompression = true;
        mAlgo = algo;
        mThreshold = threshold;
    }
    void enableEncryption(const std::string& key32) {
        mSend.init(key32);
        mRecv.init(key32);
    }
    bool compressionEnabled() const { return mCompression; }
    bool encryptionEnabled() const { return mSend.enabled(); }

    // Packets -> the bytes after RakNet's 0xFE.
    std::string encode(const std::vector<std::string>& packets);
    // The bytes after 0xFE -> packets. False on a bad checksum / corrupt stream.
    bool decode(const std::string& data, std::vector<std::string>& packets);

private:
    bool mCompression = false;
    CompressionAlgorithm mAlgo = CompressionAlgorithm::ZLib;
    uint16_t mThreshold = 0;
    PacketCipher mSend, mRecv;
};

} // namespace navigli
