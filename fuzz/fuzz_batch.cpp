// libFuzzer target: a compressed batch (after NetworkSettings) through BatchCodec::decode — the
// algorithm byte, raw-deflate inflation and the length-prefixed packet split — then each packet's header.
#include "navigli/batch.hpp"

#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    navigli::BatchCodec codec;
    codec.enableCompression(navigli::CompressionAlgorithm::ZLib, 256);
    std::vector<std::string> packets;
    if (codec.decode(std::string(reinterpret_cast<const char*>(data), size), packets))
        for (const std::string& p : packets) (void)navigli::splitPacket(p);
    return 0;
}
