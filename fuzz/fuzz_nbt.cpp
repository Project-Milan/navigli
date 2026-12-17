// libFuzzer target: network NBT and little-endian NBT readers (chunk palettes, StartGame's custom
// blocks, actor properties), and the little-endian writer over what was read.
#include "navigli/nbt.hpp"

#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    {
        porta::ReadOnlyBinaryStream r(data, size);
        const navigli::Nbt tag = navigli::Nbt::readNetwork(r);
        if (tag.isCompound()) (void)tag.writeLittleEndianRoot();
    }
    {
        porta::ReadOnlyBinaryStream r(data, size);
        (void)navigli::Nbt::readLittleEndian(r);
    }
    return 0;
}
