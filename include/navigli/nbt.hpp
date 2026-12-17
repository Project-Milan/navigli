// NBT as the network protocol carries it ("network NBT": little-endian, string and name lengths as
// unsigned varints, TAG_Int / TAG_Long as zigzag varints): block states in chunk palettes, the custom
// block definitions in StartGame, actor properties. Plus the plain little-endian encoding, which is
// what a block state's network id hash is taken over (FNV-1a 32 of {name, states}, keys sorted).
#pragma once
#include "porta/binary_stream.hpp"
#include "porta/lifetime.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace navigli {

enum class NbtType : uint8_t {
    End = 0,
    Byte,
    Short,
    Int,
    Long,
    Float,
    Double,
    ByteArray,
    String,
    List,
    Compound,
    IntArray,
    LongArray,
};

struct Nbt {
    NbtType type = NbtType::End;
    int64_t i = 0;  // Byte / Short / Int / Long
    double f = 0;   // Float / Double
    std::string s;  // String / ByteArray bytes
    std::vector<Nbt> list; // List (element type in listType) / IntArray / LongArray
    NbtType listType = NbtType::End;
    std::map<std::string, Nbt> compound; // sorted, as the game's CompoundTag

    bool isCompound() const { return type == NbtType::Compound; }
    const Nbt* get(const std::string& key) const PORTA_LIFETIMEBOUND;
    // Convenience reads with defaults (number = any integer or float tag).
    std::string str(const std::string& key, const std::string& def = {}) const;
    double num(const std::string& key, double def = 0) const;
    const Nbt& at(const std::string& key) const PORTA_LIFETIMEBOUND; // an End tag when absent

    // Network NBT: a named root tag (normally an unnamed compound). nullopt-like End on failure.
    static Nbt readNetwork(porta::ReadOnlyBinaryStream& r);
    static Nbt readNetworkPayload(porta::ReadOnlyBinaryStream& r, NbtType type, int depth = 0);
    // Little-endian NBT (fixed-width ints, int16-length strings): a named root tag.
    static Nbt readLittleEndian(porta::ReadOnlyBinaryStream& r);
    // Plain little-endian NBT of an unnamed root compound.
    std::string writeLittleEndianRoot() const;
};

// FNV-1a 32 of the little-endian NBT {name, states}: the block state network id hash.
uint32_t blockStateHash(const std::string& name, const Nbt& states);
uint32_t fnv1a32(const std::string& data);

} // namespace navigli
