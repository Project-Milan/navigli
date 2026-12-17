#include "navigli/nbt.hpp"

#include <bit>
#include <cstring>

namespace navigli {

namespace {
const Nbt kEnd{};

void putLE(std::string& out, uint64_t v, int bytes) {
    for (int i = 0; i < bytes; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}
void putName(std::string& out, const std::string& s) {
    putLE(out, s.size(), 2);
    out += s;
}

void writePayload(std::string& out, const Nbt& t) {
    switch (t.type) {
    case NbtType::Byte: putLE(out, static_cast<uint64_t>(t.i), 1); break;
    case NbtType::Short: putLE(out, static_cast<uint64_t>(t.i), 2); break;
    case NbtType::Int: putLE(out, static_cast<uint64_t>(t.i), 4); break;
    case NbtType::Long: putLE(out, static_cast<uint64_t>(t.i), 8); break;
    case NbtType::Float: putLE(out, std::bit_cast<uint32_t>(static_cast<float>(t.f)), 4); break;
    case NbtType::Double: putLE(out, std::bit_cast<uint64_t>(t.f), 8); break;
    case NbtType::String: putName(out, t.s); break;
    case NbtType::ByteArray:
        putLE(out, t.s.size(), 4);
        out += t.s;
        break;
    case NbtType::List:
        out.push_back(static_cast<char>(t.listType));
        putLE(out, t.list.size(), 4);
        for (const Nbt& e : t.list) writePayload(out, e);
        break;
    case NbtType::Compound:
        for (const auto& [k, v] : t.compound) {
            out.push_back(static_cast<char>(v.type));
            putName(out, k);
            writePayload(out, v);
        }
        out.push_back(0);
        break;
    case NbtType::IntArray:
        putLE(out, t.list.size(), 4);
        for (const Nbt& e : t.list) putLE(out, static_cast<uint64_t>(e.i), 4);
        break;
    case NbtType::LongArray:
        putLE(out, t.list.size(), 4);
        for (const Nbt& e : t.list) putLE(out, static_cast<uint64_t>(e.i), 8);
        break;
    case NbtType::End: break;
    }
}
} // namespace

const Nbt* Nbt::get(const std::string& key) const {
    auto it = compound.find(key);
    return it == compound.end() ? nullptr : &it->second;
}

const Nbt& Nbt::at(const std::string& key) const {
    const Nbt* v = get(key);
    return v ? *v : kEnd;
}

std::string Nbt::str(const std::string& key, const std::string& def) const {
    const Nbt* v = get(key);
    return v && v->type == NbtType::String ? v->s : def;
}

double Nbt::num(const std::string& key, double def) const {
    const Nbt* v = get(key);
    if (!v) return def;
    switch (v->type) {
    case NbtType::Byte:
    case NbtType::Short:
    case NbtType::Int:
    case NbtType::Long: return static_cast<double>(v->i);
    case NbtType::Float:
    case NbtType::Double: return v->f;
    default: return def;
    }
}

namespace {

// NBT payloads in either encoding: network (varint ints and lengths) or little-endian (fixed-width
// ints, int16-length strings — item user data, level data).
Nbt readPayload(porta::ReadOnlyBinaryStream& r, NbtType type, bool network, int depth) {
    Nbt t;
    t.type = type;
    if (depth > 512) {
        t.type = NbtType::End;
        return t;
    }
    auto i32 = [&]() { return network ? r.getVarInt() : r.getInt(); };
    auto str = [&]() { return network ? r.getString() : r.getBytes(r.getUnsignedShort()); };
    switch (type) {
    case NbtType::Byte:
        t.i = static_cast<int8_t>(r.getByte());
        break; // NOLINT(bugprone-signed-char-misuse): TAG_Byte is signed
    case NbtType::Short: t.i = static_cast<int16_t>(r.getUnsignedShort()); break;
    case NbtType::Int: t.i = i32(); break;
    case NbtType::Long: t.i = network ? r.getVarInt64() : static_cast<int64_t>(r.getUnsignedInt64()); break;
    case NbtType::Float: t.f = r.getFloat(); break;
    case NbtType::Double: t.f = r.getDouble(); break;
    case NbtType::String: t.s = str(); break;
    case NbtType::ByteArray: {
        int32_t n = i32();
        t.s = r.getBytes(n > 0 ? static_cast<size_t>(n) : 0);
        break;
    }
    case NbtType::List: {
        t.listType = static_cast<NbtType>(r.getByte());
        int32_t n = i32();
        // End (and unknown) elements take no bytes: such a list is empty, whatever its count says —
        // otherwise a 2^31 count never runs out of input. Every other element takes at least one.
        if (t.listType == NbtType::End || t.listType > NbtType::LongArray) break;
        for (int32_t k = 0; k < n && !r.overflowed(); ++k)
            t.list.push_back(readPayload(r, t.listType, network, depth + 1));
        break;
    }
    case NbtType::Compound:
        while (!r.overflowed()) {
            NbtType ct = static_cast<NbtType>(r.getByte());
            if (ct == NbtType::End) break;
            std::string name = str();
            t.compound[name] = readPayload(r, ct, network, depth + 1);
        }
        break;
    case NbtType::IntArray:
    case NbtType::LongArray: {
        int32_t n = i32();
        for (int32_t k = 0; k < n && !r.overflowed(); ++k) {
            Nbt e;
            e.type = type == NbtType::IntArray ? NbtType::Int : NbtType::Long;
            e.i = type == NbtType::IntArray ? i32()
                                            : (network ? r.getVarInt64() : static_cast<int64_t>(r.getUnsignedInt64()));
            t.list.push_back(e);
        }
        break;
    }
    case NbtType::End: break;
    default: t.type = NbtType::End; break;
    }
    return t;
}

} // namespace

Nbt Nbt::readNetwork(porta::ReadOnlyBinaryStream& r) {
    NbtType type = static_cast<NbtType>(r.getByte());
    if (type == NbtType::End || r.overflowed()) return {};
    (void)r.getString(); // root name
    return readPayload(r, type, true, 0);
}

Nbt Nbt::readNetworkPayload(porta::ReadOnlyBinaryStream& r, NbtType type, int depth) {
    return readPayload(r, type, true, depth);
}

Nbt Nbt::readLittleEndian(porta::ReadOnlyBinaryStream& r) {
    NbtType type = static_cast<NbtType>(r.getByte());
    if (type == NbtType::End || r.overflowed()) return {};
    (void)r.getBytes(r.getUnsignedShort()); // root name
    return readPayload(r, type, false, 0);
}

std::string Nbt::writeLittleEndianRoot() const {
    std::string out;
    out.push_back(static_cast<char>(NbtType::Compound));
    putName(out, "");
    writePayload(out, *this);
    return out;
}

uint32_t fnv1a32(const std::string& data) {
    uint32_t h = 0x811C9DC5u;
    for (unsigned char c : data) h = (h ^ c) * 0x01000193u;
    return h;
}

uint32_t blockStateHash(const std::string& name, const Nbt& states) {
    Nbt root;
    root.type = NbtType::Compound;
    Nbt n;
    n.type = NbtType::String;
    n.s = name;
    root.compound["name"] = n;
    Nbt st = states;
    st.type = NbtType::Compound;
    root.compound["states"] = st;
    return fnv1a32(root.writeLittleEndianRoot());
}

} // namespace navigli
