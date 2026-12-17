#include "navigli/nethernet/discovery.hpp"

#include "navigli/crypto.hpp"
#include "porta/binary_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <memory>

namespace navigli::nethernet {

namespace {

constexpr uint8_t kServerDataVersion = 7;
constexpr uint32_t kMaxBodyLength = 0xFFFF;

const std::string& discoveryKey() {
    static const std::string key = [] {
        porta::BinaryStream s;
        s.writeUnsignedInt64(0xdeadbeef);
        return sha256(s.take());
    }();
    return key;
}

std::string hmac(const std::string& data) {
    std::array<unsigned char, 32> out{};
    unsigned int len = 0;
    const std::string& key = discoveryKey();
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(data.data()),
         data.size(), out.data(), &len);
    return std::string(reinterpret_cast<const char*>(out.data()), len);
}

// AES-256-ECB with PKCS#7 padding (OpenSSL's default), one direction.
std::optional<std::string> aes(const std::string& in, bool encrypt) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return std::nullopt;
    const auto* key = reinterpret_cast<const unsigned char*>(discoveryKey().data());
    if (EVP_CipherInit_ex(ctx.get(), EVP_aes_256_ecb(), nullptr, key, nullptr, encrypt ? 1 : 0) != 1)
        return std::nullopt;
    std::string out(in.size() + 16, '\0');
    std::array<unsigned char, 32> last{}; // the final (padding) block
    int n = 0, tail = 0;
    if (EVP_CipherUpdate(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &n,
                         reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size())) != 1)
        return std::nullopt;
    if (EVP_CipherFinal_ex(ctx.get(), last.data(), &tail) != 1) return std::nullopt;
    out.resize(static_cast<size_t>(n));
    const auto final = std::span(last).first(static_cast<size_t>(tail));
    out.append(final.begin(), final.end());
    return out;
}

std::string hexEncode(const std::string& bytes) {
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (unsigned char c : bytes) {
        out += kDigits[c >> 4];
        out += kDigits[c & 15];
    }
    return out;
}

std::optional<std::string> hexDecode(const std::string& text) {
    if (text.size() % 2) return std::nullopt;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        const int hi = nibble(text[i]), lo = nibble(text[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out += static_cast<char>(hi << 4 | lo);
    }
    return out;
}

} // namespace

std::string encodeServerData(const ServerData& d) {
    porta::BinaryStream s;
    s.writeByte(kServerDataVersion);
    s.writeString(d.serverName);
    s.writeVarInt(d.protocol);
    s.writeString(d.version);
    s.writeString(d.levelName);
    s.writeVarInt(d.playerCount);
    s.writeVarInt(d.maxPlayerCount);
    s.writeVarInt(d.gameType);
    s.writeBool(d.editorWorld);
    s.writeBool(d.hardcore);
    s.writeBool(d.acceptsOnlineAuth);
    s.writeBool(d.acceptsSelfSignedAuth);
    s.writeString(d.nonce);
    s.writeVarInt(d.connectionType);
    return s.take();
}

std::optional<ServerData> decodeServerData(const std::string& bytes) {
    porta::ReadOnlyBinaryStream r(bytes.data(), bytes.size());
    if (r.getByte() != kServerDataVersion) return std::nullopt;
    ServerData d;
    d.serverName = r.getString();
    d.protocol = r.getVarInt();
    d.version = r.getString();
    d.levelName = r.getString();
    d.playerCount = r.getVarInt();
    d.maxPlayerCount = r.getVarInt();
    d.gameType = r.getVarInt();
    d.editorWorld = r.getBool();
    d.hardcore = r.getBool();
    d.acceptsOnlineAuth = r.getBool();
    d.acceptsSelfSignedAuth = r.getBool();
    d.nonce = r.getString();
    d.connectionType = r.getVarInt();
    if (r.overflowed() || r.hasDataLeft()) return std::nullopt;
    return d;
}

std::string encodeDiscovery(const DiscoveryPacket& p) {
    porta::BinaryStream body;
    body.writeUnsignedShort(static_cast<uint16_t>(p.id));
    body.writeUnsignedInt64(p.senderId);
    body.writeUnsignedInt64(0); // padding
    if (p.id == DiscoveryPacket::Id::Response) {
        const std::string hex = hexEncode(p.serverData);
        body.writeUnsignedInt(static_cast<uint32_t>(hex.size()));
        body.writeBytes(hex);
    } else if (p.id == DiscoveryPacket::Id::Message) {
        body.writeUnsignedInt64(p.recipientId);
        body.writeUnsignedInt(static_cast<uint32_t>(p.data.size()));
        body.writeBytes(p.data);
    }
    porta::BinaryStream plain;
    plain.writeUnsignedShort(static_cast<uint16_t>(body.size() + 2));
    plain.writeBytes(body.buffer());
    const std::string payload = plain.take();
    auto encrypted = aes(payload, true);
    return encrypted ? hmac(payload) + *encrypted : std::string();
}

std::optional<DiscoveryPacket> decodeDiscovery(std::span<const uint8_t> datagram) {
    if (datagram.size() < 32 + 16) return std::nullopt;
    const std::string mac(datagram.begin(), datagram.begin() + 32);
    auto plain = aes(std::string(datagram.begin() + 32, datagram.end()), false);
    if (!plain) return std::nullopt;
    const std::string expected = hmac(*plain);
    if (CRYPTO_memcmp(expected.data(), mac.data(), 32) != 0) return std::nullopt;

    porta::ReadOnlyBinaryStream r(plain->data(), plain->size());
    (void)r.getUnsignedShort(); // length
    DiscoveryPacket p;
    const uint16_t id = r.getUnsignedShort();
    p.senderId = r.getUnsignedInt64();
    r.skip(8);
    auto lengthPrefixed = [&]() -> std::optional<std::string> {
        const uint32_t n = r.getUnsignedInt();
        if (r.overflowed() || n > kMaxBodyLength || n > r.remaining()) return std::nullopt;
        return r.getBytes(n);
    };
    switch (id) {
    case 0: p.id = DiscoveryPacket::Id::Request; break;
    case 1: {
        p.id = DiscoveryPacket::Id::Response;
        auto hex = lengthPrefixed();
        auto data = hex ? hexDecode(*hex) : std::nullopt;
        if (!data) return std::nullopt;
        p.serverData = std::move(*data);
        break;
    }
    case 2: {
        p.id = DiscoveryPacket::Id::Message;
        p.recipientId = r.getUnsignedInt64();
        auto data = lengthPrefixed();
        if (!data) return std::nullopt;
        p.data = std::move(*data);
        p.data += r.getBytes(r.remaining()); // (anything after it, as the game reads it)
        break;
    }
    default: return std::nullopt;
    }
    if (r.overflowed() || r.hasDataLeft()) return std::nullopt;
    return p;
}

} // namespace navigli::nethernet
