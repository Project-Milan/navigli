// Wire-layer tests: actor and text packets, the packet cipher and tokens, the batch codec, network
// NBT, and input a hostile server could send.
#include "navigli/actor_packets.hpp"
#include "navigli/batch.hpp"
#include "navigli/credentials.hpp"
#include "navigli/crypto.hpp"
#include "navigli/game_packets.hpp"
#include "navigli/nbt.hpp"
#include "navigli/packet_ids.hpp"
#include "navigli/session.hpp"
#include "porta/binary_stream.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

static int failures = 0;
static void check(bool ok, const char* what) {
    std::printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

// A transport of the host's, as a session takes one for RakNet: it connects at once and keeps what
// the session sends.
class RecordingTransport : public navigli::HostTransport {
public:
    explicit RecordingTransport(std::vector<std::string>& sent) : mSent(sent) {}

    bool start(const std::string&, uint16_t, std::string&) override { return true; }
    bool poll(navigli::TransportEvent& event) override {
        if (std::exchange(mHasConnected, true)) return false;
        event.kind = navigli::TransportEvent::Kind::Connected;
        return true;
    }
    void send(const std::string& batch) override { mSent.push_back(batch); }
    void close() override {}
    const char* name() const override { return "Recording"; }
    bool linkEncrypted() const override { return false; }

private:
    std::vector<std::string>& mSent;
    bool mHasConnected = false;
};

int main() {
    std::printf("wire tests\n");
    namespace net = navigli;

    // --- actor packets ---
    {
        // AddActor: ids, type, position/velocity/rotations, one attribute, two data items (each
        // value names its type again), properties (1 int, 1 float), no links.
        porta::BinaryStream w;
        w.writeVarInt64(-7);
        w.writeUnsignedVarInt64(42);
        w.writeString("example:mob");
        for (float f : {10.0f, 64.0f, -3.0f, 0.0f, 0.0f, 0.0f, 5.0f, 90.0f, 91.0f, 92.0f}) w.writeFloat(f);
        w.writeUnsignedVarInt(1);
        w.writeString("minecraft:health");
        for (float f : {0.0f, 20.0f, 20.0f}) w.writeFloat(f);
        w.writeUnsignedVarInt(2);
        w.writeUnsignedVarInt(net::kActorDataScale); // key
        w.writeUnsignedVarInt(3);                    // float
        w.writeUnsignedVarInt(3);
        w.writeFloat(0.8f);
        w.writeUnsignedVarInt(net::kActorDataFlags);
        w.writeUnsignedVarInt(7); // int64
        w.writeUnsignedVarInt(7);
        w.writeVarInt64(1ll << 40);
        w.writeUnsignedVarInt(1);
        w.writeUnsignedVarInt(0);
        w.writeVarInt(2);
        w.writeUnsignedVarInt(1);
        w.writeUnsignedVarInt(1);
        w.writeFloat(0.25f);
        w.writeUnsignedVarInt(0);
        w.writeBool(false); // not riding a block
        std::string b = w.take();
        porta::ReadOnlyBinaryStream r(b.data(), b.size());
        net::AddActor a;
        check(net::readAddActor(r, a) && r.remaining() == 0, "AddActor reads to the end");
        check(a.uniqueId == -7 && a.runtimeId == 42 && a.type == "example:mob" && a.position.y == 64.0f &&
                  a.yaw == 90.0f && a.headYaw == 91.0f,
              "AddActor ids, type, position, rotation");
        check(a.data.size() == 2 && a.data[0].f == 0.8f && a.data[1].i == (1ll << 40), "AddActor data items");
        check(a.properties.ints.size() == 1 && a.properties.ints[0].second == 2 &&
                  a.properties.floats[0].second == 0.25f,
              "AddActor property values");

        // MoveActorAbsolute: header (on ground | teleport), position, angle bytes (256 per turn).
        porta::BinaryStream m;
        m.writeUnsignedVarInt64(42);
        m.writeByte(3);
        for (float f : {1.0f, 2.0f, 3.0f}) m.writeFloat(f);
        m.writeByte(0);
        m.writeByte(64);
        m.writeByte(128);
        b = m.take();
        porta::ReadOnlyBinaryStream rm(b.data(), b.size());
        net::MoveActor mv;
        check(net::readMoveActorAbsolute(rm, mv) && rm.remaining() == 0 && mv.onGround && mv.teleport &&
                  *mv.z == 3.0f && *mv.yaw == 90.0f && *mv.headYaw == 180.0f,
              "MoveActorAbsolute");

        // MoveActorDelta, as a vanilla server sent it: x and z moved, the body and head turned, on the
        // ground, the next move due in 5 ticks.
        const std::vector<uint8_t> deltaBytes = {0x1b, 0x01, 0xca, 0x3b, 0x98, 0xc2, 0x00, 0x01, 0x5c, 0x03, 0xd1,
                                                 0xc1, 0x00, 0x01, 0xfc, 0x01, 0xfc, 0x01, 0x00, 0x00, 0x00, 0x05};
        porta::ReadOnlyBinaryStream deltaReader(reinterpret_cast<const char*>(deltaBytes.data()), deltaBytes.size());
        net::MoveActor delta;
        check(net::readMoveActorDelta(deltaReader, delta) && deltaReader.remaining() == 0 && delta.runtimeId == 27 &&
                  delta.x && !delta.y && delta.z && !delta.pitch && delta.yaw && delta.headYaw && delta.onGround &&
                  !delta.teleport && delta.ticksToNextMove == 5,
              "MoveActorDelta: a presence byte before each coordinate and angle, then the flags and the ticks");

        // InventoryTransaction, as a vanilla server sent it for a picked-up block: inventory slot 0
        // goes from empty to one of item 3, and the item leaves the world.
        const std::vector<uint8_t> pickupBytes = {
            0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x86, 0xdf, 0xbb, 0x92, 0x08, 0x0a,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01,
            0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x86, 0xdf, 0xbb, 0x92, 0x08, 0x0a, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        porta::ReadOnlyBinaryStream pickupReader(reinterpret_cast<const char*>(pickupBytes.data()), pickupBytes.size());
        std::vector<net::InventorySlot> pickedUp;
        check(net::readInventoryTransactionSlots(pickupReader, pickedUp) && pickupReader.remaining() == 0 &&
                  pickedUp.size() == 1 && pickedUp[0].container == 0 && pickedUp[0].slot == 0 &&
                  pickedUp[0].item.id == 3 && pickedUp[0].item.count == 1 && pickedUp[0].item.netId == 1,
              "InventoryTransaction: a pickup's inventory slot and its new stack");
    }

    // --- streams ---
    {
        porta::BinaryStream w;
        w.writeUnsignedVarInt(300);
        w.writeVarInt(-5);
        w.writeSignedBigEndianInt(net::kNetworkProtocolVersion);
        w.writeString("hello");
        w.writeFloat(1.5f);
        std::string b = w.take();
        porta::ReadOnlyBinaryStream r(b.data(), b.size());
        check(r.getUnsignedVarInt() == 300 && r.getVarInt() == -5, "varint / zigzag round trip");
        check(r.getSignedBigEndianInt() == net::kNetworkProtocolVersion, "big-endian protocol int");
        check(r.getString() == "hello" && r.getFloat() == 1.5f && !r.hasDataLeft(), "string + float");
        check(static_cast<uint8_t>(b[2]) == 0x09, "zigzag(-5) encodes as 9");
    }

    // --- Text: the message type routes a message (a jukebox popup is not chat) ---
    {
        porta::BinaryStream w;
        w.writeBool(false);
        w.writeUnsignedVarInt(2); // message + parameters
        w.writeUnsignedVarInt(static_cast<uint32_t>(net::TextType::JukeboxPopup));
        w.writeString("\x7f"
                      "001\x7f"
                      "000\x7f"
                      "005Hello");
        w.writeUnsignedVarInt(0); // no parameters
        w.writeString("");        // sender xuid
        w.writeString("");        // platform id
        w.writeString("");        // filtered message
        const std::string b = w.take();
        porta::ReadOnlyBinaryStream r(b.data(), b.size());
        net::TextMessage t;
        check(net::readText(r, t) && t.type == net::TextType::JukeboxPopup && t.variant == 2 &&
                  t.message.ends_with("Hello"),
              "Text: a jukebox popup reads as one (type is the TextPacketType value)");
    }

    // --- server input hardening ---
    {
        // An NBT list of End tags reads as empty, whatever its count (it would never run out of input).
        porta::BinaryStream nbt;
        nbt.writeByte(10);
        nbt.writeString("");
        nbt.writeByte(9);
        nbt.writeString("l");
        nbt.writeByte(0);
        nbt.writeVarInt(INT32_MAX);
        nbt.writeByte(0);
        const std::string nbtBytes = nbt.take();
        porta::ReadOnlyBinaryStream nr(nbtBytes.data(), nbtBytes.size());
        const net::Nbt root = net::Nbt::readNetwork(nr);
        check(root.isCompound() && root.at("l").list.empty(), "NBT list of End: empty despite a 2^31 count");

        net::PacketCipher cipher;
        cipher.init("short");
        check(!cipher.enabled(), "packet cipher refuses a key that isn't 32 bytes");
    }

    // --- crypto ---
    {
        const std::string data("\x00\x01\xffhello world", 14);
        check(net::base64Decode(net::base64Encode(data)) == data, "base64 round trip");
        check(net::base64Decode(net::base64Encode(data, true), true) == data, "base64url round trip");
        net::EcKey a = net::EcKey::generate(), b = net::EcKey::generate();
        check(a.valid() && b.valid(), "P-384 key generation");
        check(!a.sharedSecret(b).empty() && a.sharedSecret(b) == b.sharedSecret(a), "ECDH secrets agree");
        auto pub = net::EcKey::fromPublicDer(a.publicDer());
        check(pub && b.sharedSecret(*pub) == a.sharedSecret(b), "public key DER round trip");
        std::string token = net::signJwt(a, {{"alg", "ES384"}, {"x5u", a.publicDerBase64()}}, {{"salt", "c2FsdA=="}});
        auto jwt = net::Jwt::parse(token);
        check(jwt && jwt->verifySelf() && jwt->payload["salt"] == "c2FsdA==", "ES384 JWT sign + verify (x5u)");
        std::string tampered = token;
        tampered[tampered.size() - 5] ^= 1;
        auto bad = net::Jwt::parse(tampered);
        check(!bad || !bad->verifySelf(), "tampered JWT fails verification");

        std::string key = net::sha256("key material");
        net::PacketCipher enc, dec;
        enc.init(key);
        dec.init(key);
        std::string c1 = enc.encrypt("first"), c2 = enc.encrypt("second");
        check(c1.size() == 5 + 8, "ciphertext = payload + 8-byte checksum");
        check(dec.decrypt(c1) == std::optional<std::string>("first") &&
                  dec.decrypt(c2) == std::optional<std::string>("second"),
              "CTR stream + per-packet counters decrypt in order");
        net::PacketCipher enc2, dec2;
        enc2.init(key);
        dec2.init(key);
        std::string c3 = enc2.encrypt("payload");
        c3[2] ^= 0x40;
        check(!dec2.decrypt(c3), "a corrupted packet fails its checksum");
    }

    // --- batch codec ---
    {
        net::BatchCodec out, in;
        std::vector<std::string> pk = {net::makePacket(net::PacketId::Text, std::string(600, 'x')),
                                       net::makePacket(net::PacketId::SetTime, std::string("\x10", 1))};
        std::vector<std::string> got;
        check(in.decode(out.encode(pk), got) && got == pk, "plain batch round trip (pre-NetworkSettings)");
        out.enableCompression(net::CompressionAlgorithm::ZLib, 256);
        in.enableCompression(net::CompressionAlgorithm::ZLib, 256);
        std::string enc = out.encode(pk);
        check(enc[0] == 0x00 && enc.size() < 300, "large batch: zlib (raw deflate) with the algorithm byte");
        got.clear();
        check(in.decode(enc, got) && got == pk, "compressed batch round trip");
        std::vector<std::string> small = {net::makePacket(net::PacketId::SetTime, std::string("\x10", 1))};
        check(static_cast<uint8_t>(out.encode(small)[0]) == 0xFF, "below the threshold: algorithm byte 0xFF (none)");
        std::string key = net::sha256("session");
        out.enableEncryption(key);
        in.enableEncryption(key);
        got.clear();
        check(in.decode(out.encode(pk), got) && got == pk, "encrypted + compressed batch round trip");
        auto split = net::splitPacket(pk[1]);
        check(split && split->first == net::PacketId::SetTime && split->second == "\x10", "packet header split");

        // Raw deflate: a stream that inflates to many output buffers comes back whole; one cut short
        // (its final block missing) or damaged is refused rather than returned in part.
        std::string big(1 << 20, '\0');
        for (size_t i = 0; i < big.size(); ++i)
            big[i] = static_cast<char>((i / 4096) * 7 + (i % 13 == 0 ? i % 251 : 0));
        const std::string packed = net::deflateRaw(big);
        const std::optional<std::string> whole = net::inflateRaw(packed);
        check(!packed.empty() && whole && *whole == big, "raw deflate round trip over many output buffers");
        check(!net::inflateRaw(packed.substr(0, packed.size() - 8)), "a truncated deflate stream is refused");
        check(!net::inflateRaw(packed.substr(0, packed.size() / 2)), "a deflate stream cut in half is refused");
        check(!net::inflateRaw(std::string("\xff\xff\xff\xff", 4)), "a damaged deflate stream is refused");
        const std::string empty = net::deflateRaw("");
        check(!empty.empty() && net::inflateRaw(empty) == std::string(), "an empty payload round trips");
    }

    // --- login payload ---
    {
        net::EcKey key = net::EcKey::generate();
        net::LoginRequest request;
        request.displayName = "Steve";
        request.serverAddress = "127.0.0.1:19132";
        std::string login = net::Session::buildLoginPayload(key, request);
        porta::ReadOnlyBinaryStream r(login.data(), login.size());
        check(r.getSignedBigEndianInt() == net::kNetworkProtocolVersion, "login: protocol version (BE)");
        std::string req = r.getString();
        porta::ReadOnlyBinaryStream q(req.data(), req.size());
        uint32_t n1 = q.getUnsignedInt();
        std::string chain = q.getBytes(n1);
        uint32_t n2 = q.getUnsignedInt();
        std::string client = q.getBytes(n2);
        check(!q.overflowed() && !q.hasDataLeft(), "login: two LE length-prefixed blobs");
        auto j = nlohmann::json::parse(chain, nullptr, false);
        bool chainOk = false;
        if (j.is_object() && j.contains("Certificate") && j.contains("Token")) {
            auto cert = nlohmann::json::parse(j["Certificate"].get<std::string>(), nullptr, false);
            auto token = net::Jwt::parse(j["Token"].get<std::string>());
            chainOk = cert["chain"] == nlohmann::json::array({""}) && j["AuthenticationType"] == 2 && token &&
                      token->verifySelf() && token->payload["xname"] == "Steve" &&
                      token->payload["cpk"] == key.publicDerBase64() && token->payload["leguuid"].is_string();
        }
        check(chainOk, "login: the offline identity is a self-signed multiplayer token");
        auto cd = net::Jwt::parse(client);
        check(cd && cd->verifySelf() && cd->payload["GameVersion"] == net::kMinecraftVersion, "login: client data JWT");
    }

    // --- a session over the host's transport ---
    {
        std::vector<std::string> sent;
        net::Session session;
        net::Session::Config config;
        config.transport = net::Session::TransportKind::RakNet;
        config.makeRakNetTransport = [&] { return std::make_unique<RecordingTransport>(sent); };
        check(session.connect(config) && std::string(session.transportName()) == "Recording",
              "a session asked for RakNet takes the host's transport");

        session.update();
        net::BatchCodec codec;
        std::vector<std::string> packets;
        const bool isDecoded = sent.size() == 1 && codec.decode(sent[0], packets) && packets.size() == 1;
        const auto first = isDecoded ? net::splitPacket(packets[0]) : std::nullopt;
        check(first && first->first == net::PacketId::RequestNetworkSettings &&
                  session.state() == net::Session::State::NetworkSettings,
              "once it connects, the session asks for the network settings");

        session.disconnect();
        check(session.state() == net::Session::State::Disconnected && session.disconnectReason() == "left",
              "leaving ends it");
    }

    // --- credentials ---
    {
        // The chain's root key is whatever signed its first link, read from that link.
        const net::EcKey issuer = net::EcKey::generate();
        net::Credentials credentials;
        check(credentials.chainRootPublicKey().empty(), "no chain: no root key");

        credentials.chain.push_back(
            net::signJwt(issuer, {{"alg", "ES384"}, {"x5u", issuer.publicDerBase64()}}, {{"exp", 0}}));
        check(credentials.chainRootPublicKey() == issuer.publicDerBase64(), "the root key is the first link's signer");

        // The platform is what the issuer stated, kept across a save; nothing is assumed without it.
        check(credentials.deviceOs == net::DeviceOs::Unknown && credentials.deviceModel.empty(),
              "no platform until the issuer states one");
        credentials.key = net::EcKey::generate();
        credentials.deviceOs = net::DeviceOs::Android;
        credentials.deviceModel = "Example Phone";
        const std::optional<net::Credentials> reread = net::Credentials::parse(credentials.serialize());
        check(reread && reread->deviceOs == net::DeviceOs::Android && reread->deviceModel == "Example Phone",
              "the stated platform and model round trip");

        credentials.chain.front() = "not a token";
        check(credentials.chainRootPublicKey().empty(), "an unreadable first link: no root key");
    }

    std::printf(failures ? "%d FAILED\n" : "all passed\n", failures);
    return failures ? 1 : 0;
}
