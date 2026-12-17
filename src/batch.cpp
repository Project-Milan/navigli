#include "navigli/batch.hpp"

#include "navigli/log.hpp"

#include <zlib.h>

namespace navigli {

std::string deflateRaw(const std::string& data, int level) {
    z_stream z{};
    if (const int rc = deflateInit2(&z, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY); rc != Z_OK) {
        PORTA_ERROR(kLog, "deflateInit2 failed ({})", rc);
        return {};
    }
    std::string out(deflateBound(&z, static_cast<uLong>(data.size())), '\0');
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
    z.avail_in = static_cast<uInt>(data.size());
    z.next_out = reinterpret_cast<Bytef*>(out.data());
    z.avail_out = static_cast<uInt>(out.size());
    // The output buffer holds the bound, so one call finishes the stream.
    const int rc = deflate(&z, Z_FINISH);
    out.resize(z.total_out);
    deflateEnd(&z);
    if (rc != Z_STREAM_END) {
        PORTA_ERROR(kLog, "deflate did not finish ({}, {} of {} bytes in)", rc, z.total_in, data.size());
        return {};
    }
    return out;
}

std::optional<std::string> inflateRaw(const std::string& data) {
    z_stream z{};
    if (inflateInit2(&z, -15) != Z_OK) return std::nullopt;
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
    z.avail_in = static_cast<uInt>(data.size());
    std::string out;
    char buf[16384];
    // Until the stream's end: output still held inside zlib when the input runs out is drained, and a
    // stream that stops before its final block is an error, not a short success.
    for (;;) {
        z.next_out = reinterpret_cast<Bytef*>(buf);
        z.avail_out = sizeof(buf);
        const int rc = inflate(&z, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            if (rc == Z_BUF_ERROR && z.avail_in == 0)
                PORTA_WARN(kLog, "deflate stream truncated after {} bytes in, {} out", z.total_in, out.size());
            else
                PORTA_WARN(kLog, "inflate failed ({}, {}) after {} bytes in, {} out", rc, z.msg ? z.msg : "",
                           z.total_in, out.size());
            inflateEnd(&z);
            return std::nullopt;
        }
        out.append(buf, sizeof(buf) - z.avail_out);
        if (out.size() > (64u << 20)) { // a decompression bomb guard
            PORTA_WARN(kLog, "inflated batch over 64 MB ({} bytes in)", data.size());
            inflateEnd(&z);
            return std::nullopt;
        }
        if (rc == Z_STREAM_END) break;
    }
    inflateEnd(&z);
    return out;
}

std::string makePacket(PacketId id, const std::string& payload) {
    porta::BinaryStream s;
    s.writeUnsignedVarInt(static_cast<uint32_t>(id) & 0x3FF); // sender / target sub-client 0
    s.writeBytes(payload);
    return s.take();
}

std::optional<std::pair<PacketId, std::string>> splitPacket(const std::string& packet) {
    porta::ReadOnlyBinaryStream r(packet.data(), packet.size());
    uint32_t header = r.getUnsignedVarInt();
    if (r.overflowed()) return std::nullopt;
    return std::make_pair(static_cast<PacketId>(header & 0x3FF), packet.substr(r.pos()));
}

std::string BatchCodec::encode(const std::vector<std::string>& packets) {
    porta::BinaryStream batch;
    for (const std::string& p : packets) batch.writeString(p);
    std::string body = batch.take();
    if (mCompression) {
        if (mAlgo == CompressionAlgorithm::ZLib && body.size() >= mThreshold && mThreshold > 0)
            body = std::string(1, '\x00') + deflateRaw(body);
        else body = std::string(1, '\xff') + body;
    }
    if (mSend.enabled()) body = mSend.encrypt(body);
    return body;
}

bool BatchCodec::decode(const std::string& data, std::vector<std::string>& packets) {
    std::string body = data;
    if (mRecv.enabled()) {
        auto plain = mRecv.decrypt(body);
        if (!plain) {
            PORTA_WARN(kLog, "batch decrypt failed ({} bytes)", body.size());
            return false;
        }
        body = std::move(*plain);
    }
    if (mCompression) {
        if (body.empty()) return false;
        uint8_t algo = static_cast<uint8_t>(body[0]);
        body.erase(0, 1);
        if (algo == 0x00) {
            auto inflated = inflateRaw(body);
            if (!inflated) return false; // (inflateRaw says why)
            body = std::move(*inflated);
        } else if (algo != 0xFF) {
            PORTA_WARN(kLog, "batch compression {:#04x} not supported", algo);
            return false; // Snappy is not supported (the client never offers it)
        }
    }
    porta::ReadOnlyBinaryStream r(body.data(), body.size());
    while (r.hasDataLeft()) {
        std::string p = r.getString();
        if (r.overflowed()) {
            PORTA_WARN(kLog, "batch truncated: {} packets read, {} of {} bytes", packets.size(), r.pos(), body.size());
            return false;
        }
        packets.push_back(std::move(p));
    }
    return true;
}

} // namespace navigli
