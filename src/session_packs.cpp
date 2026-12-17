// The resource pack exchange: the server lists its packs, the ones missing from the cache are
// downloaded chunk by chunk, and the join goes on once they are in (or given up on).
#include "navigli/session.hpp"

#include "navigli/log.hpp"
#include "porta/binary_stream.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string_view>

namespace navigli {
namespace {

// ResourcePackClientResponse: a uvarint response (0-based on the wire), the response's name as a
// uvarint-length string (a vanilla server reads the name; others go by the number and skip it), then
// for Downloading a uvarint count (<= 1024) of uvarint-length pack ids.
enum ResourcePackResponse : uint8_t { Cancel = 0, Downloading = 1, DownloadingFinished = 2, StackFinished = 3 };

void writePackResponse(porta::BinaryStream& s, ResourcePackResponse response) {
    static constexpr std::array<const char*, 4> kNames = {"cancel", "downloading", "downloadingfinished",
                                                          "resourcepackstackfinished"};
    s.writeUnsignedVarInt(response);
    s.writeString(kNames[response]);
}

// A UUID on the wire: two LE uint64 (most significant first), printed 8-4-4-4-12.
std::string readUuid(porta::ReadOnlyBinaryStream& r) {
    uint64_t hi = r.getUnsignedInt64(), lo = r.getUnsignedInt64();
    char s[40];
    std::snprintf(s, sizeof s, "%08x-%04x-%04x-%04x-%012llx", static_cast<unsigned>(hi >> 32),
                  static_cast<unsigned>((hi >> 16) & 0xFFFF), static_cast<unsigned>(hi & 0xFFFF),
                  static_cast<unsigned>(lo >> 48), (lo & 0xFFFFFFFFFFFFull));
    return s;
}

// Whether a zip's bytes end in its end-of-central-directory record (within the last 64 KiB + 22, its
// comment's reach): a zip cut short loses it.
bool zipEndsWhole(std::string_view zip) {
    if (zip.size() < 22) return false;
    const size_t from = zip.size() > 65557 ? zip.size() - 65557 : 0;
    return zip.substr(from).rfind(std::string_view("PK\x05\x06", 4)) != std::string_view::npos;
}

// The same for a cached file, reading only its tail.
bool zipLooksWhole(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff size = in.tellg();
    if (size < 22) return false;
    const std::streamoff tail = std::min<std::streamoff>(size, 65557);
    std::string bytes(static_cast<size_t>(tail), '\0');
    in.seekg(size - tail);
    in.read(bytes.data(), tail);
    return in && zipEndsWhole(bytes);
}

} // namespace

std::vector<std::string> Session::packFiles() const {
    std::vector<std::string> out;
    if (mConfig.packCacheDir.empty()) return out;

    for (const std::string& id : mPackIds) {
        struct stat st;
        if (::stat(packPath(id).c_str(), &st) == 0) out.push_back(packPath(id));
    }
    return out;
}

std::string Session::packPath(const std::string& packId) const {
    const std::string& dir = mConfig.packCacheDir;

    // The id is the server's ("<uuid>_<version>", or whatever it names the pack): keep it one file name
    // in the cache directory, so a version like "1.0/../../x" can't write outside it.
    std::string name = packId;
    for (char& c : name)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_' && c != '.') c = '_';
    if (name.empty() || name[0] == '.') name.insert(0, "_");
    return dir + "/" + name + ".zip";
}

void Session::handlePacksInfo(porta::ReadOnlyBinaryStream& r) {
    const bool required = r.getBool();
    r.getBool(); // has addon packs
    r.getBool(); // has scripts
    mIsVibrantVisualsDisabled = r.getBool();
    readUuid(r); // world template id
    r.getString(); // world template version
    // Without a cache directory nothing is downloaded: the join goes on without the packs.
    const bool hasCache = !mConfig.packCacheDir.empty();
    const uint32_t count = r.getUnsignedVarInt();
    mPacksWanted.clear();
    mPackIds.clear();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        std::string uuid = readUuid(r);
        std::string version = r.getString();
        r.getUnsignedInt64(); // size
        r.getString();        // content key
        r.getString();        // subpack name
        r.getString();        // content identity
        r.getBool();          // has scripts
        r.getBool();          // is addon
        r.getBool();          // ray tracing capable
        r.getString();        // CDN URL (not used: the packs come over the connection)
        std::string id = uuid + "_" + version;
        mPackIds.push_back(id);
        if (hasCache && !zipLooksWhole(packPath(id))) mPacksWanted.push_back(id);
    }
    mPackQueue.clear();
    mArePacksFinished = false;
    mPackActivity = std::chrono::steady_clock::now();
    PORTA_INFO(kLog, "{} resource pack(s), {} to download", mPackIds.size(), required ? mPacksWanted.size() : 0);
    porta::BinaryStream s;
    if (required && !mPacksWanted.empty()) {
        writePackResponse(s, Downloading);
        s.writeUnsignedVarInt(static_cast<uint32_t>(mPacksWanted.size()));
        for (const std::string& id : mPacksWanted) s.writeString(id);
    } else {
        mPacksWanted.clear();
        mArePacksFinished = true;
        writePackResponse(s, DownloadingFinished);
    }
    send(PacketId::ResourcePackClientResponse, s.take());
}

void Session::handlePackDataInfo(porta::ReadOnlyBinaryStream& r) {
    PackDownload d;
    d.id = r.getString();
    d.chunkSize = r.getUnsignedInt();
    d.chunkCount = r.getUnsignedInt();
    d.size = r.getUnsignedInt64();
    d.hash = r.getString(); // uvarint length + raw bytes
    r.getBool();            // premium
    r.getByte();            // pack type
    if (r.overflowed()) return;
    // Cover the whole file even if the announced count rounds down (seen: 333 x 102400 for 34180966).
    if (d.chunkSize > 0)
        d.chunkCount =
            std::max<uint32_t>(d.chunkCount, static_cast<uint32_t>((d.size + d.chunkSize - 1) / d.chunkSize));
    mPackActivity = std::chrono::steady_clock::now();
    // Servers name the pack by UUID alone here; keep the "<uuid>_<version>" we asked for (cache key).
    d.cacheId = takeWantedPack(d.id);
    if (d.cacheId.empty()) {
        PORTA_WARN(kLog, "pack {}: not one we asked for; downloading it anyway", d.id);
        d.cacheId = d.id;
    }
    for (const PackDownload& q : mPackQueue)
        if (q.id == d.id) return; // announced twice
    PORTA_INFO(kLog, "pack {}: downloading {:.1f} MB in {} chunk(s)", d.cacheId,
               static_cast<double>(d.size) / (1 << 20), d.chunkCount);
    d.data.reserve(
        static_cast<size_t>(std::min<uint64_t>(d.size, 64u << 20))); // the size is the server's word: grow past it
    mPackQueue.push_back(std::move(d));
    if (mPackQueue.size() == 1) requestNextPackChunk();
}

std::string Session::takeWantedPack(const std::string& serverId) {
    // The exact id first, then by UUID: a wanted "<uuid>_<version>" whose UUID is what the server sent.
    auto it = std::find(mPacksWanted.begin(), mPacksWanted.end(), serverId);
    if (it == mPacksWanted.end())
        it = std::find_if(mPacksWanted.begin(), mPacksWanted.end(), [&](const std::string& want) {
            return want.size() > serverId.size() && want.compare(0, serverId.size(), serverId) == 0 &&
                   want[serverId.size()] == '_';
        });
    if (it == mPacksWanted.end()) return {};
    std::string id = std::move(*it);
    mPacksWanted.erase(it);
    return id;
}

void Session::finishPacks() {
    if (mArePacksFinished) return;
    mArePacksFinished = true;
    porta::BinaryStream s;
    writePackResponse(s, DownloadingFinished);
    send(PacketId::ResourcePackClientResponse, s.take());
}

void Session::checkPacks() {
    if (mArePacksFinished) return;
    constexpr int kRetries = 3;
    const auto now = std::chrono::steady_clock::now();
    if (now - mPackActivity < mConfig.packStall) return;
    const double stallSeconds = std::chrono::duration<double>(mConfig.packStall).count();
    mPackActivity = now;
    if (!mPackQueue.empty()) {
        PackDownload& d = mPackQueue.front();
        if (++d.retries <= kRetries) {
            PORTA_WARN(kLog, "pack {}: no chunk for {:g} s; asking again for chunk {}/{} (try {})", d.cacheId,
                       stallSeconds, d.nextChunk, d.chunkCount, d.retries);
            requestNextPackChunk();
            return;
        }
        PORTA_WARN(kLog, "pack {}: gave up at chunk {}/{}; joining without it", d.cacheId, d.nextChunk, d.chunkCount);
        mPackQueue.erase(mPackQueue.begin());
        if (!mPackQueue.empty()) {
            requestNextPackChunk();
            return;
        }
    }
    if (!mPacksWanted.empty()) {
        std::string ids;
        for (const std::string& id : mPacksWanted) ids += (ids.empty() ? "" : ", ") + id;
        PORTA_WARN(kLog, "the server didn't send {} pack(s) in {:g} s ({}); joining without them", mPacksWanted.size(),
                   stallSeconds, ids);
        mPacksWanted.clear();
    }
    finishPacks();
}

void Session::requestNextPackChunk() {
    if (mPackQueue.empty()) return;
    PackDownload& d = mPackQueue.front();
    porta::BinaryStream s;
    s.writeString(d.id);
    s.writeUnsignedInt(d.nextChunk);
    send(PacketId::ResourcePackChunkRequest, s.take());
}

void Session::handlePackChunk(porta::ReadOnlyBinaryStream& r) {
    std::string id = r.getString();
    uint32_t index = r.getUnsignedInt();
    uint64_t offset = r.getUnsignedInt64();
    std::string bytes = r.getString();
    if (r.overflowed() || mPackQueue.empty() || mPackQueue.front().id != id) return;
    PackDownload& d = mPackQueue.front();
    if (index != d.nextChunk || offset != d.data.size()) return; // out of order: ignored, the watchdog asks again
    d.data += bytes;
    d.nextChunk++;
    d.retries = 0;
    mPackActivity = std::chrono::steady_clock::now();
    if (onPackProgress) onPackProgress(d.id, d.data.size(), d.size);
    if (d.nextChunk < d.chunkCount) {
        requestNextPackChunk();
        return;
    }
    storePack(d);
    mPackQueue.erase(mPackQueue.begin());
    if (!mPackQueue.empty()) requestNextPackChunk();
    else if (mPacksWanted.empty()) finishPacks();
}

// A complete download goes into the cache unless a SHA-256-sized hash disagrees or it isn't a whole
// zip (then it is fetched again next time). It is written beside the cache and renamed in, so a
// download cut off while it's written never leaves a partial zip under the cached name.
void Session::storePack(const PackDownload& d) {
    const bool isHashRight = d.hash.size() != 32 || sha256(d.data) == d.hash;
    if (!isHashRight) {
        PORTA_WARN(kLog, "pack {}: its hash doesn't match the server's; not cached", d.cacheId);
        return;
    }
    if (!zipEndsWhole(d.data)) {
        PORTA_WARN(kLog, "pack {}: {} bytes but no zip directory at the end; not cached", d.cacheId, d.data.size());
        return;
    }
    if (d.size && d.data.size() != d.size)
        PORTA_WARN(kLog, "pack {}: {} bytes, the server announced {}", d.cacheId, d.data.size(), d.size);

    const std::string path = packPath(d.cacheId);
    std::error_code error;
    // A cache directory made here is the user's alone.
    if (std::filesystem::create_directories(mConfig.packCacheDir, error))
        std::filesystem::permissions(mConfig.packCacheDir, std::filesystem::perms::owner_all, error);

    const std::string part = path + ".part";
    bool isWritten = false;
    {
        std::ofstream out(part, std::ios::binary | std::ios::trunc);
        out.write(d.data.data(), static_cast<std::streamsize>(d.data.size()));
        isWritten = static_cast<bool>(out.flush());
    }

    if (isWritten) std::filesystem::rename(part, path, error);
    if (!isWritten || error) {
        PORTA_WARN(kLog, "pack {}: couldn't write {} ({})", d.cacheId, path, error ? error.message() : "write failed");
        std::filesystem::remove(part, error);
        return;
    }

    PORTA_INFO(kLog, "pack {}: downloaded", d.cacheId);
}

void Session::handlePackStack() {
    porta::BinaryStream s;
    writePackResponse(s, StackFinished);
    send(PacketId::ResourcePackClientResponse, s.take());
    setState(State::StartGame);
}

} // namespace navigli
