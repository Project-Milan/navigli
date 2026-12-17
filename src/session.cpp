#include "navigli/session.hpp"

#include "navigli/log.hpp"
#include "porta/binary_stream.hpp"
#include "porta/thread_name.hpp"

#include <cstdlib>
#include <utility>
#include <variant>

namespace navigli {
namespace {

enum class PlayStatus : int32_t { LoginSuccess = 0, LoginFailedClient = 1, LoginFailedServer = 2, PlayerSpawn = 3 };

using Clock = std::chrono::steady_clock;

double millisecondsSince(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

// Packets too frequent to trace one by one.
bool isTraced(PacketId id) {
    return id != PacketId::MoveActorAbsolute && id != PacketId::SetActorMotion && id != PacketId::LevelChunk &&
           id != PacketId::SpawnParticleEffect;
}

void tracePacket(const Session::Packet& packet) {
    std::string printable;
    if (packet.id == PacketId::Text || packet.id == PacketId::SetTitle)
        for (const char c : packet.payload) printable += (c >= 32 && c < 127) ? c : '.';

    PORTA_TRACE(kLog, "<- {} ({} bytes) {}", packetName(packet.id), packet.payload.size(), printable);
}

} // namespace

// The transport in use: NetherNet, or the one the host brought; none before connect().
struct Session::Link {
    std::variant<std::monostate, NetherNetTransport, std::unique_ptr<HostTransport>> transport;

    bool active() const { return !std::holds_alternative<std::monostate>(transport); }
    NetherNetTransport* netherNet() { return std::get_if<NetherNetTransport>(&transport); }
    HostTransport* host() {
        auto* held = std::get_if<std::unique_ptr<HostTransport>>(&transport);
        return held ? held->get() : nullptr;
    }

    bool poll(TransportEvent& event) {
        if (NetherNetTransport* t = netherNet()) return t->poll(event);
        if (HostTransport* t = host()) return t->poll(event);
        return false;
    }
    void send(const std::string& batch) {
        if (NetherNetTransport* t = netherNet()) t->send(batch);
        else if (HostTransport* t = host()) t->send(batch);
    }
    void close() {
        if (NetherNetTransport* t = netherNet()) t->close();
        else if (HostTransport* t = host()) t->close();
    }
    const char* name() {
        if (NetherNetTransport* t = netherNet()) return t->name();
        if (HostTransport* t = host()) return t->name();
        return "";
    }
    bool linkEncrypted() {
        if (NetherNetTransport* t = netherNet()) return t->linkEncrypted();
        if (HostTransport* t = host()) return t->linkEncrypted();
        return false;
    }
};

Session::Session() : mLink(std::make_unique<Link>()) {}
Session::~Session() = default;

const char* Session::stateName(State state) {
    switch (state) {
    case State::Idle: return "idle";
    case State::Probing: return "probing";
    case State::Connecting: return "connecting";
    case State::NetworkSettings: return "network-settings";
    case State::Login: return "login";
    case State::ResourcePacks: return "resource-packs";
    case State::StartGame: return "start-game";
    case State::Spawning: return "spawning";
    case State::InGame: return "in-game";
    case State::Disconnected: return "disconnected";
    }
    return "?";
}

void Session::setState(State state) {
    if (state == mState) return;

    mState = state;
    if (onStateChange) onStateChange(state);
}

const char* Session::transportName() const { return mLink->name(); }

std::string Session::displayName() const {
    return mConfig.credentials ? mConfig.credentials->displayName : mConfig.displayName;
}

bool Session::connect(const Config& config) {
    mConfig = config;

    if (!config.credentials) {
        mKey = EcKey::generate();
        return startTransport(config.transport);
    }

    std::optional<EcKey> key = EcKey::fromPrivatePem(config.credentials->key.privatePem());
    if (!key) {
        mReason = "unusable credentials key";
        setState(State::Disconnected);
        return false;
    }

    mKey = std::move(*key);
    return startTransport(config.transport);
}

bool Session::startTransport(TransportKind kind) {
    if (kind == TransportKind::RakNet && !mConfig.lanTarget) return startRakNet();

    // NetherNet first: its join endpoint answers, or (Auto) RakNet takes over in update().
    NetherNetTransport::Options options;
    options.host = mConfig.host;
    options.port = mConfig.port;
    options.keyPem = mKey.privatePem();
    if (mConfig.credentials) options.token = mConfig.credentials->token;
    options.allowIdentitylessServer = mConfig.allowIdentitylessServer;
    options.onTrustPrompt = mConfig.onTrustPrompt;
    options.lan = mConfig.lanTarget;
    options.pinStorePath = mConfig.pinStorePath;
    mLink->transport.emplace<NetherNetTransport>(std::move(options)).start();

    if (mConfig.lanTarget) {
        PORTA_INFO(kLog, "joining LAN world {} at {}", mConfig.lanTarget->networkId, mConfig.lanTarget->address);
        setState(State::Connecting);
    } else {
        PORTA_INFO(kLog, "joining {}:{}: asking for NetherNet", mConfig.host, mConfig.port);
        setState(State::Probing);
    }
    return true;
}

bool Session::startRakNet() {
    // This library has no RakNet of its own, and a session cannot go on without a transport.
    if (!mConfig.makeRakNetTransport) {
        PORTA_FATAL(kLog, "{}:{} needs RakNet, which this library does not provide (Config::makeRakNetTransport)",
                    mConfig.host, mConfig.port);
        std::exit(EXIT_FAILURE);
    }

    std::unique_ptr<HostTransport> transport = mConfig.makeRakNetTransport();
    std::string error = "no RakNet transport";
    if (!transport || !transport->start(mConfig.host, mConfig.port, error)) {
        mLink->transport.emplace<std::monostate>();
        mReason = error;
        setState(State::Disconnected);
        return false;
    }

    mLink->transport = std::move(transport);
    PORTA_INFO(kLog, "connecting to {}:{} over {}", mConfig.host, mConfig.port, mLink->name());
    setState(State::Connecting);
    return true;
}

void Session::disconnect() {
    // Leaving: the transport tells the server, so it drops the player now instead of when the
    // connection times out.
    if (mState != State::Disconnected) mLink->close();
    if (mReason.empty()) mReason = "left";
    setState(State::Disconnected);
}

void Session::fail(const std::string& reason) {
    mReason = reason;
    disconnect();
}

void Session::send(PacketId id, const std::string& payload) {
    if (mState == State::Disconnected) return;

    mLink->send(mCodec.encode({makePacket(id, payload)})); // (nothing, never connected: configureOffline)
}

void Session::sendLoadingScreen(LoadingScreen type, std::optional<uint32_t> screenId) {
    porta::BinaryStream s;
    s.writeVarInt(static_cast<int32_t>(type));
    s.writeBool(screenId.has_value());
    if (screenId) s.writeUnsignedInt(*screenId);
    send(PacketId::ServerboundLoadingScreen, s.take());
}

void Session::requestNetworkSettings() {
    setState(State::NetworkSettings);

    // RequestNetworkSettings goes out before any compression exists: a bare batch.
    porta::BinaryStream s;
    s.writeSignedBigEndianInt(kNetworkProtocolVersion);
    send(PacketId::RequestNetworkSettings, s.take());
}

void Session::proceed() {
    if (std::exchange(mShouldProceed, true)) return;
    if (mIsTransportUp && mState != State::Disconnected) requestNetworkSettings();
}

void Session::update() {
    if (!mLink->active()) return;

    pollTransport();
    if (mIsThreaded) applyNetworkThread();
    if (mState == State::ResourcePacks) checkPacks();
}

void Session::pollTransport() {
    TransportEvent event;
    while (mLink->poll(event)) {
        // What came before an event that isn't a batch is applied first.
        if (mIsThreaded && event.kind != TransportEvent::Kind::Batch) flushNetworkThread();

        switch (event.kind) {
        case TransportEvent::Kind::Connected:
            mIsTransportUp = true;
            if (mConfig.holdBeforeLogin && !mShouldProceed) {
                setState(State::Connecting); // (held: proceed() logs in)
                PORTA_INFO(kLog, "{}:{}: connected, held until the join", mConfig.host, mConfig.port);
                break;
            }
            requestNetworkSettings();
            break;
        case TransportEvent::Kind::Batch:
            if (!mIsThreaded) {
                handleBatch(event.data);
                break;
            }
            {
                std::lock_guard lock(mWorkMutex);
                mWorkIn.push_back(std::move(event.data));
                ++mWorkPending;
            }
            mWorkCv.notify_all();
            break;
        case TransportEvent::Kind::Unavailable:
            // Nothing happened on this transport yet: the other one, when the choice was the session's.
            if (mConfig.transport == TransportKind::Auto && mState == State::Probing) {
                PORTA_INFO(kLog, "{}: {}; falling back to RakNet", mLink->name(), event.data);
                startTransport(TransportKind::RakNet);
                break;
            }
            [[fallthrough]];
        case TransportEvent::Kind::Closed:
            if (mReason.empty()) mReason = event.data;
            setState(State::Disconnected);
            break;
        }
    }
}

void Session::handleBatch(const std::string& batch) {
    Decoded decoded;
    decoded.bytes = batch.size();

    std::vector<std::string> packets;
    const Clock::time_point start = Clock::now();
    decoded.isCorrupt = !mCodec.decode(batch, packets);
    decoded.ms = millisecondsSince(start);

    for (const std::string& raw : packets) {
        std::optional<std::pair<PacketId, std::string>> split = splitPacket(raw);
        if (split) decoded.packets.push_back(Packet{split->first, std::move(split->second), nullptr});
    }

    apply(decoded);
}

void Session::apply(Decoded& decoded) {
    if (decoded.isCorrupt) {
        fail("corrupt batch (decrypt / decompress failed)");
        return;
    }

    if (onBatchDecoded) onBatchDecoded(decoded.bytes, decoded.ms);

    for (Packet& packet : decoded.packets) {
        if (PORTA_LOG_ENABLED(Trace, kLog) && isTraced(packet.id)) tracePacket(packet);

        const Clock::time_point start = onPacketHandled ? Clock::now() : Clock::time_point{};
        if (onPacket) onPacket(packet);
        handle(packet);
        if (onPacketHandled) onPacketHandled(packet.id, millisecondsSince(start));
    }
}

void Session::startNetworkThread() {
    if (mIsThreaded || !mLink->active()) return;

    mIsThreaded = true;
    mNetworkThread = std::jthread([this](std::stop_token stop) { networkThread(stop); });
}

void Session::networkThread(std::stop_token stop) {
    porta::setThreadName("net");

    for (;;) {
        std::string batch;
        {
            std::unique_lock lock(mWorkMutex);
            mWorkCv.wait(lock, stop, [&] { return !mWorkIn.empty(); });
            if (stop.stop_requested()) return;
            batch = std::move(mWorkIn.front());
            mWorkIn.pop_front();
        }

        // (The codec's receive side is this thread's alone from here on.)
        Decoded decoded;
        decoded.bytes = batch.size();
        const Clock::time_point start = Clock::now();
        std::vector<std::string> packets;
        decoded.isCorrupt = !mCodec.decode(batch, packets);
        decoded.ms = millisecondsSince(start);

        for (const std::string& raw : packets) {
            std::optional<std::pair<PacketId, std::string>> split = splitPacket(raw);
            if (!split) continue;
            Packet& packet = decoded.packets.emplace_back(Packet{split->first, std::move(split->second), nullptr});
            if (onPrepare) onPrepare(packet);
        }

        {
            std::lock_guard lock(mWorkMutex);
            mWorkOut.push_back(std::move(decoded));
            --mWorkPending;
        }
        mWorkCv.notify_all();
    }
}

void Session::applyNetworkThread() {
    std::deque<Decoded> done;
    {
        std::lock_guard lock(mWorkMutex);
        done.swap(mWorkOut);
    }

    for (Decoded& decoded : done) apply(decoded);
}

void Session::flushNetworkThread() {
    {
        std::unique_lock lock(mWorkMutex);
        mWorkCv.wait(lock, [&] { return mWorkPending == 0; });
    }

    applyNetworkThread();
}

void Session::handle(const Packet& packet) {
    porta::ReadOnlyBinaryStream r(packet.payload.data(), packet.payload.size());

    switch (packet.id) {
    case PacketId::NetworkSettings: handleNetworkSettings(r); break;
    case PacketId::ServerToClientHandshake: handleServerToClientHandshake(r); break;
    case PacketId::PlayStatus: handlePlayStatus(r); break;
    case PacketId::ResourcePacksInfo: handlePacksInfo(r); break;
    case PacketId::ResourcePackDataInfo: handlePackDataInfo(r); break;
    case PacketId::ResourcePackChunkData: handlePackChunk(r); break;
    case PacketId::ResourcePackStack: handlePackStack(); break;
    case PacketId::StartGame: handleStartGame(r); break;
    case PacketId::NetworkStackLatency: handleNetworkStackLatency(r); break;
    case PacketId::Disconnect: handleDisconnect(r); break;
    default: break;
    }
}

void Session::handleNetworkSettings(porta::ReadOnlyBinaryStream& r) {
    const uint16_t threshold = r.getUnsignedShort();
    const uint16_t algorithm = r.getUnsignedShort();
    mCodec.enableCompression(static_cast<CompressionAlgorithm>(algorithm), threshold);
    setState(State::Login);

    LoginRequest request;
    request.displayName = displayName();
    request.serverAddress = mConfig.host + ":" + std::to_string(mConfig.port);
    request.xuid = mConfig.xuid;
    request.identity = mConfig.identity;
    request.credentials = mConfig.credentials.get();
    request.skin = &mConfig.skin;
    request.deviceOs = mConfig.deviceOs;
    request.deviceModel = mConfig.deviceModel;
    send(PacketId::Login, buildLoginPayload(mKey, request));
}

void Session::handleServerToClientHandshake(porta::ReadOnlyBinaryStream& r) {
    const std::string key = sessionKeyFromHandshake(mKey, r.getString());
    if (key.empty()) {
        fail("bad server handshake token");
        return;
    }

    // A link that encrypts itself carries the batches in the clear.
    if (mLink->linkEncrypted())
        PORTA_WARN(kLog, "server handshake over {}: the packet cipher stays off", mLink->name());
    else mCodec.enableEncryption(key);
    send(PacketId::ClientToServerHandshake, {});
}

void Session::handlePlayStatus(porta::ReadOnlyBinaryStream& r) {
    const int32_t status = r.getSignedBigEndianInt();

    switch (static_cast<PlayStatus>(status)) {
    case PlayStatus::LoginSuccess: {
        mArePacksFinished = true; // the watchdog waits for the server's pack list
        setState(State::ResourcePacks);
        // No chunk blob cache here: without being told, a server may send chunks as cache keys.
        porta::BinaryStream cacheStatus;
        cacheStatus.writeBool(false);
        send(PacketId::ClientCacheStatus, cacheStatus.take());
        startNetworkThread(); // the codec is settled: the batches after this one are the thread's
        break;
    }
    case PlayStatus::PlayerSpawn: {
        porta::BinaryStream s;
        s.writeUnsignedVarInt64(mLocalRuntimeId);
        send(PacketId::SetLocalPlayerAsInitialized, s.take());
        sendLoadingScreen(LoadingScreen::End); // ... and ends once the player is in
        setState(State::InGame);
        break;
    }
    default: fail("login refused (PlayStatus " + std::to_string(status) + ")"); break;
    }
}

void Session::handleStartGame(porta::ReadOnlyBinaryStream& r) {
    (void)r.getVarInt64(); // the player's unique id
    mLocalRuntimeId = r.getUnsignedVarInt64();

    sendLoadingScreen(LoadingScreen::Start); // the client's loading screen starts with the level

    porta::BinaryStream s;
    s.writeVarInt(mConfig.chunkRadius);
    s.writeByte(static_cast<uint8_t>(mConfig.chunkRadius));
    send(PacketId::RequestChunkRadius, s.take());
    setState(State::Spawning);
}

void Session::handleNetworkStackLatency(porta::ReadOnlyBinaryStream& r) {
    const uint64_t timestamp = r.getUnsignedInt64();
    const bool needsResponse = r.getBool();
    if (!needsResponse) return;

    porta::BinaryStream s;
    s.writeUnsignedInt64(timestamp);
    s.writeBool(false);
    send(PacketId::NetworkStackLatency, s.take());
}

void Session::handleDisconnect(porta::ReadOnlyBinaryStream& r) {
    const int32_t reason = r.getVarInt();
    const bool isMessageHidden = r.getBool();
    mDisconnectMessage = isMessageHidden ? std::string() : r.getString();

    mReason = "disconnected by server (reason " + std::to_string(reason) +
              (mDisconnectMessage.empty() ? "" : ": " + mDisconnectMessage) + ")";
    setState(State::Disconnected);
}

} // namespace navigli
