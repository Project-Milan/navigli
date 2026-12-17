// A Bedrock client session: connect to a server, log in, and exchange game packets.
//   transport connected -> RequestNetworkSettings(protocol) -> NetworkSettings (compression on)
//   -> Login(protocol, connection request: the identity (ES384 JWTs) + client data JWT)
//   -> ServerToClientHandshake(JWT: server key x5u + salt) -> ECDH -> encryption on (skipped by a
//      server on a link that encrypts itself, as NetherNet's does)
//   -> ClientToServerHandshake -> PlayStatus(LoginSuccess) -> ResourcePacksInfo -> response
//   -> ResourcePackStack -> response -> StartGame -> RequestChunkRadius -> chunks ...
//   -> PlayStatus(PlayerSpawn) -> SetLocalPlayerAsInitialized
// The session runs that sequence, downloads the server's resource packs into a cache directory,
// answers the server's latency probes and hands every game packet to the host. What the packets mean
// for a world is the host's business.
//
// Packet layouts follow Mojang/bedrock-protocol-docs at the version pinned in packet_ids.hpp. The
// login's connection-request body is not covered by those docs; it follows the layout current
// clients send: offline = a self-signed multiplayer token (AuthenticationType 2); online = issued
// Credentials: the client's own link + the issued chain, plus the multiplayer token.
#pragma once
#include "navigli/batch.hpp"
#include "navigli/credentials.hpp"
#include "navigli/crypto.hpp"
#include "navigli/nethernet_transport.hpp"
#include "navigli/packet_ids.hpp"
#include "navigli/transport.hpp"
#include "porta/binary_stream.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace navigli {

// A transport the host brings, behind virtual calls: the same contract as the Transport concept.
// start() begins connecting to host:port; false (and `error`) when it cannot even begin.
class HostTransport {
public:
    virtual ~HostTransport() = default;
    virtual bool start(const std::string& host, uint16_t port, std::string& error) = 0;
    virtual bool poll(TransportEvent& event) = 0;
    virtual void send(const std::string& batch) = 0;
    virtual void close() = 0;
    virtual const char* name() const = 0;
    virtual bool linkEncrypted() const = 0;
};

// The skin a login carries.
struct LoginSkin {
    std::string rgba; // RGBA8, width x height
    int width = 0, height = 0;
    bool slim = false; // the humanoid with the narrow arms
    // A skin with its own geometry: the geometry document and the resource patch naming it (both
    // empty: the humanoid for the arms above).
    std::string geometry, resourcePatch;
    // A character-creator skin: sent with an animated face, a piece and a tint, as those carry.
    bool isPersona = false;
};

// What a Login packet is built from.
struct LoginRequest {
    std::string displayName;   // offline only: credentials carry their own
    std::string serverAddress; // "host:port", as the client data names it
    std::string xuid;          // offline only
    std::string identity;      // offline only: the player's UUID; empty = a fresh one
    const Credentials* credentials = nullptr; // null = an offline login
    const LoginSkin* skin = nullptr;          // null (or an unusable one) = a plain 64x64 skin
    // Offline only: the platform and device the client data names (credentials state their own).
    DeviceOs deviceOs = DeviceOs::Unknown; // Unknown = the platform this was built for
    std::string deviceModel = "navigli";
};

class Session {
public:
    enum class State {
        Idle,
        Probing,         // asking whether the server takes NetherNet
        Connecting,      // the transport's own handshake
        NetworkSettings, // waiting for NetworkSettings
        Login,           // Login sent, waiting for the handshake / PlayStatus
        ResourcePacks,
        StartGame,       // waiting for StartGame
        Spawning,        // chunks streaming, waiting for PlayStatus(PlayerSpawn)
        InGame,
        Disconnected,
    };

    // Auto, as the game joins an address: NetherNet when the server answers its HTTP join endpoint,
    // otherwise RakNet.
    enum class TransportKind { Auto, RakNet, NetherNet };

    struct Config {
        std::string host = "127.0.0.1";
        uint16_t port = 19132;
        TransportKind transport = TransportKind::Auto;
        // RakNet is not part of this library: a host that has one hands it over here. Without it, a
        // session that comes to need RakNet (asked for, or Auto on a server without NetherNet) ends
        // the process with an error.
        std::function<std::unique_ptr<HostTransport>()> makeRakNetTransport;
        // NetherNet: a server key met for the first time over plain HTTP is trusted only if this says
        // so (asked on the transport's thread); a server answering with no identity at all only when
        // allowed (the game refuses those).
        nethernet::TrustPrompt onTrustPrompt;
        bool allowIdentitylessServer = false;
        // A LAN world from discovery (NetherNet over discovery messages; host / port then only name it).
        std::optional<nethernet::LanTarget> lanTarget;
        // The file accepted NetherNet server keys are kept in; empty = for this session only.
        std::string pinStorePath;

        std::string displayName = "Player";
        // XUID claimed in an offline login (offline-mode servers only).
        std::string xuid;
        // The player's UUID in an offline login: the server keys the player's saved data by it, so a
        // world's player keeps their inventory only while it stays the same. Empty = a fresh one.
        std::string identity;
        // Online mode: issued credentials (their key becomes the session key, their gamertag the
        // display name). Null = offline login.
        std::shared_ptr<const Credentials> credentials;
        // Offline only: the platform and device model the login names (Unknown = this build's).
        DeviceOs deviceOs = DeviceOs::Unknown;
        std::string deviceModel = "navigli";
        // The skin sent at login; empty = a plain one.
        LoginSkin skin;

        int chunkRadius = 8;
        // Where the server's resource packs are cached ("<uuid>_<version>.zip"). Empty = nowhere:
        // the join goes on without downloading them.
        std::string packCacheDir;
        // How long a pack download may go without a chunk (or the server without announcing a pack it
        // was asked for) before it's asked again, then given up.
        std::chrono::milliseconds packStall{10000};
        // Pre-connecting: the transport's handshake runs, then the session waits there until
        // proceed() before logging in.
        bool holdBeforeLogin = false;
    };

    // One game packet. `prepared` is the host's: what its onPrepare made of the payload ahead of time.
    struct Packet {
        PacketId id;
        std::string payload;
        std::shared_ptr<void> prepared;
    };

    Session();
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    bool connect(const Config& config);
    // Pump the transport and the state machine. Call regularly (every frame).
    void update();
    // Leave: the server is told, the state becomes Disconnected.
    void disconnect();
    // The same, for a reason of the host's (a packet it cannot go on from).
    void fail(const std::string& reason);
    // A held session (Config::holdBeforeLogin) goes on to log in, now or once its transport is up.
    void proceed();
    // The transport's handshake is done and the session is held before logging in.
    bool held() const { return mIsTransportUp && !mShouldProceed; }

    const Config& config() const { return mConfig; }
    State state() const { return mState; }
    static const char* stateName(State state);
    // "NetherNet" (or the host transport's name) once chosen; "" before.
    const char* transportName() const;
    const std::string& disconnectReason() const { return mReason; }
    // What the server said when it dropped the session (a Disconnect packet's message, often a
    // language key); empty when it sent none.
    const std::string& disconnectMessage() const { return mDisconnectMessage; }
    // The name the player joined under.
    std::string displayName() const;
    // The local player's runtime id, from StartGame (0 before it).
    uint64_t localRuntimeId() const { return mLocalRuntimeId; }

    // Send one game packet (batched, compressed and encrypted as negotiated). Nothing goes out
    // once disconnected.
    void send(PacketId id, const std::string& payload);
    // ServerboundLoadingScreen: the client's loading screen starting or ending, with the id the
    // server gave the screen when it gave one.
    enum class LoadingScreen : int32_t { Start = 1, End = 2 };
    void sendLoadingScreen(LoadingScreen type, std::optional<uint32_t> screenId = std::nullopt);

    // The server's packs (cached zips that exist), in the order it listed them.
    std::vector<std::string> packFiles() const;
    // Whether the server's pack list turned Vibrant Visuals off for its world.
    bool vibrantVisualsDisabled() const { return mIsVibrantVisualsDisabled; }

    // --- hooks (all called from update(), except onPrepare) ---

    std::function<void(State)> onStateChange;
    // Every game packet, before the session's own handling of it (for StartGame: before the chunk
    // radius is asked for and the state becomes Spawning).
    std::function<void(Packet&)> onPacket;
    // On the session's network thread, from login success on: a chance to do the heavy part of a
    // packet's decoding ahead of onPacket, into Packet::prepared. It must touch only what is safe to
    // touch from that thread.
    std::function<void(Packet&)> onPrepare;
    // Resource pack download progress: pack id, bytes received, total bytes.
    std::function<void(const std::string&, uint64_t, uint64_t)> onPackProgress;
    // Timing: a batch decrypted and inflated, and each packet handled (onPacket included), in ms.
    std::function<void(size_t bytes, double ms)> onBatchDecoded;
    std::function<void(PacketId, double ms)> onPacketHandled;

    // --- for tests and fuzzers ---

    // Take a configuration without connecting, then feed batches as if the server sent them.
    // Replies are dropped while unconnected.
    void configureOffline(const Config& config) { mConfig = config; }
    void receiveBatch(const std::string& batch) { handleBatch(batch); }

    // A Login packet's payload.
    static std::string buildLoginPayload(const EcKey& key, const LoginRequest& request);
    // Handle a ServerToClientHandshake JWT: verify it, derive the session key. Empty on failure.
    static std::string sessionKeyFromHandshake(const EcKey& clientKey, const std::string& jwt);

private:
    struct Link;
    struct Decoded {
        bool isCorrupt = false;
        size_t bytes = 0;
        double ms = 0; // decoding the batch
        std::vector<Packet> packets;
    };
    struct PackDownload {
        std::string id, cacheId, hash, data; // id = the server's name for it; cacheId = "<uuid>_<version>"
        uint32_t chunkSize = 0, chunkCount = 0, nextChunk = 0;
        uint64_t size = 0;
        int retries = 0; // asked again for the same chunk
    };

    void setState(State state);
    bool startTransport(TransportKind kind);
    bool startRakNet();
    void requestNetworkSettings();
    void pollTransport();

    // Batches: before login success they are decoded in update(); from then on — the codec settled,
    // encryption on if the server uses it — on the network thread, and update() applies what comes back.
    void handleBatch(const std::string& batch);
    void apply(Decoded& decoded);
    void startNetworkThread();
    void networkThread(std::stop_token stop);
    void applyNetworkThread();
    // Wait for the thread to hand back every batch given it, and apply them (before a transport
    // event that ends the session: the server's Disconnect packet is in them).
    void flushNetworkThread();

    // The session's own part in a packet.
    void handle(const Packet& packet);
    void handleNetworkSettings(porta::ReadOnlyBinaryStream& r);
    void handleServerToClientHandshake(porta::ReadOnlyBinaryStream& r);
    void handlePlayStatus(porta::ReadOnlyBinaryStream& r);
    void handleStartGame(porta::ReadOnlyBinaryStream& r);
    void handleNetworkStackLatency(porta::ReadOnlyBinaryStream& r);
    void handleDisconnect(porta::ReadOnlyBinaryStream& r);

    // Resource packs: download the ones missing from the cache, then answer.
    void handlePacksInfo(porta::ReadOnlyBinaryStream& r);
    void handlePackDataInfo(porta::ReadOnlyBinaryStream& r);
    void handlePackChunk(porta::ReadOnlyBinaryStream& r);
    void handlePackStack();
    void requestNextPackChunk();
    void storePack(const PackDownload& download);
    std::string packPath(const std::string& packId) const;
    // The pack exchange's watchdog (each update while packs are wanted): a chunk that doesn't come is
    // asked for again, a pack that keeps failing is given up, and packs the server never announces
    // stop being waited for, so the join goes on with the packs there are instead of hanging.
    void checkPacks();
    void finishPacks(); // DownloadingFinished, once
    // Take the pack the server names (its UUID, or "<uuid>_<version>") off the wanted list; its cache id.
    std::string takeWantedPack(const std::string& serverId);

    std::unique_ptr<Link> mLink;
    Config mConfig;
    State mState = State::Idle;
    BatchCodec mCodec;
    EcKey mKey;
    std::string mReason, mDisconnectMessage;
    bool mIsTransportUp = false, mShouldProceed = false;
    uint64_t mLocalRuntimeId = 0;

    std::vector<std::string> mPackIds;      // every pack the server listed ("<uuid>_<version>")
    std::vector<std::string> mPacksWanted;  // asked for with Downloading, not yet complete
    std::vector<PackDownload> mPackQueue;   // announced by ResourcePackDataInfo; front = active
    std::chrono::steady_clock::time_point mPackActivity; // the last pack message (or request again)
    bool mArePacksFinished = true;          // DownloadingFinished sent (or no pack list yet)
    bool mIsVibrantVisualsDisabled = false; // the pack list's force-disable flag

    // The network thread's: batches given it and what it handed back.
    bool mIsThreaded = false; // (update()'s thread only)
    std::mutex mWorkMutex;
    std::condition_variable_any mWorkCv;
    std::deque<std::string> mWorkIn;
    std::deque<Decoded> mWorkOut;
    size_t mWorkPending = 0;
    std::jthread mNetworkThread; // last: stopped and joined before what it uses goes
};

} // namespace navigli
