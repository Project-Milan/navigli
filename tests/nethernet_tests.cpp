// NetherNet tests: signal text, message segments, LAN discovery packets (against the published
// version-7 server data bytes), identity assertions (sign / verify, JWK and DER keys, tampering,
// expiry), session descriptions in the game's shape — and a loopback join: an in-process server
// (an HTTP join endpoint + a WebRTC answerer that signs its answer and checks the client's identity)
// that NetherNetTransport connects to over real localhost ICE / DTLS / SCTP, echoing a 1 MiB batch
// back through the segments, with the server's key pinned on first use.
#include "navigli/nethernet/discovery.hpp"
#include "navigli/nethernet/identity.hpp"
#include "navigli/nethernet/sdp.hpp"
#include "navigli/nethernet/segments.hpp"
#include "navigli/nethernet/signal.hpp"
#include "navigli/nethernet_transport.hpp"
#include "navigli/session.hpp"
#include "porta/binary_stream.hpp"

#include <httplib.h>
#include <rtc/rtc.hpp>

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <span>
#include <thread>

static int failures = 0;
static void check(bool ok, const char* what) {
    std::printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

namespace nn = navigli::nethernet;

static std::span<const uint8_t> bytes(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

static void signalTests() {
    std::printf("signals\n");
    auto s = nn::Signal::parse("CONNECTREQUEST 1234 v=0\r\no=- 1 2 IN IP4 127.0.0.1");
    check(s && s->type == nn::Signal::Type::Offer && s->connectionId == 1234 &&
              s->data == "v=0\r\no=- 1 2 IN IP4 127.0.0.1",
          "an offer keeps its spaces in the data");
    check(s && s->format() == "CONNECTREQUEST 1234 v=0\r\no=- 1 2 IN IP4 127.0.0.1", "format round-trips");
    auto c = nn::Signal::parse("CANDIDATEADD 77abc candidate:1 1 udp 1 1.2.3.4 5 typ host");
    check(c && c->connectionId == 77, "the connection id is its leading digits");
    check(!nn::Signal::parse("CANDIDATEADD +77 x"), "a '+' sign is not a number");
    check(!nn::Signal::parse("CANDIDATEADD  x"), "an empty connection id is rejected");
    check(!nn::Signal::parse("HELLO 1 x"), "an unknown type is rejected");
    check(!nn::Signal::parse("CONNECTREQUEST 1"), "two fields is too few");
    check(!nn::Signal::parse("CONNECTREQUEST 99999999999999999999 x"), "a connection id past u64 is rejected");
    auto e = nn::Signal::parse("CONNECTERROR 5 14");
    check(e && nn::parseErrorCode(e->data) == 14, "an error signal carries its code");
    check(!nn::Signal::parse("CONNECTERROR 5 oops"), "an error signal needs a numeric code");
    check(nn::parseErrorCode("-3") == -3 && !nn::parseErrorCode("2147483648"), "error codes are signed 32-bit");
    check(nn::errorCodeName(37) == "IdentityNotAllowed" && nn::errorCodeName(99) == "error 99", "error code names");
}

static void segmentTests() {
    std::printf("segments\n");
    const size_t max = nn::kMaxMessageSize;
    std::string batch(max - 1, 'a');
    auto one = nn::splitMessage(batch);
    check(one.size() == 1 && one[0].size() == max && one[0][0] == 0, "max-1 bytes fit one message (header 0)");
    batch += 'b';
    auto two = nn::splitMessage(batch);
    check(two.size() == 2 && two[0][0] == 1 && two[1][0] == 0 && two[1] == std::string("\0b", 2),
          "one byte more takes a second message, counting down");
    check(nn::splitMessage(std::string(255 * 9, 'x'), 10).size() == 255, "255 messages is the limit ...");
    check(nn::splitMessage(std::string(255 * 9 + 1, 'x'), 10).empty(), "... and one more byte is refused");
    check(nn::splitMessage("").empty(), "nothing to send makes no message");

    std::string big;
    for (int i = 0; i < 1000; ++i) big += std::to_string(i);
    nn::Reassembler r;
    std::string got;
    bool complete = false, pendingUntilLast = true;
    auto parts = nn::splitMessage(big, 100);
    for (size_t i = 0; i < parts.size(); ++i) {
        auto res = r.feed(bytes(parts[i]));
        if (i + 1 < parts.size() && res != nn::Reassembler::Result::Pending) pendingUntilLast = false;
        if (res == nn::Reassembler::Result::Complete) {
            complete = true;
            got = r.take();
        }
    }
    check(complete && pendingUntilLast && got == big, "split then reassembled gives the batch back");

    nn::Reassembler again;
    (void)again.feed(bytes(parts[0]));
    (void)again.feed(bytes(parts[1]));
    auto r2 = again.feed(bytes(parts[3]));
    check(r2 == nn::Reassembler::Result::Error, "a skipped segment breaks the promise");
    nn::Reassembler unreliable(false);
    check(unreliable.feed(bytes(parts[0])) == nn::Reassembler::Result::Error, "no segments on the unreliable channel");
    check(unreliable.feed(bytes(std::string("\0x", 2))) == nn::Reassembler::Result::Complete,
          "header 0 there is a whole batch");
    nn::Reassembler empty;
    check(empty.feed(bytes(std::string(1, '\0'))) == nn::Reassembler::Result::Error,
          "a header with no data is malformed");
}

static void discoveryTests() {
    std::printf("discovery\n");
    nn::ServerData d;
    d.serverName = "server";
    d.protocol = 2181;
    d.version = "1.26.50";
    d.levelName = "world";
    d.gameType = 2;
    d.playerCount = 1;
    d.maxPlayerCount = 8;
    d.hardcore = true;
    d.acceptsOnlineAuth = true;
    d.acceptsSelfSignedAuth = true;
    d.nonce = "nonce";
    d.connectionType = 4;
    static const char raw[] = "\x07\x06server\x8a\x22\x07"
                              "1.26.50\x05world\x02\x10\x04\x00\x01\x01\x01\x05nonce\x08";
    const std::string want(raw, sizeof raw - 1);
    check(nn::encodeServerData(d) == want, "server data matches the published bytes");
    auto back = nn::decodeServerData(want);
    check(back && back->serverName == "server" && back->protocol == 2181 && back->gameType == 2 &&
              back->maxPlayerCount == 8 && back->connectionType == 4 && back->acceptsSelfSignedAuth,
          "and decodes back");
    check(!nn::decodeServerData(want + "x"), "trailing bytes are rejected");
    check(!nn::decodeServerData(std::string("\x06", 1) + want.substr(1)), "another version is rejected");

    nn::DiscoveryPacket req;
    req.senderId = 0x1020304050607080;
    const std::string wire = nn::encodeDiscovery(req);
    auto r = nn::decodeDiscovery(bytes(wire));
    check(r && r->id == nn::DiscoveryPacket::Id::Request && r->senderId == 0x1020304050607080, "a request round-trips");
    check(wire.size() == 32 + 32, "HMAC + two AES blocks (20 bytes padded)");

    nn::DiscoveryPacket resp;
    resp.id = nn::DiscoveryPacket::Id::Response;
    resp.senderId = 9;
    resp.serverData = want;
    auto rr = nn::decodeDiscovery(bytes(nn::encodeDiscovery(resp)));
    check(rr && rr->serverData == want, "a response carries the server data (hex on the wire)");

    nn::DiscoveryPacket msg;
    msg.id = nn::DiscoveryPacket::Id::Message;
    msg.senderId = 1;
    msg.recipientId = 2;
    msg.data = "CANDIDATEADD 5 candidate:1 1 udp 1 10.0.0.2 5000 typ host";
    std::string mwire = nn::encodeDiscovery(msg);
    auto mr = nn::decodeDiscovery(bytes(mwire));
    check(mr && mr->recipientId == 2 && mr->data == msg.data, "a message carries a signal to its recipient");
    mwire[40] ^= 1;
    check(!nn::decodeDiscovery(bytes(mwire)), "a corrupted packet fails its checksum");
}

static nlohmann::json jwkOf(const navigli::EcKey& key) {
    auto [x, y] = key.publicXY();
    return {
        {"kty", "EC"}, {"crv", "P-384"}, {"x", navigli::base64Encode(x, true)}, {"y", navigli::base64Encode(y, true)}};
}

static void identityTests() {
    std::printf("identity\n");
    const std::vector<nn::Fingerprint> fps = {{"sha-256", "4A:AD:B9:B1"}};
    check(nn::fingerprintPayload(fps) == R"({"fingerprint":[{"algorithm":"sha-256","digest":"4A:AD:B9:B1"}]})",
          "the fingerprint payload is canonical JSON");

    const navigli::EcKey server = navigli::EcKey::generate();
    const int64_t now = 1'800'000'000;
    const std::string jws = nn::signFingerprints(server, fps);
    check(jws.find("..") != std::string::npos && nn::verifyFingerprints(server, jws, fps), "a detached JWS verifies");
    check(!nn::verifyFingerprints(server, jws, {{"sha-256", "4A:AD:B9:B2"}}), "... not over other fingerprints");

    auto serverToken = [&](const nlohmann::json& cpk, int64_t exp) {
        return navigli::signJwt(server, {{"alg", "ES384"}},
                                {{"cpk", cpk}, {"iat", now}, {"exp", exp}, {"iss", "partner"}});
    };
    std::string error;
    auto id = nn::verifyServerIdentity(nn::makeIdentity(server, serverToken(jwkOf(server), now + 3600), "self", fps),
                                       fps, now, error);
    check(id && id->keyDer == server.publicDer() && id->domain == "self" && id->issuer == "partner",
          "a server identity with a JWK cpk checks out");
    auto der = nn::verifyServerIdentity(
        nn::makeIdentity(server, serverToken(server.publicDerBase64(), now + 3600), "self", fps), fps, now, error);
    check(der.has_value(), "... and with a base64 DER cpk (older servers)");
    check(!nn::verifyServerIdentity(nn::makeIdentity(server, serverToken(jwkOf(server), now + 3600), "self", fps),
                                    {{"sha-256", "00"}}, now, error),
          "an answer whose fingerprints it doesn't sign is refused");
    check(!nn::verifyServerIdentity(nn::makeIdentity(server, serverToken(jwkOf(server), now - 3600), "self", fps), fps,
                                    now, error) &&
              error.find("expired") != std::string::npos,
          "an expired token is refused");
    const navigli::EcKey other = navigli::EcKey::generate();
    check(!nn::verifyServerIdentity(nn::makeIdentity(server, serverToken(jwkOf(other), now + 3600), "self", fps), fps,
                                    now, error),
          "a token whose cpk didn't sign it is refused");
    check(!nn::verifyServerIdentity("not base64!", fps, now, error), "garbage is refused");

    // The client's own offline identity, read back the way a server would.
    const navigli::EcKey client = navigli::EcKey::generate();
    auto self = nn::verifyServerIdentity(
        nn::makeIdentity(client, nn::selfSignedToken(client, now), nn::kAuthorizationDomain, fps), fps, now, error);
    check(self && self->keyDer == client.publicDer() && self->domain == nn::kAuthorizationDomain,
          "the offline client identity names the login key");
    check(nn::keyFingerprint("x").size() == 32 * 3 - 1, "key fingerprints are colon hex");
}

static void sdpTests() {
    std::printf("sdp\n");
    const std::string answer =
        "v=0\r\no=- 987654321 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=extmap-allow-mixed\r\n"
        "a=msid-semantic: WMS\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n"
        "a=ice-ufrag:wxyz\r\na=ice-pwd:zyxwvutsrqponmlkjihgfedcb\r\na=ice-options:trickle\r\n"
        "a=fingerprint:sha-256 11:22:33\r\na=identity:eyJpZHAi\r\na=setup:active\r\na=mid:0\r\n"
        "a=sctp-port:5000\r\na=max-message-size:262144\r\n"
        "a=candidate:1 1 udp 2130706431 10.0.0.50 23456 typ host\r\na=end-of-candidates\r\n";
    auto d = nn::parseSdp(answer);
    check(d && d->iceUfrag == "wxyz" && d->icePwd == "zyxwvutsrqponmlkjihgfedcb" && d->setup == "active",
          "an answer's ICE credentials and DTLS role");
    check(d && d->fingerprints.size() == 1 && d->fingerprints[0].algorithm == "sha-256" &&
              d->fingerprints[0].digest == "11:22:33",
          "its fingerprint");
    check(d && d->identity == "eyJpZHAi" && d->maxMessageSize == 262144u && d->candidates.size() == 1 &&
              d->candidates[0] == "1 1 udp 2130706431 10.0.0.50 23456 typ host",
          "its identity, message size and candidates");
    const std::string stripped = nn::stripIdentity(answer);
    check(stripped.find("a=identity") == std::string::npos && stripped.size() == answer.size() - 21,
          "stripping removes only the identity line");
    check(!nn::parseSdp("v=0\r\na=ice-ufrag:x\r\n"), "an SDP without credentials / fingerprint is refused");

    nn::SessionDescription offer;
    offer.iceUfrag = "abcd";
    offer.icePwd = "abcdefghijklmnopqrstuvwx";
    offer.fingerprints = {{"sha-256", "AA:BB"}};
    offer.candidates = {"1 1 udp 2130706431 192.168.1.100 12345 typ host"};
    offer.identity = "eyJ";
    const std::string want =
        "v=0\r\no=- 123456789 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=extmap-allow-mixed\r\n"
        "a=msid-semantic: WMS\r\na=identity:eyJ\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "c=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=ice-options:trickle\r\n"
        "a=fingerprint:sha-256 AA:BB\r\na=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\n"
        "a=max-message-size:262144\r\na=candidate:1 1 udp 2130706431 192.168.1.100 12345 typ host\r\n"
        "a=end-of-candidates\r\n";
    check(nn::buildOffer(offer, 123456789) == want, "the offer has the game's shape");
}

// A NetherNet server for one test: GET /v1/join answers its status; POST /v1/join/<id> answers the
// offer with libdatachannel (identity added, signed with `key`), checks the client's identity names
// the key it expects, and echoes every batch it gets back through the segments.
class LoopbackServer {
public:
    explicit LoopbackServer(bool withIdentity) : mWithIdentity(withIdentity) {
        mHttp.Get("/v1/join", [](const httplib::Request&, httplib::Response& res) {
            res.set_content(
                R"({"name":"loopback","protocol":2193,"version":"1.26.50","level":"w","players":0,"maxPlayers":5,"gameType":1})",
                "application/json");
        });
        mHttp.Post(R"(/v1/join/(\d+))",
                   [this](const httplib::Request& req, httplib::Response& res) { answer(req, res); });
        // The client asks https:// first: a short read timeout drops its TLS hello quickly (a plain HTTP
        // server otherwise holds the http:// probe back until it gives up on the hello).
        mHttp.set_read_timeout(0, 100000);
        port = mHttp.bind_to_any_port("127.0.0.1");
        mThread = std::thread([this] { mHttp.listen_after_bind(); });
    }
    ~LoopbackServer() {
        mHttp.stop();
        mThread.join();
        if (mPeer) mPeer->close();
    }

    int port = 0;
    navigli::EcKey key = navigli::EcKey::generate();
    std::string clientKeyDer;      // what the client's identity named
    bool clientIdentityOk = false;
    std::atomic<int> echoed{0};
    // What the server answers a batch with (empty: nothing); unset, the batch itself.
    std::function<std::string(const std::string&)> onBatch;

    void send(const std::string& batch) {
        if (batch.empty()) return;
        for (const std::string& part : nn::splitMessage(batch))
            mChannel->send(reinterpret_cast<const std::byte*>(part.data()), part.size());
    }

private:
    void answer(const httplib::Request& req, httplib::Response& res) {
        auto offer = nn::parseSdp(req.body);
        std::string error;
        if (offer && offer->identity) {
            auto id = nn::verifyServerIdentity(*offer->identity, offer->fingerprints, std::time(nullptr), error);
            clientIdentityOk = id.has_value();
            if (id) clientKeyDer = id->keyDer;
        }
        mPeer = std::make_shared<rtc::PeerConnection>(rtc::Configuration{});
        std::mutex m;
        std::condition_variable cv;
        bool gathered = false;
        mPeer->onGatheringStateChange([&](rtc::PeerConnection::GatheringState s) {
            if (s != rtc::PeerConnection::GatheringState::Complete) return;
            std::lock_guard lock(m);
            gathered = true;
            cv.notify_all();
        });
        mPeer->onDataChannel([this](std::shared_ptr<rtc::DataChannel> dc) {
            if (dc->label() != "ReliableDataChannel") return;
            mChannel = dc;
            dc->onMessage(
                [this](rtc::binary b) {
                    if (mReassembler.feed({reinterpret_cast<const uint8_t*>(b.data()), b.size()}) !=
                        nn::Reassembler::Result::Complete)
                        return;
                    const std::string batch = mReassembler.take();
                    send(onBatch ? onBatch(batch) : batch);
                    ++echoed;
                },
                [](rtc::string) {});
        });
        mPeer->setRemoteDescription(rtc::Description(nn::stripIdentity(req.body), rtc::Description::Type::Offer));
        {
            std::unique_lock lock(m);
            cv.wait_for(lock, std::chrono::seconds(5), [&] { return gathered; });
        }
        std::string sdp = std::string(*mPeer->localDescription());
        if (mWithIdentity) {
            auto local = nn::parseSdp(sdp);
            auto [x, y] = key.publicXY();
            const nlohmann::json jwk = {{"kty", "EC"},
                                        {"crv", "P-384"},
                                        {"x", navigli::base64Encode(x, true)},
                                        {"y", navigli::base64Encode(y, true)}};
            const std::string token =
                navigli::signJwt(key, {{"alg", "ES384"}},
                                 {{"cpk", jwk}, {"iat", std::time(nullptr)}, {"exp", std::time(nullptr) + 600}});
            const std::string identity = nn::makeIdentity(key, token, "self", local->fingerprints);
            sdp.insert(sdp.find("m=application"), "a=identity:" + identity + "\r\n");
        }
        res.set_content(sdp, "application/sdp");
    }

    bool mWithIdentity;
    httplib::Server mHttp;
    std::thread mThread;
    std::shared_ptr<rtc::PeerConnection> mPeer;
    std::shared_ptr<rtc::DataChannel> mChannel;
    nn::Reassembler mReassembler;
};

// Poll until an event (or `seconds` pass).
template <navigli::Transport T>
static std::optional<navigli::TransportEvent> waitEvent(T& t, int seconds) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    navigli::TransportEvent e;
    while (std::chrono::steady_clock::now() < until) {
        if (t.poll(e)) return e;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return std::nullopt;
}

static void loopbackTests() {
    std::printf("loopback join\n");
    using Kind = navigli::TransportEvent::Kind;
    const std::string pins =
        std::filesystem::temp_directory_path() / ("nethernet_pins_" + std::to_string(::getpid()) + ".json");
    std::filesystem::remove(pins);
    const navigli::EcKey clientKey = navigli::EcKey::generate();
    int prompts = 0;
    auto options = [&](int port, bool trust) {
        navigli::NetherNetTransport::Options o;
        o.host = "127.0.0.1";
        o.port = static_cast<uint16_t>(port);
        o.keyPem = clientKey.privatePem();
        o.pinStorePath = pins;
        o.onTrustPrompt = [&prompts, trust](const nn::TrustRequest& r) {
            ++prompts;
            return trust && r.domain == "self" && !r.keyFingerprint.empty();
        };
        return o;
    };
    {
        LoopbackServer server(true);
        navigli::NetherNetTransport t(options(server.port, true));
        t.start();
        auto e = waitEvent(t, 20);
        check(e && e->kind == Kind::Connected,
              e && e->kind != Kind::Connected ? e->data.c_str() : "connected over WebRTC");
        check(server.clientIdentityOk && server.clientKeyDer == clientKey.publicDer(),
              "the offer's identity names the session key");
        check(prompts == 1, "an unknown key over plain HTTP asks the player once");
        std::string big(1 << 20, '\0');
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>(i * 7);
        t.send(big);
        auto echo = waitEvent(t, 10);
        check(echo && echo->kind == Kind::Batch && echo->data == big, "a 1 MiB batch goes out and back in segments");
        t.send("hello");
        auto small = waitEvent(t, 5);
        check(small && small->kind == Kind::Batch && small->data == "hello", "a small batch is one message");
        t.close();
    }
    {
        LoopbackServer server(true);
        navigli::NetherNetTransport t(options(server.port, false));
        t.start();
        auto e = waitEvent(t, 20);
        check(e && e->kind == Kind::Closed && e->data.find("not trusted") != std::string::npos,
              "another key, refused by the player, ends the join");
    }
    {
        LoopbackServer server(false);
        navigli::NetherNetTransport t(options(server.port, true));
        t.start();
        auto e = waitEvent(t, 20);
        check(e && e->kind == Kind::Closed && e->data.find("no identity") != std::string::npos,
              "an answer without an identity is refused");
    }
    {
        navigli::NetherNetTransport t(options(1, true)); // nothing listens on port 1
        t.start();
        auto e = waitEvent(t, 10);
        check(e && e->kind == Kind::Unavailable, "no join endpoint: unavailable (RakNet's turn)");
    }
    std::filesystem::remove(pins);
}

// A LAN world for one test, on its own UDP port: answers an offer (identity signed), trickles its
// candidates as CANDIDATEADD messages, takes the client's, and echoes batches.
class LanHost {
public:
    LanHost() {
        std::string error;
        socket.open(error);
        mThread = std::thread([this] { loop(); });
    }
    ~LanHost() {
        mStop = true;
        mThread.join();
        if (mPeer) mPeer->close();
    }
    nn::LanSocket socket;
    navigli::EcKey key = navigli::EcKey::generate();
    std::atomic<int> clientCandidates{0};

private:
    void loop() {
        while (!mStop) {
            auto r = socket.receive(std::chrono::milliseconds(20));
            if (!r || r->packet.id != nn::DiscoveryPacket::Id::Message || r->packet.recipientId != socket.id())
                continue;
            auto s = nn::Signal::parse(r->packet.data);
            if (!s) continue;
            if (s->type == nn::Signal::Type::Offer) answer(*s, r->address, r->port, r->packet.senderId);
            else if (s->type == nn::Signal::Type::Candidate && mPeer) {
                mPeer->addRemoteCandidate(rtc::Candidate(s->data, "0"));
                ++clientCandidates;
            }
        }
    }
    void answer(const nn::Signal& offer, const std::string& address, uint16_t port, uint64_t client) {
        const uint64_t conn = offer.connectionId;
        mPeer = std::make_shared<rtc::PeerConnection>(rtc::Configuration{});
        mPeer->onLocalDescription([this, conn, address, port, client](rtc::Description d) {
            std::string sdp = std::string(d);
            auto local = nn::parseSdp(sdp);
            const std::string token = navigli::signJwt(key, {{"alg", "ES384"}},
                                                       {{"cpk", key.publicDerBase64()}, {"iat", std::time(nullptr)}});
            sdp.insert(sdp.find("m=application"),
                       "a=identity:" + nn::makeIdentity(key, token, "lan", local->fingerprints) + "\r\n");
            socket.sendMessage(address, port, client, nn::Signal{nn::Signal::Type::Answer, conn, sdp}.format());
        });
        mPeer->onLocalCandidate([this, conn, address, port, client](rtc::Candidate c) {
            socket.sendMessage(
                address, port, client,
                nn::Signal{nn::Signal::Type::Candidate, conn, nn::candidateSignalData(c.candidate(), "x", 0)}.format());
        });
        mPeer->onDataChannel([this](std::shared_ptr<rtc::DataChannel> dc) {
            if (dc->label() != "ReliableDataChannel") return;
            mChannel = dc;
            dc->onMessage(
                [this](rtc::binary b) {
                    if (mReassembler.feed({reinterpret_cast<const uint8_t*>(b.data()), b.size()}) ==
                        nn::Reassembler::Result::Complete)
                        for (const std::string& part : nn::splitMessage(mReassembler.take()))
                            mChannel->send(reinterpret_cast<const std::byte*>(part.data()), part.size());
                },
                [](rtc::string) {});
        });
        mPeer->setRemoteDescription(rtc::Description(nn::stripIdentity(offer.data), rtc::Description::Type::Offer));
    }

    std::atomic<bool> mStop{false};
    std::thread mThread;
    std::shared_ptr<rtc::PeerConnection> mPeer;
    std::shared_ptr<rtc::DataChannel> mChannel;
    nn::Reassembler mReassembler;
};

static void lanTests() {
    std::printf("LAN join\n");
    check(
        nn::candidateSignalData("candidate:1 1 UDP 2122317823 192.168.1.5 58310 typ host", "abcd", 2) ==
            "candidate:1 1 udp 2122317823 192.168.1.5 58310 typ host generation 0 ufrag abcd network-id 2 network-cost 0",
        "a trickled candidate in the game's format");
    LanHost host;
    const navigli::EcKey clientKey = navigli::EcKey::generate();
    navigli::NetherNetTransport::Options o;
    o.host = "127.0.0.1";
    o.keyPem = clientKey.privatePem();
    o.lan = nn::LanTarget{"127.0.0.1", host.socket.port(), host.socket.id()};
    navigli::NetherNetTransport t(std::move(o));
    t.start();
    auto e = waitEvent(t, 20);
    check(e && e->kind == navigli::TransportEvent::Kind::Connected,
          e && e->kind != navigli::TransportEvent::Kind::Connected ? e->data.c_str()
                                                                   : "joined a LAN world by trickle ICE");
    check(host.clientCandidates > 0, "our candidates went to the host as CANDIDATEADD messages");
    t.send("lan batch");
    auto echo = waitEvent(t, 5);
    check(echo && echo->kind == navigli::TransportEvent::Kind::Batch && echo->data == "lan batch",
          "a batch there and back");
    t.close();
}

// The Bedrock session over NetherNet: a Session (Auto) finds the endpoint, joins, and logs in
// — RequestNetworkSettings, NetworkSettings (compression on), Login, then PlayStatus(LoginSuccess)
// straight away (no handshake: DTLS encrypts the link).
static void sessionTests() {
    std::printf("session over NetherNet\n");
    namespace net = navigli;
    const std::string pins =
        std::filesystem::temp_directory_path() / ("nethernet_session_pins_" + std::to_string(::getpid()) + ".json");
    LoopbackServer server(true);
    std::mutex m;
    std::vector<net::PacketId> seen;
    net::BatchCodec codec;
    server.onBatch = [&](const std::string& batch) -> std::string {
        std::vector<std::string> packets;
        if (!codec.decode(batch, packets)) return {};
        std::string reply;
        for (const std::string& raw : packets) {
            auto split = net::splitPacket(raw);
            if (!split) continue;
            {
                std::lock_guard lock(m);
                seen.push_back(split->first);
            }
            if (split->first == net::PacketId::RequestNetworkSettings) {
                porta::BinaryStream s;
                s.writeUnsignedShort(1); // threshold
                s.writeUnsignedShort(0); // zlib
                s.writeBool(false);
                s.writeByte(0);
                s.writeFloat(0);
                reply = codec.encode({net::makePacket(net::PacketId::NetworkSettings, s.take())});
                codec.enableCompression(net::CompressionAlgorithm::ZLib, 1);
            } else if (split->first == net::PacketId::Login) {
                porta::BinaryStream s;
                s.writeSignedBigEndianInt(0); // LoginSuccess
                reply = codec.encode({net::makePacket(net::PacketId::PlayStatus, s.take())});
            }
        }
        return reply;
    };

    net::Session conn;
    net::Session::Config cfg;
    cfg.host = "127.0.0.1";
    cfg.port = static_cast<uint16_t>(server.port);
    cfg.pinStorePath = pins;
    cfg.onTrustPrompt = [](const nn::TrustRequest&) { return true; };
    std::vector<net::Session::State> states;
    conn.onStateChange = [&](net::Session::State s) { states.push_back(s); };
    conn.connect(cfg);
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (std::chrono::steady_clock::now() < until && conn.state() != net::Session::State::ResourcePacks &&
           conn.state() != net::Session::State::Disconnected) {
        conn.update();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(!states.empty() && states.front() == net::Session::State::Probing, "Auto asks for NetherNet first");
    check(std::string(conn.transportName()) == "NetherNet", "and joins over it");
    check(conn.state() == net::Session::State::ResourcePacks,
          conn.state() == net::Session::State::Disconnected ? conn.disconnectReason().c_str()
                                                            : "logged in (PlayStatus LoginSuccess, no handshake)");
    {
        std::lock_guard lock(m);
        check(seen.size() >= 2 && seen[0] == net::PacketId::RequestNetworkSettings && seen[1] == net::PacketId::Login,
              "RequestNetworkSettings, then a compressed Login");
    }
    conn.disconnect();
    std::filesystem::remove(pins);
}

int main() {
    std::setvbuf(stdout, nullptr, _IOLBF, 0); // progress lines as they happen (the loopback takes seconds)
    std::printf("nethernet tests\n");
    signalTests();
    segmentTests();
    discoveryTests();
    identityTests();
    sdpTests();
    loopbackTests();
    sessionTests();
    lanTests();
    std::printf(failures ? "%d FAILED\n" : "all passed\n", failures);
    return failures ? 1 : 0;
}
