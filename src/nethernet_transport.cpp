#include "navigli/nethernet_transport.hpp"

#include "navigli/crypto.hpp"
#include "navigli/log.hpp"
#include "navigli/nethernet/endpoint.hpp"
#include "navigli/nethernet/identity.hpp"
#include "navigli/nethernet/lan.hpp"
#include "navigli/nethernet/pin_store.hpp"
#include "navigli/nethernet/sdp.hpp"
#include "navigli/nethernet/segments.hpp"
#include "navigli/nethernet/signal.hpp"
#include "porta/safe_buffers.hpp"

#include <rtc/rtc.hpp>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <format>
#include <mutex>
#include <random>
#include <span>
#include <thread>

namespace navigli {

namespace nn = nethernet;

namespace {

constexpr auto kGatherTimeout = std::chrono::seconds(5);
constexpr auto kNegotiationTimeout = std::chrono::seconds(15);

uint64_t randomU64() {
    static std::mutex m;
    static std::mt19937_64 rng{std::random_device{}()};
    std::lock_guard lock(m);
    return rng();
}

int64_t nowSeconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// libdatachannel's own log, into ours (warnings and up).
void initRtcLog() {
    static std::once_flag once;
    std::call_once(once, [] {
        rtc::InitLogger(rtc::LogLevel::Warning, [](rtc::LogLevel level, std::string message) {
            if (level <= rtc::LogLevel::Error) PORTA_ERROR(kLog, "webrtc: {}", message);
            else PORTA_WARN(kLog, "webrtc: {}", message);
        });
    });
}

std::span<const uint8_t> asBytes(const rtc::binary& b) {
    PORTA_UNSAFE_BUFFERS_BEGIN // a vector's data() and size(): one contiguous buffer
        return {reinterpret_cast<const uint8_t*>(b.data()), b.size()};
    PORTA_UNSAFE_BUFFERS_END
}

} // namespace

struct NetherNetTransport::Impl {
    Options opt;
    std::jthread worker;

    std::mutex m;
    std::condition_variable_any cv;
    std::deque<TransportEvent> events;
    bool ended = false;     // a Closed / Unavailable went out: nothing more does
    bool gathered = false;  // local ICE gathering finished
    bool open = false;      // the reliable channel is open

    std::shared_ptr<rtc::PeerConnection> pc;
    std::shared_ptr<rtc::DataChannel> reliable, unreliable;
    nn::Reassembler reliableIn{true}, unreliableIn{false};
    std::mutex sendMutex; // a batch's segments never interleave with another's
    size_t maxMessageSize = nn::kMaxMessageSize;

    void push(TransportEvent::Kind kind, std::string data = {}) {
        {
            std::lock_guard lock(m);
            if (ended) return;
            if (kind == TransportEvent::Kind::Closed || kind == TransportEvent::Kind::Unavailable) ended = true;
            events.push_back({kind, std::move(data)});
        }
        cv.notify_all();
    }
    void fail(std::string why) {
        {
            std::lock_guard lock(m);
            if (ended) return; // (the first reason is the one that counts)
            ended = true;
            PORTA_WARN(kLog, "NetherNet: {}", why);
            events.push_back({TransportEvent::Kind::Closed, std::move(why)});
        }
        cv.notify_all();
    }

    void onMessage(bool fromReliable, const rtc::binary& b) {
        nn::Reassembler& r = fromReliable ? reliableIn : unreliableIn;
        switch (r.feed(asBytes(b))) {
        case nn::Reassembler::Result::Pending: break;
        case nn::Reassembler::Result::Complete: push(TransportEvent::Kind::Batch, r.take()); break;
        case nn::Reassembler::Result::Error:
            fail(std::format("bad message on the {} channel: {}", fromReliable ? "reliable" : "unreliable", r.error()));
            if (pc) pc->close();
            break;
        }
    }

    // Wait for `pred` (under m) until `deadline`; false on timeout, stop, or the transport ending.
    template <class Pred>
    bool waitFor(std::stop_token stop, std::chrono::steady_clock::time_point deadline, Pred pred) {
        std::unique_lock lock(m);
        return cv.wait_until(lock, stop, deadline, [&] { return ended || pred(); }) && !ended;
    }

    void run(std::stop_token stop, std::weak_ptr<Impl> self);
    void runEndpoint(std::stop_token stop, const EcKey& key);
    void runLan(std::stop_token stop, const EcKey& key, const nn::LanTarget& target);
    // The peer connection and both data channels, their callbacks into `self`.
    void createPeer(const std::weak_ptr<Impl>& self);
    // Our offer from the local description: every candidate in it, or (trickling) none.
    std::optional<std::string> buildLocalOffer(const EcKey& key, bool trickle);
    // Check the answer's identity (pinning a plain-HTTP server's key on first use); the error, if any.
    std::optional<std::string> checkAnswer(const nn::SessionDescription& answer, bool requireIdentity, bool pin);
    // Wait for the reliable channel; Connected, or why not.
    void finish(std::stop_token stop, std::chrono::steady_clock::time_point deadline);

    // Local candidates gathered while trickling (LAN), not yet signaled.
    std::deque<std::string> localCandidates;
};

void NetherNetTransport::Impl::createPeer(const std::weak_ptr<Impl>& self) {
    initRtcLog();
    rtc::Configuration cfg;
    cfg.maxMessageSize = nn::kMaxMessageSize;
    cfg.disableAutoNegotiation = true; // the offer goes out once, when we say
    {
        std::lock_guard lock(m); // close() reads it from the session's thread
        pc = std::make_shared<rtc::PeerConnection>(cfg);
    }
    pc->onGatheringStateChange([self](rtc::PeerConnection::GatheringState s) {
        if (s != rtc::PeerConnection::GatheringState::Complete) return;
        if (auto impl = self.lock()) {
            {
                std::lock_guard lock(impl->m);
                impl->gathered = true;
            }
            impl->cv.notify_all();
        }
    });
    pc->onLocalCandidate([self](rtc::Candidate c) {
        if (auto impl = self.lock()) {
            {
                std::lock_guard lock(impl->m);
                impl->localCandidates.push_back(c.candidate());
            }
            impl->cv.notify_all();
        }
    });
    pc->onStateChange([self](rtc::PeerConnection::State s) {
        auto impl = self.lock();
        if (!impl) return;
        if (s == rtc::PeerConnection::State::Failed) impl->fail("the WebRTC connection failed (ICE / DTLS)");
        else if (s == rtc::PeerConnection::State::Closed) impl->fail("the connection closed");
    });
    pc->onDataChannel([self](std::shared_ptr<rtc::DataChannel> dc) {
        if (auto impl = self.lock()) impl->fail(std::format("the server opened a data channel ({})", dc->label()));
    });

    reliable = pc->createDataChannel("ReliableDataChannel");
    rtc::DataChannelInit unreliableInit;
    unreliableInit.reliability.unordered = true;
    unreliableInit.reliability.maxRetransmits = 0;
    unreliable = pc->createDataChannel("UnreliableDataChannel", unreliableInit);
    reliable->onOpen([self] {
        if (auto impl = self.lock()) {
            {
                std::lock_guard lock(impl->m);
                impl->open = true;
            }
            impl->cv.notify_all();
        }
    });
    reliable->onClosed([self] {
        if (auto impl = self.lock()) impl->fail("the server closed the connection");
    });
    reliable->onMessage(
        [self](rtc::binary b) {
            if (auto impl = self.lock()) impl->onMessage(true, b);
        },
        [](rtc::string) {});
    unreliable->onMessage(
        [self](rtc::binary b) {
            if (auto impl = self.lock()) impl->onMessage(false, b);
        },
        [](rtc::string) {});
}

std::optional<std::string> NetherNetTransport::Impl::buildLocalOffer(const EcKey& key, bool trickle) {
    auto local = pc->localDescription();
    auto desc = local ? nn::parseSdp(std::string(*local)) : std::nullopt;
    if (!desc) return std::nullopt;
    if (trickle) {
        desc->candidates.clear();
        desc->endOfCandidates = false;
    }
    desc->setup = "actpass";
    desc->maxMessageSize = nn::kMaxMessageSize;
    const std::string token = opt.token.empty() ? nn::selfSignedToken(key, nowSeconds()) : opt.token;
    desc->identity = nn::makeIdentity(key, token, nn::kAuthorizationDomain, desc->fingerprints);
    return nn::buildOffer(*desc, randomU64() >> 1);
}

std::optional<std::string> NetherNetTransport::Impl::checkAnswer(const nn::SessionDescription& answer,
                                                                 bool requireIdentity, bool pin) {
    if (answer.identity) {
        std::string error;
        auto id = nn::verifyServerIdentity(*answer.identity, answer.fingerprints, nowSeconds(), error);
        if (!id) return "server identity rejected: " + error;
        const std::string fp = nn::keyFingerprint(id->keyDer);
        if (pin) {
            nn::PinStore pins(opt.pinStorePath);
            if (!pins.contains(fp)) {
                nn::TrustRequest req{opt.host, opt.port, fp, id->domain, id->issuer};
                if (!opt.onTrustPrompt || !opt.onTrustPrompt(req))
                    return "the server's key (" + fp + ") is not trusted";
                if (!pins.add(fp, {std::format("{}:{}", opt.host, opt.port), id->domain, nowSeconds()}))
                    PORTA_WARN(kLog, "couldn't save the NetherNet pin for {}", fp);
            }
        }
        PORTA_INFO(kLog, "NetherNet server key {} ({})", fp, id->domain.empty() ? "no domain" : id->domain);
    } else if (requireIdentity && !opt.allowIdentitylessServer) {
        return std::string("the server's answer carries no identity");
    } else {
        PORTA_INFO(kLog, "NetherNet: the answer carries no identity");
    }
    if (answer.maxMessageSize && *answer.maxMessageSize >= 2) maxMessageSize = *answer.maxMessageSize;
    return std::nullopt;
}

void NetherNetTransport::Impl::finish(std::stop_token stop, std::chrono::steady_clock::time_point deadline) {
    if (!waitFor(stop, deadline, [&] { return open; })) {
        if (!stop.stop_requested()) fail("timed out connecting (ICE / DTLS / SCTP)");
        return;
    }
    maxMessageSize = std::min(maxMessageSize, reliable->maxMessageSize());
    PORTA_INFO(kLog, "NetherNet connected to {}:{} ({}-byte messages)", opt.host, opt.port, maxMessageSize);
    push(TransportEvent::Kind::Connected);
}

void NetherNetTransport::Impl::runEndpoint(std::stop_token stop, const EcKey& key) {
    std::string why;
    auto endpoint = nn::probeJoinEndpoint(opt.host, opt.port, why);
    if (stop.stop_requested()) return;
    if (!endpoint) {
        push(TransportEvent::Kind::Unavailable, "no NetherNet join endpoint (" + why + ")");
        return;
    }
    if (!endpoint->https)
        PORTA_WARN(kLog, "NetherNet join over plain HTTP ({}): the server is trusted by its pinned key",
                   endpoint->base);
    const auto deadline = std::chrono::steady_clock::now() + kNegotiationTimeout;

    // The whole offer: every candidate gathered first (the HTTP join can't trickle).
    pc->setLocalDescription(rtc::Description::Type::Offer);
    if (!waitFor(stop, std::chrono::steady_clock::now() + kGatherTimeout, [&] { return gathered; })) {
        if (stop.stop_requested()) return;
        PORTA_WARN(kLog, "NetherNet: ICE gathering still running after {}s; offering what there is",
                   kGatherTimeout.count());
    }
    auto offer = buildLocalOffer(key, false);
    if (!offer) return fail("couldn't build the local description");
    if (nn::parseSdp(*offer)->candidates.empty()) return fail("no local ICE candidates (no usable network interface)");
    PORTA_TRACE(kLog, "NetherNet offer:\n{}", *offer);

    nn::OfferResult result = nn::postOffer(*endpoint, std::to_string(randomU64()), *offer);
    if (stop.stop_requested()) return;
    if (result.errorCode)
        return fail(std::format("the server refused the connection ({})", nn::errorCodeName(*result.errorCode)));
    if (!result.answer) return fail(result.error);
    PORTA_TRACE(kLog, "NetherNet answer:\n{}", *result.answer);

    auto answer = nn::parseSdp(*result.answer);
    if (!answer) return fail("the server's answer is not a usable SDP");
    if (auto error = checkAnswer(*answer, true, !endpoint->https)) return fail(*error);
    pc->setRemoteDescription(rtc::Description(nn::stripIdentity(*result.answer), rtc::Description::Type::Answer));
    finish(stop, deadline);
}

void NetherNetTransport::Impl::runLan(std::stop_token stop, const EcKey& key, const nn::LanTarget& target) {
    nn::LanSocket socket;
    std::string error;
    if (!socket.open(error)) return fail("LAN socket: " + error);
    const auto deadline = std::chrono::steady_clock::now() + kNegotiationTimeout;
    const uint64_t connectionId = randomU64();
    auto signal = [&](nn::Signal::Type type, std::string data) {
        socket.sendMessage(target, nn::Signal{type, connectionId, std::move(data)}.format());
    };

    // The offer first, its candidates after it as they're gathered.
    pc->setLocalDescription(rtc::Description::Type::Offer);
    auto offer = buildLocalOffer(key, true);
    if (!offer) return fail("couldn't build the local description");
    PORTA_TRACE(kLog, "NetherNet LAN offer:\n{}", *offer);
    signal(nn::Signal::Type::Offer, *offer);
    const std::string ufrag = nn::parseSdp(*offer)->iceUfrag;

    int sentCandidates = 0;
    bool answered = false;
    std::vector<std::string> early; // the host's candidates that came before its answer
    while (!stop.stop_requested() && std::chrono::steady_clock::now() < deadline) {
        std::deque<std::string> gathered;
        {
            std::lock_guard lock(m);
            if (ended || open) break;
            gathered.swap(localCandidates);
        }
        for (const std::string& c : gathered)
            signal(nn::Signal::Type::Candidate, nn::candidateSignalData(c, ufrag, sentCandidates++));

        auto r = socket.receive(std::chrono::milliseconds(50));
        if (!r || r->packet.id != nn::DiscoveryPacket::Id::Message || r->packet.senderId != target.networkId ||
            r->packet.recipientId != socket.id())
            continue;
        auto s = nn::Signal::parse(r->packet.data);
        if (!s || s->connectionId != connectionId) continue;
        switch (s->type) {
        case nn::Signal::Type::Answer: {
            if (answered) break;
            auto answer = nn::parseSdp(s->data);
            if (!answer) return fail("the host's answer is not a usable SDP");
            if (auto e = checkAnswer(*answer, false, false)) return fail(*e);
            pc->setRemoteDescription(rtc::Description(nn::stripIdentity(s->data), rtc::Description::Type::Answer));
            answered = true;
            for (const std::string& c : early) pc->addRemoteCandidate(rtc::Candidate(c, "0"));
            early.clear();
            break;
        }
        case nn::Signal::Type::Candidate:
            if (answered) pc->addRemoteCandidate(rtc::Candidate(s->data, "0"));
            else early.push_back(s->data);
            break;
        case nn::Signal::Type::Error: {
            const int32_t code = nn::parseErrorCode(s->data).value_or(-1);
            return fail(std::format("the host refused the connection ({})", nn::errorCodeName(code)));
        }
        case nn::Signal::Type::Offer: break;
        }
    }
    finish(stop, deadline);
}

void NetherNetTransport::Impl::run(std::stop_token stop, std::weak_ptr<Impl> self) {
    auto key = EcKey::fromPrivatePem(opt.keyPem);
    if (!key) return fail("unusable session key");
    try {
        createPeer(self);
        if (opt.lan) runLan(stop, *key, *opt.lan);
        else runEndpoint(stop, *key);
    } catch (const std::exception& e) {
        fail(std::format("WebRTC: {}", e.what()));
    }
}

NetherNetTransport::NetherNetTransport(Options options) : mImpl(std::make_shared<Impl>()) {
    mImpl->opt = std::move(options);
}

NetherNetTransport::~NetherNetTransport() {
    mImpl->worker.request_stop();
    mImpl->cv.notify_all();
    if (mImpl->worker.joinable()) mImpl->worker.join();
    if (mImpl->pc) mImpl->pc->close();
}

void NetherNetTransport::start() {
    std::weak_ptr<Impl> self = mImpl;
    mImpl->worker = std::jthread([impl = mImpl.get(), self](std::stop_token stop) { impl->run(stop, self); });
}

bool NetherNetTransport::poll(TransportEvent& event) {
    std::lock_guard lock(mImpl->m);
    if (mImpl->events.empty()) return false;
    event = std::move(mImpl->events.front());
    mImpl->events.pop_front();
    return true;
}

void NetherNetTransport::send(const std::string& batch) {
    std::shared_ptr<rtc::DataChannel> channel = mImpl->reliable;
    if (!channel || !channel->isOpen()) return;
    std::lock_guard lock(mImpl->sendMutex);
    const std::vector<std::string> parts = nn::splitMessage(batch, mImpl->maxMessageSize);
    if (parts.empty()) {
        PORTA_WARN(kLog, "NetherNet: a {}-byte batch is too large to send", batch.size());
        return;
    }
    try {
        for (const std::string& p : parts) channel->send(reinterpret_cast<const std::byte*>(p.data()), p.size());
    } catch (const std::exception& e) {
        mImpl->fail(std::format("send failed: {}", e.what()));
    }
}

void NetherNetTransport::close() {
    mImpl->worker.request_stop();
    mImpl->cv.notify_all();
    std::shared_ptr<rtc::PeerConnection> pc;
    {
        std::lock_guard lock(mImpl->m);
        mImpl->ended = true; // we left: the link going down after this is no news
        pc = mImpl->pc;
    }
    if (pc) pc->close();
}

} // namespace navigli
