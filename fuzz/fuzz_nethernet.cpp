// libFuzzer target: what a NetherNet peer sends, into its readers. The first byte picks one:
//   0  data-channel messages (each u8-length-prefixed) through a Reassembler, reliable then unreliable
//   1  a LAN discovery datagram (checksum, AES, the packet body; a response's server data)
//   2  signal text
//   3  an SDP answer: parse, strip its identity, re-format its candidates
//   4  an a=identity value, checked against a fixed fingerprint
#include "navigli/nethernet/discovery.hpp"
#include "navigli/nethernet/identity.hpp"
#include "navigli/nethernet/sdp.hpp"
#include "navigli/nethernet/segments.hpp"
#include "navigli/nethernet/signal.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace nn = navigli::nethernet;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    const std::span<const uint8_t> in(data, size);
    const std::span<const uint8_t> body = in.subspan(1);
    const std::string text(body.begin(), body.end());
    switch (in[0] % 5) {
    case 0:
        for (bool reliable : {true, false}) {
            nn::Reassembler r(reliable);
            for (size_t i = 0; i < body.size();) {
                const size_t n = std::min<size_t>(body[i], body.size() - i - 1);
                if (r.feed(body.subspan(i + 1, n)) == nn::Reassembler::Result::Error) break;
                i += 1 + n;
            }
        }
        break;
    case 1:
        if (auto p = nn::decodeDiscovery(body); p && p->id == nn::DiscoveryPacket::Id::Response)
            (void)nn::decodeServerData(p->serverData);
        (void)nn::decodeServerData(text);
        break;
    case 2:
        if (auto s = nn::Signal::parse(text)) (void)s->format();
        (void)nn::parseErrorCode(text);
        break;
    case 3:
        if (auto d = nn::parseSdp(text)) {
            for (const std::string& c : d->candidates) (void)nn::candidateSignalData(c, d->iceUfrag, 0);
            (void)nn::buildOffer(*d, 1);
        }
        (void)nn::stripIdentity(text);
        break;
    case 4: {
        std::string error;
        (void)nn::verifyServerIdentity(text, {{"sha-256", "AA:BB"}}, 1'800'000'000, error);
        break;
    }
    }
    return 0;
}
