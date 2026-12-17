// NetherNet message framing. Every data-channel message starts with one byte: how many more
// messages complete this one (0 = the last, or the only). A batch larger than the peer's SCTP
// message size minus that byte goes out as several messages counting down to 0, at most 255 of them
// — on the reliable channel only; the unreliable channel's header is always 0.
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace navigli::nethernet {

// What both sides advertise (a=max-message-size): 256 KiB per SCTP message.
inline constexpr size_t kMaxMessageSize = 262144;
inline constexpr size_t kMaxSegments = 255;

// The messages carrying `batch`, each at most `maxMessageSize` bytes (header included). Empty when it
// would take more than kMaxSegments, when maxMessageSize leaves no room for data, or for no data.
std::vector<std::string> splitMessage(const std::string& batch, size_t maxMessageSize = kMaxMessageSize);

// Rebuilds batches from one channel's messages, in arrival order.
class Reassembler {
public:
    enum class Result { Pending, Complete, Error };
    explicit Reassembler(bool reliable = true) : mReliable(reliable) {}

    // Complete: take() has the batch. Error: the stream can't be trusted any more (error() says why);
    // the connection should close.
    Result feed(std::span<const uint8_t> message);
    std::string take() { return std::move(mData); }
    const std::string& error() const { return mError; }

private:
    bool mReliable;
    bool mPending = false;     // inside a multi-message batch
    uint8_t mRemaining = 0;    // the last header seen while pending
    std::string mData, mError;
};

} // namespace navigli::nethernet
