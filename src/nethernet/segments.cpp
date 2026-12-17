#include "navigli/nethernet/segments.hpp"

#include <algorithm>
#include <format>

namespace navigli::nethernet {

std::vector<std::string> splitMessage(const std::string& batch, size_t maxMessageSize) {
    std::vector<std::string> out;
    if (maxMessageSize < 2 || batch.empty()) return out; // (a message with no data is malformed)
    const size_t chunk = maxMessageSize - 1;
    const size_t count = (batch.size() + chunk - 1) / chunk;
    if (count > kMaxSegments) return out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const size_t start = i * chunk;
        std::string m(1, static_cast<char>(count - 1 - i));
        m.append(batch, start, std::min(chunk, batch.size() - start));
        out.push_back(std::move(m));
    }
    return out;
}

Reassembler::Result Reassembler::feed(std::span<const uint8_t> message) {
    if (message.size() < 2) {
        mError = std::format("message of {} bytes (no data after the header)", message.size());
        return Result::Error;
    }
    const uint8_t remaining = message.front();
    if (!mReliable && remaining != 0) {
        mError = std::format("segment header {} on the unreliable channel", remaining);
        return Result::Error;
    }
    if (mPending && remaining != mRemaining - 1) {
        mError = std::format("segment header {} after {} (expected {})", remaining, mRemaining, mRemaining - 1);
        return Result::Error;
    }
    const std::span<const uint8_t> data = message.subspan(1);
    mData.append(data.begin(), data.end());
    mRemaining = remaining;
    mPending = remaining > 0;
    return mPending ? Result::Pending : Result::Complete;
}

} // namespace navigli::nethernet
