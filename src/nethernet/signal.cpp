#include "navigli/nethernet/signal.hpp"

#include <array>
#include <limits>

namespace navigli::nethernet {

namespace {

constexpr std::array<const char*, 38> kErrorNames = {
    "None",
    "DestinationNotLoggedIn",
    "NegotiationTimeout",
    "WrongTransportVersion",
    "FailedToCreatePeerConnection",
    "ICE",
    "ConnectRequest",
    "ConnectResponse",
    "CandidateAdd",
    "InactivityTimeout",
    "FailedToCreateOffer",
    "FailedToCreateAnswer",
    "FailedToSetLocalDescription",
    "FailedToSetRemoteDescription",
    "NegotiationTimeoutWaitingForResponse",
    "NegotiationTimeoutWaitingForAccept",
    "IncomingConnectionIgnored",
    "SignalingParsingFailure",
    "SignalingUnknownError",
    "SignalingUnicastMessageDeliveryFailed",
    "SignalingBroadcastDeliveryFailed",
    "SignalingMessageDeliveryFailed",
    "SignalingTurnAuthFailed",
    "SignalingFallbackToBestEffortDelivery",
    "NoSignalingChannel",
    "NotLoggedIn",
    "SignalingFailedToSend",
    "RelayServerConfigurationResultFailure",
    "RelayServerConfigurationResultParsingErrorNoURLs",
    "RelayServerConfigurationResultParsingErrorNoCreds",
    "RelayServerConfigurationResultParsingErrorNoServers",
    "RelayServerConfigurationResultParsingErrorNoExpiration",
    "DataChannelClosed",
    "InternalErrorJSONSerialization",
    "InvalidArgument",
    "GenericFailure",
    "FailedToCreateIdentityAssertion",
    "IdentityNotAllowed",
};

constexpr std::array<std::pair<Signal::Type, std::string_view>, 4> kTypes = {{
    {Signal::Type::Offer, "CONNECTREQUEST"},
    {Signal::Type::Answer, "CONNECTRESPONSE"},
    {Signal::Type::Candidate, "CANDIDATEADD"},
    {Signal::Type::Error, "CONNECTERROR"},
}};

} // namespace

std::string errorCodeName(int32_t code) {
    if (code >= 0 && static_cast<size_t>(code) < kErrorNames.size()) return kErrorNames.at(static_cast<size_t>(code));
    return "error " + std::to_string(code);
}

std::optional<uint64_t> parseDecimalPrefix(std::string_view text) {
    uint64_t v = 0;
    size_t i = 0;
    for (; i < text.size() && text[i] >= '0' && text[i] <= '9'; ++i) {
        const uint64_t digit = static_cast<uint64_t>(text[i] - '0');
        if (v > (std::numeric_limits<uint64_t>::max() - digit) / 10) return std::nullopt;
        v = v * 10 + digit;
    }
    if (i == 0) return std::nullopt;
    return v;
}

std::optional<int32_t> parseErrorCode(std::string_view text) {
    const bool negative = !text.empty() && text.front() == '-';
    auto v = parseDecimalPrefix(negative ? text.substr(1) : text);
    if (!v) return std::nullopt;
    const uint64_t limit = negative ? static_cast<uint64_t>(std::numeric_limits<int32_t>::max()) + 1
                                    : static_cast<uint64_t>(std::numeric_limits<int32_t>::max());
    if (*v > limit) return std::nullopt;
    return negative ? static_cast<int32_t>(-static_cast<int64_t>(*v)) : static_cast<int32_t>(*v);
}

const char* signalTypeName(Signal::Type t) {
    for (const auto& [type, name] : kTypes)
        if (type == t) return name.data();
    return "?";
}

std::optional<Signal> Signal::parse(std::string_view text) {
    const size_t a = text.find(' ');
    if (a == std::string_view::npos) return std::nullopt;
    const size_t b = text.find(' ', a + 1);
    if (b == std::string_view::npos) return std::nullopt;
    Signal s;
    const std::string_view type = text.substr(0, a);
    bool known = false;
    for (const auto& [t, name] : kTypes)
        if (name == type) {
            s.type = t;
            known = true;
        }
    if (!known) return std::nullopt;
    auto id = parseDecimalPrefix(text.substr(a + 1, b - a - 1));
    if (!id) return std::nullopt;
    s.connectionId = *id;
    s.data = std::string(text.substr(b + 1));
    if (s.type == Type::Error && !parseErrorCode(s.data)) return std::nullopt;
    return s;
}

std::string Signal::format() const {
    return std::string(signalTypeName(type)) + ' ' + std::to_string(connectionId) + ' ' + data;
}

} // namespace navigli::nethernet
