// NetherNet signals: the text messages that negotiate a WebRTC connection before it exists, carried
// by whatever signaling channel the join uses (LAN discovery messages; the HTTP join endpoint carries
// the offer and answer SDPs bare). Each is "TYPE CONNECTIONID DATA": an offer (the client's SDP), an
// answer (the server's SDP), one ICE candidate, or an error code. Numeric fields are read as their
// leading decimal digits (no sign, no whitespace), as the game reads them.
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace navigli::nethernet {

// The reasons a negotiation fails, as both sides send them in an error signal.
enum class ErrorCode : int32_t {
    None = 0,
    DestinationNotLoggedIn,
    NegotiationTimeout,
    WrongTransportVersion,
    FailedToCreatePeerConnection,
    Ice,
    ConnectRequest,
    ConnectResponse,
    CandidateAdd,
    InactivityTimeout,
    FailedToCreateOffer,
    FailedToCreateAnswer,
    FailedToSetLocalDescription,
    FailedToSetRemoteDescription,
    NegotiationTimeoutWaitingForResponse,
    NegotiationTimeoutWaitingForAccept,
    IncomingConnectionIgnored,
    SignalingParsingFailure,
    SignalingUnknownError,
    SignalingUnicastMessageDeliveryFailed,
    SignalingBroadcastDeliveryFailed,
    SignalingMessageDeliveryFailed,
    SignalingTurnAuthFailed,
    SignalingFallbackToBestEffortDelivery,
    NoSignalingChannel,
    NotLoggedIn,
    SignalingFailedToSend,
    RelayServerConfigurationResultFailure,
    RelayServerConfigurationResultParsingErrorNoUrls,
    RelayServerConfigurationResultParsingErrorNoCreds,
    RelayServerConfigurationResultParsingErrorNoServers,
    RelayServerConfigurationResultParsingErrorNoExpiration,
    DataChannelClosed,
    InternalErrorJsonSerialization,
    InvalidArgument,
    GenericFailure,
    FailedToCreateIdentityAssertion,
    IdentityNotAllowed, // the remote identity token or its fingerprint assertion failed validation
};
// "IdentityNotAllowed" etc.; "error <n>" for a code past the list.
std::string errorCodeName(int32_t code);

// Read the leading decimal digits of `text` as a number; nullopt when there are none or they
// overflow. Trailing text is ignored. An error code may also start with '-' (a signed 32-bit value).
std::optional<uint64_t> parseDecimalPrefix(std::string_view text);
std::optional<int32_t> parseErrorCode(std::string_view text);

struct Signal {
    enum class Type { Offer, Answer, Candidate, Error };
    Type type = Type::Offer;
    uint64_t connectionId = 0;
    std::string data;

    // nullopt on an unknown type, a missing field, or (for an error) an unreadable code.
    static std::optional<Signal> parse(std::string_view text);
    std::string format() const;
};
const char* signalTypeName(Signal::Type t); // "CONNECTREQUEST" ...

} // namespace navigli::nethernet
