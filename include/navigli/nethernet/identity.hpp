// NetherNet identity assertions: the session-level a=identity line both SDPs carry. Its value is
// base64 of {"assertion": "<{fingerprints, token} as a JSON string>", "idp": {domain, protocol:
// "default"}}. The token is a JWT whose "cpk" claim is a public key; "fingerprints" is a detached
// JWS, signed with that key's private half, over the SDP's DTLS fingerprints as canonical JSON —
// proof that the token's holder made the certificate the connection is about to use.
//
// The client's token is the multiplayer token from the auth service, or offline a self-signed ES384
// one; either way its cpk is the key the Login packet goes on to claim. The server's token is
// self-signed with a long-lived operator key, which the client pins on first use over plain HTTP.
#pragma once
#include "navigli/crypto.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace navigli::nethernet {

// The issuer the client names for its token (and offline, for its self-signed one).
inline constexpr const char* kAuthorizationDomain = "https://authorization.franchise.minecraft-services.net/";

struct Fingerprint {
    std::string algorithm; // "sha-256"
    std::string digest;    // "AA:BB:..."
};

// {"fingerprint":[{"algorithm":"sha-256","digest":"AA:BB:..."}]}: keys sorted, no whitespace.
std::string fingerprintPayload(const std::vector<Fingerprint>& fingerprints);
// base64url(header) ".." base64url(signature), the payload left out; ES384 for a P-384 key, ES256 for P-256.
std::string signFingerprints(const EcKey& key, const std::vector<Fingerprint>& fingerprints);
bool verifyFingerprints(const EcKey& key, const std::string& jws, const std::vector<Fingerprint>& fingerprints);

// The offline client token: ES384, x5u = the key's DER, cpk = the same (base64), valid for a minute.
std::string selfSignedToken(const EcKey& key, int64_t nowSeconds);

// The a=identity value for an SDP whose certificate has `fingerprints`.
std::string makeIdentity(const EcKey& key, const std::string& token, const std::string& domain,
                         const std::vector<Fingerprint>& fingerprints);

// The other side's identity, once its assertion checked out.
struct PeerIdentity {
    EcKey key;               // its cpk
    std::string keyDer;      // SubjectPublicKeyInfo DER of it (what pins are made of)
    std::string domain;      // idp.domain — untrusted display text
    std::string issuer;      // the token's "iss", if any — untrusted display text
};
// Read and check a server's a=identity value against the answer's fingerprints: the envelope, the
// cpk (a JWK object or a base64 DER string), the token's self-signature, the fingerprint JWS, and
// its expiry. `error` says what failed.
std::optional<PeerIdentity> verifyServerIdentity(const std::string& attributeValue,
                                                 const std::vector<Fingerprint>& fingerprints, int64_t nowSeconds,
                                                 std::string& error);

// SHA-256 of a key's DER as colon-separated hex: what a player compares out of band.
std::string keyFingerprint(const std::string& keyDer);

} // namespace navigli::nethernet
