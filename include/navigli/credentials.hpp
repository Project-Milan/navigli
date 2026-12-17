// Online-mode login credentials: issued once, by whatever signs the player in, and reused by every
// connection until they expire. This library reads, stores and presents them; it does not issue them. Both
// server-checked parts are bound to one P-384 client key, so the key travels with them:
//   chain  the Mojang identity chain (multiplayer.minecraft.net/authentication: Mojang-signed links
//          carrying the XUID, gamertag and our identityPublicKey); the client prepends one link of
//          its own, signed by this key, that names the Mojang root key as its identityPublicKey.
//   token  the OpenID multiplayer token (authorization.franchise.minecraft-services.net, RS256,
//          audience api://auth-minecraft-services/multiplayer, `cpk` = our public key), the login's
//          "Token" field — what protocol 944+ servers verify.
#pragma once
#include "navigli/crypto.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace navigli {

// The platform a login names in its client data (DeviceOS). A server checks it against the platform
// the credentials were issued for. The values are the protocol's; the gaps are platforms it no
// longer lists.
enum class DeviceOs : int {
    Unknown = -1,
    Android = 1,
    Ios = 2,
    MacOs = 3,
    FireOs = 4,
    Windows = 8,
    DedicatedServer = 9,
    PlayStation = 11,
    NintendoSwitch = 12,
    Xbox = 13,
    Linux = 15,
};

struct Credentials {
    EcKey key; // P-384, bound into chain + token; also the ECDH key of the session
    std::vector<std::string> chain;
    std::string token;
    std::string displayName, xuid, identity, titleId;
    int64_t expires = 0; // unix seconds: the earliest exp across chain + token
    // The platform the credentials were issued for and a device model that fits it, as whoever issued
    // them states: the login presents both, and a server refuses a pair that does not match the token.
    DeviceOs deviceOs = DeviceOs::Unknown;
    std::string deviceModel;

    // Fill displayName / xuid / identity / titleId / expires from the chain + token.
    void readClaims();
    bool expired(int64_t now) const { return expires != 0 && now >= expires; }
    // The public key that signed the first chain link, as that link names it (its x5u header): what
    // the client's own link vouches for at login. Empty without a readable chain.
    std::string chainRootPublicKey() const;

    std::string serialize() const;
    static std::optional<Credentials> parse(const std::string& json);
    bool save(const std::string& path) const; // written 0600
    static std::optional<Credentials> load(const std::string& path);
};

} // namespace navigli
