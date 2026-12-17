// The Login packet's payload and the key exchange that follows it.
#include "navigli/session.hpp"

#include "porta/binary_stream.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdio>
#include <random>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

namespace navigli {
namespace {

// The platform this was built for, as a login names it (a server refuses one it doesn't know).
constexpr DeviceOs buildDeviceOs() {
#if defined(_WIN32)
    return DeviceOs::Windows;
#elif defined(__ANDROID__)
    return DeviceOs::Android;
#elif defined(__APPLE__) && TARGET_OS_IPHONE
    return DeviceOs::Ios;
#elif defined(__APPLE__)
    return DeviceOs::MacOs;
#else
    return DeviceOs::Linux;
#endif
}

std::string uuid4() {
    std::random_device rd;
    std::mt19937_64 g(rd());
    uint64_t a = g(), b = g();
    a = (a & 0xFFFFFFFFFFFF0FFFull) | 0x0000000000004000ull;
    b = (b & 0x3FFFFFFFFFFFFFFFull) | 0x8000000000000000ull;
    char s[40];
    std::snprintf(s, sizeof s, "%08x-%04x-%04x-%04x-%012llx", static_cast<unsigned>(a >> 32),
                  static_cast<unsigned>((a >> 16) & 0xFFFF), static_cast<unsigned>(a & 0xFFFF),
                  static_cast<unsigned>(b >> 48), (b & 0xFFFFFFFFFFFFull));
    return s;
}

int64_t nowSeconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string le32(uint32_t v) { return std::string(reinterpret_cast<const char*>(&v), 4); }

// What a character-creator skin carries besides its image: a two-frame face, one piece, one tint.
void addPersonaData(nlohmann::json& clientData) {
    constexpr int kFaceWidthPx = 32;
    constexpr int kFaceHeightPx = 64; // two 32 x 32 frames
    constexpr int kFaceAnimation = 1;
    constexpr int kBlinking = 1;
    const std::string face(static_cast<size_t>(kFaceWidthPx) * kFaceHeightPx * 4, '\x7f');
    clientData["PersonaSkin"] = true;
    clientData["AnimatedImageData"] = nlohmann::json::array({{{"AnimationExpression", kBlinking},
                                                              {"Frames", 2.0},
                                                              {"Image", base64Encode(face)},
                                                              {"ImageHeight", kFaceHeightPx},
                                                              {"ImageWidth", kFaceWidthPx},
                                                              {"Type", kFaceAnimation}}});
    clientData["PersonaPieces"] = nlohmann::json::array({{{"IsDefault", true},
                                                          {"PackId", "00000000-0000-0000-0000-000000000000"},
                                                          {"PieceId", "8f96d1f8-e9bb-40d2-acc8-eb79746c5d7c"},
                                                          {"PieceType", "persona_hair"},
                                                          {"ProductId", ""}}});
    clientData["PieceTintColors"] = nlohmann::json::array(
        {{{"Colors", nlohmann::json::array({"#ff8b5a2b", "#0", "#0", "#0"})}, {"PieceType", "persona_hair"}}});
}

} // namespace

std::string Session::buildLoginPayload(const EcKey& key, const LoginRequest& login) {
    const std::string& name = login.displayName;
    const std::string& address = login.serverAddress;
    const std::string& xuid = login.xuid;
    const Credentials* creds = login.credentials;
    const LoginSkin* loginSkin = login.skin;
    const DeviceOs offlineDeviceOs = login.deviceOs == DeviceOs::Unknown ? buildDeviceOs() : login.deviceOs;

    const std::string pub = key.publicDerBase64();
    const nlohmann::json header = {{"alg", "ES384"}, {"x5u", pub}};
    const int64_t now = nowSeconds();
    const std::string identity = login.identity.empty() ? uuid4() : login.identity;

    nlohmann::json chain = nlohmann::json::array();
    int authenticationType = 2; // 0 full, 1 guest, 2 self-signed
    std::string token;
    if (creds) {
        // Our link vouches for the key that signed the issued chain; the issued links carry the identity.
        chain.push_back(
            signJwt(key, header, {{"certificateAuthority", true}, {"identityPublicKey", creds->chainRootPublicKey()}}));
        for (const std::string& link : creds->chain) chain.push_back(link);
        authenticationType = 0;
        token = creds->token;
    } else {
        // Offline: no certificate links; the identity travels in a multiplayer token of the online
        // shape, signed by the client's own key (which it also names as the session's public key).
        chain.push_back("");
        token = signJwt(key, header,
                        {{"exp", now + 6 * 3600},
                         {"nbf", now - 6 * 3600},
                         {"aud", "api://auth-minecraft-services/multiplayer"},
                         {"ipt", ""},
                         {"mid", ""},
                         {"tid", ""},
                         {"cpk", pub},
                         {"xid", xuid},
                         {"xname", name},
                         {"leguuid", identity}});
    }
    nlohmann::json certificate = {{"chain", chain}};
    nlohmann::json request = {
        {"AuthenticationType", authenticationType}, {"Certificate", certificate.dump()}, {"Token", token}};
    const std::string requestJson = request.dump();

    // Client data (skin, device, input): the given skin (else a plain 64x64 one) and desktop defaults.
    const bool given = loginSkin && loginSkin->width > 0 && loginSkin->height > 0 &&
                       loginSkin->rgba.size() == static_cast<size_t>(loginSkin->width) * loginSkin->height * 4;
    std::string skin = given ? loginSkin->rgba : std::string(64 * 64 * 4, '\0');
    if (!given)
        for (size_t i = 0; i < skin.size(); i += 4) {
            skin[i] = static_cast<char>(0x6e);
            skin[i + 1] = static_cast<char>(0x8b);
            skin[i + 2] = static_cast<char>(0x3d);
            skin[i + 3] = static_cast<char>(0xff);
        }
    const bool slim = given && loginSkin->slim;
    const int skinW = given ? loginSkin->width : 64, skinH = given ? loginSkin->height : 64;
    const bool ownGeometry = given && !loginSkin->geometry.empty() && !loginSkin->resourcePatch.empty();
    const bool isPersona = given && loginSkin->isPersona;
    const std::string resourcePatch = ownGeometry ? loginSkin->resourcePatch
                                      : slim      ? R"({"geometry":{"default":"geometry.humanoid.customSlim"}})"
                                                  : R"({"geometry":{"default":"geometry.humanoid.custom"}})";
    nlohmann::json clientData = {
        {"AnimatedImageData", nlohmann::json::array()},
        {"ArmSize", slim ? "slim" : "wide"},
        {"CapeData", ""},
        {"CapeId", ""},
        {"CapeImageHeight", 0},
        {"CapeImageWidth", 0},
        {"CapeOnClassicSkin", false},
        {"ClientEditorConnectionIntent", 0},
        {"ClientIsEditorCapable", false},
        {"ClientRandomId", static_cast<int64_t>(std::random_device{}())},
        {"CompatibleWithClientSideChunkGen", false},
        {"CurrentInputMode", 1},
        {"DefaultInputMode", 1},
        {"DeviceId", uuid4()},
        {"DeviceModel", creds ? creds->deviceModel : login.deviceModel}, // online: must fit the platform
        {"DeviceOS",
         static_cast<int>(creds ? creds->deviceOs : offlineDeviceOs)}, // online: must match the token's platform
        {"FilterProfanity", false},
        {"GameVersion", kMinecraftVersion},
        {"GraphicsMode", 1},
        {"GuiScale", 0},
        {"IsEditorMode", false},
        {"IsPartyLeader", false},
        {"LanguageCode", "en_US"},
        {"MaxViewDistance", 16},
        {"MemoryTier", 0},
        {"OverrideSkin", false},
        {"PartyId", ""},
        {"PersonaPieces", nlohmann::json::array()},
        {"PersonaSkin", false},
        {"PieceTintColors", nlohmann::json::array()},
        {"PlatformOfflineId", ""},
        {"PlatformOnlineId", ""},
        {"PlatformType", 0},
        {"PlatformUserId", ""},
        {"PlayFabId", ""},
        {"PremiumSkin", false},
        {"ProfileHash", ""},
        {"SelfSignedId", uuid4()},
        {"ServerAddress", address},
        {"SkinAnimationData", ""},
        {"SkinColor", "#0"},
        {"SkinData", base64Encode(skin)},
        {"SkinGeometryData", base64Encode(ownGeometry ? loginSkin->geometry : std::string())},
        {"SkinGeometryDataEngineVersion", base64Encode("0.0.0")},
        {"SkinId", identity + ".Custom"},
        {"SkinImageHeight", skinH},
        {"SkinImageWidth", skinW},
        {"SkinResourcePatch", base64Encode(resourcePatch)},
        {"ThirdPartyName", name},
        {"ThirdPartyNameOnly", false},
        {"TrustedSkin", false},
        {"UIProfile", 0},
    };
    if (isPersona) addPersonaData(clientData);
    const std::string clientJwt = signJwt(key, header, clientData);

    // The connection request: two little-endian length-prefixed blobs.
    std::string connectionRequest = le32(static_cast<uint32_t>(requestJson.size())) + requestJson +
                                    le32(static_cast<uint32_t>(clientJwt.size())) + clientJwt;
    porta::BinaryStream s;
    s.writeSignedBigEndianInt(kNetworkProtocolVersion); // Client Network Version (BE)
    s.writeString(connectionRequest);                     // Connection Request
    return s.take();
}

std::string Session::sessionKeyFromHandshake(const EcKey& clientKey, const std::string& token) {
    auto jwt = Jwt::parse(token);
    if (!jwt || !jwt->verifySelf()) return {};
    auto der = base64Decode(jwt->header["x5u"].get<std::string>());
    auto salt = jwt->payload.contains("salt") ? base64Decode(jwt->payload["salt"].get<std::string>()) : std::nullopt;
    if (!der || !salt) return {};
    auto serverKey = EcKey::fromPublicDer(*der);
    if (!serverKey) return {};
    std::string secret = clientKey.sharedSecret(*serverKey);
    if (secret.empty()) return {};
    return deriveSessionKey(*salt, secret);
}

} // namespace navigli
