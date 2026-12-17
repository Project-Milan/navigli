#include "navigli/credentials.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <fstream>
#include <sstream>

namespace navigli {

namespace {
// A JWT's payload without verifying it (the server verifies; we only read our own claims).
nlohmann::json jwtPayload(const std::string& token) {
    size_t a = token.find('.'), b = token.find('.', a + 1);
    if (a == std::string::npos || b == std::string::npos) return {};
    auto raw = base64Decode(token.substr(a + 1, b - a - 1), true);
    if (!raw) return {};
    return nlohmann::json::parse(*raw, nullptr, false);
}
} // namespace

std::string Credentials::chainRootPublicKey() const {
    if (chain.empty()) return {};

    const std::optional<Jwt> first = Jwt::parse(chain.front());
    if (!first || !first->header.is_object()) return {};

    return first->header.value("x5u", std::string());
}

void Credentials::readClaims() {
    expires = 0;
    auto noteExp = [&](const nlohmann::json& p) {
        if (p.is_object() && p.contains("exp") && p["exp"].is_number()) {
            int64_t e = p["exp"].get<int64_t>();
            expires = expires == 0 ? e : std::min(expires, e);
        }
    };
    for (const std::string& link : chain) {
        nlohmann::json p = jwtPayload(link);
        noteExp(p);
        if (p.is_object() && p.contains("extraData")) {
            const nlohmann::json& d = p["extraData"];
            displayName = d.value("displayName", displayName);
            xuid = d.value("XUID", xuid);
            identity = d.value("identity", identity);
            titleId = d.value("titleId", titleId);
        }
    }
    if (!token.empty()) {
        nlohmann::json p = jwtPayload(token);
        noteExp(p);
        if (p.is_object()) {
            if (xuid.empty()) xuid = p.value("xid", "");
            if (displayName.empty()) displayName = p.value("xname", "");
        }
    }
}

std::string Credentials::serialize() const {
    nlohmann::json j = {
        {"privateKey", key.privatePem()},
        {"chain", chain},
        {"token", token},
        {"displayName", displayName},
        {"xuid", xuid},
        {"identity", identity},
        {"titleId", titleId},
        {"expires", expires},
        {"deviceOS", static_cast<int>(deviceOs)},
        {"deviceModel", deviceModel},
    };
    return j.dump(2);
}

std::optional<Credentials> Credentials::parse(const std::string& text) {
    nlohmann::json j = nlohmann::json::parse(text, nullptr, false);
    if (!j.is_object() || !j.contains("privateKey") || !j.contains("chain")) return std::nullopt;
    auto key = EcKey::fromPrivatePem(j.value("privateKey", ""));
    if (!key) return std::nullopt;
    Credentials c;
    c.key = std::move(*key);
    c.chain = j["chain"].get<std::vector<std::string>>();
    c.token = j.value("token", "");
    c.deviceOs = static_cast<DeviceOs>(j.value("deviceOS", static_cast<int>(DeviceOs::Unknown)));
    c.deviceModel = j.value("deviceModel", "");
    c.readClaims();
    return c;
}

bool Credentials::save(const std::string& path) const {
    size_t slash = path.rfind('/');
    if (slash != std::string::npos && slash > 0) ::mkdir(path.substr(0, slash).c_str(), 0700);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << serialize();
    f.close();
    ::chmod(path.c_str(), 0600);
    return static_cast<bool>(f);
}

std::optional<Credentials> Credentials::load(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::nullopt;
    std::stringstream ss;
    ss << f.rdbuf();
    return parse(ss.str());
}

} // namespace navigli
