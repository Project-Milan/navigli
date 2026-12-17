#include "navigli/nethernet/identity.hpp"

#include <format>

namespace navigli::nethernet {

namespace {

// A token / JWS may be this far past its expiry and still count (clocks drift).
constexpr int64_t kExpirySkewSeconds = 60;

const char* algFor(const EcKey& key) { return key.publicXY().first.size() == 32 ? "ES256" : "ES384"; }

bool verifyAlg(const EcKey& key, const std::string& alg, const std::string& input, const std::string& sig) {
    if (alg == "ES384") return key.verifyEs384(input, sig);
    if (alg == "ES256") return key.verifyEs256(input, sig);
    return false;
}

// A cpk claim: a JWK object ({kty: EC, x, y}) or a base64 SubjectPublicKeyInfo DER string.
std::optional<EcKey> keyFromCpk(const nlohmann::json& cpk) {
    if (cpk.is_string()) {
        auto der = base64Decode(cpk.get<std::string>());
        return der ? EcKey::fromPublicDer(*der) : std::nullopt;
    }
    if (cpk.is_object() && cpk.value("kty", "") == "EC" && cpk.contains("x") && cpk.contains("y") &&
        cpk["x"].is_string() && cpk["y"].is_string()) {
        auto x = base64Decode(cpk["x"].get<std::string>(), true);
        auto y = base64Decode(cpk["y"].get<std::string>(), true);
        return x && y ? EcKey::fromPublicXY(*x, *y) : std::nullopt;
    }
    return std::nullopt;
}

} // namespace

std::string fingerprintPayload(const std::vector<Fingerprint>& fingerprints) {
    nlohmann::json list = nlohmann::json::array();
    for (const Fingerprint& f : fingerprints) list.push_back({{"algorithm", f.algorithm}, {"digest", f.digest}});
    // nlohmann's object keys are sorted and dump() adds no whitespace: the canonical form.
    return nlohmann::json{{"fingerprint", list}}.dump();
}

std::string signFingerprints(const EcKey& key, const std::vector<Fingerprint>& fingerprints) {
    const std::string header = base64Encode(nlohmann::json{{"alg", algFor(key)}}.dump(), true);
    const std::string input = header + "." + base64Encode(fingerprintPayload(fingerprints), true);
    const std::string sig = algFor(key) == std::string_view("ES256") ? key.signEs256(input) : key.signEs384(input);
    return header + ".." + base64Encode(sig, true);
}

bool verifyFingerprints(const EcKey& key, const std::string& jws, const std::vector<Fingerprint>& fingerprints) {
    const size_t a = jws.find('.');
    if (a == std::string::npos || jws.compare(a, 2, "..") != 0 || jws.find('.', a + 2) != std::string::npos)
        return false;
    auto header = base64Decode(jws.substr(0, a), true);
    auto sig = base64Decode(jws.substr(a + 2), true);
    if (!header || !sig) return false;
    std::string alg;
    try {
        alg = nlohmann::json::parse(*header).value("alg", "");
    } catch (...) {
        return false;
    }
    const std::string input = jws.substr(0, a) + "." + base64Encode(fingerprintPayload(fingerprints), true);
    return verifyAlg(key, alg, input, *sig);
}

std::string selfSignedToken(const EcKey& key, int64_t nowSeconds) {
    const std::string der = key.publicDerBase64();
    return signJwt(key, {{"alg", "ES384"}, {"x5u", der}},
                   {{"cpk", der}, {"exp", nowSeconds + 60}, {"iat", nowSeconds}});
}

std::string makeIdentity(const EcKey& key, const std::string& token, const std::string& domain,
                         const std::vector<Fingerprint>& fingerprints) {
    const nlohmann::json assertion = {{"fingerprints", signFingerprints(key, fingerprints)}, {"token", token}};
    const nlohmann::json envelope = {{"assertion", assertion.dump()},
                                     {"idp", {{"domain", domain}, {"protocol", "default"}}}};
    return base64Encode(envelope.dump());
}

std::optional<PeerIdentity> verifyServerIdentity(const std::string& attributeValue,
                                                 const std::vector<Fingerprint>& fingerprints, int64_t nowSeconds,
                                                 std::string& error) {
    auto decoded = base64Decode(attributeValue);
    if (!decoded) {
        error = "identity is not base64";
        return std::nullopt;
    }
    std::string token, jws, domain;
    try {
        const nlohmann::json envelope = nlohmann::json::parse(*decoded);
        const nlohmann::json& idp = envelope.at("idp");
        if (idp.value("protocol", "") != "default") {
            error = "identity protocol is not \"default\"";
            return std::nullopt;
        }
        domain = idp.value("domain", "");
        const nlohmann::json assertion = nlohmann::json::parse(envelope.at("assertion").get<std::string>());
        token = assertion.at("token").get<std::string>();
        jws = assertion.at("fingerprints").get<std::string>();
    } catch (const std::exception& e) {
        error = std::format("malformed identity: {}", e.what());
        return std::nullopt;
    }
    auto jwt = Jwt::parse(token);
    if (!jwt || !jwt->payload.is_object() || !jwt->payload.contains("cpk")) {
        error = "identity token has no cpk";
        return std::nullopt;
    }
    auto key = keyFromCpk(jwt->payload["cpk"]);
    if (!key) {
        error = "identity token's cpk is not an EC public key";
        return std::nullopt;
    }
    if (!verifyAlg(*key, jwt->header.value("alg", ""), jwt->signingInput, jwt->signature)) {
        error = "identity token is not signed by its cpk";
        return std::nullopt;
    }
    if (!verifyFingerprints(*key, jws, fingerprints)) {
        error = "identity does not sign the answer's DTLS fingerprints";
        return std::nullopt;
    }
    if (jwt->payload.contains("exp") && jwt->payload["exp"].is_number() &&
        jwt->payload["exp"].get<int64_t>() + kExpirySkewSeconds < nowSeconds) {
        error = "identity token has expired";
        return std::nullopt;
    }
    PeerIdentity out;
    out.keyDer = key->publicDer();
    out.key = std::move(*key);
    out.domain = std::move(domain);
    if (jwt->payload.contains("iss") && jwt->payload["iss"].is_string()) out.issuer = jwt->payload["iss"];
    return out;
}

std::string keyFingerprint(const std::string& keyDer) {
    std::string out;
    for (unsigned char c : sha256(keyDer)) {
        if (!out.empty()) out += ':';
        out += std::format("{:02X}", c);
    }
    return out;
}

} // namespace navigli::nethernet
