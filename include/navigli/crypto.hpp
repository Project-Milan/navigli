// The Bedrock login crypto (OpenSSL 3): P-384 keys, ES384 JSON Web Tokens (the login chain, the
// client-data token, the server's handshake token), the ECDH shared secret, and the per-direction
// packet cipher: AES-256 in CTR mode keyed by
// SHA-256(salt || ECDH secret), IV = key[0..12] || 00 00 00 02, each payload trailed by an 8-byte
// checksum = SHA-256(LE64 counter || payload || key)[0..8], the counter per direction.
#pragma once
#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;

namespace navigli {

std::string base64Encode(const std::string& data, bool url = false);
std::optional<std::string> base64Decode(const std::string& text, bool url = false);
std::string sha256(const std::string& data);

// An elliptic-curve key pair or public key: P-384 (secp384r1) for the game login, P-256 for the
// Xbox Live request-signing proof key.
class EcKey {
public:
    static EcKey generate();     // P-384
    static EcKey generateP256(); // the Xbox Live proof key
    // A private key saved by privatePem (the cached credentials).
    static std::optional<EcKey> fromPrivatePem(const std::string& pem);
    // From a SubjectPublicKeyInfo DER (the JWT "x5u" header, base64-decoded).
    static std::optional<EcKey> fromPublicDer(const std::string& der);
    // From a public point's affine coordinates (a JWK's "x" / "y", raw big-endian): P-384 when each
    // is 48 bytes, P-256 when 32.
    static std::optional<EcKey> fromPublicXY(const std::string& x, const std::string& y);

    EcKey() = default;
    EcKey(EcKey&&) noexcept;
    EcKey& operator=(EcKey&&) noexcept;
    ~EcKey();

    bool valid() const { return mKey != nullptr; }
    std::string publicDer() const;           // SubjectPublicKeyInfo DER
    std::string publicDerBase64() const { return base64Encode(publicDer()); } // the x5u value
    std::string sharedSecret(const EcKey& peer) const; // ECDH (48 bytes)
    std::string signEs384(const std::string& message) const; // JWS raw R||S (96 bytes)
    bool verifyEs384(const std::string& message, const std::string& rs) const;
    std::string signEs256(const std::string& message) const; // raw R||S (64 bytes), P-256 keys
    bool verifyEs256(const std::string& message, const std::string& rs) const;
    std::string privatePem() const;                           // PKCS#8 PEM
    // The public point's affine coordinates, each padded to the curve size (JWK "x" / "y").
    std::pair<std::string, std::string> publicXY() const;

private:
    explicit EcKey(EVP_PKEY* k) : mKey(k) {}
    std::string signRaw(const std::string& message, bool sha384, int half) const;
    bool verifyRaw(const std::string& message, const std::string& rs, bool sha384, int half) const;
    EVP_PKEY* mKey = nullptr;
};

struct Jwt {
    nlohmann::json header, payload;
    std::string signingInput; // base64url(header) "." base64url(payload)
    std::string signature;    // raw R||S
    static std::optional<Jwt> parse(const std::string& token);
    // Verify against the key named by the header's x5u.
    bool verifySelf() const;
};

// ES384 compact JWS: base64url(header).base64url(payload).base64url(R||S).
std::string signJwt(const EcKey& key, const nlohmann::json& header, const nlohmann::json& payload);

// One direction of the packet cipher.
class PacketCipher {
public:
    PacketCipher();
    ~PacketCipher();
    PacketCipher(const PacketCipher&) = delete;
    PacketCipher& operator=(const PacketCipher&) = delete;

    void init(const std::string& key32); // AES-256-CTR, IV = key[0..12] || 00000002
    bool enabled() const { return mEnabled; }
    // Append the checksum and encrypt (send direction).
    std::string encrypt(const std::string& payload);
    // Decrypt and verify + strip the checksum (receive direction); nullopt on a bad checksum.
    std::optional<std::string> decrypt(const std::string& data);

private:
    std::string checksum(const std::string& payload, uint64_t counter) const;
    EVP_CIPHER_CTX* mCtx = nullptr;
    std::string mKey;
    uint64_t mCounter = 0;
    bool mEnabled = false;
};

// SHA-256(salt || secret): the 32-byte packet key both peers derive.
inline std::string deriveSessionKey(const std::string& salt, const std::string& secret) {
    return sha256(salt + secret);
}

} // namespace navigli
