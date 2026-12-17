#include "navigli/crypto.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>

namespace navigli {

std::string base64Encode(const std::string& data, bool url) {
    std::string out(4 * ((data.size() + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                            reinterpret_cast<const unsigned char*>(data.data()), static_cast<int>(data.size()));
    out.resize(static_cast<size_t>(n));
    if (url) {
        for (char& c : out) c = c == '+' ? '-' : (c == '/' ? '_' : c);
        while (!out.empty() && out.back() == '=') out.pop_back();
    }
    return out;
}

std::optional<std::string> base64Decode(const std::string& text, bool url) {
    std::string in = text;
    if (url)
        for (char& c : in) c = c == '-' ? '+' : (c == '_' ? '/' : c);
    while (in.size() % 4) in.push_back('=');
    std::string out(in.size() / 4 * 3, '\0');
    int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                            reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size()));
    if (n < 0) return std::nullopt;
    // EVP_DecodeBlock counts the padding bytes; drop them.
    size_t pad = 0;
    for (size_t i = in.size(); i > 0 && in[i - 1] == '='; --i) ++pad;
    if (pad > 2 || static_cast<size_t>(n) < pad) return std::nullopt; // ("=", "==="...: not base64)
    out.resize(static_cast<size_t>(n) - pad);
    return out;
}

std::string sha256(const std::string& data) {
    unsigned char md[32];
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr);
    return std::string(reinterpret_cast<char*>(md), len);
}

// ---- EcKey ----

EcKey EcKey::generate() { return EcKey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp384r1")); }
EcKey EcKey::generateP256() { return EcKey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1")); }

std::optional<EcKey> EcKey::fromPrivatePem(const std::string& pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY* k = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!k) return std::nullopt;
    return EcKey(k);
}

std::string EcKey::privatePem() const {
    BIO* bio = BIO_new(BIO_s_mem());
    std::string out;
    if (PEM_write_bio_PKCS8PrivateKey(bio, mKey, nullptr, nullptr, 0, nullptr, nullptr) > 0) {
        char* data = nullptr;
        long n = BIO_get_mem_data(bio, &data);
        out.assign(data, static_cast<size_t>(n));
    }
    BIO_free(bio);
    return out;
}

std::pair<std::string, std::string> EcKey::publicXY() const {
    BIGNUM *x = nullptr, *y = nullptr;
    std::pair<std::string, std::string> out;
    const int size = (EVP_PKEY_get_bits(mKey) + 7) / 8;
    if (EVP_PKEY_get_bn_param(mKey, OSSL_PKEY_PARAM_EC_PUB_X, &x) > 0 &&
        EVP_PKEY_get_bn_param(mKey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) > 0) {
        out.first.resize(static_cast<size_t>(size));
        out.second.resize(static_cast<size_t>(size));
        BN_bn2binpad(x, reinterpret_cast<unsigned char*>(out.first.data()), size);
        BN_bn2binpad(y, reinterpret_cast<unsigned char*>(out.second.data()), size);
    }
    BN_free(x);
    BN_free(y);
    return out;
}

std::optional<EcKey> EcKey::fromPublicDer(const std::string& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    EVP_PKEY* k = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
    if (!k) return std::nullopt;
    return EcKey(k);
}

std::optional<EcKey> EcKey::fromPublicXY(const std::string& x, const std::string& y) {
    if (x.size() != y.size() || (x.size() != 48 && x.size() != 32)) return std::nullopt;
    char group[] = "secp384r1";
    char groupP256[] = "prime256v1";
    std::string point = '\x04' + x + y; // uncompressed
    std::array<OSSL_PARAM, 3> params = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, x.size() == 48 ? group : groupP256, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    EVP_PKEY* k = nullptr;
    const bool ok =
        ctx && EVP_PKEY_fromdata_init(ctx) > 0 && EVP_PKEY_fromdata(ctx, &k, EVP_PKEY_PUBLIC_KEY, params.data()) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok || !k) return std::nullopt;
    return EcKey(k);
}

EcKey::EcKey(EcKey&& o) noexcept : mKey(o.mKey) { o.mKey = nullptr; }
EcKey& EcKey::operator=(EcKey&& o) noexcept {
    if (this != &o) {
        if (mKey) EVP_PKEY_free(mKey);
        mKey = o.mKey;
        o.mKey = nullptr;
    }
    return *this;
}
EcKey::~EcKey() {
    if (mKey) EVP_PKEY_free(mKey);
}

std::string EcKey::publicDer() const {
    unsigned char* buf = nullptr;
    int n = i2d_PUBKEY(mKey, &buf);
    if (n <= 0) return {};
    std::string out(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
    OPENSSL_free(buf);
    return out;
}

std::string EcKey::sharedSecret(const EcKey& peer) const {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(mKey, nullptr);
    std::string out;
    size_t len = 0;
    if (ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer.mKey) > 0 &&
        EVP_PKEY_derive(ctx, nullptr, &len) > 0) {
        out.resize(len);
        if (EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), &len) <= 0) out.clear();
        else out.resize(len);
    }
    EVP_PKEY_CTX_free(ctx);
    return out;
}

std::string EcKey::signEs384(const std::string& message) const { return signRaw(message, true, 48); }
std::string EcKey::signEs256(const std::string& message) const { return signRaw(message, false, 32); }

std::string EcKey::signRaw(const std::string& message, bool sha384, int half) const {
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    std::string der;
    size_t len = 0;
    if (EVP_DigestSignInit(md, nullptr, sha384 ? EVP_sha384() : EVP_sha256(), nullptr, mKey) > 0 &&
        EVP_DigestSign(md, nullptr, &len, reinterpret_cast<const unsigned char*>(message.data()), message.size()) > 0) {
        der.resize(len);
        if (EVP_DigestSign(md, reinterpret_cast<unsigned char*>(der.data()), &len,
                           reinterpret_cast<const unsigned char*>(message.data()), message.size()) > 0)
            der.resize(len);
        else der.clear();
    }
    EVP_MD_CTX_free(md);
    if (der.empty()) return {};
    // DER ECDSA-Sig-Value -> JWS raw R||S (half + half bytes).
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
    if (!sig) return {};
    const BIGNUM *r = nullptr, *s = nullptr;
    ECDSA_SIG_get0(sig, &r, &s);
    std::string raw(static_cast<size_t>(half) * 2, '\0');
    BN_bn2binpad(r, reinterpret_cast<unsigned char*>(&raw[0]), half);
    BN_bn2binpad(s, reinterpret_cast<unsigned char*>(&raw[static_cast<size_t>(half)]), half);
    ECDSA_SIG_free(sig);
    return raw;
}

bool EcKey::verifyEs384(const std::string& message, const std::string& rs) const {
    return verifyRaw(message, rs, true, 48);
}
bool EcKey::verifyEs256(const std::string& message, const std::string& rs) const {
    return verifyRaw(message, rs, false, 32);
}

bool EcKey::verifyRaw(const std::string& message, const std::string& rs, bool sha384, int half) const {
    if (rs.size() != static_cast<size_t>(half) * 2) return false;
    ECDSA_SIG* sig = ECDSA_SIG_new();
    BIGNUM* r = BN_bin2bn(reinterpret_cast<const unsigned char*>(rs.data()), half, nullptr);
    BIGNUM* s = BN_bin2bn(reinterpret_cast<const unsigned char*>(&rs[static_cast<size_t>(half)]), half, nullptr);
    ECDSA_SIG_set0(sig, r, s);
    unsigned char* der = nullptr;
    int derLen = i2d_ECDSA_SIG(sig, &der);
    ECDSA_SIG_free(sig);
    if (derLen <= 0) return false;
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    bool ok = EVP_DigestVerifyInit(md, nullptr, sha384 ? EVP_sha384() : EVP_sha256(), nullptr, mKey) > 0 &&
              EVP_DigestVerify(md, der, static_cast<size_t>(derLen),
                               reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1;
    EVP_MD_CTX_free(md);
    OPENSSL_free(der);
    return ok;
}

// ---- JWT ----

std::optional<Jwt> Jwt::parse(const std::string& token) {
    size_t a = token.find('.');
    size_t b = a == std::string::npos ? a : token.find('.', a + 1);
    if (b == std::string::npos) return std::nullopt;
    auto h = base64Decode(token.substr(0, a), true);
    auto p = base64Decode(token.substr(a + 1, b - a - 1), true);
    auto s = base64Decode(token.substr(b + 1), true);
    if (!h || !p || !s) return std::nullopt;
    Jwt j;
    try {
        j.header = nlohmann::json::parse(*h);
        j.payload = nlohmann::json::parse(*p);
    } catch (...) {
        return std::nullopt;
    }
    j.signingInput = token.substr(0, b);
    j.signature = *s;
    return j;
}

bool Jwt::verifySelf() const {
    if (!header.contains("x5u")) return false;
    auto der = base64Decode(header["x5u"].get<std::string>());
    if (!der) return false;
    auto key = EcKey::fromPublicDer(*der);
    return key && key->verifyEs384(signingInput, signature);
}

std::string signJwt(const EcKey& key, const nlohmann::json& header, const nlohmann::json& payload) {
    std::string input = base64Encode(header.dump(), true) + "." + base64Encode(payload.dump(), true);
    return input + "." + base64Encode(key.signEs384(input), true);
}

// ---- PacketCipher ----

PacketCipher::PacketCipher() : mCtx(EVP_CIPHER_CTX_new()) {}
PacketCipher::~PacketCipher() { EVP_CIPHER_CTX_free(mCtx); }

void PacketCipher::init(const std::string& key32) {
    if (key32.size() != 32) return; // AES-256 reads 32 key bytes: anything else stays unencrypted (and fails)
    mKey = key32;
    std::array<unsigned char, 16> iv{}; // the key's first 12 bytes, then the counter 0x00000002
    std::copy_n(key32.begin(), 12, iv.begin());
    iv[15] = 2;
    EVP_EncryptInit_ex(mCtx, EVP_aes_256_ctr(), nullptr, reinterpret_cast<const unsigned char*>(key32.data()),
                       iv.data());
    mCounter = 0;
    mEnabled = true;
}

std::string PacketCipher::checksum(const std::string& payload, uint64_t counter) const {
    std::string in;
    in.append(reinterpret_cast<const char*>(&counter), 8); // little-endian counter
    in += payload;
    in += mKey;
    return sha256(in).substr(0, 8);
}

std::string PacketCipher::encrypt(const std::string& payload) {
    std::string plain = payload + checksum(payload, mCounter++);
    std::string out(plain.size(), '\0');
    int n = 0;
    EVP_EncryptUpdate(mCtx, reinterpret_cast<unsigned char*>(out.data()), &n,
                      reinterpret_cast<const unsigned char*>(plain.data()), static_cast<int>(plain.size()));
    return out;
}

std::optional<std::string> PacketCipher::decrypt(const std::string& data) {
    if (data.size() < 8) return std::nullopt;
    std::string plain(data.size(), '\0');
    int n = 0;
    // CTR is symmetric: the encrypt context decrypts the stream.
    EVP_EncryptUpdate(mCtx, reinterpret_cast<unsigned char*>(plain.data()), &n,
                      reinterpret_cast<const unsigned char*>(data.data()), static_cast<int>(data.size()));
    std::string payload = plain.substr(0, plain.size() - 8);
    if (plain.substr(plain.size() - 8) != checksum(payload, mCounter++)) return std::nullopt;
    return payload;
}

} // namespace navigli
