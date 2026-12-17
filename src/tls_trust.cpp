#include "navigli/tls_trust.hpp"

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE && defined(CPPHTTPLIB_OPENSSL_SUPPORT)
#include <Security/Security.h>
#include <openssl/x509.h>
#define BEDROCK_TLS_SECTRUST 1
#endif

namespace navigli {

#ifdef BEDROCK_TLS_SECTRUST
namespace {

// The peer's chain (leaf first) as SecCertificates, evaluated with SecPolicyCreateSSL(server, host).
bool evaluateWithSecTrust(SSL* ssl, const std::string& host) {
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
    if (!chain) return false;
    CFMutableArrayRef certs = CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks);
    for (int i = 0; i < sk_X509_num(chain); ++i) {
        unsigned char* der = nullptr;
        const int n = i2d_X509(sk_X509_value(chain, i), &der);
        if (n <= 0) continue;
        CFDataRef data = CFDataCreate(nullptr, der, n);
        OPENSSL_free(der);
        if (SecCertificateRef cert = SecCertificateCreateWithData(nullptr, data)) {
            CFArrayAppendValue(certs, cert);
            CFRelease(cert);
        }
        CFRelease(data);
    }
    CFStringRef hostName = CFStringCreateWithCString(nullptr, host.c_str(), kCFStringEncodingUTF8);
    SecPolicyRef policy = SecPolicyCreateSSL(true, hostName);
    SecTrustRef trust = nullptr;
    bool trusted = false;
    if (CFArrayGetCount(certs) > 0 && SecTrustCreateWithCertificates(certs, policy, &trust) == errSecSuccess)
        trusted = SecTrustEvaluateWithError(trust, nullptr);
    if (trust) CFRelease(trust);
    CFRelease(policy);
    CFRelease(hostName);
    CFRelease(certs);
    return trusted;
}

} // namespace
#endif

void usePlatformTrust(httplib::Client& client, const std::string& host) {
#ifdef BEDROCK_TLS_SECTRUST
    client.set_server_certificate_verifier([host](SSL* ssl) { return evaluateWithSecTrust(ssl, host); });
#else
    (void)client, (void)host;
#endif
}

} // namespace navigli
