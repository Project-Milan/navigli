// HTTPS certificate checks against the platform's trust store. OpenSSL verifies a server against its
// own CA store, which a desktop OpenSSL finds on disk but a statically linked one inside an iOS app
// doesn't have — every HTTPS request would fail verification there. On iOS this hands the server's
// chain to Security.framework instead (SecTrust with an SSL policy for the host name); elsewhere it
// leaves OpenSSL's own check in place.
#pragma once
#include <httplib.h>

#include <string>

namespace navigli {

// Install the platform's certificate check on a cpp-httplib client talking to `host`.
void usePlatformTrust(httplib::Client& client, const std::string& host);

} // namespace navigli
