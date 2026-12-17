// libFuzzer target: one batch (as a server sends it before NetworkSettings turns compression on)
// into a never-connected Session. The session's whole receive path: the batch split, each packet's
// header, and its own handling of the login, resource pack and spawn packets.
#include "navigli/session.hpp"
#include "porta/log.hpp"

#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <string>

namespace {
navigli::Session::Config gConfig;
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    porta::log::setLevel(porta::log::Level::Off);

    // Completed pack downloads are cached: into a scratch directory of this run's.
    static char directory[] = "/tmp/navigli-fuzz-packs-XXXXXX";
    if (!mkdtemp(directory)) std::abort();
    gConfig.packCacheDir = directory;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    navigli::Session session;
    session.configureOffline(gConfig);
    session.receiveBatch(std::string(reinterpret_cast<const char*>(data), size));
    return 0;
}
