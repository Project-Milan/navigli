// The NetherNet trust-on-first-use store: the server keys a player has accepted for joins whose
// signaling went over plain HTTP (over HTTPS the certificate vouches for the server instead). Trust
// is the key's, not the address's: an operator's servers share one key and are trusted together.
// A JSON file, {"<key fingerprint>": {"host", "domain", "first_seen"}}, written 0600.
#pragma once
#include <cstdint>
#include <map>
#include <string>

namespace navigli::nethernet {

class PinStore {
public:
    struct Pin {
        std::string host, domain;
        int64_t firstSeen = 0; // unix seconds
    };
    // Reads the file at `path` if there is one. With an empty path nothing is read or written: the
    // pins last as long as the store.
    explicit PinStore(std::string path);
    bool contains(const std::string& keyFingerprint) const { return mPins.contains(keyFingerprint); }
    // Record the key and write the file; false when it can't be written.
    bool add(const std::string& keyFingerprint, Pin pin);
    const std::map<std::string, Pin>& pins() const { return mPins; }

private:
    std::string mPath;
    std::map<std::string, Pin> mPins;
};

} // namespace navigli::nethernet
