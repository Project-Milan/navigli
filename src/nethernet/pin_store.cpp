#include "navigli/nethernet/pin_store.hpp"

#include "navigli/log.hpp"

#include <nlohmann/json.hpp>

#include <sys/stat.h>

#include <fstream>

namespace navigli::nethernet {

PinStore::PinStore(std::string path) : mPath(std::move(path)) {
    if (mPath.empty()) return;

    std::ifstream f(mPath, std::ios::binary);
    if (!f) return;
    try {
        const nlohmann::json j = nlohmann::json::parse(f);
        for (const auto& [key, v] : j.items())
            mPins[key] =
                Pin{v.value("host", ""), v.value("domain", ""), v.value("first_seen", static_cast<int64_t>(0))};
    } catch (const std::exception& e) {
        PORTA_WARN(kLog, "NetherNet pins {} unreadable: {}", mPath, e.what());
    }
}

bool PinStore::add(const std::string& keyFingerprint, Pin pin) {
    mPins[keyFingerprint] = std::move(pin);
    if (mPath.empty()) return true;

    nlohmann::json j = nlohmann::json::object();
    for (const auto& [key, p] : mPins) j[key] = {{"host", p.host}, {"domain", p.domain}, {"first_seen", p.firstSeen}};
    const size_t slash = mPath.rfind('/');
    if (slash != std::string::npos && slash > 0) ::mkdir(mPath.substr(0, slash).c_str(), 0700);
    std::ofstream f(mPath, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << j.dump(2);
    f.close();
    ::chmod(mPath.c_str(), 0600);
    return static_cast<bool>(f);
}

} // namespace navigli::nethernet
