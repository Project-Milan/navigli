// The area navigli logs to: "net". A program that declares its own area with that name shares it.
#pragma once
#include "porta/log.hpp"

namespace navigli {

inline const porta::log::Area kLog{"net"};

} // namespace navigli
