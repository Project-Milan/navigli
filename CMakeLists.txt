cmake_minimum_required(VERSION 3.20)
project(navigli VERSION 0.1.0 LANGUAGES C CXX)

# Tests build only when navigli is the top-level project, not when it is pulled into another build.
option(NAVIGLI_BUILD_TESTS "Build navigli's tests" ${PROJECT_IS_TOP_LEVEL})

# --- Dependencies. Each is fetched only when the including project has not already provided the
#     target, so a build that carries its own copy of one keeps using it. ---
include(FetchContent)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto SSL)
find_package(ZLIB REQUIRED)

if(NOT TARGET porta::porta)
    FetchContent_Declare(porta
        GIT_REPOSITORY https://github.com/Project-Milan/porta.git
        GIT_TAG d388b548d5297fefacf87b2de56e40ad1a57fdce)
    FetchContent_MakeAvailable(porta)
endif()

if(NOT TARGET nlohmann_json::nlohmann_json)
    FetchContent_Declare(nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
        URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(nlohmann_json)
endif()

if(NOT TARGET httplib::httplib)
    FetchContent_Declare(httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG v0.18.1)
    FetchContent_MakeAvailable(httplib)
endif()

# libdatachannel: WebRTC data channels (ICE, DTLS, SCTP) under the NetherNet transport. Static, with
# the media transport, WebSocket and the TURN server left out.
if(NOT TARGET LibDataChannel::LibDataChannelStatic)
    set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
    set(NO_MEDIA ON CACHE BOOL "" FORCE)
    set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
    set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
    set(NO_TESTS ON CACHE BOOL "" FORCE)
    set(NO_SERVER ON CACHE BOOL "" FORCE)
    set(BUILD_SHARED_DEPS_LIBS OFF CACHE BOOL "" FORCE)
    set(BUILD_SHARED_LIBS OFF)
    FetchContent_Declare(libdatachannel
        GIT_REPOSITORY https://github.com/paullouisageneau/libdatachannel.git
        GIT_TAG 6b1e2e620f1e37f0eafeee702eaea0043cb305fd # v0.24.6
        GIT_SUBMODULES deps/libjuice deps/usrsctp deps/plog
        EXCLUDE_FROM_ALL)
    FetchContent_MakeAvailable(libdatachannel)
endif()

add_library(navigli STATIC
    src/actor_packets.cpp
    src/batch.cpp
    src/credentials.cpp
    src/crypto.cpp
    src/game_packets.cpp
    src/item_stack_request.cpp
    src/nbt.cpp
    src/nethernet_transport.cpp
    src/packet_ids.cpp
    src/session.cpp
    src/session_login.cpp
    src/session_packs.cpp
    src/tls_trust.cpp
    src/nethernet/discovery.cpp
    src/nethernet/endpoint.cpp
    src/nethernet/identity.cpp
    src/nethernet/lan.cpp
    src/nethernet/pin_store.cpp
    src/nethernet/sdp.cpp
    src/nethernet/segments.cpp
    src/nethernet/signal.cpp)
add_library(navigli::navigli ALIAS navigli)
target_compile_features(navigli PUBLIC cxx_std_20)
target_include_directories(navigli PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                                          $<INSTALL_INTERFACE:include>)
target_compile_definitions(navigli PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(navigli
    PUBLIC porta::porta nlohmann_json::nlohmann_json OpenSSL::Crypto
    PRIVATE LibDataChannel::LibDataChannelStatic httplib::httplib OpenSSL::SSL ZLIB::ZLIB)
if(APPLE)
    # tls_trust checks certificates against the system's trust store on iOS.
    target_link_libraries(navigli PRIVATE "-framework Security" "-framework CoreFoundation")
endif()

if(MSVC)
    target_compile_options(navigli PRIVATE /W4)
else()
    target_compile_options(navigli PRIVATE -Wall -Wextra)
endif()

if(NAVIGLI_BUILD_TESTS)
    enable_testing()
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

    add_executable(wire_tests tests/wire_tests.cpp)
    target_link_libraries(wire_tests PRIVATE navigli::navigli)
    add_test(NAME wire_tests COMMAND wire_tests)

    add_executable(nethernet_tests tests/nethernet_tests.cpp)
    target_link_libraries(nethernet_tests PRIVATE navigli::navigli LibDataChannel::LibDataChannelStatic httplib::httplib)
    target_compile_definitions(nethernet_tests PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
    add_test(NAME nethernet_tests COMMAND nethernet_tests)
endif()
