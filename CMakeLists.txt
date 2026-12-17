cmake_minimum_required(VERSION 3.20)
project(navigli VERSION 0.1.0 LANGUAGES C CXX)

# Tests build only when navigli is the top-level project, not when it is pulled into another build.
option(NAVIGLI_BUILD_TESTS "Build navigli's tests" ${PROJECT_IS_TOP_LEVEL})
option(NAVIGLI_BUILD_EXAMPLES "Build navigli's example programs" ${PROJECT_IS_TOP_LEVEL})

# libFuzzer targets (fuzz/): everything, the dependencies included, is built with coverage
# instrumentation and with ASan and UBSan, so this is a build directory of its own. It needs a clang
# that ships libFuzzer (Apple's does not).
option(NAVIGLI_FUZZ "Build the libFuzzer targets in fuzz/" OFF)
if(NAVIGLI_FUZZ)
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=fuzzer-no-link,address,undefined)
endif()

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
    # One of its sources uses std::transform without including <algorithm>, which a newer libc++ no
    # longer brings in by accident.
    if(NOT MSVC)
        target_compile_options(datachannel-static PRIVATE -include algorithm)
    endif()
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

if(NAVIGLI_BUILD_EXAMPLES)
    add_executable(navigli-join examples/join.cpp)
    target_link_libraries(navigli-join PRIVATE navigli::navigli)
endif()

# --- fuzz: what a server sends, into the readers (fuzz/README.md). ---
if(NAVIGLI_FUZZ)
    enable_testing()

    # The replay tests below run each target once over freshly written seeds, the past findings
    # tracked in fuzz/corpus, and whatever local corpus sits beside them: no fuzzing.
    add_executable(make_seeds fuzz/make_seeds.cpp)
    target_link_libraries(make_seeds PRIVATE navigli::navigli)
    add_test(NAME fuzz_seeds COMMAND make_seeds ${CMAKE_CURRENT_BINARY_DIR}/seeds)
    set_tests_properties(fuzz_seeds PROPERTIES FIXTURES_SETUP fuzz_seeds)

    foreach(target session batch nbt nethernet)
        add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
        target_link_libraries(fuzz_${target} PRIVATE navigli::navigli)
        target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)

        set(corpus ${CMAKE_CURRENT_BINARY_DIR}/seeds/${target})
        if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target})
            list(APPEND corpus ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target})
        endif()
        add_test(NAME fuzz_${target}_corpus COMMAND fuzz_${target} -runs=0 -timeout=10 -rss_limit_mb=4096 ${corpus})
        set_tests_properties(fuzz_${target}_corpus PROPERTIES FIXTURES_REQUIRED fuzz_seeds)
    endforeach()
endif()
