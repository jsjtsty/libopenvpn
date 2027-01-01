cmake_minimum_required(VERSION 3.24)

project(libopenvpn VERSION 0.1.2 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if (APPLE)
    if (NOT CMAKE_OSX_DEPLOYMENT_TARGET)
        set(CMAKE_OSX_DEPLOYMENT_TARGET 14.0 CACHE STRING "Minimum macOS version" FORCE)
    endif ()

    # One architecture per build tree; scripts/build.sh combines them with lipo.
    if (CMAKE_OSX_ARCHITECTURES)
        list(LENGTH CMAKE_OSX_ARCHITECTURES arch_count)
        if (arch_count GREATER 1)
            message(FATAL_ERROR "Build one architecture at a time; use scripts/build.sh for universal binaries")
        endif ()
        set(LIBOPENVPN_ARCH ${CMAKE_OSX_ARCHITECTURES})
    else ()
        set(LIBOPENVPN_ARCH ${CMAKE_HOST_SYSTEM_PROCESSOR})
    endif ()
elseif (WIN32)
    if (CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(LIBOPENVPN_ARCH x64)
    else ()
        set(LIBOPENVPN_ARCH x86)
    endif ()
    if (MSVC)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif ()
else ()
    set(LIBOPENVPN_ARCH ${CMAKE_SYSTEM_PROCESSOR})
endif ()

set(OPENVPN3_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/openvpn3)
set(LIBOPENVPN_DEPS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/build/deps/${LIBOPENVPN_ARCH}
    CACHE PATH "Prefix produced by scripts/build-deps.sh / build-deps.ps1")

if (NOT EXISTS ${OPENVPN3_DIR}/client/ovpncli.hpp)
    message(FATAL_ERROR "openvpn3 submodule missing; run: git submodule update --init")
endif ()
if (WIN32)
    if (NOT EXISTS ${LIBOPENVPN_DEPS_DIR}/lib/libssl.lib)
        message(FATAL_ERROR "Dependencies missing in ${LIBOPENVPN_DEPS_DIR}; run: scripts/build-deps.ps1")
    endif ()
else ()
    if (NOT EXISTS ${LIBOPENVPN_DEPS_DIR}/lib/libssl.a)
        message(FATAL_ERROR "Dependencies missing in ${LIBOPENVPN_DEPS_DIR}; run: scripts/build-deps.sh --arch ${LIBOPENVPN_ARCH}")
    endif ()
endif ()

if (APPLE)
    find_library(CORE_FOUNDATION CoreFoundation REQUIRED)
    find_library(CORE_SERVICES CoreServices REQUIRED)
    find_library(IOKIT IOKit REQUIRED)
    find_library(SYSTEM_CONFIGURATION SystemConfiguration REQUIRED)
    find_library(SECURITY Security REQUIRED)
    set(LIBOPENVPN_PLATFORM_LIBS
        ${CORE_FOUNDATION}
        ${CORE_SERVICES}
        ${IOKIT}
        ${SYSTEM_CONFIGURATION}
        ${SECURITY}
    )
elseif (WIN32)
    set(LIBOPENVPN_PLATFORM_LIBS
        ws2_32
        iphlpapi
        crypt32
        bcrypt
        rpcrt4
        fwpuclnt
        wininet
        advapi32
        setupapi
        cfgmgr32
        ole32
        oleaut32
        wtsapi32
    )
else ()
    find_package(Threads REQUIRED)
    set(LIBOPENVPN_PLATFORM_LIBS Threads::Threads ${CMAKE_DL_LIBS})
endif ()

# lwIP, staged by scripts/build-deps.sh / build-deps.ps1, is the IP stack of the proxy mode.
set(LWIP_SRC ${LIBOPENVPN_DEPS_DIR}/lwip/src)
if (NOT EXISTS ${LWIP_SRC}/core/tcp.c)
    message(FATAL_ERROR "lwIP missing in ${LIBOPENVPN_DEPS_DIR}; run scripts/build-deps.sh or scripts/build-deps.ps1")
endif ()
set(LWIP_SOURCES)
foreach (name init def dns inet_chksum ip mem memp netif pbuf raw stats sys tcp tcp_in tcp_out timeouts udp)
    list(APPEND LWIP_SOURCES ${LWIP_SRC}/core/${name}.c)
endforeach ()
foreach (name icmp ip4 ip4_addr ip4_frag)
    list(APPEND LWIP_SOURCES ${LWIP_SRC}/core/ipv4/${name}.c)
endforeach ()
foreach (name icmp6 inet6 ip6 ip6_addr ip6_frag nd6)
    list(APPEND LWIP_SOURCES ${LWIP_SRC}/core/ipv6/${name}.c)
endforeach ()
if (MSVC)
    set_source_files_properties(${LWIP_SOURCES} PROPERTIES COMPILE_OPTIONS "/w")
else ()
    set_source_files_properties(${LWIP_SOURCES} PROPERTIES COMPILE_OPTIONS "-w")
endif ()

add_library(libopenvpn STATIC
    src/libopenvpn.cpp
    src/proxy_backend.cpp
    src/openvpn3/session.cpp
    src/proxy/engine.cpp
    src/proxy/dns_resolver.cpp
    src/proxy/netstack.cpp
    src/proxy/proxy_server.cpp
    ${LWIP_SOURCES}
    ${OPENVPN3_DIR}/openvpn/crypto/data_epoch.cpp
)
set_target_properties(libopenvpn PROPERTIES OUTPUT_NAME openvpn)
target_include_directories(libopenvpn
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${OPENVPN3_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/src/proxy/port
        ${LWIP_SRC}/include
)
# Patched asio must come before any other copy.
target_include_directories(libopenvpn SYSTEM BEFORE PRIVATE ${LIBOPENVPN_DEPS_DIR}/include)
target_compile_definitions(libopenvpn PRIVATE
    ASIO_STANDALONE
    USE_ASIO
    USE_OPENSSL
    HAVE_LZ4
    LIBOPENVPN_VERSION="${PROJECT_VERSION}"
)
if (WIN32)
    target_compile_definitions(libopenvpn PRIVATE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _WIN32_WINNT=0x0A00
        _CRT_SECURE_NO_WARNINGS
    )
endif ()
if (MSVC)
    target_compile_options(libopenvpn PRIVATE
        /W4 /utf-8 /bigobj /Zc:__cplusplus
    )
else ()
    target_compile_options(libopenvpn PRIVATE
        -Wall -Wsign-compare -Wnon-virtual-dtor -Wno-enum-enum-conversion
    )
endif ()
if (WIN32)
    target_link_libraries(libopenvpn PUBLIC
        $<$<CONFIG:Debug>:${LIBOPENVPN_DEPS_DIR}/debug/lib/libssl.lib>
        $<$<NOT:$<CONFIG:Debug>>:${LIBOPENVPN_DEPS_DIR}/lib/libssl.lib>
        $<$<CONFIG:Debug>:${LIBOPENVPN_DEPS_DIR}/debug/lib/libcrypto.lib>
        $<$<NOT:$<CONFIG:Debug>>:${LIBOPENVPN_DEPS_DIR}/lib/libcrypto.lib>
        $<$<CONFIG:Debug>:${LIBOPENVPN_DEPS_DIR}/debug/lib/lz4.lib>
        $<$<NOT:$<CONFIG:Debug>>:${LIBOPENVPN_DEPS_DIR}/lib/lz4.lib>
        ${LIBOPENVPN_PLATFORM_LIBS}
    )
else ()
    target_link_libraries(libopenvpn PUBLIC
        ${LIBOPENVPN_DEPS_DIR}/lib/libssl.a
        ${LIBOPENVPN_DEPS_DIR}/lib/libcrypto.a
        ${LIBOPENVPN_DEPS_DIR}/lib/liblz4.a
        ${LIBOPENVPN_PLATFORM_LIBS}
    )
endif ()

if (APPLE)
    add_executable(nulopenconnect-helper
        helper/main.cpp
        helper/server.cpp
        helper/tunnel.cpp
        helper/async_log.cpp
        helper/sysproxy.cpp
    )
    target_include_directories(nulopenconnect-helper SYSTEM PRIVATE ${LIBOPENVPN_DEPS_DIR}/include)
    target_compile_definitions(nulopenconnect-helper PRIVATE
        HELPER_VERSION="${PROJECT_VERSION}"
    )
    target_compile_options(nulopenconnect-helper PRIVATE -Wall -Wextra)
    target_link_libraries(nulopenconnect-helper PRIVATE libopenvpn)

    install(TARGETS libopenvpn nulopenconnect-helper)
elseif (WIN32)
    add_executable(nulopenconnect-helper
        helper/main_win.cpp
        helper/server_win.cpp
        helper/tunnel.cpp
        helper/async_log.cpp
    )
    target_include_directories(nulopenconnect-helper SYSTEM PRIVATE ${LIBOPENVPN_DEPS_DIR}/include)
    target_compile_definitions(nulopenconnect-helper PRIVATE
        HELPER_VERSION="${PROJECT_VERSION}"
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _WIN32_WINNT=0x0A00
        _CRT_SECURE_NO_WARNINGS
    )
    if (MSVC)
        target_compile_options(nulopenconnect-helper PRIVATE /W4 /utf-8 /Zc:__cplusplus)
    endif ()
    target_link_libraries(nulopenconnect-helper PRIVATE libopenvpn advapi32 shell32)

    install(TARGETS libopenvpn nulopenconnect-helper)
else ()
    install(TARGETS libopenvpn)
endif ()
install(FILES include/libopenvpn.h DESTINATION include)

add_executable(ovpn-smoke tests/smoke.c)
target_link_libraries(ovpn-smoke PRIVATE libopenvpn)

include(CTest)
if (BUILD_TESTING)
    add_executable(proxy-tests tests/proxy_tests.cpp helper/async_log.cpp)
    target_include_directories(proxy-tests PRIVATE src helper)
    target_include_directories(proxy-tests SYSTEM PRIVATE ${LIBOPENVPN_DEPS_DIR}/include)
    target_compile_definitions(proxy-tests PRIVATE ASIO_STANDALONE)
    if (WIN32)
        target_compile_definitions(proxy-tests PRIVATE
            NOMINMAX
            WIN32_LEAN_AND_MEAN
            _WIN32_WINNT=0x0A00
            _CRT_SECURE_NO_WARNINGS
        )
    endif ()
    if (MSVC)
        target_compile_options(proxy-tests PRIVATE /W4 /utf-8 /Zc:__cplusplus)
    endif ()
    target_link_libraries(proxy-tests PRIVATE libopenvpn)
    add_test(NAME proxy COMMAND proxy-tests)
    set_tests_properties(proxy PROPERTIES TIMEOUT 60)
endif ()
