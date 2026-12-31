cmake_minimum_required(VERSION 3.20)
project(JustServer VERSION 0.0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Enforce Clang 23+ compiler (Zero Policy Warning: -Werror)
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "JustServer requires Clang 23+. Current compiler: ${CMAKE_CXX_COMPILER_ID}. "
                        "Use: cmake -DCMAKE_CXX_COMPILER=clang++-23 ..")
endif()
if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "23.0")
    message(FATAL_ERROR "JustServer requires Clang 23+. Found: ${CMAKE_CXX_COMPILER_VERSION}. "
                        "Get LLVM 23 from "
                        "https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.0")
endif()

# Strict warnings
add_compile_options(-Wall -Wextra -Wpedantic -Werror)

# ===== Sanitizer build =====
# Must be declared before any target so the flags apply to every target.
option(SANITIZE "Enable AddressSanitizer + UBSan" OFF)
option(SANITIZE_THREAD "Enable ThreadSanitizer (mutually exclusive with SANITIZE)" OFF)
option(COVERAGE "Enable source-based coverage instrumentation" OFF)
if(SANITIZE AND SANITIZE_THREAD)
    message(FATAL_ERROR "SANITIZE and SANITIZE_THREAD cannot be enabled together.")
endif()
if(SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
    message(STATUS "AddressSanitizer + UBSan enabled")
endif()
if(SANITIZE_THREAD)
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=thread)
    message(STATUS "ThreadSanitizer enabled")
endif()
if(COVERAGE)
    add_compile_options(-fprofile-instr-generate -fcoverage-mapping -g)
    add_link_options(-fprofile-instr-generate -fcoverage-mapping)
    message(STATUS "Source-based coverage enabled")
endif()

# ===== Release hardening =====
# Applied to optimized builds only (Release / RelWithDebInfo) and never to the
# instrumented builds: sanitizers and coverage bring their own runtime checks,
# and _FORTIFY_SOURCE on top of ASan produces false positives and warnings.
# The strict warning set above (-Wall -Wextra -Wpedantic -Werror) is untouched;
# every flag is probed first so an unsupported toolchain cannot break the build.
include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)

if(SANITIZE OR SANITIZE_THREAD OR COVERAGE OR BUILD_FUZZ)
    message(STATUS "Hardening flags skipped (instrumented build)")
else()
    set(JS_HARDENING_COMPILE_FLAGS "")
    set(JS_HARDENING_LINK_FLAGS "")

    foreach(flag -fstack-protector-strong -fPIE)
        string(MAKE_C_IDENTIFIER "JS_HAVE_CXX${flag}" flag_var)
        check_cxx_compiler_flag("${flag}" ${flag_var})
        if(${flag_var})
            list(APPEND JS_HARDENING_COMPILE_FLAGS "${flag}")
        endif()
    endforeach()

    foreach(flag -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
        string(MAKE_C_IDENTIFIER "JS_HAVE_LINK${flag}" flag_var)
        check_linker_flag(CXX "${flag}" ${flag_var})
        if(${flag_var})
            list(APPEND JS_HARDENING_LINK_FLAGS "${flag}")
        endif()
    endforeach()

    # _FORTIFY_SOURCE requires optimization; defining it at -O0 only emits
    # "_FORTIFY_SOURCE requires compiling with optimization" warnings, which
    # -Werror would turn into errors.
    add_compile_options(
        "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=2>")

    add_compile_options(
        "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:${JS_HARDENING_COMPILE_FLAGS}>")
    add_link_options(
        "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:${JS_HARDENING_LINK_FLAGS}>")

    message(STATUS "Hardening (optimized configs): "
                   "${JS_HARDENING_COMPILE_FLAGS} -D_FORTIFY_SOURCE=2 "
                   "${JS_HARDENING_LINK_FLAGS}")
endif()

# Use mold or lld linker if available
find_program(MOLD_LINKER "mold")
find_program(LLD_LINKER "ld.lld")
if(MOLD_LINKER)
    add_link_options("-fuse-ld=mold")
    message(STATUS "Using mold linker")
elseif(LLD_LINKER)
    add_link_options("-fuse-ld=lld")
    message(STATUS "Using lld linker")
endif()

find_package(Threads REQUIRED)

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Find zlib (gzip compression, gRPC message compression)
find_package(ZLIB REQUIRED)

# Find MaxMind DB (GeoIP)
find_library(MAXMINDDB_LIBRARY NAMES maxminddb)
find_path(MAXMINDDB_INCLUDE_DIR NAMES maxminddb.h)
if(NOT MAXMINDDB_LIBRARY OR NOT MAXMINDDB_INCLUDE_DIR)
    message(FATAL_ERROR "libmaxminddb not found. Install libmaxminddb-dev.")
endif()

# Find RE2
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(RE2 QUIET re2)
endif()
if(NOT RE2_FOUND)
    find_library(RE2_LIBRARIES NAMES re2)
    find_path(RE2_INCLUDE_DIRS NAMES re2/re2.h)
    if(RE2_LIBRARIES AND RE2_INCLUDE_DIRS)
        set(RE2_FOUND TRUE)
    else()
        message(FATAL_ERROR "RE2 library not found. Install re2-devel / libre2-dev.")
    endif()
endif()
message(STATUS "RE2 found: ${RE2_LIBRARIES}")

# Find liburing (io_uring)
if(PkgConfig_FOUND)
    pkg_check_modules(URING QUIET liburing)
endif()
if(NOT URING_FOUND)
    find_library(URING_LIBRARIES NAMES uring)
    find_path(URING_INCLUDE_DIRS NAMES liburing.h)
    if(URING_LIBRARIES AND URING_INCLUDE_DIRS)
        set(URING_FOUND TRUE)
    else()
        message(FATAL_ERROR "liburing not found. Install liburing-devel / liburing-dev.")
    endif()
endif()
message(STATUS "liburing found: ${URING_LIBRARIES}")

# Find Brotli
find_library(BROTLI_ENC_LIBRARY NAMES brotlienc)
find_library(BROTLI_DEC_LIBRARY NAMES brotlidec)
find_path(BROTLI_INCLUDE_DIRS NAMES brotli/encode.h)
if(BROTLI_ENC_LIBRARY AND BROTLI_DEC_LIBRARY AND BROTLI_INCLUDE_DIRS)
    set(BROTLI_FOUND TRUE)
    set(BROTLI_LIBRARIES ${BROTLI_ENC_LIBRARY} ${BROTLI_DEC_LIBRARY})
    message(STATUS "Brotli found: ${BROTLI_LIBRARIES}")
else()
    message(FATAL_ERROR "Brotli not found. Install brotli-devel / libbrotli-dev.")
endif()

# Find Zstd
find_library(ZSTD_LIBRARIES NAMES zstd)
find_path(ZSTD_INCLUDE_DIRS NAMES zstd.h)
if(ZSTD_LIBRARIES AND ZSTD_INCLUDE_DIRS)
    set(ZSTD_FOUND TRUE)
    message(STATUS "Zstd found: ${ZSTD_LIBRARIES}")
else()
    message(FATAL_ERROR "Zstd not found. Install libzstd-devel / libzstd-dev.")
endif()

# Find ngtcp2 (QUIC)
find_library(NGTCP2_LIBRARIES NAMES ngtcp2 HINTS /usr/local/lib64 /usr/local/lib)
find_path(NGTCP2_INCLUDE_DIRS NAMES ngtcp2/ngtcp2.h HINTS /usr/local/include)
if(NGTCP2_LIBRARIES AND NGTCP2_INCLUDE_DIRS)
    set(NGTCP2_FOUND TRUE)
    message(STATUS "ngtcp2 found: ${NGTCP2_LIBRARIES}")
else()
    message(FATAL_ERROR "ngtcp2 not found. Install libngtcp2-dev or build from https://github.com/ngtcp2/ngtcp2")
endif()

# Find ngtcp2 crypto backend (GnuTLS) -- provides the QUIC TLS 1.3 handshake
find_library(NGTCP2_CRYPTO_LIBRARIES NAMES ngtcp2_crypto_gnutls HINTS /usr/local/lib64 /usr/local/lib)
find_path(NGTCP2_CRYPTO_INCLUDE_DIRS NAMES ngtcp2/ngtcp2_crypto_gnutls.h HINTS /usr/local/include)
if(NGTCP2_CRYPTO_LIBRARIES AND NGTCP2_CRYPTO_INCLUDE_DIRS)
    message(STATUS "ngtcp2_crypto_gnutls found: ${NGTCP2_CRYPTO_LIBRARIES}")
else()
    message(FATAL_ERROR "ngtcp2_crypto_gnutls not found. Install libngtcp2-crypto-gnutls-dev "
                        "or build ngtcp2 with -DENABLE_GNUTLS=ON")
endif()

# Find GnuTLS (used only by the QUIC transport)
if(PkgConfig_FOUND)
    pkg_check_modules(GNUTLS QUIET gnutls)
endif()
if(NOT GNUTLS_FOUND)
    find_library(GNUTLS_LIBRARIES NAMES gnutls)
    find_path(GNUTLS_INCLUDE_DIRS NAMES gnutls/gnutls.h)
    if(GNUTLS_LIBRARIES AND GNUTLS_INCLUDE_DIRS)
        set(GNUTLS_FOUND TRUE)
    else()
        message(FATAL_ERROR "GnuTLS not found. Install gnutls-devel / libgnutls28-dev.")
    endif()
endif()
message(STATUS "GnuTLS found: ${GNUTLS_LIBRARIES}")

# Find nghttp3 (HTTP/3)
find_library(NGHTTP3_LIBRARIES NAMES nghttp3 HINTS /usr/local/lib64 /usr/local/lib)
find_path(NGHTTP3_INCLUDE_DIRS NAMES nghttp3/nghttp3.h HINTS /usr/local/include)
if(NGHTTP3_LIBRARIES AND NGHTTP3_INCLUDE_DIRS)
    set(NGHTTP3_FOUND TRUE)
    message(STATUS "nghttp3 found: ${NGHTTP3_LIBRARIES}")
else()
    message(FATAL_ERROR "nghttp3 not found. Install libnghttp3-dev or build from https://github.com/ngtcp2/nghttp3")
endif()

# Source files (everything except main.cpp goes into the core library,
# which is shared by the server binary and the unit tests)
set(JS_CORE_SOURCES
    # Original sources
    src/core/server.cpp
    src/core/worker.cpp
    src/core/worker_connection.cpp
    src/core/worker_upgrade.cpp
    src/core/worker_tunnels.cpp
    src/net/tls_context.cpp
    src/http/http_parser.cpp
    src/security/waf.cpp
    src/security/multipart.cpp
    src/security/ddos_guard.cpp
    src/http/file_handler.cpp
    src/net/fastcgi_client.cpp
    src/core/config.cpp
    src/core/config_values.cpp
    src/core/config_flat.cpp
    src/core/config_directives.cpp
    src/core/router.cpp
    src/core/logger.cpp
    src/core/access_log.cpp
    src/core/sd_notify.cpp
    src/core/admin_api.cpp
    src/core/sandbox.cpp
    src/core/metrics.cpp
    src/core/unicode.cpp
    src/http/http2_frames.cpp
    src/http/http2_hpack.cpp
    src/http/http2_session.cpp
    src/http/websocket.cpp
    src/http/grpc_handler.cpp

    # Stage 1: Core & I/O
    src/net/stream.cpp
    src/net/io_uring_loop.cpp

    # Stage 2: Transport & Crypto
    src/http/compression.cpp
    src/net/http_client.cpp
    src/security/acme_client.cpp
    src/security/acme_jose.cpp
    src/security/acme_protocol.cpp

    # Stage 3: Gateway & Balancer
    src/net/load_balancer.cpp
    src/http/cache.cpp
    src/http/response_cache.cpp
    src/net/proxy.cpp
    src/net/proxy_protocol.cpp
    src/core/tracing.cpp

    # Stage 4: WAF 2.0 / Zero Trust
    src/security/jwt_validator.cpp

    # Stage 5: Anti-Bot
    src/security/anti_bot.cpp
    src/security/mmdb_reader.cpp

    # HTTP/3 & QUIC
    src/http/http3.cpp
    src/http/http3_callbacks.cpp
    src/http/http3_tls.cpp

    # Stage 6: WASM Plugins
    src/plugins/wasm_interpreter.cpp
    src/plugins/wasm_decoder.cpp
    src/plugins/wasm_validator.cpp
    src/plugins/wasm_numeric.cpp
    src/plugins/wasm_exec.cpp
    src/plugins/wasm_host.cpp
    src/plugins/wasm_plugin.cpp
)

set(JS_INCLUDE_DIRS
    ${CMAKE_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIR}
    ${MAXMINDDB_INCLUDE_DIR}
    ${RE2_INCLUDE_DIRS}
    ${URING_INCLUDE_DIRS}
    ${BROTLI_INCLUDE_DIRS}
    ${ZSTD_INCLUDE_DIRS}
    ${NGTCP2_INCLUDE_DIRS}
    ${NGTCP2_CRYPTO_INCLUDE_DIRS}
    ${NGHTTP3_INCLUDE_DIRS}
    ${GNUTLS_INCLUDE_DIRS}
)

add_library(justserver_core STATIC ${JS_CORE_SOURCES})
target_compile_definitions(justserver_core PUBLIC JS_VERSION_STRING="${PROJECT_VERSION}")
target_include_directories(justserver_core PUBLIC ${JS_INCLUDE_DIRS})
target_link_libraries(justserver_core PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    ZLIB::ZLIB
    ${MAXMINDDB_LIBRARY}
    ${RE2_LIBRARIES}
    ${URING_LIBRARIES}
    ${BROTLI_LIBRARIES}
    ${ZSTD_LIBRARIES}
    ${NGTCP2_CRYPTO_LIBRARIES}
    ${NGTCP2_LIBRARIES}
    ${NGHTTP3_LIBRARIES}
    ${GNUTLS_LIBRARIES}
    Threads::Threads
)

add_executable(justserver src/main.cpp)
target_link_libraries(justserver PRIVATE justserver_core)

# Install target
include(GNUInstallDirs)
install(TARGETS justserver DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY www/ DESTINATION ${CMAKE_INSTALL_DATADIR}/justserver/www)
# The config always lives in /etc/justserver: that is the CLI default (-c) and the systemd unit's path.
install(FILES config/justserver.conf DESTINATION /etc/justserver)
install(FILES docs/justserver.8 DESTINATION ${CMAKE_INSTALL_MANDIR}/man8)
# The unit in deploy/ points at /usr/local/bin. Rewrite it at install time so that it
# matches the actual prefix (CPack installs with prefix /usr).
install(CODE "
    file(READ \"${CMAKE_SOURCE_DIR}/deploy/justserver.service\" unit)
    string(REPLACE \"/usr/local/bin/justserver\" \"\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/justserver\" unit \"\${unit}\")
    file(WRITE \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/lib/systemd/system/justserver.service\" \"\${unit}\")
    message(STATUS \"Installing: \$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/lib/systemd/system/justserver.service\")
")

# ===== Packaging (CPack: DEB and RPM) =====
set(CPACK_PACKAGE_NAME "justserver")
set(CPACK_PACKAGE_VENDOR "JustServer")
set(CPACK_PACKAGE_CONTACT "JustServer maintainers <maintainers@example.invalid>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "High-performance, security-focused web server (HTTP/1.1, HTTP/2, HTTP/3)")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_GENERATOR "DEB;RPM")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_STRIP_FILES ON)
# Keep administrator edits to the config across upgrades
file(WRITE ${CMAKE_BINARY_DIR}/cpack/conffiles "/etc/justserver/justserver.conf\n")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SECTION "httpd")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
# postinst creates the "justserver" system user the systemd unit runs as
configure_file(${CMAKE_SOURCE_DIR}/deploy/packaging/postinst ${CMAKE_BINARY_DIR}/cpack/postinst
               COPYONLY FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
               GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA ${CMAKE_BINARY_DIR}/cpack/conffiles ${CMAKE_BINARY_DIR}/cpack/postinst)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE ${CMAKE_BINARY_DIR}/cpack/postinst)
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "Proprietary")
set(CPACK_RPM_PACKAGE_GROUP "System Environment/Daemons")
set(CPACK_RPM_PACKAGE_AUTOREQ ON)
set(CPACK_RPM_USER_FILELIST "%config(noreplace) /etc/justserver/justserver.conf")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
    /etc /usr/lib/systemd /usr/lib/systemd/system /usr/share/man /usr/share/man/man8)
include(CPack)

# ===== Tests =====
option(BUILD_TESTS "Build unit tests" ON)
if(BUILD_TESTS)
    enable_testing()

    add_executable(justserver_tests
        tests/test_main.cpp
        tests/test_http_parser.cpp
        tests/test_waf.cpp
        tests/test_http2.cpp
        tests/test_unicode.cpp
        tests/test_websocket.cpp
        tests/test_grpc.cpp
        tests/test_arena.cpp
        tests/test_compression.cpp
        tests/test_cache.cpp
        tests/test_response_cache.cpp
        tests/test_proxy_protocol.cpp
        tests/test_load_balancer.cpp
        tests/test_jwt.cpp
        tests/test_anti_bot.cpp
        tests/test_tracing.cpp
        tests/test_geoip.cpp
        tests/test_http_client.cpp
        tests/test_tls.cpp
        tests/test_config.cpp
        tests/test_router.cpp
        tests/test_proxy.cpp
        tests/test_wasm.cpp
        tests/test_acme.cpp
        tests/test_http3.cpp
        tests/test_stream.cpp
        tests/test_reload.cpp
        tests/test_access_log.cpp
        tests/test_metrics.cpp
        tests/test_e2e.cpp
        tests/test_sd_notify.cpp
        tests/test_admin_api.cpp
        tests/test_ddos_guard.cpp
        tests/test_fastcgi_client.cpp
        tests/test_sandbox.cpp
        tests/test_file_handler.cpp
    )

    # Keep assert() active in every build type so the test suites really check something
    target_compile_options(justserver_tests PRIVATE -UNDEBUG)

    target_link_libraries(justserver_tests PRIVATE justserver_core)

    add_test(NAME unit_tests COMMAND justserver_tests)

    # Official WebAssembly core tests; see tests/spec/run_spec_tests.py.
    add_executable(wasm_spec_runner EXCLUDE_FROM_ALL tests/spec/spec_runner.cpp)
    target_link_libraries(wasm_spec_runner PRIVATE justserver_core)
endif()

# ===== Fuzz targets =====
option(BUILD_FUZZ "Build fuzz testing targets (requires Clang with libFuzzer)" OFF)
if(BUILD_FUZZ)
    add_compile_definitions(JS_VERSION_STRING="${PROJECT_VERSION}")

    # UBSan is enabled together with ASan: the WASM interpreter and the other
    # parsers must stay free of undefined behaviour on untrusted input.
    # ClusterFuzzLite builds one sanitizer per build and overrides this list.
    set(FUZZ_SANITIZERS "address,undefined" CACHE STRING "Sanitizers for fuzz targets")
    add_compile_options(-fsanitize=fuzzer-no-link,${FUZZ_SANITIZERS}
                        -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=fuzzer,${FUZZ_SANITIZERS})

    add_executable(fuzz_http_parser
        fuzz/fuzz_http_parser.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_http_parser PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR} ${RE2_INCLUDE_DIRS})
    target_link_libraries(fuzz_http_parser PRIVATE ${RE2_LIBRARIES} Threads::Threads)

    add_executable(fuzz_http2
        fuzz/fuzz_http2.cpp
        src/http/http2_frames.cpp
        src/http/http2_hpack.cpp
        src/http/http2_session.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
        src/core/metrics.cpp
    )
    target_include_directories(fuzz_http2 PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR} ${RE2_INCLUDE_DIRS})
    target_link_libraries(fuzz_http2 PRIVATE OpenSSL::SSL OpenSSL::Crypto ${RE2_LIBRARIES} Threads::Threads)

    add_executable(fuzz_waf
        fuzz/fuzz_waf.cpp
        src/security/waf.cpp
        src/security/multipart.cpp
        src/core/unicode.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_waf PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR} ${RE2_INCLUDE_DIRS})
    target_link_libraries(fuzz_waf PRIVATE ${RE2_LIBRARIES} Threads::Threads)

    # JWT validator fuzzer -- tests the state-machine JSON parser
    add_executable(fuzz_jwt
        fuzz/fuzz_jwt.cpp
        src/security/jwt_validator.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_jwt PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(fuzz_jwt PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    # FastCGI protocol fuzzer -- tests response parsing robustness
    add_executable(fuzz_fastcgi
        fuzz/fuzz_fastcgi.cpp
        src/net/fastcgi_client.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_fastcgi PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR} ${RE2_INCLUDE_DIRS})
    target_link_libraries(fuzz_fastcgi PRIVATE ${RE2_LIBRARIES} Threads::Threads)

    # HTTP/3 QUIC fuzzer -- tests QUIC frame/stream parsing
    add_executable(fuzz_http3
        fuzz/fuzz_http3.cpp
        src/http/http3.cpp
        src/http/http3_callbacks.cpp
        src/http/http3_tls.cpp
        src/net/tls_context.cpp
        src/security/anti_bot.cpp
        src/security/mmdb_reader.cpp
        src/http/http_parser.cpp
        src/net/stream.cpp
        src/core/logger.cpp
        src/core/metrics.cpp
    )
    target_include_directories(fuzz_http3 PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR} ${RE2_INCLUDE_DIRS}
        ${NGTCP2_INCLUDE_DIRS} ${NGTCP2_CRYPTO_INCLUDE_DIRS} ${NGHTTP3_INCLUDE_DIRS} ${GNUTLS_INCLUDE_DIRS}
        ${MAXMINDDB_INCLUDE_DIR}
    )
    target_link_libraries(fuzz_http3 PRIVATE
        OpenSSL::SSL OpenSSL::Crypto
        ${NGTCP2_CRYPTO_LIBRARIES} ${NGTCP2_LIBRARIES} ${NGHTTP3_LIBRARIES} ${GNUTLS_LIBRARIES}
        ${MAXMINDDB_LIBRARY} ${RE2_LIBRARIES} Threads::Threads
    )

    # WASM interpreter fuzzer -- tests the module decoder/validator and the sandbox
    add_executable(fuzz_wasm
        fuzz/fuzz_wasm.cpp
        src/plugins/wasm_interpreter.cpp
        src/plugins/wasm_decoder.cpp
        src/plugins/wasm_validator.cpp
        src/plugins/wasm_numeric.cpp
        src/plugins/wasm_exec.cpp
        src/plugins/wasm_host.cpp
        src/plugins/wasm_plugin.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_wasm PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(fuzz_wasm PRIVATE Threads::Threads)

    # Differential HTTP/1 fuzzer -- compares HttpParser against a strict reference parser
    # Differential WebAssembly fuzzer; needs the Wasmtime C API as a reference.
    set(WASMTIME_DIR "" CACHE PATH "Unpacked wasmtime c-api release (enables fuzz_wasm_diff)")
    if(WASMTIME_DIR)
        add_executable(fuzz_wasm_diff
            fuzz/fuzz_wasm_diff.cpp
            src/plugins/wasm_interpreter.cpp
            src/plugins/wasm_decoder.cpp
            src/plugins/wasm_validator.cpp
            src/plugins/wasm_numeric.cpp
            src/plugins/wasm_exec.cpp
            src/plugins/wasm_host.cpp
            src/core/logger.cpp
        )
        target_include_directories(fuzz_wasm_diff PRIVATE ${CMAKE_SOURCE_DIR}/include)
        target_include_directories(fuzz_wasm_diff SYSTEM PRIVATE ${WASMTIME_DIR}/include)
        target_link_libraries(fuzz_wasm_diff PRIVATE ${WASMTIME_DIR}/lib/libwasmtime.a
                              Threads::Threads ${CMAKE_DL_LIBS} m)
    endif()

    add_executable(fuzz_http_parser_diff
        fuzz/fuzz_http_parser_diff.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_http_parser_diff PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(fuzz_http_parser_diff PRIVATE Threads::Threads)

    # WebSocket frame parser fuzzer
    add_executable(fuzz_websocket
        fuzz/fuzz_websocket.cpp
        src/http/websocket.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_websocket PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(fuzz_websocket PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    # PROXY protocol v1/v2 header fuzzer
    add_executable(fuzz_proxy_protocol
        fuzz/fuzz_proxy_protocol.cpp
        src/net/proxy_protocol.cpp
    )
    target_include_directories(fuzz_proxy_protocol PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(fuzz_proxy_protocol PRIVATE Threads::Threads)

    # Upstream response framing / parsing fuzzer (proxy keep-alive pool)
    add_executable(fuzz_upstream_response
        fuzz/fuzz_upstream_response.cpp
        src/net/proxy.cpp
        src/net/load_balancer.cpp
        src/http/cache.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
        src/core/metrics.cpp
    )
    target_include_directories(fuzz_upstream_response PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(fuzz_upstream_response PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    # gRPC length-prefixed message fuzzer
    add_executable(fuzz_grpc
        fuzz/fuzz_grpc.cpp
        src/http/grpc_handler.cpp
        src/http/compression.cpp
        src/http/http_parser.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_grpc PRIVATE ${CMAKE_SOURCE_DIR}/include ${BROTLI_INCLUDE_DIRS} ${ZSTD_INCLUDE_DIRS})
    target_link_libraries(fuzz_grpc PRIVATE ZLIB::ZLIB ${BROTLI_LIBRARIES} ${ZSTD_LIBRARIES} Threads::Threads)

    # Configuration file parser fuzzer (input exposed through a memfd)
    add_executable(fuzz_config
        fuzz/fuzz_config.cpp
        src/core/config.cpp
        src/core/config_values.cpp
        src/core/config_flat.cpp
        src/core/config_directives.cpp
        src/core/admin_api.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_config PRIVATE ${CMAKE_SOURCE_DIR}/include ${RE2_INCLUDE_DIRS})
    target_link_libraries(fuzz_config PRIVATE ${RE2_LIBRARIES} Threads::Threads)

    # MaxMind DB reader fuzzer (input exposed through a memfd)
    add_executable(fuzz_mmdb
        fuzz/fuzz_mmdb.cpp
        src/security/mmdb_reader.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_mmdb PRIVATE ${CMAKE_SOURCE_DIR}/include ${MAXMINDDB_INCLUDE_DIR})
    target_link_libraries(fuzz_mmdb PRIVATE ${MAXMINDDB_LIBRARY} Threads::Threads)

    # ACME JSON / URL / JOSE helper fuzzer
    add_executable(fuzz_acme
        fuzz/fuzz_acme.cpp
        src/security/acme_client.cpp
        src/security/acme_jose.cpp
        src/security/acme_protocol.cpp
        src/net/http_client.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_acme PRIVATE ${CMAKE_SOURCE_DIR}/include ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(fuzz_acme PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    # Decompression (gzip / brotli / zstd) fuzzer
    add_executable(fuzz_compression
        fuzz/fuzz_compression.cpp
        src/http/compression.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_compression PRIVATE ${CMAKE_SOURCE_DIR}/include ${BROTLI_INCLUDE_DIRS} ${ZSTD_INCLUDE_DIRS})
    target_link_libraries(fuzz_compression PRIVATE ZLIB::ZLIB ${BROTLI_LIBRARIES} ${ZSTD_LIBRARIES} Threads::Threads)

    # Access log formatting fuzzer (log injection / line bounds)
    add_executable(fuzz_multipart
        fuzz/fuzz_multipart.cpp
        src/security/multipart.cpp
    )
    target_include_directories(fuzz_multipart PRIVATE ${CMAKE_SOURCE_DIR}/include)

    add_executable(fuzz_access_log
        fuzz/fuzz_access_log.cpp
        src/core/access_log.cpp
        src/core/logger.cpp
    )
    target_include_directories(fuzz_access_log PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(fuzz_access_log PRIVATE Threads::Threads)
endif()
