#!/bin/bash -eu
# ClusterFuzzLite build: reuse the CMake fuzz targets (BUILD_FUZZ=ON). The
# base-builder flags target its own (older) clang, so they are not passed to
# Clang 23. The bad-build check requires exactly one sanitizer per build, so
# the list comes from $SANITIZER instead of the default "address,undefined".
unset CFLAGS CXXFLAGS LDFLAGS LIB_FUZZING_ENGINE

cmake -S "$SRC/justserver" -B build-cflite \
    -DCMAKE_CXX_COMPILER=clang++-23 \
    -DCMAKE_BUILD_TYPE=Debug \
    -DBUILD_TESTS=OFF \
    -DBUILD_FUZZ=ON \
    -DFUZZ_SANITIZERS="${SANITIZER:-address}" \
    -DCMAKE_BUILD_RPATH='$ORIGIN/lib' \
    -DCMAKE_BUILD_RPATH_USE_ORIGIN=ON
targets=(http_parser http2 waf jwt fastcgi http3 wasm http_parser_diff websocket grpc proxy_protocol multipart)
# Build only these. base-builder ships an older libstdc++ than the server
# needs (ACME uses <expected>, GCC 12), and nothing else is run here.
cmake --build build-cflite --parallel "$(nproc)" --target "${targets[@]/#/fuzz_}"
for target in "${targets[@]}"; do
    cp "build-cflite/fuzz_${target}" "$OUT/"
    corpus="$SRC/justserver/fuzz/corpus/${target}"
    if [ -d "$corpus" ]; then
        (cd "$corpus" && zip -q -r "$OUT/fuzz_${target}_seed_corpus.zip" .)
    fi
done
# The runner image only has the base system libraries: ship the rest
# (RE2, ngtcp2, nghttp3, GnuTLS, ...) next to the targets ($ORIGIN/lib).
mkdir -p "$OUT/lib"
for target in "${targets[@]}"; do
    ldd "$OUT/fuzz_${target}" | awk '/=> \// { print $3 }' | while read -r lib; do
        case "$(basename "$lib")" in
            libc.so*|libm.so*|libpthread.so*|libdl.so*|librt.so*|ld-linux*|libgcc_s.so*|libstdc++.so*) ;;
            *) cp -L -n "$lib" "$OUT/lib/" ;;
        esac
    done
done

cp "$SRC/justserver/fuzz/http3.dict" "$OUT/fuzz_http3.dict"
cp "$SRC/justserver/fuzz/wasm.dict" "$OUT/fuzz_wasm.dict"
