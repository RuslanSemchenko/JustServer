FROM gcr.io/oss-fuzz-base/base-builder

# Same toolchain and pins as .github/actions/setup-dependencies: the project
# requires Clang 23, which is newer than the compiler in base-builder.
ENV LLVM_VERSION=23.1.3 \
    LLVM_SHA256=ca9fe385a5d9e2d88132dc0e23a00e9f87f38fa75f67207b5e457d208e71d013 \
    NGHTTP3_TAG=v1.9.0 \
    NGTCP2_TAG=v1.9.1 \
    LIBMAXMINDDB_TAG=1.14.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake git pkg-config wget xz-utils \
        libssl-dev zlib1g-dev libre2-dev liburing-dev \
        libbrotli-dev libzstd-dev libgnutls28-dev \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    wget -q -O /tmp/llvm.tar.xz \
      "https://github.com/llvm/llvm-project/releases/download/llvmorg-${LLVM_VERSION}/LLVM-${LLVM_VERSION}-Linux-X64.tar.xz"; \
    echo "${LLVM_SHA256}  /tmp/llvm.tar.xz" | sha256sum --check --strict -; \
    mkdir -p /opt/llvm-23; \
    tar -xf /tmp/llvm.tar.xz -C /opt/llvm-23 --strip-components=1; \
    rm -f /tmp/llvm.tar.xz; \
    ln -sf /opt/llvm-23/bin/clang /usr/local/bin/clang-23; \
    ln -sf /opt/llvm-23/bin/clang++ /usr/local/bin/clang++-23

RUN set -eu; \
    git clone --branch "${LIBMAXMINDDB_TAG}" --depth 1 https://github.com/maxmind/libmaxminddb.git /tmp/libmaxminddb; \
    cmake -S /tmp/libmaxminddb -B /tmp/libmaxminddb/build -DBUILD_SHARED_LIBS=ON -DBUILD_TESTING=OFF; \
    cmake --build /tmp/libmaxminddb/build --parallel "$(nproc)"; \
    cmake --install /tmp/libmaxminddb/build; \
    rm -rf /tmp/libmaxminddb; \
    git clone --branch "${NGHTTP3_TAG}" --depth 1 https://github.com/ngtcp2/nghttp3.git /tmp/nghttp3; \
    git -C /tmp/nghttp3 submodule update --init --recursive; \
    cmake -S /tmp/nghttp3 -B /tmp/nghttp3/build -DENABLE_LIB_ONLY=ON -DBUILD_TESTING=OFF; \
    cmake --build /tmp/nghttp3/build --parallel "$(nproc)"; \
    cmake --install /tmp/nghttp3/build; \
    git clone --branch "${NGTCP2_TAG}" --depth 1 https://github.com/ngtcp2/ngtcp2.git /tmp/ngtcp2; \
    git -C /tmp/ngtcp2 submodule update --init --recursive; \
    cmake -S /tmp/ngtcp2 -B /tmp/ngtcp2/build -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=ON \
      -DENABLE_WOLFSSL=OFF -DENABLE_BORINGSSL=OFF -DENABLE_PICOTLS=OFF \
      -DENABLE_LIB_ONLY=ON -DBUILD_TESTING=OFF; \
    cmake --build /tmp/ngtcp2/build --parallel "$(nproc)"; \
    cmake --install /tmp/ngtcp2/build; \
    ldconfig; \
    rm -rf /tmp/nghttp3 /tmp/ngtcp2

COPY . $SRC/justserver
WORKDIR $SRC/justserver
COPY .clusterfuzzlite/build.sh $SRC/
