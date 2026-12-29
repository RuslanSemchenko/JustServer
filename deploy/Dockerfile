FROM debian:trixie-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg git build-essential cmake pkg-config \
        autoconf automake libtool \
        libssl-dev zlib1g-dev libre2-dev liburing-dev libbrotli-dev \
        libzstd-dev libmaxminddb-dev libgnutls28-dev \
    && curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key \
        | gpg --dearmor -o /usr/share/keyrings/llvm.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/llvm.gpg] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-23 main\n' \
        > /etc/apt/sources.list.d/llvm.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends clang-23 \
    && rm -rf /var/lib/apt/lists/*

# Prefer distro development packages. If unavailable, build ngtcp2/nghttp3 from upstream sources.
RUN set -eux; \
    if apt-get update && apt-get install -y --no-install-recommends \
        libngtcp2-dev libngtcp2-crypto-gnutls-dev libnghttp3-dev; then \
        mkdir -p /usr/local/lib; \
        cp -a /usr/lib/x86_64-linux-gnu/libngtcp2*.so* /usr/local/lib/; \
        cp -a /usr/lib/x86_64-linux-gnu/libnghttp3*.so* /usr/local/lib/; \
    else \
        git clone --depth 1 https://github.com/ngtcp2/nghttp3.git /tmp/nghttp3; \
        cd /tmp/nghttp3; \
        autoreconf -fi; \
        ./configure --prefix=/usr/local --enable-lib-only; \
        make -j"$(nproc)"; \
        make install; \
        git clone --depth 1 https://github.com/ngtcp2/ngtcp2.git /tmp/ngtcp2; \
        cd /tmp/ngtcp2; \
        autoreconf -fi; \
        ./configure --prefix=/usr/local --enable-lib-only --with-gnutls; \
        make -j"$(nproc)"; \
        make install; \
    fi; \
    ldconfig; \
    rm -rf /var/lib/apt/lists/* /tmp/ngtcp2 /tmp/nghttp3

COPY . /src
RUN cmake -S . -B build \
        -DCMAKE_CXX_COMPILER=clang++-23 \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTS=OFF \
        -DBUILD_FUZZ=OFF \
    && cmake --build build --parallel "$(nproc)"

FROM debian:trixie-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl passwd \
        libssl3t64 zlib1g libre2-11 liburing2 libbrotli1 libzstd1 \
        libmaxminddb0 libgnutls30t64 libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 justserver \
    && useradd --system --uid 10001 --gid justserver --no-create-home \
        --shell /usr/sbin/nologin justserver \
    && install -d -o justserver -g justserver -m 0750 /etc/justserver/acme

COPY --from=builder /src/build/justserver /usr/local/bin/justserver
COPY --from=builder /src/config/justserver.conf /etc/justserver/justserver.conf
COPY --from=builder /usr/local/lib/libngtcp2*.so* /usr/local/lib/
COPY --from=builder /usr/local/lib/libnghttp3*.so* /usr/local/lib/
RUN ldconfig

ENV LD_LIBRARY_PATH=/usr/local/lib
USER justserver:justserver

EXPOSE 8443/tcp 8443/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail --silent --show-error --insecure --max-time 3 https://127.0.0.1:8443/healthz >/dev/null || curl --fail --silent --show-error --max-time 3 http://127.0.0.1:8443/healthz >/dev/null || exit 1

CMD ["/usr/local/bin/justserver", "-c", "/etc/justserver/justserver.conf"]