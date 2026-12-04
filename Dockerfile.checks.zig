# Hardened offline Zig check and sandbox image.
FROM alpine:3.20
RUN apk add --no-cache curl tar xz \
    && ARCH="$(uname -m)" \
    && curl -fsSL "https://ziglang.org/download/0.13.0/zig-linux-${ARCH}-0.13.0.tar.xz" -o /tmp/zig.tar.xz \
    && mkdir -p /opt/zig \
    && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 \
    && rm -f /tmp/zig.tar.xz \
    && ln -sf /opt/zig/zig /usr/local/bin/zig \
    && apk del curl tar xz
ENV HOME=/tmp \
    ZIG_GLOBAL_CACHE_DIR=/tmp/zig-cache
WORKDIR /tmp
USER 65534:65534
