# Hardened offline C/C++ check and ASan/UBSan sandbox image.
# Includes clang, g++, cppcheck, cmake, meson, ninja, and make under --network=none as non-root.
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends clang g++ cppcheck cmake meson ninja-build make \
    && rm -rf /var/lib/apt/lists/*
ENV HOME=/tmp \
    ASAN_OPTIONS=detect_leaks=0
WORKDIR /tmp
USER 65534:65534
