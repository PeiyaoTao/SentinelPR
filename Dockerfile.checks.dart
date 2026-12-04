# Hardened offline Dart check and sandbox image.
FROM dart:stable
ENV HOME=/tmp \
    PUB_CACHE=/tmp/.pub-cache
WORKDIR /tmp
USER 65534:65534
