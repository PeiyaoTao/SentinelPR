# Hardened offline PHP CLI check and sandbox image.
# Target code executes without network mounts under --network=none as non-root.
FROM php:8.3-cli-alpine
ENV HOME=/tmp
WORKDIR /tmp
USER 65534:65534
