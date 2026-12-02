# Hardened offline Ruby check and sandbox image.
# Target code executes without network mounts under --network=none as non-root.
FROM ruby:3.3-alpine
ENV HOME=/tmp
WORKDIR /tmp
USER 65534:65534
