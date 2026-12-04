# Hardened offline Linux Swift check and sandbox image (non-Apple SDK targets).
FROM swift:6.0
ENV HOME=/tmp
WORKDIR /tmp
USER 65534:65534
