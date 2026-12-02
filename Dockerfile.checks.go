# Hardened offline Go check image.
# Module downloads are disabled at runtime via GOPROXY=off and --network=none.
FROM golang:1.22-alpine
ENV GOPROXY=off \
    GOSUMDB=off \
    CGO_ENABLED=0 \
    HOME=/tmp
RUN mkdir -p /opt/gocache && GOCACHE=/opt/gocache go build std && chmod -R a+rX /opt/gocache
ENV GOCACHE=/tmp/gocache
WORKDIR /tmp
USER 65534:65534
