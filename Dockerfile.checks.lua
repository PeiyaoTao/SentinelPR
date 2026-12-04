# Hardened offline Lua check and sandbox image (Lua 5.4).
FROM alpine:3.20
RUN apk add --no-cache lua5.4 && ln -sf /usr/bin/lua5.4 /usr/local/bin/lua && ln -sf /usr/bin/luac5.4 /usr/local/bin/luac
ENV HOME=/tmp
WORKDIR /tmp
USER 65534:65534
