# Hardened offline Scala 3 compiler, JUnit 5 console runner, and sandbox image.
FROM eclipse-temurin:21-jdk-alpine
RUN apk add --no-cache curl tar gzip bash \
    && curl -fsSL "https://github.com/scala/scala3/releases/download/3.5.2/scala3-3.5.2.tar.gz" -o /tmp/scala3.tar.gz \
    && mkdir -p /opt/scala3 /opt/junit \
    && tar -xzf /tmp/scala3.tar.gz -C /opt/scala3 --strip-components=1 \
    && rm -f /tmp/scala3.tar.gz \
    && chmod -R a+rX /opt/scala3 \
    && curl -fsSL "https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/1.11.3/junit-platform-console-standalone-1.11.3.jar" -o /opt/junit/junit-platform-console-standalone.jar \
    && chmod -R a+rX /opt/junit \
    && apk del curl tar gzip
ENV PATH="/opt/scala3/bin:${PATH}" \
    HOME=/tmp
WORKDIR /tmp
USER 65534:65534
