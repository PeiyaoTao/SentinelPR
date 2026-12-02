# Hardened offline Java/Maven check image.
# Runs Maven in offline mode (-o) under --network=none; pre-populate /opt/m2 in derived images if needed.
FROM maven:3.9-eclipse-temurin-21-alpine
RUN mkdir -p /opt/m2 && chmod 0755 /opt/m2
ENV HOME=/tmp \
    MAVEN_OPTS="-Dmaven.repo.local=/opt/m2"
WORKDIR /tmp
USER 65534:65534
