# Hardened offline Java/Maven check image.
# Pre-warms core Maven lifecycle plugins into /opt/m2 so mvn -B -o runs under --network=none.
FROM maven:3.9-eclipse-temurin-21-alpine
RUN mkdir -p /opt/m2 /tmp/warmup/src/main/java /tmp/warmup/src/test/java \
    && printf '<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd"><modelVersion>4.0.0</modelVersion><groupId>com.sentinel</groupId><artifactId>warmup</artifactId><version>1.0.0</version><properties><maven.compiler.source>21</maven.compiler.source><maven.compiler.target>21</maven.compiler.target><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties></project>\n' > /tmp/warmup/pom.xml \
    && printf 'public class Warmup { public static int add(int a, int b) { return a + b; } }\n' > /tmp/warmup/src/main/java/Warmup.java \
    && mvn -B -f /tmp/warmup/pom.xml -Dmaven.repo.local=/opt/m2 test package \
    && rm -rf /tmp/warmup \
    && chmod -R a+rX /opt/m2
ENV HOME=/tmp \
    MAVEN_OPTS="-Dmaven.repo.local=/tmp/m2"
WORKDIR /tmp
USER 65534:65534
