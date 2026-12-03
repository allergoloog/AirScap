# Build a small AirScap image for amd64 and arm64.
# The Go build runs on the build machine and cross-compiles, so no emulation is
# needed for the compile step.
# Base images are pinned to a minor version; Dependabot proposes updates.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine3.22 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The overlay replaces a cgo-only image conversion file (see build/overlay.json),
# which needs the vendor directory.
RUN go mod vendor \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -mod=vendor -overlay=build/overlay.json -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/airscap ./cmd/airscap/

FROM alpine:3.22
# AirScap runs as an unprivileged user (uid/gid 10001). It needs no root:
# its ports (UDP 52217/55265, HTTP 8080) are above 1024.
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S -g 10001 airscap \
 && adduser -S -D -H -u 10001 -G airscap airscap \
 && mkdir -p /data /scans \
 && chown airscap:airscap /data /scans \
 && chmod 0700 /data
COPY --from=build /out/airscap /usr/local/bin/airscap
ENV AIRSCAP_DATA_DIR=/data \
    AIRSCAP_LISTEN_PORT=8080 \
    AIRSCAP_LOG_LEVEL=info
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080
# /healthz needs no login; it answers as soon as the HTTP server is up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/airscap", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/airscap"]
