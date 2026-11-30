# Build a small AirScap image for amd64 and arm64.
# The Go build runs on the build machine and cross-compiles, so no emulation is
# needed for the compile step.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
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
RUN apk add --no-cache ca-certificates tzdata wget \
 && mkdir -p /data /scans
COPY --from=build /out/airscap /usr/local/bin/airscap
ENV AIRSCAP_DATA_DIR=/data \
    AIRSCAP_LISTEN_PORT=8080 \
    AIRSCAP_LOG_LEVEL=info
VOLUME ["/data"]
EXPOSE 8080
# The web UI lives under /ui/; it answers as soon as the HTTP server is up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${AIRSCAP_LISTEN_PORT}/ui/" || exit 1
ENTRYPOINT ["/usr/local/bin/airscap"]
