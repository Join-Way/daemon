# daemon-server image: the web UI embedded in one static binary, on distroless.
# Build from the repository root:  docker build -f deploy/Dockerfile .
# Multi-arch: the build stages run on the build host and cross-compile, so
#   docker buildx build --platform linux/amd64,linux/arm64 -f deploy/Dockerfile .
# needs no emulation.

# --- web: static SPA build (+ Swagger UI for /docs) ------------------------------
FROM --platform=$BUILDPLATFORM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- server: static Go binary with the SPA embedded ------------------------------
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS server
ARG VERSION=dev
ARG TARGETOS TARGETARCH
# The server module alone (it reaches protocol/ through its replace directive);
# go.work would also want agent/, which the image does not need.
ENV GOWORK=off
WORKDIR /src
# Module files first, so dependency downloads are cached between builds.
COPY protocol/go.mod protocol/
COPY server/go.mod server/go.sum server/
RUN cd server && go mod download
COPY protocol/ protocol/
COPY server/ server/
COPY --from=web /src/web/dist/ server/internal/webui/dist/
RUN cd server && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/daemon-server ./cmd/daemon-server

# --- runtime: no shell, no package manager, uid 65532 -----------------------------
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="daemon-server" \
      org.opencontainers.image.description="daemon control plane: server health, uptime, TLS and domain expiry, Telegram alerts" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/Join-Way/daemon"
COPY --from=server /out/daemon-server /daemon-server
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/daemon-server", "healthcheck"]
ENTRYPOINT ["/daemon-server"]
CMD ["serve"]
