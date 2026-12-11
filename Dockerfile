# syntax=docker/dockerfile:1
#
# Lumarack container image, built from source (T6.2). Signed release images
# are built from Dockerfile.release with the release binaries (T6.4). See
# docs/INSTALL.md, "Building from source".
#
# Base images are pinned by digest; Dependabot bumps them. The runtime image
# has no shell and no package manager, runs as uid/gid 65532, and holds no
# secret: certificates, keys and the optional unseal key file are mounted at
# run time, and the unseal passphrase is typed in the web UI.

# --- Frontend ---------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY design /src/design
COPY assets /src/assets
COPY web ./
RUN npm run build

# --- Server -----------------------------------------------------------------
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/
COPY --from=web /src/web/build ./web/build
# modernc SQLite is pure Go, so the binary is static.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/lumarack ./cmd/server
# The data directory, owned by the runtime user and private to it. A new
# named volume mounted on /data inherits this owner and mode.
RUN mkdir -m 0700 /out/data

# --- Runtime ----------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.title="Lumarack" \
      org.opencontainers.image.description="Self-hosted BMC and SSH access in one web UI" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/lumarack/lumarack"
COPY --from=server /out/lumarack /usr/local/bin/lumarack
COPY --from=server --chown=65532:65532 --chmod=0700 /out/data /data
USER 65532:65532
ENV LUMARACK_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/lumarack"]
