# syntax=docker/dockerfile:1
#
# FleetRune scanner image: one static binary on an empty (scratch) base.
# No shell, no package manager, no CA certificates: the scanner makes no
# network connections and needs none. Run it as documented in docs/security/isolation.md:
#
#   docker run --rm --pull=never --read-only --network=none --cap-drop=ALL \
#     --security-opt=no-new-privileges:true --user=65534:65534 \
#     --memory=128m --cpus=0.25 --pids-limit=32 \
#     --mount type=bind,src=/abs/snapshot,dst=/site,readonly,bind-recursive=disabled \
#     ghcr.io/fleetrune/cli@sha256:<digest> scan /site --format=json > inventory.json
#
# Targets:
#   (default, last stage) "source"  - builds the binary from this source tree;
#                                     used by `make docker` and CI.
#   "release"                       - copies a binary GoReleaser already built
#                                     ($TARGETPLATFORM/fleetrune in its context);
#                                     used by .goreleaser.yaml (dockers_v2).

# Builder: golang:1.27.5 (same digest as golang:1.27, Debian trixie), the OCI
# image index digest, resolved 2026-12-15 with
# `docker buildx imagetools inspect golang:1.27.5`. Bump via dependabot.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.3.0-dev
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X github.com/fleetrune/fleetrune/internal/buildinfo.Version=${VERSION}" -o /out/fleetrune ./cmd/fleetrune

# Shared final-stage settings. scratch has no /etc/passwd; the numeric
# nobody:nogroup identity needs none.
FROM scratch AS base
ARG VERSION=0.3.0-dev
ARG REVISION=unknown
ARG CREATED
LABEL org.opencontainers.image.title="fleetrune" \
      org.opencontainers.image.description="Offline, read-only WordPress inventory and vulnerability-check scanner. No network access, no shell." \
      org.opencontainers.image.source="https://github.com/fleetrune/fleetrune" \
      org.opencontainers.image.url="https://github.com/fleetrune/fleetrune" \
      org.opencontainers.image.documentation="https://github.com/fleetrune/fleetrune#readme" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="FleetRune" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"
USER 65534:65534
ENTRYPOINT ["/fleetrune"]

FROM base AS release
ARG TARGETPLATFORM
COPY --chmod=0555 $TARGETPLATFORM/fleetrune /fleetrune

FROM base AS source
COPY --from=build --chmod=0555 /out/fleetrune /fleetrune
