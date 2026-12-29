# Container image for the osprey K8s worker (docs/01-mvp-scope.md §2).
#
# The runtime is distroless/static: the worker needs a CA bundle and nothing
# else, and a shell in an image that holds cloud read credentials is a liability
# rather than a convenience.
#
# Trivy is not baked in. It is downloaded on first use into $HOME/.osprey/tools
# and checksum-verified against internal/scanner/pins.json, so the image carries
# no third-party scanner binary and stays outside their distribution terms
# (docs/04-legal-guardrails.md §2). Give the container a writable volume at
# /data or the download has nowhere to land.
#
# Prowler is deliberately absent: upstream ships it to PyPI only, so putting it
# here would mean bundling a Python runtime into a static image. Run
# `--with-prowler` from an image that has it, or leave it off in-cluster.

FROM golang:1.26-alpine AS build

WORKDIR /src

# Dependencies first: they change far less often than the source, so this layer
# survives most rebuilds.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
# CGO stays off: modernc.org/sqlite is pure Go, which is what makes a static
# binary in a distroless image possible at all.
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/nitzama1/osprey/internal/buildinfo.Version=${VERSION} -X github.com/nitzama1/osprey/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/osprey ./cmd/osprey

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/osprey /usr/local/bin/osprey

# HOME decides where the tool cache and the default database live; /data is the
# path the Helm chart mounts.
ENV HOME=/data
WORKDIR /data

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/osprey"]
CMD ["worker"]
