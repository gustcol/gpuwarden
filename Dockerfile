# Builds the gpuwarden binary for the node agent. The same image runs every
# subcommand, the DaemonSet starts it with `agent`.
#
# Pin both base images by digest in your own build, for example
#   docker buildx imagetools inspect golang:1.24.7-bookworm
# and put name@sha256:... in the FROM lines. The tags below are readable
# defaults, tags can move.
# TODO: pin both FROM lines by digest. The digests were not resolved here
# because that needs the registry; do it with the command above before a
# release and keep the tag in the name (golang:1.24.7-bookworm@sha256:...).
FROM golang:1.24.7-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY pkg ./pkg
ARG VERSION=0.0.2
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gpuwarden ./cmd/gpuwarden

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gpuwarden /usr/local/bin/gpuwarden
USER 65532:65532
EXPOSE 9402
ENTRYPOINT ["/usr/local/bin/gpuwarden"]
CMD ["agent"]
