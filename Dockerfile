# Builds the gpuwarden binary for the node agent. The same image runs every
# subcommand, the DaemonSet starts it with `agent`.
#
# Both base images are pinned by digest. Dependabot opens a pull request when
# a newer one is published.
#
# The compiler runs on the build machine and cross-compiles, and the final
# stage runs nothing, so a build for another platform needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
ARG VERSION=0.2.0-dev
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gpuwarden ./cmd/gpuwarden

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/gpuwarden /usr/local/bin/gpuwarden
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
USER 65532:65532
EXPOSE 9402
ENTRYPOINT ["/usr/local/bin/gpuwarden"]
CMD ["agent"]
