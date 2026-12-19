# syntax=docker/dockerfile:1

# powgate container image from the binaries of a GitHub Release. Nothing is compiled
# here: .github/workflows/docker.yml downloads the static Linux binaries of a release,
# checks them against the release's SHA256SUMS and lays out the build context:
#
#   amd64/  powgate, LICENSE, config.example.yaml   (x86_64-unknown-linux-musl)
#   arm64/  powgate, LICENSE, config.example.yaml   (aarch64-unknown-linux-musl)
#
# Every instruction only copies files, so the arm64 image needs no emulation. The OCI
# labels and annotations are set by the workflow. To build an image from source, use
# the Dockerfile in the repository root.

FROM gcr.io/distroless/static-debian13:nonroot

# amd64 or arm64: set by BuildKit for each platform of a multi-platform build.
ARG TARGETARCH

COPY --chmod=0755 ${TARGETARCH}/powgate /usr/local/bin/powgate
COPY ${TARGETARCH}/LICENSE ${TARGETARCH}/config.example.yaml /usr/share/doc/powgate/

# From here on the same as the Dockerfile in the repository root: the "nonroot" user
# of the distroless images, and the configuration mounted at the path below (in a
# container, `listen` must be "0.0.0.0:8080").
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/powgate", "--config", "/etc/powgate/config.yaml"]
