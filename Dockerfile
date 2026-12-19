# syntax=docker/dockerfile:1

# powgate container image: a static binary on a distroless base, run as a non-root
# user. Build with `docker build -t powgate .`; see "Docker" in README.md.

# --- Build stage --------------------------------------------------------------
# The rust:alpine images target musl, which links statically by default; the image
# already contains gcc and musl-dev for the final link. powgate compiles no C code.
FROM rust:1-alpine AS build
WORKDIR /src

# Only these paths are needed to build (keep .dockerignore in sync).
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets

# The last two lines fail the build unless the binary needs no shared library
# (readelf runs on its own, so a readelf failure also fails the build).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/powgate /powgate \
    && readelf -d /powgate > /tmp/dynamic \
    && if grep '(NEEDED)' /tmp/dynamic; then \
         echo "powgate is not statically linked" >&2; exit 1; \
       fi

# --- Runtime stage ------------------------------------------------------------
# No shell, no package manager, no libc: only the binary.
FROM gcr.io/distroless/static-debian13:nonroot

COPY --from=build /powgate /usr/local/bin/powgate

# The "nonroot" user of the distroless images.
USER 65532:65532

# In a container, `listen` must be "0.0.0.0:8080" (the default 127.0.0.1 is only
# reachable from inside the container). Mount the configuration at the path below.
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/powgate", "--config", "/etc/powgate/config.yaml"]
