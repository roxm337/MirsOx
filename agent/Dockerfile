# syntax=docker/dockerfile:1
FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY sources.json ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release && mkdir /bin-out && cp target/release/mirsox-agent target/release/control target/release/collector target/release/origin target/release/bootstrap target/release/healthcheck /bin-out/

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.title="MirsOx" \
      org.opencontainers.image.source="https://github.com/roxm337/MirsOx" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Self-hosted web application firewall with Rust enforcement and operations services"
COPY --from=builder /bin-out/ /usr/local/bin/
USER 101:101
CMD ["mirsox-agent"]
