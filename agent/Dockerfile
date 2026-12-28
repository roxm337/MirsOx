# syntax=docker/dockerfile:1
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY sources.json ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release && mkdir /bin-out && cp target/release/mirsox-agent target/release/control target/release/collector target/release/origin target/release/bootstrap target/release/healthcheck /bin-out/

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="MirsOx" \
      org.opencontainers.image.source="https://github.com/roxm337/MirsOx" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Self-hosted web application firewall with Rust enforcement and operations services"
COPY --from=builder /bin-out/ /usr/local/bin/
USER 101:101
CMD ["mirsox-agent"]
