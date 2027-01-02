# syntax=docker/dockerfile:1
FROM rust:1.101-slim-bookworm@sha256:caa025454039d15b7ee1b7b546feda744fd691614fb9a9299c92b33459e0d7de AS builder
WORKDIR /src
# This puts the list of Rust libraries into each program, for vulnerability scanners.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install --locked --version 0.7.8 cargo-auditable
COPY Cargo.toml Cargo.lock ./
COPY sources.json ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo auditable build --locked --release && mkdir /bin-out && cp target/release/mirsox-agent target/release/control target/release/collector target/release/origin target/release/bootstrap target/release/healthcheck /bin-out/

# No shell and no package manager. Only what the programs need to run.
FROM gcr.io/distroless/cc-debian13:latest@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
LABEL org.opencontainers.image.title="MirsOx" \
      org.opencontainers.image.source="https://github.com/roxm337/MirsOx" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Self-hosted web application firewall with Rust enforcement and operations services"
COPY --from=builder /bin-out/ /usr/local/bin/
USER 101:101
CMD ["mirsox-agent"]
