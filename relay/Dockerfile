# syntax=docker/dockerfile:1

FROM rust:1.86-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    pkg-config \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release --locked -p layr0-relay --bin layr0-relay

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 layr0 \
    && useradd --system --uid 10001 --gid layr0 --home /data --shell /usr/sbin/nologin layr0 \
    && mkdir -p /data \
    && chown layr0:layr0 /data

COPY --from=builder /src/target/release/layr0-relay /usr/local/bin/layr0-relay

USER layr0:layr0
WORKDIR /data

# Binds 0.0.0.0:8787 inside the container namespace so host loopback publishing
# (`-p 127.0.0.1:8787:8787`) behind a TLS 1.3 reverse proxy works. Because the bind
# is non-loopback, operators MUST set LAYR0_RELAY_PUBLIC_URL (e.g. https://relay.example.com)
# or the server will fail closed at startup.
ENV LAYR0_RELAY_BIND=0.0.0.0:8787 \
    LAYR0_RELAY_DB=/data/relay.db \
    RUST_LOG=info

EXPOSE 8787
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/layr0-relay"]
