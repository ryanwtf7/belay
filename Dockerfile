# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY proto proto
COPY core core
COPY auth auth
COPY mcp mcp
COPY belayctl belayctl
COPY belayd belayd
COPY root root

RUN cargo build --release --locked -p belay-mcp

FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="Belay" \
      org.opencontainers.image.description="MCP control plane for a VPS" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/ryanwtf7/belay"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home --home-dir /var/lib/belay \
        --shell /usr/sbin/nologin belay \
    && install -d -o root -g belay -m 0750 /etc/belay \
    && install -d -o belay -g belay -m 0750 /var/lib/belay

COPY --from=builder /src/target/release/belay-mcp /usr/local/bin/belay-mcp

USER belay
WORKDIR /var/lib/belay
EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/belay-mcp"]
CMD ["--config", "/etc/belay/belay.toml"]
