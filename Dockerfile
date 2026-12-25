# syntax=docker/dockerfile:1

# ---- Stage 1: Build single-binary Keyward (with embedded UI, no Node.js) ----
FROM rust:1-slim-bookworm AS builder

WORKDIR /usr/src/keyward

ARG CARGO_FEATURES="sqlite,postgres,ldap,saml"
ENV CARGO_INCREMENTAL=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY ui ./ui

RUN cargo build --release --no-default-features --features "${CARGO_FEATURES}" \
    && strip target/release/keyward \
    && mv target/release/keyward /usr/local/bin/keyward \
    && rm -rf target /usr/local/cargo/registry /usr/local/cargo/git

# ---- Stage 2: Minimal runtime image ----
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home keyward

WORKDIR /app
COPY --from=builder /usr/local/bin/keyward /usr/local/bin/keyward
RUN chown -R keyward:keyward /app

USER keyward

ENV KEYWARD_LISTEN_ADDR=0.0.0.0:8080
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/keyward"]
CMD ["serve"]
