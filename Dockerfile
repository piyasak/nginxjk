# syntax=docker/dockerfile:1
# Multi-stage build for all RustGate binaries. Build one image per target:
#   docker build --target controller -t rustgate/controller .
#   (targets: controller, proxy, agent, collector)
# Builds are locked (Cargo.lock, package-lock.json) and run as a non-root user.

FROM node:22-bookworm-slim AS console
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
COPY docs/openapi.json /src/docs/openapi.json
RUN npm run build

FROM rust:1.97-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang libssl-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY apps apps
COPY crates crates
COPY migrations migrations
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked --bins \
 && mkdir -p /out && cp target/release/rustgate-controller target/release/rustgate-proxy \
    target/release/rustgate-agent target/release/rustgate-collector /out/

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libssl3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --user-group --home-dir /nonexistent --shell /usr/sbin/nologin rustgate \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/rustgate-proxy /var/lib/rustgate-agent /var/lib/rustgate-collector
USER 10001:10001

FROM runtime AS controller
COPY --from=build /out/rustgate-controller /usr/local/bin/
COPY --from=console /src/frontend/dist /usr/share/rustgate/console
ENV RUSTGATE_STATIC_DIR=/usr/share/rustgate/console \
    RUSTGATE_LISTEN=0.0.0.0:8088 \
    RUSTGATE_AGENT_LISTEN=0.0.0.0:8443
EXPOSE 8088 8443
HEALTHCHECK --interval=10s --timeout=5s --retries=6 CMD ["rustgate-controller", "healthcheck", "127.0.0.1:8088"]
ENTRYPOINT ["rustgate-controller"]

FROM runtime AS proxy
COPY --from=build /out/rustgate-proxy /usr/local/bin/
ENV RUSTGATE_PROXY_HTTP=0.0.0.0:8080 \
    RUSTGATE_PROXY_ADMIN=0.0.0.0:9180 \
    RUSTGATE_PROXY_STATE_DIR=/var/lib/rustgate-proxy
EXPOSE 8080 8443 9180
HEALTHCHECK --interval=10s --timeout=5s --retries=6 CMD ["rustgate-proxy", "healthcheck", "127.0.0.1:9180"]
ENTRYPOINT ["rustgate-proxy"]

FROM runtime AS agent
COPY --from=build /out/rustgate-agent /usr/local/bin/
ENV RUSTGATE_AGENT_STATE=/var/lib/rustgate-agent
ENTRYPOINT ["rustgate-agent"]

FROM runtime AS collector
COPY --from=build /out/rustgate-collector /usr/local/bin/
ENTRYPOINT ["rustgate-collector"]
