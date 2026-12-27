# Multi-stage Docker image for the ndn-fwd NDN forwarder.
#
# ndn-fwd depends on ndn-rs, ndn-ext, ndn-radio, and ndn-radio-drivers via `../`
# path deps, so the build needs all of them laid out as siblings. The publish
# workflow checks them out next to each other and builds with that parent
# directory as the context; this Dockerfile reproduces the dev-workspace layout
# under /workspace so the path deps resolve. Dockerfile.dockerignore keeps the
# rest of that directory, and the repos' target/ and .git, out of the context.
#
# Build (from a directory containing ndn-fwd/, ndn-rs/, ndn-ext/, ndn-radio/,
# ndn-radio-drivers/ as siblings):
#   docker build -f ndn-fwd/binaries/ndn-fwd/Dockerfile -t ndn-fwd .
#
# Run with default config:
#   docker run --rm -p 6363:6363/udp -p 6363:6363/tcp ndn-fwd
#
# Run with a custom config file:
#   docker run --rm -p 6363:6363/udp -p 6363:6363/tcp \
#     -v /path/to/ndn-fwd.toml:/etc/ndn-fwd/config.toml:ro \
#     ndn-fwd
#
# Exposes:
#   6363/udp  — NDN UDP face
#   6363/tcp  — NDN TCP face
#   9696/tcp  — WebSocket face (wss:// when websocket-tls feature is enabled)
#
# NOTE: this builds all dependencies from scratch each time. A cargo-chef caching
# layer was removed because it does not compose cleanly with the cross-repo `../`
# path deps; re-introduce it once the sibling layout is confirmed if build time
# becomes a concern.

# ── Stage 1: builder ──────────────────────────────────────────────────────────
# The toolchain ../../rust-toolchain.toml pins (another version here only makes
# rustup download that one), on the runtime stage's Debian release: a binary
# built against a newer glibc would not start there.
FROM docker.io/library/rust:1.96.0-slim-trixie AS builder

ARG BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=${BUILD_JOBS}

# Reproduce the dev-workspace sibling layout: ndn-fwd's Cargo.toml path deps point
# at ../ndn-rs, ../ndn-ext, ../ndn-radio, and ../ndn-radio-drivers, so all must
# sit next to each other.
WORKDIR /workspace
COPY ndn-rs             ndn-rs
COPY ndn-ext            ndn-ext
COPY ndn-radio          ndn-radio
COPY ndn-radio-drivers  ndn-radio-drivers
COPY ndn-fwd            ndn-fwd

WORKDIR /workspace/ndn-fwd
RUN cargo build --release -p ndn-fwd -p ndn-tools --bin ndn-fwd --bin ndn-sec -j "${CARGO_BUILD_JOBS}"

# ── Stage 2: runtime image ────────────────────────────────────────────────────
FROM docker.io/library/debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /workspace/ndn-fwd/target/release/ndn-fwd /usr/local/bin/ndn-fwd
# Fills the PIB: keys, certificates and trust anchors.
COPY --from=builder /workspace/ndn-fwd/target/release/ndn-sec /usr/local/bin/ndn-sec
COPY ndn-fwd/binaries/ndn-fwd/ndn-fwd.default.toml /etc/ndn-fwd/config.toml

RUN mkdir -p /etc/ndn-fwd/certs /run/ndn-fwd

EXPOSE 6363/udp 6363/tcp 9696/tcp

ENTRYPOINT ["ndn-fwd", "--config", "/etc/ndn-fwd/config.toml"]
