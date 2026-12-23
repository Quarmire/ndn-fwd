#!/usr/bin/env bash
# Interop: ndn-fwd's NLSR and the reference NLSR (C++), each verifying the
# other's hellos and LSAs.
#
# The containers, addresses and configs are the G.04 witness's
# (testbed/docker-compose.yml: nlsr-pki, nfd-nlsr, nlsr-cxx, ndn-fwd-nlsr),
# run with podman or docker and the ndn-fwd and ndn-sec already built, so no
# image is built. The keys are made by ndnsec; the C++ router enforces the
# reference's own nlsr.conf rules.
#
#   verified  Both routers hold keys under one root: each installs the other's
#             prefix, having fetched and verified its certificates.
#   refused   ndn-fwd runs with permissive_validation = true and no key, so it
#             sends digests: the C++ router, still verifying, installs nothing.
#             (This is what shows that it verifies in the first case.)
#
# Usage: nlsr_verified.sh [verified|refused]...   (default: both)
#   BIN=<dir>   where ndn-fwd and ndn-sec are (default: the workspace's
#               target-shared/debug, else target/debug)
#   LOGS=<dir>  keep each container's log there
#
# Exit codes: 0 pass / 1 fail / 2 skip (no container engine or no binaries)
set -euo pipefail

TESTBED="$(cd "$(dirname "$0")/../.." && pwd)"
CONFIGS="$TESTBED/configs"
ENGINE="$(command -v podman || command -v docker || true)"
[ -n "$ENGINE" ] || { echo "SKIP: neither podman nor docker" >&2; exit 2; }
if [ -z "${BIN:-}" ]; then
    BIN="$TESTBED/../../target-shared/debug"
    [ -x "$BIN/ndn-fwd" ] || BIN="$TESTBED/../target/debug"
fi
BIN="$(cd "$BIN" 2>/dev/null && pwd)" || true
[ -x "$BIN/ndn-fwd" ] && [ -x "$BIN/ndn-sec" ] || {
    echo "SKIP: no ndn-fwd and ndn-sec in '$BIN' (cargo build -p ndn-fwd -p ndn-tools)" >&2
    exit 2
}

NFD_IMAGE=ghcr.io/named-data/nfd:latest
NLSR_IMAGE=ghcr.io/named-data/nlsr:latest
RUN="nlsr-interop-$$"
WORK="$(mktemp -d)"
NODES="pki nfd nlsr fwd"
# C++ NLSR's shortest hello interval is 30 s, and routes follow an adjacency.
BUDGET=180

stop_nodes() {
    for node in $NODES; do
        if [ -n "${LOGS:-}" ]; then
            "$ENGINE" logs "$RUN-$node" > "$LOGS/$1-$node.log" 2>&1 || true
        fi
        "$ENGINE" rm -f "$RUN-$node" >/dev/null 2>&1 || true
    done
}
cleanup() {
    stop_nodes interrupted
    "$ENGINE" network rm "$RUN" >/dev/null 2>&1 || true
    # Files the containers made may belong to mapped users.
    "$ENGINE" run --rm -v "$WORK:/work" --entrypoint /bin/sh "$NLSR_IMAGE" \
        -c 'rm -rf /work/*' >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

node() { # <name> <options and image>...
    local name="$1"
    shift
    "$ENGINE" run -d --name "$RUN-$name" "$@" >/dev/null
}
# A binary built on NixOS loads its libraries from the store.
STORE=()
[ -d /nix/store ] && STORE=(-v /nix/store:/nix/store:ro)

# (`grep >/dev/null`, not `grep -q`: that ends the writer early, which
# pipefail then takes for a failure.)
cxx_has_ours() {
    "$ENGINE" exec -e NDN_CLIENT_TRANSPORT=unix:///run/nfd-nlsr/nfd.sock "$RUN-nfd" \
        nfdc route list 2>/dev/null | grep -F "prefix=/test/r2/data" | grep "origin=nlsr" >/dev/null
}
ours_has_cxx() {
    "$ENGINE" logs "$RUN-fwd" 2>&1 | grep "NLSR route added" | grep -F "/test/r1/data" >/dev/null
}
cxx_refused_ours() {
    "$ENGINE" logs "$RUN-nlsr" 2>&1 | grep "Validation error" >/dev/null
}

start_nodes() { # <ndn-fwd config> <ndn-fwd command>...
    local config="$1"
    shift
    # New each time: the entrypoint takes a socket for NFD's being up.
    local sock
    sock="$(mktemp -d "$WORK/sock.XXXXXX")"
    mkdir -p "$WORK/pki"
    "$ENGINE" run --rm --name "$RUN-pki" -v "$WORK/pki:/pki" \
        -v "$CONFIGS/nlsr-pki/make-pki.sh:/make-pki.sh:ro" \
        --entrypoint /bin/bash "$NLSR_IMAGE" /make-pki.sh
    node nfd --network "$RUN" --ip 172.30.0.14 -v "$sock:/run/nfd-nlsr" \
        -v "$CONFIGS/nfd-nlsr/nfd.conf:/etc/ndn/nfd.conf:ro" \
        -v "$CONFIGS/nfd-nlsr/entrypoint.sh:/entrypoint.sh:ro" \
        --entrypoint /bin/bash "$NFD_IMAGE" /entrypoint.sh
    node fwd --network "$RUN" --ip 172.30.0.30 "${STORE[@]}" \
        -v "$BIN/ndn-fwd:/usr/local/bin/ndn-fwd:ro" \
        -v "$BIN/ndn-sec:/usr/local/bin/ndn-sec:ro" \
        -v "$config:/etc/ndn-fwd/config.toml:ro" \
        -v "$CONFIGS/ndn-fwd-nlsr/entrypoint.sh:/entrypoint.sh:ro" \
        -v "$WORK/pki:/pki:ro" --tmpfs /run/ndn-fwd \
        --entrypoint "$1" "$NFD_IMAGE" "${@:2}"
    # The entrypoint's last act, seen in NFD's log: an nfdc of ours would
    # open the PIB NFD may still be creating, and one of the two then fails.
    for _ in $(seq 1 60); do
        "$ENGINE" logs "$RUN-nfd" 2>&1 | grep -F "Adding route /test/r-nlsr/" >/dev/null && break
        sleep 0.5
    done
    node nlsr --network "$RUN" --ip 172.30.0.13 -v "$sock:/run/nfd-nlsr" \
        -v "$CONFIGS/nlsr-cxx/nlsr.conf:/etc/ndn/nlsr.conf:ro" \
        -v "$CONFIGS/nlsr-cxx/entrypoint.sh:/entrypoint.sh:ro" \
        -v "$WORK/pki:/pki:ro" --tmpfs /var/lib/nlsr \
        -e NDN_CLIENT_TRANSPORT=unix:///run/nfd-nlsr/nfd.sock \
        -e NDN_LOG='nlsr.*=DEBUG:psync.*=DEBUG:ndn.security.*=DEBUG' \
        --entrypoint /bin/bash "$NLSR_IMAGE" /entrypoint.sh
}

fail() { # <case> <why>
    echo "[$1] FAIL: $2"
    for node in fwd nlsr; do
        echo "--- $node (last 40 lines)"
        "$ENGINE" logs "$RUN-$node" 2>&1 | tail -40 || true
    done
    exit 1
}

all_running() { # <case>
    for node in nfd fwd nlsr; do
        [ "$("$ENGINE" inspect -f '{{.State.Running}}' "$RUN-$node")" = true ] ||
            fail "$1" "$node exited"
    done
}

verified() {
    start_nodes "$CONFIGS/ndn-fwd-nlsr/ndn-fwd.toml" /bin/bash /entrypoint.sh
    local started=$SECONDS
    until ours_has_cxx && cxx_has_ours; do
        [ $((SECONDS - started)) -lt $BUDGET ] || {
            ours_has_cxx || fail verified "ndn-fwd has no route to /test/r1/data"
            fail verified "the C++ router has no route to /test/r2/data"
        }
        all_running verified
        sleep 2
    done
    echo "[verified] PASS: each installed the other's prefix in $((SECONDS - started)) s"
}

refused() {
    # The same config, with verification off and no PIB behind it.
    sed -e 's/^permissive_validation = false/permissive_validation = true/' \
        "$CONFIGS/ndn-fwd-nlsr/ndn-fwd.toml" > "$WORK/unsigned.toml"
    start_nodes "$WORK/unsigned.toml" ndn-fwd --config /etc/ndn-fwd/config.toml
    local started=$SECONDS
    until cxx_refused_ours; do
        ! cxx_has_ours || fail refused "the C++ router took an unsigned LSA"
        all_running refused
        [ $((SECONDS - started)) -lt $BUDGET ] ||
            fail refused "the C++ router judged nothing of ndn-fwd's"
        sleep 2
    done
    ! cxx_has_ours || fail refused "the C++ router took an unsigned LSA"
    echo "[refused] PASS: the C++ router refused digests: $("$ENGINE" logs "$RUN-nlsr" 2>&1 |
        grep -m1 "Validation error")"
}

"$ENGINE" network create --subnet 172.30.0.0/24 "$RUN" >/dev/null
[ $# -gt 0 ] || set -- verified refused
for case in "$@"; do
    case "$case" in
        verified | refused) ;;
        *) echo "unknown case: $case" >&2; exit 1 ;;
    esac
    "$case"
    stop_nodes "$case"
done
