#!/usr/bin/env bash
# Interop: ndn-fwd's DV and the reference's (ndnd, Go), each verifying the
# other's Sync Interests and advertisements.
#
# The containers, addresses and configs are the G.05 witness's
# (testbed/docker-compose.yml, profile dv-interop), run with podman or docker
# and the ndn-fwd and ndn-sec already built, so no image is built. The network
# key and the reference router's are made by ndnd, ours by ndn-sec; ndnd
# enforces its own schema (dv/config/schema.trust), ndn-fwd lists its key.
#
#   verified         Both routers hold keys the network key certified: each
#                    learns the other.
#   lvs              The same, ndn-fwd judging by ndnd's own schema
#                    (dv/config/schema.tlv) too.
#   unsigned-ours    ndn-fwd runs with mode = "insecure" and no key, so it
#                    sends digests: ndnd refuses them.
#   unsigned-theirs  ndnd runs with keychain "insecure": ndn-fwd, still
#                    verifying, refuses its digests.
#
# Prefixes are not compared: ndnd asks a router it does not know yet for a
# snapshot of them, which ndn-fwd does not serve.
#
# Usage: dv_verified.sh [verified|lvs|unsigned-ours|unsigned-theirs]...
#   (default: all four)
#   BIN=<dir>   where ndn-fwd and ndn-sec are (default: debug/ of cargo's target folder)
#   LOGS=<dir>  keep each container's log there
#
# Exit codes: 0 pass / 1 fail / 2 skip (no container engine or no binaries)
set -euo pipefail

TESTBED="$(cd "$(dirname "$0")/../.." && pwd)"
CONFIGS="$TESTBED/configs"
ENGINE="$(command -v podman || command -v docker || true)"
[ -n "$ENGINE" ] || { echo "SKIP: neither podman nor docker" >&2; exit 2; }
if [ -z "${BIN:-}" ]; then
    BIN="$(cd "$TESTBED/.." && cargo metadata --no-deps --format-version 1 |
        sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/debug"
fi
BIN="$(cd "$BIN" 2>/dev/null && pwd)" || true
[ -x "$BIN/ndn-fwd" ] && [ -x "$BIN/ndn-sec" ] || {
    echo "SKIP: no ndn-fwd and ndn-sec in '$BIN' (cargo build -p ndn-fwd -p ndn-tools)" >&2
    exit 2
}

NDND_IMAGE=ghcr.io/named-data/ndnd:latest
# Only for a userland to run ndn-fwd in.
HOST_IMAGE=ghcr.io/named-data/nfd:latest
RUN="dv-interop-$$"
WORK="$(mktemp -d)"
NODES="fw dv fwd"
BUDGET=60
# How long nothing must be learned from a refused router.
QUIET=15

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
    "$ENGINE" run --rm -v "$WORK:/work" --entrypoint /bin/sh "$HOST_IMAGE" \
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

ndnd_sec() { # <ndnd sec command>... ; /pki is $WORK/pki
    "$ENGINE" run --rm -i -v "$WORK/pki:/pki:ro" "$NDND_IMAGE" sec "$@"
}
in_host() { # <command>... ; runs ndn-fwd or ndn-sec
    "$ENGINE" run --rm "${STORE[@]}" -v "$BIN:/bins:ro" -v "$WORK:/work" \
        --entrypoint "$@"
}
cert_name() { # <PEM file>
    grep -m1 '^Name: ' "$1" | cut -d' ' -f2
}

# The network key certifies `<router>/32=DV` keys, as ndnd's e2e/dv.py does.
make_keys() {
    mkdir -p "$WORK/pki/ndnd" "$WORK/keyless"
    local pki="$WORK/pki"
    ndnd_sec keygen /ndn ed25519 > "$pki/root.key"
    ndnd_sec sign-cert /pki/root.key < "$pki/root.key" > "$pki/root.cert"
    ndnd_sec keygen /ndn/r-ndnd/32=DV ed25519 > "$pki/ndnd/router.key"
    ndnd_sec sign-cert /pki/root.key < "$pki/ndnd/router.key" > "$pki/ndnd/router.cert"
    # ndnd rewrites its keychain directory under other names.
    cp "$pki/root.cert" "$pki/ndnd/root.cert"
    ndnd_sec pem-decode < "$pki/ndnd/router.cert" > "$pki/r-ndnd.data"
    THEIR_CERT="$(cert_name "$pki/ndnd/router.cert")"
    ROOT_CERT="$(cert_name "$pki/root.cert")"

    in_host /bins/ndn-fwd "$HOST_IMAGE" key store file --pib /work/keyless/pib
    in_host /bins/ndn-fwd "$HOST_IMAGE" key store file --pib /work/pib
    in_host /bins/ndn-sec "$HOST_IMAGE" --pib /work/pib keygen /ndn/r-rs/32=DV
    in_host /bins/ndn-sec "$HOST_IMAGE" --pib /work/pib certdump /ndn/r-rs/32=DV \
        -o /work/r-rs.req
    base64 -d "$WORK/r-rs.req" | ndnd_sec pem-encode |
        ndnd_sec sign-cert /pki/root.key | ndnd_sec pem-decode > "$WORK/r-rs.data"
    in_host /bins/ndn-sec "$HOST_IMAGE" --pib /work/pib install /work/r-rs.data
}

# The G.05 configs, told whom to believe.
write_configs() {
    sed -e '/^\[security\]/a pib_path = "/pib"' \
        "$CONFIGS/ndn-fwd-dv.toml" > "$WORK/insecure.toml"
    sed -e 's/^mode *= *"insecure"/mode = "static"/' "$WORK/insecure.toml" > "$WORK/static.toml"
    grep -q '^mode = "static"' "$WORK/static.toml"
    cat >> "$WORK/static.toml" <<EOF

[[routing.dv.trust.trusted_key]]
name            = "$THEIR_CERT"
public_key_file = "/r-ndnd.data"
EOF
    sed -e 's|^mode = "static"|mode = "lvs"\nschema_file = "/schema.tlv"|' \
        "$WORK/static.toml" > "$WORK/lvs.toml"
    base64 -d "$TESTBED/../binaries/ndn-fwd/tests/fixtures/ndnd-dv-schema.b64" \
        > "$WORK/schema.tlv"
    cp "$CONFIGS/ndnd-dv.yml" "$WORK/insecure.yml"
    sed -e 's|^  keychain: .*|  keychain: "dir:///keychain"|' \
        -e "s|^  trust_anchors: .*|  trust_anchors: [\"$ROOT_CERT\"]|" \
        "$CONFIGS/ndnd-dv.yml" > "$WORK/verifying.yml"
    grep -q 'dir:///keychain' "$WORK/verifying.yml"
}

start_nodes() { # <ndn-fwd config> <its PIB> <ndnd config>
    local sock keychain
    sock="$(mktemp -d "$WORK/sock.XXXXXX")"
    keychain="$(mktemp -d "$WORK/keychain.XXXXXX")"
    cp "$WORK"/pki/ndnd/* "$keychain/"
    node fw --network "$RUN" --ip 172.30.0.41 -v "$sock:/run/nfd" \
        -v "$CONFIGS/ndnd-fw-dv.yml:/etc/ndnd/fw.yml:ro" \
        "$NDND_IMAGE" fw run /etc/ndnd/fw.yml
    for _ in $(seq 1 60); do
        "$ENGINE" exec "$RUN-fw" /ndnd fw status >/dev/null 2>&1 && break
        sleep 0.5
    done
    node fwd --network "$RUN" --ip 172.30.0.40 "${STORE[@]}" \
        -v "$BIN/ndn-fwd:/usr/local/bin/ndn-fwd:ro" \
        -v "$1:/etc/ndn-fwd/config.toml:ro" -v "$2:/pib" \
        -v "$WORK/pki/r-ndnd.data:/r-ndnd.data:ro" \
        -v "$WORK/schema.tlv:/schema.tlv:ro" --tmpfs /run/ndn-fwd-dv \
        -e RUST_LOG='info,routing.dv=debug' \
        --entrypoint ndn-fwd "$HOST_IMAGE" --config /etc/ndn-fwd/config.toml
    node dv --network "$RUN" -v "$sock:/run/nfd" -v "$keychain:/keychain" \
        -v "$3:/etc/ndnd/dv.yml:ro" "$NDND_IMAGE" dv run /etc/ndnd/dv.yml
}

# (`grep >/dev/null`, not `grep -q`: that ends the writer early, which
# pipefail then takes for a failure.)
fwd_says() { # <pattern>
    "$ENGINE" logs "$RUN-fwd" 2>&1 | grep -E "$1" >/dev/null
}
ndnd_says() { # <pattern>
    "$ENGINE" logs "$RUN-dv" 2>&1 | grep -E "$1" >/dev/null
}
ours_has_theirs() {
    fwd_says 'Adv Data applied to RIB'
}
# Its RIB always holds itself.
theirs_has_ours() {
    local n
    n="$("$ENGINE" exec "$RUN-dv" /ndnd dv status 2>/dev/null |
        grep -oE 'nRibEntries[=[:space:]]+[0-9]+' | grep -oE '[0-9]+$')" || return 1
    [ "$n" -ge 2 ]
}

fail() { # <case> <why>
    echo "[$1] FAIL: $2"
    for node in fwd dv; do
        echo "--- $node (last 40 lines)"
        "$ENGINE" logs "$RUN-$node" 2>&1 | tail -40 || true
    done
    exit 1
}
all_running() { # <case>
    for node in $NODES; do
        [ "$("$ENGINE" inspect -f '{{.State.Running}}' "$RUN-$node")" = true ] ||
            fail "$1" "$node exited"
    done
}
wait_until() { # <case> <why it fails> <condition>
    local started=$SECONDS
    until "$3"; do
        all_running "$1"
        [ $((SECONDS - started)) -lt $BUDGET ] || fail "$1" "$2"
        sleep 1
    done
}

converge() { # <case> <ndn-fwd config>
    start_nodes "$2" "$WORK/pib" "$WORK/verifying.yml"
    local started=$SECONDS
    wait_until "$1" "ndn-fwd learned nothing from ndnd" ours_has_theirs
    wait_until "$1" "ndnd learned nothing from ndn-fwd" theirs_has_ours
    echo "[$1] PASS: each learned the other in $((SECONDS - started)) s"
}
verified() { converge verified "$WORK/static.toml"; }
lvs() { converge lvs "$WORK/lvs.toml"; }

theirs_refused() { ndnd_says 'Failed to validate advert broadcast'; }
unsigned_ours() {
    start_nodes "$WORK/insecure.toml" "$WORK/keyless/pib" "$WORK/verifying.yml"
    wait_until unsigned-ours "ndnd judged nothing of ndn-fwd's" theirs_refused
    sleep $QUIET
    ! theirs_has_ours || fail unsigned-ours "ndnd took an unsigned message"
    all_running unsigned-ours
    echo "[unsigned-ours] PASS: ndnd refused digests"
}

ours_refused() { fwd_says 'Sync Interest not taken.*refused'; }
unsigned_theirs() {
    start_nodes "$WORK/static.toml" "$WORK/pib" "$WORK/insecure.yml"
    wait_until unsigned-theirs "ndn-fwd judged nothing of ndnd's" ours_refused
    sleep $QUIET
    ! ours_has_theirs || fail unsigned-theirs "ndn-fwd took an unsigned message"
    all_running unsigned-theirs
    echo "[unsigned-theirs] PASS: ndn-fwd refused digests"
}

[ $# -gt 0 ] || set -- verified lvs unsigned-ours unsigned-theirs
for case in "$@"; do
    case "$case" in
        verified | lvs | unsigned-ours | unsigned-theirs) ;;
        *) echo "unknown case: $case" >&2; exit 1 ;;
    esac
done
"$ENGINE" network create --subnet 172.30.0.0/24 "$RUN" >/dev/null
make_keys
write_configs
for case in "$@"; do
    "${case//-/_}"
    stop_nodes "$case"
done
