#!/bin/bash
# Keys and certificates of the NLSR testbed network /test, made with
# ndn-cxx's ndnsec in the hierarchy NLSR's rules require
# (NLSR/docs/SECURITY-CONFIG.rst): root, site, operator, router. NLSR itself
# certifies its own key with the router's at each start.
#
# Writes to $1 (default /pki): root.cert, and for each router <r> in
# {c-nlsr, r-nlsr}: <r>.site.cert, <r>.operator.cert, <r>.router.cert and
# <r>.router.safebag (the router's key; passphrase "testbed").
set -eu
umask 077

OUT="${1:-/pki}"
if [ -f "$OUT/done" ]; then
    echo "[pki] already made in $OUT"
    exit 0
fi
export HOME="$(mktemp -d)"
mkdir -p "$OUT"

# issue <identity> <issuer> <file>: a key for <identity>, certified by
# <issuer>, its certificate in <file>.
issue() {
    ndnsec key-gen -n -t e "$1" > "$HOME/request"
    ndnsec cert-gen -s "$2" -i NA "$HOME/request" > "$3"
    ndnsec cert-install "$3"
}

ndnsec key-gen -t e /test > "$OUT/root.cert"
for router in c-nlsr/%C1.Router/r1 r-nlsr/%C1.Router/r2; do
    site="${router%%/*}"
    issue "/test/$site" /test "$OUT/$site.site.cert"
    issue "/test/$site/%C1.Operator/op" "/test/$site" "$OUT/$site.operator.cert"
    issue "/test/$router" "/test/$site/%C1.Operator/op" "$OUT/$site.router.cert"
    ndnsec export -P testbed -o "$OUT/$site.router.safebag" -i "/test/$router"
done
touch "$OUT/done"
echo "[pki] made in $OUT"
