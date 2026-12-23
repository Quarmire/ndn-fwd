#!/bin/bash
# G.04 witness entrypoint for nlsr-cxx container.
#
# Imports the router's key and certificate from the testbed PKI
# (configs/nlsr-pki), then starts NLSR, which certifies its own key with it.
# The keychain (~/.ndn) is ephemeral, recreated each container start.
#
# NOTE: nfdc-side neighbor bootstrap (face + route to ndn-fwd-nlsr)
# is done from the nfd-nlsr container — see
# `testbed/configs/nfd-nlsr/entrypoint.sh`.  The `nlsr:latest` image
# is too minimal to ship `nfdc`, so we run the nfdc commands from
# the NFD container where they belong anyway.
set -e

mkdir -p /var/lib/nlsr

ROUTER="/test/c-nlsr/%C1.Router/r1"
if ! ndnsec list 2>/dev/null | grep -qF "$ROUTER"; then
    ndnsec import -P testbed /pki/c-nlsr.router.safebag
    echo "[entrypoint] imported $ROUTER"
fi

exec nlsr -f /etc/ndn/nlsr.conf
