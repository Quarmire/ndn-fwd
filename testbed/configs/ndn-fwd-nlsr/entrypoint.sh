#!/bin/bash
# G.04 witness entrypoint for ndn-fwd-nlsr: put the router's key, the
# certificates above it and the network's anchor (configs/nlsr-pki) in the PIB
# that ndn-fwd.toml names, then start the forwarder.
set -eu

export NDN_PIB=/var/lib/ndn-fwd/pib
if [ ! -d "$NDN_PIB" ]; then
    mkdir -p "$(dirname "$NDN_PIB")"
    # No keychain in the container: keys are kept in the PIB's files.
    ndn-fwd key store file --pib "$NDN_PIB"
    ndn-sec import --password testbed /pki/r-nlsr.router.safebag
    ndn-sec install /pki/r-nlsr.operator.cert
    ndn-sec install /pki/r-nlsr.site.cert
    ndn-sec install --anchor /pki/root.cert
fi

exec ndn-fwd --config /etc/ndn-fwd/config.toml
