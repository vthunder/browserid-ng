#!/bin/sh
# Recreates vendor-dnssec-prover/ (gitignored) from sbo's vendored copy.
set -e
cd "$(dirname "$0")"
rm -rf vendor-dnssec-prover
cp -R "${SBO:-$HOME/src/sbo}/vendor/dnssec-prover" vendor-dnssec-prover
patch -s -p0 -d vendor-dnssec-prover < dnssec-prover-alg18.patch
