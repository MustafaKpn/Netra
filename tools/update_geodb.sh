#!/bin/sh
# Refresh the offline IP -> country / network-owner tables from ip-location-db.
# Needs npm (only to download the two data packages) and python3.
set -eu
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
( cd "$WORK" && npm pack --silent @ip-location-db/geo-whois-asn-country @ip-location-db/asn )
for archive in "$WORK"/*.tgz; do
    dir="$WORK/$(basename "$archive" .tgz)"
    mkdir -p "$dir" && tar -xzf "$archive" -C "$dir"
done
python3 -I tools/build_geodb.py "$WORK" src/network_inspector/data
echo "Updated. Now update the versions and date in THIRD_PARTY_NOTICES.md."
