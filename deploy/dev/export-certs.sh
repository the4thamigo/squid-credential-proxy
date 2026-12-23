#!/usr/bin/env bash
# Copy the dev certificates out of the running container.
#
#   certs/sentinel-ca.crt  the CA clients (and the e2e origin chain) trust
#   certs/origin.pem       combined cert+key for the local HTTPS test origin
#
# Usage: ./export-certs.sh [destination-dir]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dest="${1:-$here/certs}"
service="squid"

mkdir -p "$dest"

for file in sentinel-ca.crt origin.pem; do
    docker compose -f "$here/compose.yaml" cp \
        "$service:/etc/squid/certs/$file" "$dest/$file"
done

echo "certificates exported to $dest"
