#!/usr/bin/env bash
# Build the development Squid image.
#
# The host's trust bundle is copied into the build context so `apk` works
# behind a TLS-inspecting gateway. Override the bundle with
# CA_BUNDLE=/path/to/bundle.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
bundle="${CA_BUNDLE:-/etc/ssl/certs/ca-bundle.crt}"
image="${SENTINEL_SQUID_IMAGE:-sentinel-squid:dev}"

rm -f "$here/ca-bundle.pem"
if [ -s "$bundle" ]; then
    cp "$bundle" "$here/ca-bundle.pem"
    chmod 644 "$here/ca-bundle.pem"
else
    echo "no trust bundle at $bundle; building without one" >&2
    : > "$here/ca-bundle.pem"
fi

docker build -t "$image" -f "$here/Dockerfile" "$here/.."
