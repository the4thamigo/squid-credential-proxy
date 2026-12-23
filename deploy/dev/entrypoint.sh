#!/bin/sh
# Prepare the development certificates and start Squid in the foreground.
#
# Everything written here lives in named volumes (certs, ssl_db, logs), so it
# survives container restarts but not `docker compose down -v`.
set -eu

CERTS="/etc/squid/certs"
SSL_DB="/var/lib/squid/ssl_db"

mkdir -p /etc/squid/bin /var/log/squid /var/spool/squid /var/lib/squid "$CERTS"
ln -sf /usr/lib/squid/security_file_certgen /etc/squid/bin/security_file_certgen

# Throwaway development material, generated once and kept in the certs
# volume; never use it outside this container. Certificate and key are kept in
# one combined PEM per role:
#   sentinel-ca.pem  bumping CA (Squid signs per-host certificates with it)
#   origin.pem       leaf for the local HTTPS test origin the e2e tests run
if [ ! -s "$CERTS/sentinel-ca.pem" ]; then
    echo "generating development CA in $CERTS"
    openssl genrsa -out /tmp/ca.key 2048 2>/dev/null
    openssl req -x509 -new -nodes -key /tmp/ca.key -sha256 -days 365 \
        -subj "/CN=sentinel dev CA" -out "$CERTS/sentinel-ca.crt" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
    cat "$CERTS/sentinel-ca.crt" /tmp/ca.key > "$CERTS/sentinel-ca.pem"
    chmod 600 "$CERTS/sentinel-ca.pem"
    rm -f /tmp/ca.key
fi

if [ ! -s "$CERTS/origin.pem" ]; then
    echo "generating test-origin certificate in $CERTS"
    # SANs cover every allowlisted hostname compose's extra_hosts points at
    # 127.0.0.1, so Squid's upstream certificate check passes.
    openssl req -new -newkey rsa:2048 -nodes -keyout /tmp/origin.key \
        -out /tmp/origin.csr -subj "/CN=localhost" 2>/dev/null
    printf "subjectAltName=DNS:localhost,DNS:api.fireworks.ai,DNS:github.com,DNS:gitlab.com,DNS:registry-1.docker.io,DNS:mcp.atlassian.com,IP:127.0.0.1\n" \
        > /tmp/origin.ext
    openssl x509 -req -in /tmp/origin.csr -CA "$CERTS/sentinel-ca.crt" \
        -CAkey "$CERTS/sentinel-ca.pem" -CAcreateserial \
        -out /tmp/origin.crt -days 365 -extfile /tmp/origin.ext 2>/dev/null
    cat /tmp/origin.crt /tmp/origin.key > "$CERTS/origin.pem"
    chmod 600 "$CERTS/origin.pem"
    rm -f /tmp/origin.key /tmp/origin.csr /tmp/origin.ext /tmp/origin.crt \
        "$CERTS/sentinel-ca.srl"
fi

chown -R squid:squid "$CERTS" /var/log/squid /var/spool/squid /var/lib/squid

# The generated-certificate database must be initialised once; Squid cannot
# mint per-host certificates without it.
if [ ! -f "$SSL_DB/index.txt" ]; then
    echo "initialising ssl_db at $SSL_DB"
    # security_file_certgen -c refuses to run on an existing directory, and
    # $SSL_DB is a volume mount point, so initialise elsewhere and copy in.
    seed="/var/lib/squid/ssl_db.init"
    rm -rf "$seed"
    /usr/lib/squid/security_file_certgen -c -s "$seed" -M 4MB
    cp -a "$seed"/. "$SSL_DB"/
    rm -rf "$seed"
    chown -R squid:squid "$SSL_DB"
fi

# Fail fast on a broken configuration.
/usr/sbin/squid -k parse -f /etc/squid/squid.conf

exec /usr/sbin/squid -N -f /etc/squid/squid.conf
