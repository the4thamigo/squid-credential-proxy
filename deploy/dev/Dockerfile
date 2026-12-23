# Development Squid for testing the sentinel ICAP service.
#
# Alpine's squid package is built with OpenSSL, which ssl_bump needs, and its
# ICAP client is compiled in by default. The stock ubuntu/squid image is a
# GnuTLS build: no security_file_certgen helper, and ssl_bump is ignored.
#
# Build context is the deploy/ directory (see compose.yaml / build.sh) so the
# shared squid.conf is copied in alongside the dev-only files.

FROM alpine:3.20

# A trust bundle for `apk`. Needed when the build host itself sits behind a
# TLS-inspecting gateway. build.sh seeds this file from the host bundle; an
# empty file is fine on a normal network.
COPY dev/ca-bundle.pem /tmp/ca-bundle.pem

RUN if [ -s /tmp/ca-bundle.pem ]; then \
      cat /tmp/ca-bundle.pem >> /etc/ssl/certs/ca-certificates.crt; \
    fi \
 && apk add --no-cache squid openssl ca-certificates \
 && rm -f /tmp/ca-bundle.pem

COPY squid.conf /etc/squid/squid.conf
COPY dev/conf.d/ /etc/squid/conf.d/
COPY dev/entrypoint.sh /usr/local/bin/squid-entrypoint.sh
RUN chmod +x /usr/local/bin/squid-entrypoint.sh

EXPOSE 3128

ENTRYPOINT ["/usr/local/bin/squid-entrypoint.sh"]
