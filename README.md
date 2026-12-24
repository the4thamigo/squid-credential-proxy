# sentinel — Squid + ICAP credential substitution

A Squid proxy with a small ICAP service for credential substitution. Clients
send a placeholder credential (a *sentinel* such as `cs-fireworks`); Squid hands
every request to the ICAP service (ICAP `REQMOD`), which either **rewrites**
the credential with the real secret from the environment, **blocks** the
request with a 403, or **passes** it through.

```text
client ─► Squid (ssl_bump) ─► ICAP REQMOD ─► Squid ─► origin server
              │                    │
              │                    └─ policy.decide() → Pass | Rewrite | Block
              └─ TLS-decrypted request headers are visible here
```

Squid keeps the proxy plumbing (TLS decryption, HTTP, logging); the ICAP
service keeps only the decision logic.

## What the policy does

| Situation | Action |
| --- | --- |
| No `Host` | 403 block |
| Host allowlisted, auth header matches a strategy's sentinel, env var set | rewrite that header (bearer / basic / raw) and forward |
| Sentinel matched but env var missing or empty | 403, naming the env var |
| Host allowlisted with `auth: []` or a non-matching credential, auth header present | 403 unless `allow_passthru` (docker), then forward untouched |
| Host allowlisted, no auth header, `allow_anonymous` | forward |
| Anything else | forward only safe methods (`GET/HEAD/OPTIONS/TRACE`), else 403 |
| `CONNECT` | always forwarded (it only builds the tunnel; Squid decrypts inside it and sends the real requests through ICAP) |

The allowlist (host pattern, sentinel, env var) lives in a TOML policy file —
start from the documented `policy.example.toml`; the decision logic lives in
`src/sentinel_icap/policy.py`.

### Environment variables the policy substitutes

`FIREWORKS_API_KEY`, `OPENROUTER_API_KEY`, `CLOUDFLARE_API_TOKEN`,
`OPENCODE_API_KEY`, `GITHUB_TOKEN`, `SCORECARD_GITHUB_TOKEN`, `GITLAB_TOKEN`,
`CONTEXT7_API_KEY`, `ATLASSIAN_API_KEY`, `EXA_API_KEY`, `DOCKER_API_KEY`.

They must be in the environment of the **ICAP service** process (never in the
Nix store — use an environment file from your secret store).

## Adding a credential-protected endpoint

Append a host entry to your policy file (copy `policy.example.toml` and pass it
with `--config`, or set `policyFile` on NixOS). The label in
`[hosts."<label>"]` only names the entry in error
messages; `pattern` is the regex matched against the whole lowercase `Host`
header, so dots must be escaped:

```toml
[hosts."newsite"]
pattern = '^api\.newsite\.com$'
auth = [
  { type = "bearer", sentinel = "cs-newsite", env = "NEWSITE_API_KEY" },
]
```

- `type` is `bearer` (`Authorization: Bearer cs-…`), `basic` (the Basic
  password is the sentinel) or `raw` (an API-key header whose entire value is
  the sentinel — add `header = "x-api-key"` when it is not `Authorization`).
- Add the real secret as `NEWSITE_API_KEY` to the ICAP service's environment
  (dev shell or the NixOS `environmentFile`). Requests matching the sentinel
  are blocked while the variable is unset, and the 403 names the variable.
- Restart the service to pick up the change: re-run `sentinel-icap` in dev, or
  on NixOS run `sudo nixos-rebuild switch --flake .#gateway`. The service
  validates the file at startup and refuses to start on a typo.
- Optional host keys: `allow_anonymous = true` forwards requests without an
  auth header (with `auth = []` any auth header still blocks because it matches
  no strategy); `allow_passthru = true` forwards a non-matching auth header
  instead of blocking it. Both default to `false`.

## Layout

| Path | What it is |
| --- | --- |
| `policy.example.toml` | documented sample allowlist (host patterns, credential strategies, env var names); copy it and pass via `--config` / `policyFile` |
| `src/sentinel_icap/policy.py` | decision logic and the TOML policy loader |
| `src/sentinel_icap/icap.py` | ICAP/1.0 wire format (REQMOD/OPTIONS parse, response build) |
| `src/sentinel_icap/server.py` | asyncio ICAP server (streaming, keep-alive, logging) |
| `src/sentinel_icap/__main__.py` | `sentinel-icap` entry point |
| `deploy/squid.conf` | Squid config shared by the dev container and NixOS |
| `deploy/dev/` | Dockerised Squid for development + certificate export |
| `deploy/nixos/` | NixOS module and package derivation |
| `tests/` | unit tests (`test_policy`, `test_icap`, `test_server`), real-Squid wire fixtures (`squid_wire.py`), end-to-end tests (`test_e2e.py`) |
| `tests/test_nixos_deploy.py` | opt-in NixOS 26.11 Docker deployment test |
| `tests/nixos/` | NixOS configuration and image expression for the deployment test |

## Running the ICAP service

```sh
uv run sentinel-icap --config policy.example.toml --port 1344
# or: uv run python -m sentinel_icap --config policy.example.toml
```

Options: `--config` (path to the allowlist; required, or set
`SENTINEL_ICAP_CONFIG`), `--host` (default `127.0.0.1`), `--port` (1344),
`--service` (`sentinel`), `--log-level` (INFO). It binds to loopback by design: ICAP has no
authentication and the process handles secrets, so it must not be reachable
from the network.

It logs one line per request (`GET api.fireworks.ai/v1/models -> rewrite
Authorization`) and never logs header values or secrets.

## Development with Dockerised Squid

Squid runs in a container; the ICAP service runs on the host so you can iterate
on it with `uv`.

```sh
cd deploy/dev
./build.sh                 # build the image (Alpine squid: OpenSSL + ICAP)
docker compose up -d       # start Squid (generates the throwaway dev CA)
./export-certs.sh          # copy sentinel-ca.crt + origin.pem to ./certs

# in another terminal, from the repo root:
FIREWORKS_API_KEY=... uv run sentinel-icap --config policy.example.toml
```

The container uses host networking (it reaches the ICAP service at
`127.0.0.1:1344`, and clients reach the proxy at `127.0.0.1:3128`) and keeps
everything mutable in named volumes - certificates, `ssl_db`, logs, spool - so
there are no host bind mounts.

Try it:

```sh
curl -x http://127.0.0.1:3128 http://api.fireworks.ai/... \
     -H "Authorization: Bearer cs-fireworks"
```

Or, with the e2e origin (see below):

```sh
docker compose exec squid tail -f /var/log/squid/sentinel.log
```

### Why Alpine, not `ubuntu/squid`

`ubuntu/squid` (and Debian's `squid`) are **GnuTLS** builds: no
`security_file_certgen` helper and `ssl_bump` is silently ignored. Alpine's
`squid` is built with OpenSSL and its ICAP client is compiled in by default.
`./build.sh` seeds the host trust bundle into the image so `apk` also works
behind an inspecting gateway.

## Tests

```sh
uv run pytest                       # unit + HTTP end-to-end (needs Docker)
uv run pytest -m "not e2e"          # unit tests only, no Docker
```

The end-to-end suite (`tests/test_e2e.py`) brings up the dev Squid container,
a local echo origin and the real ICAP service, then drives requests through
the proxy. It skips automatically when Docker is unavailable.

The TLS half (`ssl_bump`) is gated behind an env var:

```sh
SENTINEL_E2E_TLS=1 uv run pytest tests/test_e2e.py
```

### NixOS 26.11 Docker deployment test

The deployment test builds a NixOS 26.11 Docker image from the flake's pinned
nixpkgs (`tests/nixos/default.nix`), boots it with systemd, and verifies the
`sentinel-icap` service, generated CA/certificate database, Squid config and
ICAP substitution through the proxy. It needs Nix and Docker and is opt-in
because the image build is heavy:

```sh
SENTINEL_NIXOS_E2E=1 uv run pytest tests/test_nixos_deploy.py
```

## Deploying on a NixOS gateway

### 1. Add the input and the module

The project is public at
[`github.com/the4thamigo/squid-credential-proxy`](https://github.com/the4thamigo/squid-credential-proxy)
(default branch `main`), so Nix can fetch it directly. `flake.lock` pins the
resolved revision for reproducible rebuilds; run `nix flake update sentinel` to
pick up newer commits, or pin an explicit revision/tag in the URL
(`github:the4thamigo/squid-credential-proxy/<rev-or-tag>`).

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";   # your system's branch
    sentinel = {
      url = "github:the4thamigo/squid-credential-proxy";
      inputs.nixpkgs.follows = "nixpkgs";        # no second nixpkgs
    };
  };

  outputs = { nixpkgs, sentinel, ... }: {
    nixosConfigurations.gateway = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        sentinel.nixosModules.default
        {
          services.sentinel-icap = {
            enable = true;
            environmentFile = "/run/secrets/sentinel.env";
            policyFile = ./policy.toml;          # required; no default
          };
        }
      ];
    };
  };
}
```

`environmentFile` holds the API keys, one `KEY=value` per line
(`FIREWORKS_API_KEY=...`, `GITHUB_TOKEN=...`, ...). systemd reads it as root
before dropping to the `sentinel-icap` user, so `0400 root:root` is enough.
With sops-nix/agenix, point `environmentFile` at the file those generate.

`policyFile` is required and selects the TOML allowlist — there is no
default, so every deployment supplies its own (start from this repo's
`policy.example.toml`). Pass a Nix path literal
(`policyFile = ./policy.toml;`); it is copied into the Nix store and passed
via `--config`, so editing it changes the store path and restarts
`sentinel-icap` on the next switch. The file must not contain secrets — it
only names the environment variables in `environmentFile`.

Squid accepts loopback clients only by default (`allowed_clients` in
`deploy/squid.conf`) and the module binds Squid to `127.0.0.1`, so no firewall
port needs opening when traffic comes from the gateway itself. To let other
machines use the proxy, set `squidBindAddress = null` (or a specific interface
address), open `squidPort` in `networking.firewall`, and list those clients in
`allowedClients` (see below).

#### Using your own CA (optional)

By default the gateway generates a self-signed CA on first boot and Squid signs
per-host certificates with it. To use your own CA instead, set `caCert` and
`caKey` to runtime paths to the PEM files:

```nix
services.sentinel-icap = {
  enable = true;
  environmentFile = "/run/secrets/sentinel.env";
  caCert = "/run/secrets/sentinel-ca.crt";   # certificate only
  caKey = "/run/secrets/sentinel-ca.key";    # unencrypted private key
};
```

Both must be set together. The paths are read by `sentinel-squid-ca.service` on
every boot and copied into `/var/lib/sentinel-icap/certs`; because the option
type is a string, a Nix path literal (which would copy the key into the
world-readable Nix store) is rejected. The CA must be an X.509v3 CA
(`basicConstraints=critical,CA:TRUE`, `keyUsage=critical,keyCertSign,cRLSign`)
and the key must be unencrypted — Squid's `security_file_certgen` cannot prompt
for a passphrase.

Replacing the CA with a different one clears `/var/lib/squid/ssl_db` so Squid
re-creates its certificate database from the new CA. Clients must trust the new
CA (`sentinel-ca.crt`) after the swap.

#### Changing the proxy ports or bind address (optional)

Squid listens on `127.0.0.1:3128` for the forward proxy and on `127.0.0.1:8080`
(HTTP) / `127.0.0.1:8443` (HTTPS) for transparent interception (see the next
section). `squidPort` changes the forward-proxy port;
`squidHttpInterceptPort` and `squidHttpsInterceptPort` change the intercept
ports; `squidBindAddress` (default `127.0.0.1`) changes the address all
listeners bind to, with `null` meaning all interfaces. All of them are
rewritten into the shared `deploy/squid.conf`:

```nix
services.sentinel-icap = {
  enable = true;
  environmentFile = "/run/secrets/sentinel.env";
  squidPort = 3129;                          # default 3128
  squidHttpInterceptPort = 18080;            # default 8080
  squidHttpsInterceptPort = 18443;           # default 8443
  squidBindAddress = null;                   # default 127.0.0.1 (loopback only)
};
```

With the default bind, clients on the gateway reach the proxy at
`http://127.0.0.1:<squidPort>`. Serving other machines means binding a
non-loopback address (`null` or a specific address), opening `squidPort` in
`networking.firewall`, and allowing those clients with `allowedClients` (see
below). Remote clients then use `http://gateway:<squidPort>`. The ICAP port
(`port`, default 1344) is on loopback only and Squid's `icap_service` URL is
rewritten to match it, so changing it cannot desync the two — leave it at 1344
unless it conflicts.

#### Allowing other clients (optional)

`allowedClients` adds addresses or networks to Squid's client ACL; loopback is
always allowed. The module renders them into the site-local include
(`/etc/squid/conf.d/00-local.conf`), which the shared `deploy/squid.conf` pulls
in before its `http_access deny all`:

```nix
services.sentinel-icap = {
  enable = true;
  environmentFile = "/run/secrets/sentinel.env";
  squidBindAddress = null;                      # or the LAN interface address
  allowedClients = [ "192.168.1.0/24" ];         # renders: acl allowed_clients src ...
};
```

Squid only reads `conf.d/*.conf` at startup and NixOS restarts a unit only when
its own definition changes, so the module registers the rendered include as a
`restartTriggers` entry: changing `allowedClients` restarts Squid on the next
switch. Without that the running Squid would keep the previous ACL and keep
answering new clients with its own "Access Denied" page (logged as
`NONE_NONE/403 … text/html`, before ICAP is ever consulted). Don't edit
`/etc/squid/conf.d/00-local.conf` by hand — it is a symlink into `/etc/static`
and a rebuild overwrites it.

#### Transparent interception (optional)

For clients that should not know about the proxy at all, netfilter can redirect
their outbound 80/443 traffic to Squid:

```nft
chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "lan" tcp dport 80  redirect to :8080
    iifname "lan" tcp dport 443 redirect to :8443
}
```

Unlike mitmproxy, Squid cannot sniff whether a connection is plain HTTP or TLS
on a single listener, so the two protocols need separate ports, configured by
`squidHttpInterceptPort` (default `8080`, `http_port ... intercept`) and
`squidHttpsInterceptPort` (default `8443`, `https_port ... intercept
ssl-bump`). Set the redirect targets to whatever you configure there. Use
`redirect` (NAT REDIRECT), not `tproxy`: Squid's `intercept` mode reads the
original destination from conntrack (`SO_ORIGINAL_DST`) and connects there
upstream, which is exactly what `redirect` preserves.

For this to work on the gateway:

- set `squidBindAddress = null` (or the LAN interface address) and open the
  two intercept ports in `networking.firewall` — the redirect rewrites the
  destination to a local socket, so the default loopback-only bind will not
  receive it;
- add the LAN subnet to `allowedClients`, e.g.
  `allowedClients = [ "10.0.0.0/24" ]` — the NAT redirect preserves the
  client's source address, and the shared config denies non-loopback clients
  by default;
- install `sentinel-ca.crt` on the clients: intercepted HTTPS is bumped with
  Squid-generated certificates, so clients see a certificate signed by the
  sentinel CA (the same trust requirement as mitmproxy's CA).

Intercepted requests go through the same ICAP REQMOD policy as forward-proxy
requests; the policy sees the original `Host` header (or TLS SNI), so the
allowlist and credential substitution behave identically.

### 2. Rebuild

```sh
sudo nixos-rebuild switch --flake .#gateway
```

To test uncommitted local changes on the gateway instead, swap the input URL
for a local checkout: `path:/srv/sentinel` (or `git+file:///srv/sentinel`).
Keeping that checkout a git repo matters: `.gitignore` keeps `.venv` out of
the Nix store copy.

### 3. Verify

```sh
systemctl status sentinel-icap sentinel-squid-ca squid
journalctl -u sentinel-icap -f          # one line per request
```

A block needs no upstream contact:

```sh
curl -sS -x http://127.0.0.1:3128 http://google.com/ -H "Authorization: Bearer x"
# 403  Blocked: GET google.com / auth header matched no configured credential strategy
```

A substitution against a real API (uses the real key):

```sh
curl -sS -x http://127.0.0.1:3128 https://api.fireworks.ai/v1/models \
     -H "Authorization: Bearer cs-fireworks"
```

If Squid answers every request with an error page, check
`journalctl -u squid` for `essential ICAP service is down` — the ICAP service is
not running (or Squid is in its 30 s revival delay).

### 4. Install the CA on clients and point them at the proxy

```sh
scp gateway:/etc/squid/certs/sentinel-ca.crt .
```

Install it in the client trust store (Linux:
`/usr/local/share/ca-certificates/` + `update-ca-certificates`; macOS: Keychain;
NixOS clients: `security.pki.certificates`), then set the proxy to
`http://127.0.0.1:3128` for clients running on the gateway, or
`http://gateway:<squidPort>` for remote clients whose port you opened (env
vars, PAC, or system settings).

### What the module does

- runs `sentinel-icap` as the `sentinel-icap` system user on `127.0.0.1:1344`
  (`host`/`port` options), reading secrets from `environmentFile` and the
  allowlist from the required `policyFile` (`--config`);
- sets `services.squid.configText` to this repo's `deploy/squid.conf`
  (`ssl_bump` + the `sentinel_reqmod` ICAP service, `bypass=off`), rewriting
  the forward-proxy `http_port` to `<squidBindAddress>:<squidPort>` (default
  `127.0.0.1:3128`), the intercept listeners to
  `<squidBindAddress>:<squidHttpInterceptPort>`/`<squidHttpsInterceptPort>`
  (default `8080`/`8443`), and the ICAP service URL to `port`
  (default 1344) so the shared config and the options stay in sync;
- on first boot (`sentinel-squid-ca.service`) installs the `caCert`/`caKey`
  pair if set, otherwise generates a self-signed bumping CA, in
  `/var/lib/sentinel-icap/certs` (exposed as `/etc/squid/certs`), initialises
  the certificate database in `/var/lib/squid/ssl_db`, and creates the runtime
  directories;
- links Squid's `security_file_certgen` helper into `/etc/squid/bin/` and
  provides the `/etc/squid/conf.d/00-local.conf` the shared config includes
  (rendering `allowedClients` into it, and using it as a Squid restart trigger
  so an ACL edit takes effect on the next switch);
- orders Squid after the ICAP service and the CA helper.

`services.squid.validateConfig` is disabled for this config because the CA and
certificate database only exist on the target machine. `services.sentinel-icap.port`
defaults to 1344 (ICAP on loopback), `services.sentinel-icap.squidPort`
defaults to 3128 (forward proxy), `squidHttpInterceptPort` defaults to 8080 and
`squidHttpsInterceptPort` defaults to 8443 (transparent intercept), and
`services.sentinel-icap.squidBindAddress` defaults to `127.0.0.1` (all listener
sockets are loopback-only — set it to `null` and open the ports and ACL if
clients are not on loopback); `configureSquid = false` leaves Squid to you.

### nixpkgs Squid build (why NixOS is not the ubuntu/squid case)

Debian/Ubuntu's `squid` package is a GnuTLS build without `ssl_bump`; the
nixpkgs `squid` package (7.6 in 26.05, 26.11 and unstable) is an OpenSSL build:
`squid -v` reports OpenSSL and `--with-openssl --enable-ssl-crtd`, the helper
is at `$out/libexec/security_file_certgen`, and the ICAP client is compiled in
(the default since Squid 3.5; a `squid -k parse` run accepts the
`icap_enable`/`icap_service`/`adaptation_access` directives).

Three differences from the Alpine dev build are handled explicitly:

- the helper lives in `libexec/` on NixOS vs `/usr/lib/squid` on Alpine — the
  module links it to `/etc/squid/bin/security_file_certgen`, the path the shared
  `squid.conf` uses;
- the compiled default run-as user is `nobody` (Alpine is built
  `--with-default-user=squid`) — `deploy/squid.conf` sets
  `cache_effective_user squid` / `cache_effective_group squid` so both agree;
  this matters because `services.squid.configText` replaces the NixOS module's
  default config that would have set it;
- `nghttp2` is not in the package's `buildInputs`, so there is no HTTP/2 support
  (same as Alpine). If an allowlisted endpoint requires h2, override the
  package with `nghttp2`.

## Behaviour notes and caveats

- **`bypass=off` is deliberate.** If the ICAP service is down, requests fail
  with a Squid error page instead of being forwarded with the literal `cs-…`
  sentinel still in them. Squid retries the service after
  `icap_service_revival_delay 30`.
- **204 fast path.** Squid advertises `Allow: 204` only when it can buffer the
  request (measured: up to ~64 KB; a 5 MB POST or a chunked upload gets `Allow:
  trailers` only), and it accepts a `204` for body-bearing requests. The
  service replies `204` whenever Squid allows it and drains the body; otherwise
  (and whenever a header is rewritten) it streams the body through unchanged.
- **CONNECT is not adapted.** Squid does not send CONNECT through REQMOD here
  (`adaptation_access … deny connect_method` in `squid.conf` keeps it out), and
  the policy treats `CONNECT` as a pass-through method as a second line of
  defence.
- **Squid adds `Cache-Control: max-age=<refresh max>` to upstream requests**
  (documented `refresh_pattern` behaviour). `forwarded_for transparent` and
  `via off` keep `X-Forwarded-For`/`Via` out of requests.
- **`via off` logs a harmless startup warning** ("HTTP requires the use of
  Via").
- **HTTP/2:** nixpkgs' Squid is built without `nghttp2`, so bumped HTTPS
  connections negotiate HTTP/1.1. If an endpoint needs h2, override the
  package with nghttp2. The Alpine dev package is the same build
  configuration.
- **Policy changes and caching:** the ICAP `ISTag` is derived from the policy
  table, so Squid refreshes its cached `OPTIONS` after a policy edit.

## Troubleshooting

```sh
# Squid config check
docker compose -f deploy/dev/compose.yaml exec squid squid -k parse

# Squid's own log (ICAP service state changes show up here)
docker compose -f deploy/dev/compose.yaml exec squid tail -f /var/log/squid/cache.log

# Manual ICAP probe: OPTIONS and a REQMOD
printf 'OPTIONS icap://127.0.0.1:1344/sentinel ICAP/1.0\r\nHost: 127.0.0.1:1344\r\n\r\n' \
  | nc 127.0.0.1 1344
```

If every request returns a Squid error page, check `cache.log` for `essential
ICAP service is down` — the ICAP service is not running (or Squid is still in
its 30 s revival delay).
