"""Pure request policy: which sentinel is substituted, blocked, or passed.

It performs no I/O, so every rule is unit-testable on its own and the ICAP
server can stay a thin transport around it.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

# CONNECT only sets up a tunnel. Squid decrypts the traffic inside the tunnel
# (ssl_bump) and sends the real requests through ICAP afterwards. Applying the
# safe-method rule to it would block every HTTPS request at tunnel setup.
TUNNEL_METHODS = frozenset({"CONNECT"})

DEFAULT_AUTH_HEADER = "Authorization"


class HeaderSource(Protocol):
    """Read-only, case-insensitive view over request headers.

    Satisfied by ``sentinel_icap.icap.Headers``. ``get`` joins duplicate
    values with ``", "``.
    """

    def get(self, name: str, default: str | None = None) -> str | None: ...

    def __contains__(self, name: str) -> bool: ...


@dataclass(frozen=True)
class Pass:
    """Forward the request unchanged."""


@dataclass(frozen=True)
class Rewrite:
    """Replace ``header`` with ``value`` before forwarding the request."""

    header: str
    value: str


@dataclass(frozen=True)
class Block:
    """Answer the request with a 403 instead of forwarding it."""

    reason: str


Decision = Pass | Rewrite | Block


def strategy_header(strategy: dict) -> str:
    """Return the request header a strategy matches against."""
    return strategy.get("header", DEFAULT_AUTH_HEADER)


ALLOWED_HOSTS = {
    "fireworks.ai": {
        "pattern": re.compile(r"^(?:[^.]+\.)*fireworks\.ai$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-fireworks",
                "environment": "FIREWORKS_API_KEY",
            },
            {
                "type": "raw",
                "header": "x-api-key",
                "sentinel": "cs-fireworks",
                "environment": "FIREWORKS_API_KEY",
            },
        ],
    },
    "openrouter.ai": {
        "pattern": re.compile(r"^(?:[^.]+\.)*openrouter\.ai$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-openrouter",
                "environment": "OPENROUTER_API_KEY",
            },
        ],
    },
    "cloudflare": {
        "pattern": re.compile(r"^(?:api|mcp)\.cloudflare\.com$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-cloudflare",
                "environment": "CLOUDFLARE_API_TOKEN",
            },
        ],
    },
    "opencode": {
        # Strict (no-subdomain) host pattern, unlike the sibling entries.
        "pattern": re.compile(r"^opencode\.ai$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-opencode",
                "environment": "OPENCODE_API_KEY",
            },
            {
                "type": "raw",
                "header": "x-api-key",
                "sentinel": "cs-opencode",
                "environment": "OPENCODE_API_KEY",
            },
        ],
    },
    "github.com": {
        "pattern": re.compile(r"^(?:[^.]+\.)*github\.com$"),
        "auth": [
            {"type": "basic", "sentinel": "cs-github", "environment": "GITHUB_TOKEN"},
            {
                "type": "bearer",
                "sentinel": "cs-github",
                "environment": "GITHUB_TOKEN",
            },
            {
                "type": "bearer",
                "sentinel": "cs-github-scorecard",
                "environment": "SCORECARD_GITHUB_TOKEN",
            },
        ],
        # Note: allow_anonymous hosts forward unauthenticated mutating
        # requests (POST/PUT/DELETE) as-is by design.
        "allow_anonymous": True,
    },
    "githubcopilot.com": {
        "pattern": re.compile(r"^api\.githubcopilot\.com$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-github",
                "environment": "GITHUB_TOKEN",
            },
        ],
    },
    "gitlab.com": {
        "pattern": re.compile(r"^(?:[^.]+\.)*gitlab\.com$"),
        "auth": [
            {"type": "basic", "sentinel": "cs-gitlab", "environment": "GITLAB_TOKEN"},
        ],
    },
    "context7.com": {
        "pattern": re.compile(r"^(?:[^.]+\.)*context7\.com$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-context7",
                "environment": "CONTEXT7_API_KEY",
            },
        ],
    },
    "atlassian": {
        "pattern": re.compile(r"^mcp\.atlassian\.com$"),
        "auth": [
            {
                "type": "bearer",
                "sentinel": "cs-atlassian",
                "environment": "ATLASSIAN_API_KEY",
            },
        ],
    },
    "exa": {
        "pattern": re.compile(r"^(?:[^.]+\.)*exa\.ai$"),
        "auth": [
            {"type": "bearer", "sentinel": "cs-exa", "environment": "EXA_API_KEY"},
        ],
    },
    "docker": {
        "pattern": re.compile(r"^(?:[^.]+\.)*docker\.(com|io)$"),
        "auth": [
            {
                "type": "basic",
                "sentinel": "cs-docker",
                "environment": "DOCKER_API_KEY",
            },
        ],
        "allow_anonymous": True,
        # Accepted risk: allow_passthru forwards any configured auth header
        # (Authorization or a strategy's custom header) that matches no
        # strategy (e.g. real registry bearer tokens from the docker token
        # endpoint) upstream, unmodified.
        "allow_passthru": True,
    },
    # Empty "auth" is deliberate: any request carrying a watched auth
    # header (Authorization, or a custom header named by a strategy) is
    # blocked because it can match no credential strategy.
    "google.com": {
        "pattern": re.compile(r"^(?:[^.]+\.)*google\.com$"),
        "auth": [],
        "allow_anonymous": True,
    },
    "snap": {
        "pattern": re.compile(r"^(?:[^.]+\.)*snapcraft\.io$"),
        "auth": [],
        "allow_anonymous": True,
    },
    "gandalf": {
        "pattern": re.compile(r"gandalf-livid.vercel.app"),
        "auth": [],
        "allow_anonymous": True,
    },
}


def policy_istag() -> str:
    """A stable fingerprint of the policy table.

    Squid caches each ICAP service's OPTIONS response until its ISTag changes,
    so deriving the tag from the table makes Squid pick up edits after a
    restart instead of working from stale capabilities.
    """
    parts: list[str] = []
    for name, entry in ALLOWED_HOSTS.items():
        parts.append(name)
        parts.append(entry["pattern"].pattern)
        parts.append(f"anon={bool(entry.get('allow_anonymous'))}")
        parts.append(f"passthru={bool(entry.get('allow_passthru'))}")
        for strategy in entry["auth"]:
            parts.append(";".join(f"{k}={strategy[k]}" for k in sorted(strategy)))
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def normalize_host(authority: str) -> str:
    """Lowercase a Host-header authority and strip any port.

    The host arrives as the ``Host`` header (``api.example.com:443``) or as the
    ``CONNECT`` request target.
    """
    host = authority.strip()
    if host.startswith("[") and "]" in host:  # [::1]:443 or [::1]
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:  # host:port (a bare IPv6 address has more)
        host = host.split(":", 1)[0]
    return host.lower()


def get_secret(strategy: dict) -> str | None:
    """Return the secret for a strategy, or None if it is unset or empty."""
    return os.environ.get(strategy["environment"]) or None


def parse_basic(value: str) -> tuple[str, str] | None:
    """Decode a Basic-auth header value into (username, password), or None."""

    if not value.lower().startswith("basic "):
        return None

    encoded = value[6:].strip()

    try:
        decoded = base64.b64decode(
            encoded,
            validate=True,
        ).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None

    if ":" not in decoded:
        return None

    username, password = decoded.split(":", 1)
    return username, password


def encode_basic(username: str, password: str) -> str:
    """Encode credentials as a Basic-auth header value."""
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {encoded}"


def rewrite(
    strategy: dict, header: str, build: Callable[[str], str]
) -> Rewrite | Block:
    """Claim a matched request: block when the secret is unavailable, else
    rewrite the header with the value built from the secret."""
    secret = get_secret(strategy)

    if secret is None:
        return Block(f"Environment variable {strategy['environment']!r} is not set")

    return Rewrite(header, build(secret))


def apply_basic(strategy: dict, header: str, value: str) -> Rewrite | Block | None:
    """Match a Basic-auth header whose password is the sentinel."""
    parsed = parse_basic(value)

    if parsed is None or parsed[1] != strategy["sentinel"]:
        return None

    return rewrite(strategy, header, lambda secret: encode_basic(parsed[0], secret))


def apply_bearer(strategy: dict, header: str, value: str) -> Rewrite | Block | None:
    """Match "Bearer <sentinel>"; keep the client's scheme casing."""
    prefix, separator, token = value.partition(" ")

    if not separator or prefix.lower() != "bearer" or token != strategy["sentinel"]:
        return None

    return rewrite(strategy, header, lambda secret: f"{prefix} {secret}")


def apply_raw(strategy: dict, header: str, value: str) -> Rewrite | Block | None:
    """Match a header whose value is exactly the sentinel (API-key headers)."""
    if value.strip() != strategy["sentinel"]:
        return None

    return rewrite(strategy, header, lambda secret: secret)


Handler = Callable[[dict, str, str], Rewrite | Block | None]

HANDLERS: dict[str, Handler] = {
    "basic": apply_basic,
    "bearer": apply_bearer,
    "raw": apply_raw,
}


def substitute(strategy: dict, headers: HeaderSource) -> Rewrite | Block | None:
    """Substitute the sentinel in the strategy's header with the real secret.

    Returns a ``Rewrite`` when the sentinel matched and the header was
    rewritten, a ``Block`` when the sentinel matched but the secret's
    environment variable is missing, or None when the strategy does not match
    so the caller can try the others.
    """
    header = strategy_header(strategy)
    value = headers.get(header)

    if value is None:
        return None

    return HANDLERS[strategy["type"]](strategy, header, value)


def enforce_safe_methods(method: str) -> Decision:
    """Allow only safe methods; block anything else."""
    if method not in SAFE_METHODS:
        return Block(f"method {method} requires authentication")
    return Pass()


def block_body(method: str, host: str, reason: str) -> bytes:
    """Body of the 403 response sent for a blocked request."""
    return f"Blocked: {method} {host}\n{reason}\n".encode()


def decide(method: str, host: str, headers: HeaderSource) -> Decision:
    """Decide what to do with a request.

    ``host`` must already be normalised (lowercased, no port) — use
    ``normalize_host`` on the raw authority.
    """
    if not host:
        return Block("request has no host")

    if method in TUNNEL_METHODS:
        return Pass()

    entry = next(
        (entry for entry in ALLOWED_HOSTS.values() if entry["pattern"].fullmatch(host)),
        None,
    )

    if entry is None:
        # No credential strategy could ever apply, so the wording differs
        # from the allowlisted-host case below: authenticating would not
        # help, the host itself is outside the allowlist.
        if method not in SAFE_METHODS:
            return Block(f"method {method} is not allowed for unlisted hosts")
        return Pass()

    watched = {DEFAULT_AUTH_HEADER} | {
        strategy_header(strategy) for strategy in entry["auth"]
    }
    saw_auth = any(header in headers for header in watched)

    # A request carrying a watched auth header is forwarded only if a
    # sentinel substitution actually takes place.
    for strategy in entry["auth"]:
        outcome = substitute(strategy, headers)
        if outcome is not None:
            return outcome

    if saw_auth:
        # if we saw some auth but we couldnt substitute it, we can allow it to pass through
        if entry.get("allow_passthru"):
            return Pass()
        return Block("auth header matched no configured credential strategy")

    if not entry.get("allow_anonymous", False):
        return enforce_safe_methods(method)

    return Pass()
