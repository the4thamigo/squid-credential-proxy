"""Request policy: which sentinel is substituted, blocked, or passed.

The allowlist lives in a TOML file (see ``load_policy``); this module holds the
decision logic. It performs no network I/O, so every rule is unit-testable on
its own and the ICAP server can stay a thin transport around it.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

# CONNECT only sets up a tunnel. Squid decrypts the traffic inside the tunnel
# (ssl_bump) and sends the real requests through ICAP afterwards. Applying the
# safe-method rule to it would block every HTTPS request at tunnel setup.
TUNNEL_METHODS = frozenset({"CONNECT"})

DEFAULT_AUTH_HEADER = "Authorization"

STRATEGY_TYPES = frozenset({"basic", "bearer", "raw"})


class PolicyError(ValueError):
    """A policy file is unreadable, malformed or fails validation."""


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


@dataclass(frozen=True)
class Strategy:
    """One credential substitution strategy for a host."""

    type: str
    sentinel: str
    environment: str
    header: str = DEFAULT_AUTH_HEADER


@dataclass(frozen=True)
class HostRule:
    """One allowlisted host pattern and its credential strategies."""

    name: str
    pattern: re.Pattern[str]
    auth: tuple[Strategy, ...]
    allow_anonymous: bool = False
    allow_passthru: bool = False

    def matches(self, host: str) -> bool:
        return self.pattern.fullmatch(host) is not None


# --- parsing ----------------------------------------------------------------

_TOP_LEVEL_KEYS = frozenset({"hosts"})
_HOST_KEYS = frozenset({"pattern", "auth", "allow_anonymous", "allow_passthru"})
_STRATEGY_KEYS = frozenset({"type", "sentinel", "env", "header"})


def _error(source: str, section: str, message: str) -> PolicyError:
    where = f"{source}: {section}: {message}" if section else f"{source}: {message}"
    return PolicyError(where)


def _check_keys(
    source: str, section: str, table: dict, allowed: frozenset[str]
) -> None:
    for key in table:
        if key not in allowed:
            raise _error(source, section, f"unknown key {key!r}")


def _parse_strategy(source: str, section: str, raw: object) -> Strategy:
    if not isinstance(raw, dict):
        raise _error(source, section, "strategy must be a table")

    _check_keys(source, section, raw, _STRATEGY_KEYS)

    for key in ("type", "sentinel", "env"):
        if key not in raw:
            raise _error(source, section, f"missing required key {key!r}")

    kind = raw["type"]
    if not isinstance(kind, str) or kind not in STRATEGY_TYPES:
        allowed = ", ".join(sorted(STRATEGY_TYPES))
        raise _error(
            source, section, f"'type' must be one of {allowed}, got {kind!r}"
        )

    sentinel = raw["sentinel"]
    if not isinstance(sentinel, str) or not sentinel:
        raise _error(source, section, "'sentinel' must be a non-empty string")

    environment = raw["env"]
    if not isinstance(environment, str) or not environment:
        raise _error(source, section, "'env' must be a non-empty string")

    header = raw.get("header", DEFAULT_AUTH_HEADER)
    if not isinstance(header, str) or not header:
        raise _error(source, section, "'header' must be a non-empty string")

    return Strategy(
        type=kind,
        sentinel=sentinel,
        environment=environment,
        header=header,
    )


def _parse_host(source: str, name: str, raw: object) -> HostRule:
    section = f'[hosts."{name}"]'

    if not isinstance(raw, dict):
        raise _error(source, section, "host entry must be a table")

    _check_keys(source, section, raw, _HOST_KEYS)

    if "pattern" not in raw:
        raise _error(source, section, "missing required key 'pattern'")

    pattern_text = raw["pattern"]
    if not isinstance(pattern_text, str) or not pattern_text:
        raise _error(source, section, "'pattern' must be a non-empty string")

    try:
        pattern = re.compile(pattern_text)
    except re.error as error:
        raise _error(source, section, f"invalid 'pattern': {error}") from None

    if "auth" not in raw:
        raise _error(source, section, "missing required key 'auth'")

    auth_raw = raw["auth"]
    if not isinstance(auth_raw, list):
        raise _error(source, section, "'auth' must be an array of strategies")

    auth = tuple(
        _parse_strategy(source, f"{section}.auth[{index}]", entry)
        for index, entry in enumerate(auth_raw)
    )

    allow_anonymous = raw.get("allow_anonymous", False)
    if not isinstance(allow_anonymous, bool):
        raise _error(source, section, "'allow_anonymous' must be a boolean")

    allow_passthru = raw.get("allow_passthru", False)
    if not isinstance(allow_passthru, bool):
        raise _error(source, section, "'allow_passthru' must be a boolean")

    return HostRule(
        name=name,
        pattern=pattern,
        auth=auth,
        allow_anonymous=allow_anonymous,
        allow_passthru=allow_passthru,
    )


def parse_policy(text: str, *, source: str = "<policy>") -> Policy:
    """Parse and validate a policy from TOML text."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise _error(source, "", f"invalid TOML: {error}") from None

    _check_keys(source, "", data, _TOP_LEVEL_KEYS)

    hosts_raw = data.get("hosts", {})
    if not isinstance(hosts_raw, dict):
        raise _error(source, "[hosts]", "must be a table of host entries")

    hosts = tuple(
        _parse_host(source, name, entry) for name, entry in hosts_raw.items()
    )
    return Policy(hosts=hosts)


def load_policy(path: str | os.PathLike[str]) -> Policy:
    """Read, parse and validate a TOML policy file."""
    policy_path = Path(path)
    try:
        text = policy_path.read_text(encoding="utf-8")
    except OSError as error:
        raise PolicyError(f"{policy_path}: cannot read policy file: {error}") from None
    return parse_policy(text, source=str(policy_path))


# --- policy -----------------------------------------------------------------


@dataclass(frozen=True)
class Policy:
    """An ordered allowlist of host rules and the decisions they imply."""

    hosts: tuple[HostRule, ...] = ()

    def rule_for(self, host: str) -> HostRule | None:
        return next((rule for rule in self.hosts if rule.matches(host)), None)

    def istag(self) -> str:
        """A stable fingerprint of the policy table.

        Squid caches each ICAP service's OPTIONS response until its ISTag
        changes, so deriving the tag from the loaded policy makes Squid pick
        up edits after a restart instead of working from stale capabilities.
        """
        parts: list[str] = []
        for rule in self.hosts:
            parts.append(rule.name)
            parts.append(rule.pattern.pattern)
            parts.append(f"anon={rule.allow_anonymous}")
            parts.append(f"passthru={rule.allow_passthru}")
            for strategy in rule.auth:
                parts.append(
                    ";".join(
                        (
                            f"type={strategy.type}",
                            f"sentinel={strategy.sentinel}",
                            f"environment={strategy.environment}",
                            f"header={strategy.header}",
                        )
                    )
                )
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]

    def decide(self, method: str, host: str, headers: HeaderSource) -> Decision:
        """Decide what to do with a request.

        ``host`` must already be normalised (lowercased, no port) — use
        ``normalize_host`` on the raw authority.
        """
        if not host:
            return Block("request has no host")

        if method in TUNNEL_METHODS:
            return Pass()

        rule = self.rule_for(host)

        if rule is None:
            # No credential strategy could ever apply, so the wording differs
            # from the allowlisted-host case below: authenticating would not
            # help, the host itself is outside the allowlist.
            if method not in SAFE_METHODS:
                return Block(f"method {method} is not allowed for unlisted hosts")
            return Pass()

        watched = {DEFAULT_AUTH_HEADER} | {
            strategy.header for strategy in rule.auth
        }
        saw_auth = any(header in headers for header in watched)

        # A request carrying a watched auth header is forwarded only if a
        # sentinel substitution actually takes place.
        for strategy in rule.auth:
            outcome = substitute(strategy, headers)
            if outcome is not None:
                return outcome

        if saw_auth:
            # If we saw some auth but could not substitute it, it may still be
            # allowed through on hosts that opt into passthrough.
            if rule.allow_passthru:
                return Pass()
            return Block("auth header matched no configured credential strategy")

        if not rule.allow_anonymous:
            return enforce_safe_methods(method)

        return Pass()


# --- decisions --------------------------------------------------------------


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


def get_secret(strategy: Strategy) -> str | None:
    """Return the secret for a strategy, or None if it is unset or empty."""
    return os.environ.get(strategy.environment) or None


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
    strategy: Strategy, header: str, build: Callable[[str], str]
) -> Rewrite | Block:
    """Claim a matched request: block when the secret is unavailable, else
    rewrite the header with the value built from the secret."""
    secret = get_secret(strategy)

    if secret is None:
        return Block(f"Environment variable {strategy.environment!r} is not set")

    return Rewrite(header, build(secret))


def apply_basic(
    strategy: Strategy, header: str, value: str
) -> Rewrite | Block | None:
    """Match a Basic-auth header whose password is the sentinel."""
    parsed = parse_basic(value)

    if parsed is None or parsed[1] != strategy.sentinel:
        return None

    return rewrite(strategy, header, lambda secret: encode_basic(parsed[0], secret))


def apply_bearer(
    strategy: Strategy, header: str, value: str
) -> Rewrite | Block | None:
    """Match "Bearer <sentinel>"; keep the client's scheme casing."""
    prefix, separator, token = value.partition(" ")

    if not separator or prefix.lower() != "bearer" or token != strategy.sentinel:
        return None

    return rewrite(strategy, header, lambda secret: f"{prefix} {secret}")


def apply_raw(strategy: Strategy, header: str, value: str) -> Rewrite | Block | None:
    """Match a header whose value is exactly the sentinel (API-key headers)."""
    if value.strip() != strategy.sentinel:
        return None

    return rewrite(strategy, header, lambda secret: secret)


Handler = Callable[[Strategy, str, str], Rewrite | Block | None]

HANDLERS: dict[str, Handler] = {
    "basic": apply_basic,
    "bearer": apply_bearer,
    "raw": apply_raw,
}


def substitute(strategy: Strategy, headers: HeaderSource) -> Rewrite | Block | None:
    """Substitute the sentinel in the strategy's header with the real secret.

    Returns a ``Rewrite`` when the sentinel matched and the header was
    rewritten, a ``Block`` when the sentinel matched but the secret's
    environment variable is missing, or None when the strategy does not match
    so the caller can try the others.
    """
    header = strategy.header
    value = headers.get(header)

    if value is None:
        return None

    return HANDLERS[strategy.type](strategy, header, value)


def enforce_safe_methods(method: str) -> Decision:
    """Allow only safe methods; block anything else."""
    if method not in SAFE_METHODS:
        return Block(f"method {method} requires authentication")
    return Pass()


def block_body(method: str, host: str, reason: str) -> bytes:
    """Body of the 403 response sent for a blocked request."""
    return f"Blocked: {method} {host}\n{reason}\n".encode()
