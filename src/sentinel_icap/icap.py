"""ICAP/1.0 wire protocol: parse requests, build responses.

Only the parts Squid needs for this service are implemented: OPTIONS and
REQMOD. See RFC 3507. Everything here is pure byte/string handling with no
I/O, so it can be unit-tested against raw transcripts.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

ICAP_VERSION = "ICAP/1.0"

#: Marker requests no modification (RFC 3507 section 4.6).
NO_MODIFICATIONS = 204

HEAD_SECTIONS = frozenset({"req-hdr", "res-hdr"})
BODY_SECTIONS = frozenset({"req-body", "res-body", "opt-body", "null-body"})

CHUNK_TERMINATOR = b"0\r\n\r\n"

SERVICE = "sentinel"


class IcapError(Exception):
    """A malformed or unsupported ICAP message.

    Carries the ICAP status code to answer with (400, 404, 405, ...).
    """

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Headers:
    """Ordered, case-insensitive HTTP header list.

    - lookup (``get``, ``in``) is case-insensitive;
    - ``get`` joins duplicate values with ``", "``;
    - ``__setitem__`` collapses all occurrences to one at the position of the
      first occurrence, appending the header when it was absent.
    """

    def __init__(self, fields: Iterable[tuple[str, str]] = ()) -> None:
        self.fields: list[tuple[str, str]] = list(fields)

    def get(self, name: str, default: str | None = None) -> str | None:
        matches = [v for k, v in self.fields if k.lower() == name.lower()]
        return ", ".join(matches) if matches else default

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.fields if k.lower() == name.lower()]

    def __contains__(self, name: str) -> bool:
        return any(k.lower() == name.lower() for k, _ in self.fields)

    def __setitem__(self, name: str, value: str) -> None:
        lower = name.lower()
        first: int | None = None
        kept: list[tuple[str, str]] = []
        for key, old in self.fields:
            if key.lower() == lower:
                if first is None:
                    first = len(kept)
                continue
            kept.append((key, old))
        if first is None:
            kept.append((name, value))
        else:
            kept.insert(first, (name, value))
        self.fields = kept

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Headers) and self.fields == other.fields

    def render(self) -> bytes:
        return b"".join(f"{k}: {v}\r\n".encode("latin-1") for k, v in self.fields)


def parse_headers(raw: bytes) -> Headers:
    """Parse header lines (no request line, no terminating blank line)."""
    fields: list[tuple[str, str]] = []
    for line in raw.split(b"\r\n"):
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and fields:  # obs-fold continuation
            name, value = fields[-1]
            fields[-1] = (name, f"{value} {line.strip().decode('latin-1')}")
            continue
        name, sep, value = line.partition(b":")
        if not sep:
            raise IcapError(400, f"malformed header line: {line!r}")
        fields.append(
            (name.decode("latin-1").strip(), value.decode("latin-1").strip())
        )
    return Headers(fields)


def parse_encapsulated(value: str) -> dict[str, int]:
    """Parse an ``Encapsulated`` header value into an ordered offset map."""
    sections: dict[str, int] = {}
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        name, sep, offset = part.partition("=")
        if not sep:
            raise IcapError(400, f"malformed Encapsulated entry: {part!r}")
        try:
            sections[name.strip()] = int(offset)
        except ValueError:
            raise IcapError(400, f"non-numeric Encapsulated offset: {part!r}") from None
    ordered = sorted(sections.values())
    if ordered != sorted(set(ordered)):
        raise IcapError(400, "Encapsulated offsets are not distinct")
    for name in sections:
        if name not in HEAD_SECTIONS and name not in BODY_SECTIONS:
            raise IcapError(400, f"unsupported encapsulated section: {name!r}")
    return sections


@dataclass
class Envelope:
    """The ICAP request head Squid sends: request line, headers, offsets."""

    method: str
    uri: str
    version: str
    headers: Headers
    encapsulated: dict[str, int] = field(default_factory=dict)

    @property
    def service(self) -> str:
        """The service path of the ICAP URI, e.g. ``/sentinel``."""
        return urlsplit(self.uri).path or "/"

    @property
    def allow_204(self) -> bool:
        allow = self.headers.get("Allow") or ""
        return "204" in {token.strip() for token in allow.split(",")}

    @property
    def preview(self) -> int | None:
        raw = self.headers.get("Preview")
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError:
            raise IcapError(400, f"invalid Preview header: {raw!r}") from None

    def head_section(self) -> tuple[str, int]:
        """Return ``(section_name, length)`` of the encapsulated HTTP head.

        The head ends where the next section (body or null-body) starts;
        offsets are relative to the start of the ICAP body.
        """
        ordered = sorted(self.encapsulated.items(), key=lambda kv: kv[1])
        for index, (name, offset) in enumerate(ordered):
            if name in HEAD_SECTIONS:
                end = ordered[index + 1][1] if index + 1 < len(ordered) else offset
                return name, end - offset
        return "", 0

    def has_body(self) -> bool:
        return any(name in ("req-body", "res-body") for name in self.encapsulated)


def parse_envelope(raw: bytes) -> Envelope:
    """Parse the ICAP request head (request line + headers + blank line)."""
    if not raw.endswith(b"\r\n\r\n"):
        raise IcapError(400, "incomplete ICAP request head")
    request_line, _, rest = raw.partition(b"\r\n")
    parts = request_line.decode("latin-1").split()
    if len(parts) != 3:
        raise IcapError(400, f"malformed request line: {request_line!r}")
    method, uri, version = parts
    if not version.startswith("ICAP/"):
        raise IcapError(400, f"not an ICAP message: {version!r}")
    if version != ICAP_VERSION:
        raise IcapError(505, f"unsupported ICAP version: {version!r}")

    headers = parse_headers(rest[:-2])  # drop the final blank line
    if "Host" not in headers:
        raise IcapError(400, "missing Host header")

    encapsulated: dict[str, int] = {}
    if "Encapsulated" in headers:
        encapsulated = parse_encapsulated(headers.get("Encapsulated") or "")

    return Envelope(method, uri, version, headers, encapsulated)


@dataclass
class HttpRequestHead:
    """The encapsulated HTTP request head inside a REQMOD message."""

    method: str
    target: str
    version: str
    headers: Headers

    def render(self) -> bytes:
        start = f"{self.method} {self.target} {self.version}\r\n".encode("latin-1")
        return start + self.headers.render() + b"\r\n"


def parse_http_request_head(raw: bytes) -> HttpRequestHead:
    """Parse the encapsulated HTTP request head (request line + headers)."""
    if not raw:
        raise IcapError(400, "missing encapsulated request head")
    request_line, sep, rest = raw.partition(b"\r\n")
    if not sep:
        raise IcapError(400, "malformed encapsulated request head")
    parts = request_line.decode("latin-1").split()
    if len(parts) != 3:
        raise IcapError(400, f"malformed request line: {request_line!r}")
    method, target, version = parts
    if not version.startswith("HTTP/"):
        raise IcapError(400, f"not an HTTP request: {version!r}")
    return HttpRequestHead(method, target, version, parse_headers(rest))


# --- serialisation -----------------------------------------------------------


def _status_line(status: int, reason: str) -> bytes:
    return f"{ICAP_VERSION} {status} {reason}\r\n".encode("ascii")


def _response_head(status: int, reason: str, headers: Headers) -> bytes:
    return _status_line(status, reason) + headers.render() + b"\r\n"


def options_response(*, istag: str, methods: list[str], preview: int = 0) -> bytes:
    """An OPTIONS reply advertising what the service supports."""
    headers = Headers(
        [
            ("Methods", ", ".join(methods)),
            ("Allow", "204"),
            ("Preview", str(preview)),
            ("ISTag", f'"{istag}"'),
            ("Encapsulated", "null-body=0"),
        ]
    )
    return _response_head(200, "OK", headers)


def no_modification_response(*, istag: str) -> bytes:
    """``204 No modifications``: leave the request as it arrived."""
    headers = Headers(
        [
            ("ISTag", f'"{istag}"'),
            ("Encapsulated", "null-body=0"),
        ]
    )
    return _response_head(NO_MODIFICATIONS, "No modifications", headers)


def adapted_request_response(*, istag: str, head: bytes, has_body: bool) -> bytes:
    """``200 OK`` with an encapsulated (modified) HTTP request head.

    The caller streams the chunked body after this (see ``encode_chunk`` and
    ``CHUNK_TERMINATOR``); when ``has_body`` is false nothing follows.
    """
    tail = "req-body" if has_body else "null-body"
    headers = Headers(
        [
            ("ISTag", f'"{istag}"'),
            ("Encapsulated", f"req-hdr=0, {tail}={len(head)}"),
        ]
    )
    return _response_head(200, "OK", headers) + head


def satisfaction_response(
    *, istag: str, status: int, reason: str, body: bytes
) -> bytes:
    """``200 OK`` carrying an HTTP error response for the client.

    This is RFC 3507's "request satisfaction": Squid answers the client with
    this HTTP response instead of contacting the origin server. The body is
    sent chunked, as ICAP requires for encapsulated bodies.
    """
    http_head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "\r\n"
    ).encode("latin-1")
    headers = Headers(
        [
            ("ISTag", f'"{istag}"'),
            ("Encapsulated", f"res-hdr=0, res-body={len(http_head)}"),
        ]
    )
    return (
        _response_head(200, "OK", headers)
        + http_head
        + encode_chunk(body)
        + CHUNK_TERMINATOR
    )


def error_response(status: int, reason: str) -> bytes:
    """An ICAP-level error (never shown to the HTTP client verbatim)."""
    headers = Headers(
        [
            ("ISTag", '"error"'),
            ("Encapsulated", "null-body=0"),
        ]
    )
    return _response_head(status, reason, headers)


def encode_chunk(data: bytes) -> bytes:
    """Encode one chunk of an encapsulated body."""
    if not data:
        return b""
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"
