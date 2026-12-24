"""Minimal ICAP client helpers for the tests (stdlib only).

Builds REQMOD/OPTIONS requests the way Squid does and decodes ICAP responses
into status, headers and encapsulated sections.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path

from sentinel_icap.icap import CHUNK_TERMINATOR, encode_chunk
from sentinel_icap.policy import Policy, load_policy

REPO = Path(__file__).resolve().parent.parent
POLICY_FILE = REPO / "policy.example.toml"


def repo_policy() -> Policy:
    """The repo example policy, loaded the same way the service loads it."""
    return load_policy(POLICY_FILE)


@dataclass
class Response:
    status: int
    reason: str
    headers: dict[str, list[str]] = field(default_factory=dict)
    sections: dict[str, bytes] = field(default_factory=dict)

    def header(self, name: str) -> str | None:
        values = self.headers.get(name.lower())
        return ", ".join(values) if values else None


def build_request_head(
    *,
    method: str = "REQMOD",
    service: str = "sentinel",
    http_head: bytes | None = None,
    has_body: bool = False,
    allow_204: bool = True,
    preview: int | None = 0,
    connection: str | None = None,
) -> bytes:
    """The ICAP envelope plus the encapsulated HTTP head (no body bytes)."""
    lines = [
        f"{method} icap://127.0.0.1:1344/{service} ICAP/1.0",
        "Host: 127.0.0.1:1344",
        "User-Agent: test-client",
    ]
    if allow_204:
        lines.append("Allow: 204")
    if preview is not None:
        lines.append(f"Preview: {preview}")
    if connection is not None:
        lines.append(f"Connection: {connection}")
    if http_head is None:
        lines.append("Encapsulated: null-body=0")
    else:
        tail = "req-body" if has_body else "null-body"
        lines.append(f"Encapsulated: req-hdr=0, {tail}={len(http_head)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return raw + (http_head or b"")


def build_request(
    *,
    method: str = "REQMOD",
    service: str = "sentinel",
    http_head: bytes | None = None,
    body: bytes | None = None,
    allow_204: bool = True,
    preview: int | None = 0,
    connection: str | None = None,
) -> bytes:
    """A complete ICAP request, optionally with a one-chunk body."""
    raw = build_request_head(
        method=method,
        service=service,
        http_head=http_head,
        has_body=body is not None,
        allow_204=allow_204,
        preview=preview,
        connection=connection,
    )
    if body is not None:
        raw += encode_chunk(body) + CHUNK_TERMINATOR
    return raw


async def read_response_head(
    reader: asyncio.StreamReader,
) -> tuple[Response, list[str]]:
    """Read the ICAP response head and any encapsulated header sections.

    Returns the response and the names of any body sections still unread, so
    a test can read those incrementally (see ``read_one_chunk``).
    """
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head[:-4].split(b"\r\n")
    parts = lines[0].decode("latin-1").split(" ", 2)
    assert parts[0] == "ICAP/1.0", f"not an ICAP response: {raw_head!r}"
    status = int(parts[1])
    reason = parts[2] if len(parts) > 2 else ""

    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        key, _, value = line.decode("latin-1").partition(":")
        headers.setdefault(key.strip().lower(), []).append(value.strip())

    response = Response(status, reason, headers)
    pending: list[str] = []
    offsets = _encapsulated(headers)
    for index, (name, offset) in enumerate(offsets):
        if name == "null-body":
            break
        if name in ("req-hdr", "res-hdr"):
            end = offsets[index + 1][1]
            response.sections[name] = await reader.readexactly(end - offset)
        elif name in ("req-body", "res-body"):
            pending.append(name)
        else:
            raise AssertionError(f"unexpected encapsulated section {name!r}")
    return response, pending


def _encapsulated(headers: dict[str, list[str]]) -> list[tuple[str, int]]:
    raw = headers.get("encapsulated", ["null-body=0"])[0]
    offsets: list[tuple[str, int]] = []
    for part in raw.split(","):
        name, _, offset = part.strip().partition("=")
        offsets.append((name.strip(), int(offset)))
    offsets.sort(key=lambda entry: entry[1])
    return offsets


async def read_one_chunk(reader: asyncio.StreamReader) -> bytes | None:
    """Read one chunk of a chunked body; None at the terminating chunk."""
    line = await reader.readuntil(b"\r\n")
    size = int(line[:-2].split(b";", 1)[0], 16)
    if size == 0:
        while True:
            trailer = await reader.readuntil(b"\r\n")
            if trailer == b"\r\n":
                return None
    data = await reader.readexactly(size)
    await reader.readexactly(2)
    return data


async def read_rest_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        chunk = await read_one_chunk(reader)
        if chunk is None:
            return bytes(body)
        body += chunk


async def read_response(reader: asyncio.StreamReader) -> Response:
    response, pending = await read_response_head(reader)
    for name in pending:
        response.sections[name] = await read_rest_chunked(reader)
    return response


async def roundtrip(
    request: bytes, *, config=None, timeout: float = 5.0
) -> list[Response]:
    """Send one or more requests on a single connection and read the replies."""
    from sentinel_icap.server import Config, start_server

    server = await start_server(config or Config(policy=repo_policy(), port=0))
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(request)
            await writer.drain()
            return [await asyncio.wait_for(read_response(reader), timeout)]
        finally:
            writer.close()
    finally:
        server.close()
        await server.wait_closed()
