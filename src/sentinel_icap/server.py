"""asyncio ICAP REQMOD server: sockets, streaming, connection handling.

The server speaks just enough ICAP for Squid: OPTIONS (capability probe) and
REQMOD (request adaptation). Each REQMOD is turned into a ``policy.decide()``
answer:

- ``Pass``    -> 204 No modifications, or the request echoed back unchanged
                 when a body is present or Squid did not allow 204;
- ``Rewrite`` -> 200 with the modified request head, body streamed through;
- ``Block``   -> 200 carrying an HTTP 403 that Squid hands to the client
                 instead of contacting the origin server.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sentinel_icap import icap
from sentinel_icap.policy import (
    Block,
    Pass,
    Policy,
    Rewrite,
    block_body,
    normalize_host,
)

logger = logging.getLogger("sentinel_icap")

REASONS = {
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    500: "Internal Server Error",
    505: "ICAP Version Not Supported",
}

MAX_HEAD_BYTES = 64 * 1024


@dataclass(frozen=True)
class Config:
    policy: Policy
    host: str = "127.0.0.1"
    port: int = 1344
    service: str = "sentinel"
    istag: str = field(init=False)

    def __post_init__(self) -> None:
        # Squid caches OPTIONS until the ISTag changes, so derive it from the
        # loaded policy table.
        object.__setattr__(self, "istag", self.policy.istag())


class IcapConnection:
    """One client connection: a sequence of ICAP transactions."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: Config,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.config = config

    async def serve(self) -> None:
        """Serve transactions until the peer goes away or asks to close."""
        try:
            while await self.transaction():
                pass
        except icap.IcapError as error:
            await self.write_error(error.status)
        except (ConnectionError, EOFError):
            logger.debug("ICAP peer closed the connection")
        except Exception:
            logger.exception("unexpected error handling ICAP connection")
            await self.write_error(500)
        finally:
            await self.close()

    async def close(self) -> None:
        self.writer.close()
        with contextlib.suppress(ConnectionError):
            await self.writer.wait_closed()

    async def transaction(self) -> bool:
        """Handle one ICAP transaction; return True to keep the connection."""
        try:
            raw_head = await self.reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return False
        except asyncio.LimitOverrunError:
            await self.write_error(400)
            return False

        envelope = icap.parse_envelope(raw_head)

        if envelope.method == "OPTIONS":
            await self.handle_options(envelope)
        elif envelope.method == "REQMOD":
            await self.handle_reqmod(envelope)
        else:
            await self.write_error(405)

        # Errors do not force the connection closed; only the peer's
        # Connection header does. Framing-broken states raise IcapError, which
        # serve() answers and closes on.
        return (envelope.headers.get("Connection") or "").lower() != "close"

    async def handle_options(self, envelope: icap.Envelope) -> None:
        if not self.is_our_service(envelope):
            await self.write_error(404)
            return
        self.writer.write(
            icap.options_response(istag=self.config.istag, methods=["REQMOD"])
        )
        await self.writer.drain()

    async def handle_reqmod(self, envelope: icap.Envelope) -> None:
        if not self.is_our_service(envelope):
            await self.write_error(404)
            return

        _, head_length = envelope.head_section()
        raw_http_head = await self.reader.readexactly(head_length)
        http_head = icap.parse_http_request_head(raw_http_head)

        host = normalize_host(http_head.headers.get("Host") or "")
        decision = self.config.policy.decide(
            http_head.method, host, http_head.headers
        )
        logger.info(
            "%s %s%s -> %s",
            http_head.method,
            host,
            _target_path(http_head.target),
            describe(decision),
        )

        has_body = envelope.has_body()

        match decision:
            case Block(reason=reason):
                if has_body:
                    # Drain first so the connection stays in framing sync for
                    # the next transaction (keep-alive).
                    await self.discard_body()
                self.writer.write(
                    icap.satisfaction_response(
                        istag=self.config.istag,
                        status=403,
                        reason="Forbidden",
                        body=block_body(http_head.method, host, reason),
                    )
                )
                await self.writer.drain()
            case Rewrite(header=header, value=value):
                http_head.headers[header] = value
                await self.send_request(http_head.render(), has_body=has_body)
            case Pass():
                if envelope.allow_204:
                    await self.send_no_modification(has_body=has_body)
                else:
                    await self.send_request(raw_http_head, has_body=has_body)

    async def send_no_modification(self, *, has_body: bool) -> None:
        """Reply 204: Squid keeps its own copy of the request.

        Squid advertises Allow: 204 only for payloads it can buffer (measured:
        ~64 KB), and accepts the 204 before it has finished sending the body,
        so the body is drained afterwards if there was one.
        """
        self.writer.write(icap.no_modification_response(istag=self.config.istag))
        await self.writer.drain()
        if has_body:
            await self.discard_body()

    async def send_request(self, head: bytes, *, has_body: bool) -> None:
        """Reply with the (possibly adapted) request, streaming any body."""
        self.writer.write(
            icap.adapted_request_response(
                istag=self.config.istag, head=head, has_body=has_body
            )
        )
        await self.writer.drain()
        if has_body:
            await self.echo_body()

    async def read_chunk(self) -> bytes | None:
        """Read one chunk of the encapsulated body; None at end of body."""
        try:
            line = await self.reader.readuntil(b"\r\n")
            size_field = line[:-2].split(b";", 1)[0]
            try:
                size = int(size_field, 16)
            except ValueError:
                raise icap.IcapError(
                    400, f"malformed chunk size: {size_field!r}"
                ) from None

            if size == 0:
                # Consume optional trailers up to the terminating blank line.
                while True:
                    trailer = await self.reader.readuntil(b"\r\n")
                    if trailer == b"\r\n":
                        return None
        except asyncio.LimitOverrunError:
            raise icap.IcapError(400, "oversized chunk-size or trailer line") from None

        data = await self.reader.readexactly(size)
        await self.reader.readexactly(2)  # the chunk's trailing CRLF
        return data

    async def echo_body(self) -> None:
        """Stream the request body straight back, chunk by chunk."""
        while True:
            chunk = await self.read_chunk()
            if chunk is None:
                break
            self.writer.write(icap.encode_chunk(chunk))
            await self.writer.drain()
        self.writer.write(icap.CHUNK_TERMINATOR)
        await self.writer.drain()

    async def discard_body(self) -> None:
        while await self.read_chunk() is not None:
            pass

    async def write_error(self, status: int) -> None:
        frame = icap.error_response(status, REASONS.get(status, "Error"))
        with contextlib.suppress(ConnectionError):
            self.writer.write(frame)
            await self.writer.drain()

    def is_our_service(self, envelope: icap.Envelope) -> bool:
        """Squid may probe the root path as well as the configured one."""
        return envelope.service in (f"/{self.config.service}", "/")


def describe(decision: object) -> str:
    """One-line, secret-free description of a decision for the log."""
    match decision:
        case Rewrite(header=header):
            return f"rewrite {header}"
        case Block(reason=reason):
            return f"block ({reason})"
        case _:
            return "pass"


def _target_path(target: str) -> str:
    if target.startswith("/"):
        return target
    return urlsplit(target).path or "/"


async def start_server(config: Config) -> asyncio.Server:
    """Start the ICAP server and return the listening server object."""
    return await asyncio.start_server(
        lambda reader, writer: IcapConnection(reader, writer, config).serve(),
        config.host,
        config.port,
        limit=MAX_HEAD_BYTES,
    )


async def serve(config: Config) -> None:
    """Run the ICAP server until cancelled."""
    server = await start_server(config)
    logger.info(
        "listening on %s:%s service /%s istag %s",
        config.host,
        config.port,
        config.service,
        config.istag,
    )
    async with server:
        await server.serve_forever()
