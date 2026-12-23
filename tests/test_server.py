"""Tests for the asyncio ICAP server, exercised over real loopback sockets."""

from __future__ import annotations

import asyncio
import logging

from support import (
    build_request,
    build_request_head,
    read_one_chunk,
    read_response,
    read_response_head,
    repo_policy,
    roundtrip,
)

from sentinel_icap.icap import CHUNK_TERMINATOR, encode_chunk
from sentinel_icap.policy import parse_policy
from sentinel_icap.server import Config, start_server


def local_config() -> Config:
    """Config bound to an ephemeral port, using the shipped policy."""
    return Config(policy=repo_policy(), port=0)


def http_request_head(
    *,
    method: str = "GET",
    target: str = "/v1/models",
    host: str = "api.fireworks.ai",
    headers: dict[str, str] | None = None,
) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}"]
    for name, value in (headers or {}).items():
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


# --- OPTIONS ----------------------------------------------------------------


def test_options_advertises_reqmod_and_204():
    [response] = asyncio.run(
        roundtrip(build_request(method="OPTIONS", http_head=None))
    )

    assert response.status == 200
    assert response.header("Methods") == "REQMOD"
    assert response.header("Allow") == "204"
    assert response.header("ISTag") is not None
    assert response.header("Encapsulated") == "null-body=0"


def test_options_unknown_service_404():
    [response] = asyncio.run(
        roundtrip(build_request(method="OPTIONS", service="other"))
    )

    assert response.status == 404


def test_options_at_root_path_accepted():
    [response] = asyncio.run(roundtrip(build_request(method="OPTIONS", service="")))

    assert response.status == 200


def test_respmod_rejected_405():
    [response] = asyncio.run(
        roundtrip(build_request(method="RESPMOD", service="sentinel"))
    )

    assert response.status == 405


def test_respmod_error_keeps_connection_usable():
    """A 405 does not poison the connection; the next transaction still works."""
    requests = (
        build_request(method="RESPMOD", service="sentinel")
        + build_request(method="OPTIONS", http_head=None)
    )

    async def scenario():
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(requests)
                await writer.drain()
                first = await asyncio.wait_for(read_response(reader), 5.0)
                second = await asyncio.wait_for(read_response(reader), 5.0)
            finally:
                writer.close()
        finally:
            server.close()
            await server.wait_closed()
        return first, second

    first, second = asyncio.run(scenario())

    assert first.status == 405
    assert second.status == 200


def test_oversized_chunk_size_line_gets_400():
    """A chunk-size line with no CRLF within the reader limit is a 400, not 500."""
    head = http_request_head(method="POST", host="example.com")
    envelope = build_request_head(http_head=head, has_body=True, allow_204=False)
    garbage = b"1" * (64 * 1024 + 16)  # over MAX_HEAD_BYTES, no CRLF anywhere

    [response] = asyncio.run(roundtrip(envelope + garbage))

    assert response.status == 400


# --- REQMOD decisions -------------------------------------------------------


def test_pass_without_body_gets_204(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")
    request = build_request(
        http_head=http_request_head(
            host="example.com", headers={"Authorization": "Bearer cs-fireworks"}
        )
    )

    [response] = asyncio.run(roundtrip(request))

    assert response.status == 204
    assert response.header("Encapsulated") == "null-body=0"


def test_pass_without_body_without_allow_204_gets_adapted_request():
    head = http_request_head(host="example.com")
    request = build_request(http_head=head, allow_204=False)

    [response] = asyncio.run(roundtrip(request))

    assert response.status == 200
    assert response.sections["req-hdr"] == head


def test_rewrite_bearer_substitutes_secret(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")
    head = http_request_head(headers={"Authorization": "Bearer cs-fireworks"})
    request = build_request(http_head=head)

    [response] = asyncio.run(roundtrip(request))

    assert response.status == 200
    adapted = response.sections["req-hdr"]
    assert b"Authorization: Bearer real-fireworks-secret\r\n" in adapted
    assert b"cs-fireworks" not in adapted
    assert response.header("Encapsulated") == (
        f"req-hdr=0, null-body={len(adapted)}"
    )


def test_rewrite_keeps_other_headers_in_order(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "real-github-token")
    head = http_request_head(
        host="github.com",
        headers={"Accept": "application/json", "Authorization": "Bearer cs-github"},
    )
    request = build_request(http_head=head)

    [response] = asyncio.run(roundtrip(request))

    adapted = response.sections["req-hdr"]
    assert adapted == (
        b"GET /v1/models HTTP/1.1\r\n"
        b"Host: github.com\r\n"
        b"Accept: application/json\r\n"
        b"Authorization: Bearer real-github-token\r\n"
        b"\r\n"
    )


def test_missing_environment_returns_403_satisfaction(monkeypatch):
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)
    head = http_request_head(headers={"Authorization": "Bearer cs-fireworks"})
    request = build_request(http_head=head)

    [response] = asyncio.run(roundtrip(request))

    assert response.status == 200
    assert (response.header("Encapsulated") or "").startswith("res-hdr=0, res-body=")
    http_head = response.sections["res-hdr"]
    assert http_head.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert b"Content-Type: text/plain" in http_head
    assert b"Cache-Control: no-store" in http_head
    assert b"FIREWORKS_API_KEY" in response.sections["res-body"]


def test_204_with_body_drains_and_keeps_connection_usable():
    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(
                build_request(
                    http_head=http_request_head(method="POST", host="github.com"),
                    body=b"small",
                )
            )
            await writer.drain()
            first = await read_response(reader)
            assert first.status == 204

            writer.write(
                build_request(http_head=http_request_head(host="example.com"))
            )
            await writer.drain()
            second = await read_response(reader)
            assert second.status == 204
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_block_body_wording(monkeypatch):
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)
    head = http_request_head(
        method="POST", headers={"Authorization": "Bearer cs-fireworks"}
    )

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.sections["res-body"] == (
        b"Blocked: POST api.fireworks.ai\n"
        b"Environment variable 'FIREWORKS_API_KEY' is not set\n"
    )


def test_unknown_host_unsafe_method_blocked():
    head = http_request_head(method="POST", host="example.com")

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 200
    assert response.sections["res-hdr"].startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert b"method POST is not allowed for unlisted hosts" in response.sections["res-body"]


def test_unknown_host_safe_method_passes():
    head = http_request_head(host="example.com")

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 204


def test_docker_passthru_keeps_real_token():
    head = http_request_head(
        host="registry-1.docker.io",
        headers={"Authorization": "Bearer real-registry-token"},
    )

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 204


def test_lowercase_authorization_header_rewritten(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")
    head = (
        b"GET /v1/models HTTP/1.1\r\n"
        b"Host: api.fireworks.ai\r\n"
        b"authorization: Bearer cs-fireworks\r\n"
        b"\r\n"
    )

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 200
    assert b"Authorization: Bearer real-fireworks-secret\r\n" in response.sections[
        "req-hdr"
    ]


def test_host_with_port_in_host_header(monkeypatch):
    """Squid may include the port in Host; the policy must still match."""
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")
    head = http_request_head(
        host="api.fireworks.ai:443",
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 200
    assert b"real-fireworks-secret" in response.sections["req-hdr"]


def test_connect_passes_through():
    head = http_request_head(method="CONNECT", target="api.fireworks.ai:443")

    [response] = asyncio.run(roundtrip(build_request(http_head=head)))

    assert response.status == 204


# --- bodies -----------------------------------------------------------------


def test_post_body_is_echoed_when_squid_cannot_accept_204():
    """Large bodies: Squid sends Allow: trailers only, so we echo the body."""
    head = http_request_head(method="POST", host="github.com")

    [response] = asyncio.run(
        roundtrip(
            build_request(http_head=head, body=b"hello world", allow_204=False)
        )
    )

    assert response.status == 200
    assert response.sections["req-hdr"] == head
    assert response.sections["req-body"] == b"hello world"


def test_post_body_gets_204_when_squid_allows_it():
    """Small bodies: Squid advertises Allow: 204 and keeps its own copy."""
    head = http_request_head(method="POST", host="github.com")

    [response] = asyncio.run(
        roundtrip(build_request(http_head=head, body=b"small", allow_204=True))
    )

    assert response.status == 204
    assert response.header("Encapsulated") == "null-body=0"


def test_post_body_echoed_alongside_rewritten_header(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "real-github-token")
    head = http_request_head(
        method="POST",
        host="github.com",
        headers={"Authorization": "Bearer cs-github"},
    )

    [response] = asyncio.run(
        roundtrip(build_request(http_head=head, body=b"payload"))
    )

    assert response.status == 200
    assert b"Authorization: Bearer real-github-token\r\n" in response.sections[
        "req-hdr"
    ]
    assert response.sections["req-body"] == b"payload"


def test_large_body_roundtrips_intact():
    payload = bytes(range(256)) * 4096  # 1 MiB
    head = http_request_head(method="POST", host="github.com")

    [response] = asyncio.run(
        roundtrip(build_request(http_head=head, body=payload, allow_204=False))
    )

    assert response.sections["req-body"] == payload


def test_block_with_body_drains_and_answers_403():
    head = http_request_head(method="POST", host="example.com")

    [response] = asyncio.run(
        roundtrip(build_request(http_head=head, body=b"x" * 1024))
    )

    assert response.sections["res-hdr"].startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert (
        b"method POST is not allowed for unlisted hosts" in response.sections["res-body"]
    )


def test_body_is_streamed_not_buffered():
    """The first echoed chunk must arrive before the client sends the rest."""

    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            head = http_request_head(method="POST", host="github.com")
            writer.write(
                build_request_head(http_head=head, has_body=True, allow_204=False)
            )
            writer.write(encode_chunk(b"first"))
            await writer.drain()

            response, pending = await asyncio.wait_for(
                read_response_head(reader), 2
            )
            assert response.status == 200
            assert pending == ["req-body"]
            response_head = response.sections["req-hdr"]
            assert response_head == head
            offsets = response.header("Encapsulated") or ""
            assert offsets.startswith("req-hdr=0, req-body=")

            # The server must echo chunk 1 while still waiting for chunk 2.
            first = await asyncio.wait_for(read_one_chunk(reader), 2)
            assert first == b"first"

            writer.write(encode_chunk(b"second") + CHUNK_TERMINATOR)
            await writer.drain()
            assert await read_one_chunk(reader) == b"second"
            assert await read_one_chunk(reader) is None
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


# --- connection handling ----------------------------------------------------


def test_keep_alive_serves_two_transactions():
    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            for _ in range(2):
                writer.write(
                    build_request(http_head=http_request_head(host="example.com"))
                )
                await writer.drain()
                response = await read_response(reader)
                assert response.status == 204
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_block_with_body_keeps_connection_usable():
    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(
                build_request(
                    http_head=http_request_head(method="POST", host="example.com"),
                    body=b"discard me",
                )
            )
            await writer.drain()
            blocked = await read_response(reader)
            assert blocked.sections["res-hdr"].startswith(b"HTTP/1.1 403 Forbidden")

            writer.write(build_request(http_head=http_request_head(host="example.com")))
            await writer.drain()
            second = await read_response(reader)
            assert second.status == 204
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_connection_close_header_closes_connection():
    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(
                build_request(
                    http_head=http_request_head(host="example.com"),
                    connection="close",
                )
            )
            await writer.drain()
            response = await read_response(reader)
            assert response.status == 204
            assert await reader.read(1) == b""  # EOF
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_malformed_request_gets_400():
    [response] = asyncio.run(roundtrip(b"GARBAGE\r\n\r\n"))

    assert response.status == 400


def test_malformed_encapsulated_header_gets_400():
    raw = (
        b"REQMOD icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
        b"Host: 127.0.0.1:1344\r\n"
        b"Encapsulated: req-hdr=abc\r\n"
        b"\r\n"
    )

    [response] = asyncio.run(roundtrip(raw))

    assert response.status == 400


def test_truncated_head_closes_connection():
    """A peer that disappears mid-head is dropped, not answered."""

    async def scenario() -> None:
        server = await start_server(local_config())
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"REQMOD icap://x/s ICAP/1.0\r\nHost: x\r\n")
            await writer.drain()
            writer.write_eof()
            assert await asyncio.wait_for(reader.read(), 2) == b""
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


# --- logging ----------------------------------------------------------------


def test_logs_decision_without_leaking_secrets(monkeypatch, caplog):
    monkeypatch.setenv("FIREWORKS_API_KEY", "super-secret-value")
    caplog.set_level(logging.INFO, logger="sentinel_icap")
    head = http_request_head(headers={"Authorization": "Bearer cs-fireworks"})

    asyncio.run(roundtrip(build_request(http_head=head)))

    messages = [record.getMessage() for record in caplog.records]
    assert any("rewrite Authorization" in message for message in messages), messages
    joined = "\n".join(messages)
    assert "super-secret-value" not in joined
    assert "cs-fireworks" not in joined


def test_logs_block_reason(caplog):
    caplog.set_level(logging.INFO, logger="sentinel_icap")
    head = http_request_head(method="POST", host="example.com")

    asyncio.run(roundtrip(build_request(http_head=head)))

    messages = [record.getMessage() for record in caplog.records]
    assert any(
        "block (method POST is not allowed for unlisted hosts)" in m
        for m in messages
    )


# --- istag ------------------------------------------------------------------


def test_istag_is_stable_and_derived_from_policy():
    first = parse_policy('[hosts."example.test"]\npattern = \'^example\\.test$\'\nauth = []\n')
    assert first.istag() == first.istag()

    second = parse_policy(
        '[hosts."example.test"]\npattern = \'^example\\.test$\'\nauth = []\nallow_anonymous = true\n'
    )
    assert second.istag() != first.istag()
    assert Config(policy=first, port=0).istag == first.istag()
