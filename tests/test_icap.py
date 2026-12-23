"""Unit tests for sentinel_icap.icap: wire parsing and response building."""

import pytest
import squid_wire

from sentinel_icap.icap import (
    CHUNK_TERMINATOR,
    Headers,
    IcapError,
    adapted_request_response,
    encode_chunk,
    error_response,
    no_modification_response,
    options_response,
    parse_encapsulated,
    parse_envelope,
    parse_headers,
    parse_http_request_head,
    satisfaction_response,
)


def build_reqmod(
    head: bytes,
    body: bytes | None = None,
    *,
    allow_204: bool = True,
    preview: int | None = 0,
    service: str = "sentinel",
) -> bytes:
    """Assemble a REQMOD message the way Squid does."""
    tail = "null-body" if body is None else "req-body"
    lines = [
        f"REQMOD icap://127.0.0.1:1344/{service} ICAP/1.0",
        "Host: 127.0.0.1:1344",
        "User-Agent: Squid/6.9",
    ]
    if allow_204:
        lines.append("Allow: 204")
    if preview is not None:
        lines.append(f"Preview: {preview}")
    lines.append(f"Encapsulated: req-hdr=0, {tail}={len(head)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + head
    if body is not None:
        raw += encode_chunk(body) + CHUNK_TERMINATOR
    return raw


REQUEST_HEAD = (
    b"GET /v1/models HTTP/1.1\r\n"
    b"Host: api.fireworks.ai\r\n"
    b"Authorization: Bearer cs-fireworks\r\n"
    b"\r\n"
)


# --- Headers ----------------------------------------------------------------


def test_headers_get_is_case_insensitive():
    headers = Headers([("Authorization", "Bearer x")])

    assert headers.get("authorization") == "Bearer x"
    assert "AUTHORIZATION" in headers


def test_headers_get_joins_duplicates():
    headers = Headers([("Authorization", "a"), ("authorization", "b")])

    assert headers.get("Authorization") == "a, b"


def test_headers_setitem_collapses_duplicates_at_first_position():
    headers = Headers(
        [("Authorization", "Bearer a"), ("Host", "x"), ("authorization", "Bearer b")]
    )

    headers["Authorization"] = "Bearer new"

    assert headers.fields == [("Authorization", "Bearer new"), ("Host", "x")]


def test_headers_setitem_appends_when_absent():
    headers = Headers([("Host", "x")])

    headers["Authorization"] = "Bearer new"

    assert headers.fields == [("Host", "x"), ("Authorization", "Bearer new")]


def test_headers_render_roundtrips():
    headers = Headers([("Host", "x"), ("Authorization", "Bearer y")])

    assert headers.render() == b"Host: x\r\nAuthorization: Bearer y\r\n"


def test_parse_headers_strips_optional_whitespace():
    assert parse_headers(b"x-api-key:  cs-rawtest  ") == Headers(
        [("x-api-key", "cs-rawtest")]
    )


def test_parse_headers_rejects_garbage():
    with pytest.raises(IcapError) as excinfo:
        parse_headers(b"not a header line")

    assert excinfo.value.status == 400


def test_parse_headers_handles_obs_fold():
    parsed = parse_headers(b"X-Long: a\r\n b")

    assert parsed.get("x-long") == "a b"


# --- Encapsulated -----------------------------------------------------------


def test_parse_encapsulated():
    assert parse_encapsulated("req-hdr=0, null-body=76") == {
        "req-hdr": 0,
        "null-body": 76,
    }


@pytest.mark.parametrize(
    "value",
    ["req-hdr=0,req-body=abc", "req-hdr", "req-hdr=0, req-body=0", "bogus=0"],
)
def test_parse_encapsulated_rejects_malformed(value):
    with pytest.raises(IcapError) as excinfo:
        parse_encapsulated(value)

    assert excinfo.value.status == 400


# --- Envelope ---------------------------------------------------------------


def test_parse_envelope_reqmod_without_body():
    envelope = parse_envelope(
        build_reqmod(REQUEST_HEAD).split(b"\r\n\r\n")[0] + b"\r\n\r\n"
    )

    assert envelope.method == "REQMOD"
    assert envelope.service == "/sentinel"
    assert envelope.version == "ICAP/1.0"
    assert envelope.allow_204 is True
    assert envelope.preview == 0
    assert envelope.head_section() == ("req-hdr", len(REQUEST_HEAD))
    assert envelope.has_body() is False


def test_parse_envelope_reqmod_with_body():
    head = REQUEST_HEAD
    envelope = parse_envelope(
        build_reqmod(head, b"hello").split(b"\r\n\r\n")[0] + b"\r\n\r\n"
    )

    assert envelope.has_body() is True
    assert envelope.encapsulated == {"req-hdr": 0, "req-body": len(head)}


def test_parse_envelope_options():
    raw = (
        b"OPTIONS icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
        b"Host: 127.0.0.1:1344\r\n"
        b"\r\n"
    )
    envelope = parse_envelope(raw)

    assert envelope.method == "OPTIONS"
    assert envelope.encapsulated == {}
    assert envelope.allow_204 is False
    assert envelope.preview is None


def test_parse_envelope_requires_host():
    raw = b"REQMOD icap://127.0.0.1:1344/sentinel ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n"

    with pytest.raises(IcapError) as excinfo:
        parse_envelope(raw)

    assert excinfo.value.status == 400


def test_parse_envelope_rejects_non_icap_version():
    raw = b"REQMOD icap://x/s ICAP/2.0\r\nHost: x\r\n\r\n"

    with pytest.raises(IcapError) as excinfo:
        parse_envelope(raw)

    assert excinfo.value.status == 505


def test_parse_envelope_rejects_malformed_request_line():
    raw = b"REQMOD\r\nHost: x\r\n\r\n"

    with pytest.raises(IcapError) as excinfo:
        parse_envelope(raw)

    assert excinfo.value.status == 400


# --- Encapsulated HTTP request head -----------------------------------------


def test_parse_http_request_head():
    head = parse_http_request_head(REQUEST_HEAD)

    assert head.method == "GET"
    assert head.target == "/v1/models"
    assert head.version == "HTTP/1.1"
    assert head.headers.get("host") == "api.fireworks.ai"
    assert head.headers.get("authorization") == "Bearer cs-fireworks"


def test_http_request_head_renders_identically():
    head = parse_http_request_head(REQUEST_HEAD)

    assert head.render() == REQUEST_HEAD


def test_http_request_head_roundtrip_preserves_order():
    raw = (
        b"POST /v1/chat HTTP/1.1\r\nHost: api.fireworks.ai\r\nX-A: 1\r\nX-B: 2\r\n\r\n"
    )
    head = parse_http_request_head(raw)

    head.headers["Authorization"] = "Bearer real"
    rendered = head.render()

    assert rendered.startswith(
        b"POST /v1/chat HTTP/1.1\r\nHost: api.fireworks.ai\r\nX-A: 1\r\nX-B: 2\r\n"
    )
    assert rendered.endswith(b"Authorization: Bearer real\r\n\r\n")


def test_parse_http_request_head_rejects_garbage():
    with pytest.raises(IcapError):
        parse_http_request_head(b"")
    with pytest.raises(IcapError):
        parse_http_request_head(b"GET /\r\n\r\n")
    with pytest.raises(IcapError):
        parse_http_request_head(b"GET / HTTP/1.1\r\nnonsense\r\n\r\n")


# --- Chunking ---------------------------------------------------------------


def test_encode_chunk():
    assert encode_chunk(b"hello") == b"5\r\nhello\r\n"
    assert encode_chunk(b"") == b""
    assert encode_chunk(b"x" * 16) == b"10\r\n" + b"x" * 16 + b"\r\n"


def test_chunk_terminator():
    assert CHUNK_TERMINATOR == b"0\r\n\r\n"


# --- Response builders ------------------------------------------------------


def test_options_response():
    raw = options_response(istag="abc123", methods=["REQMOD"], preview=0)

    assert raw == (
        b"ICAP/1.0 200 OK\r\n"
        b"Methods: REQMOD\r\n"
        b"Allow: 204\r\n"
        b"Preview: 0\r\n"
        b'ISTag: "abc123"\r\n'
        b"Encapsulated: null-body=0\r\n"
        b"\r\n"
    )


def test_no_modification_response():
    raw = no_modification_response(istag="abc123")

    assert raw == (
        b"ICAP/1.0 204 No modifications\r\n"
        b'ISTag: "abc123"\r\n'
        b"Encapsulated: null-body=0\r\n"
        b"\r\n"
    )


def test_adapted_request_response_without_body():
    raw = adapted_request_response(istag="abc123", head=REQUEST_HEAD, has_body=False)

    assert raw == (
        b"ICAP/1.0 200 OK\r\n"
        b'ISTag: "abc123"\r\n'
        + f"Encapsulated: req-hdr=0, null-body={len(REQUEST_HEAD)}\r\n".encode()
        + b"\r\n"
        + REQUEST_HEAD
    )


def test_adapted_request_response_with_body_declares_offsets():
    raw = adapted_request_response(istag="abc123", head=REQUEST_HEAD, has_body=True)

    assert raw == (
        b"ICAP/1.0 200 OK\r\n"
        b'ISTag: "abc123"\r\n'
        + f"Encapsulated: req-hdr=0, req-body={len(REQUEST_HEAD)}\r\n".encode()
        + b"\r\n"
        + REQUEST_HEAD
    )


def test_satisfaction_response_is_a_403_for_the_client():
    raw = satisfaction_response(
        istag="abc123", status=403, reason="Forbidden", body=b"Blocked\n"
    )

    head, _, body = raw.partition(b"\r\n\r\n")
    assert head.startswith(b"ICAP/1.0 200 OK\r\n")
    assert b'ISTag: "abc123"' in head
    assert b"Encapsulated: res-hdr=0, res-body=" in head

    http_head, _, chunked = body.partition(b"\r\n\r\n")
    assert http_head.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert b"Content-Type: text/plain\r\n" in http_head
    assert b"Content-Length: 8\r\n" in http_head
    assert b"Cache-Control: no-store" in http_head
    assert chunked == b"8\r\nBlocked\n\r\n0\r\n\r\n"


def test_satisfaction_response_offsets_are_exact():
    body = b"Blocked: POST example.com\nmethod POST requires authentication\n"
    raw = satisfaction_response(istag="i", status=403, reason="Forbidden", body=body)

    head, _, payload = raw.partition(b"\r\n\r\n")
    res_body_offset = int(head.split(b"res-body=")[1].split(b"\r\n")[0].decode())
    http_head = payload[:res_body_offset]
    assert http_head.startswith(b"HTTP/1.1 403 Forbidden\r\n")
    assert http_head.endswith(b"\r\n\r\n")


def test_error_response():
    raw = error_response(404, "Not Found")

    assert raw.startswith(b"ICAP/1.0 404 Not Found\r\n")
    assert b"Encapsulated: null-body=0\r\n" in raw


# --- real Squid wire samples (tests/squid_wire.py) ---------------------------


def _split(raw: bytes) -> tuple[bytes, bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    return head + b"\r\n\r\n", body


def test_parses_real_squid_options():
    envelope = parse_envelope(squid_wire.OPTIONS)

    assert envelope.method == "OPTIONS"
    assert envelope.service == "/sentinel"
    assert envelope.encapsulated == {}
    assert envelope.allow_204 is False
    assert envelope.preview is None


def test_parses_real_squid_get_reqmod():
    envelope_raw, http_head_raw = _split(squid_wire.GET_REQMOD)
    envelope = parse_envelope(envelope_raw)

    assert envelope.method == "REQMOD"
    assert envelope.allow_204 is True
    assert envelope.preview is None
    assert envelope.has_body() is False
    assert envelope.head_section() == ("req-hdr", len(squid_wire.GET_HEAD))

    head = parse_http_request_head(http_head_raw)
    assert head.method == "GET"
    assert head.target == "http://127.0.0.1:8099/echo"  # absolute form
    assert head.headers.get("authorization") == "Bearer cs-fireworks"
    assert head.headers.get("host") == "127.0.0.1:8099"


def test_parses_real_squid_post_reqmod():
    envelope_raw, http_head_raw = _split(squid_wire.POST_REQMOD)
    envelope = parse_envelope(envelope_raw)

    assert envelope.has_body() is True
    assert envelope.allow_204 is True
    assert envelope.encapsulated == {"req-hdr": 0, "req-body": 175}

    head = parse_http_request_head(http_head_raw)
    assert head.method == "POST"
    assert head.headers.get("content-length") == "1024"


def test_parses_real_squid_large_post_reqmod():
    envelope_raw, http_head_raw = _split(squid_wire.LARGE_POST_REQMOD)
    envelope = parse_envelope(envelope_raw)

    # Squid does not advertise 204 for a payload it cannot buffer.
    assert envelope.allow_204 is False
    assert envelope.has_body() is True

    head = parse_http_request_head(http_head_raw)
    assert head.headers.get("content-length") == "5242880"
    assert head.headers.get("expect") == "100-continue"
