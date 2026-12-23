"""ICAP messages captured verbatim from Squid 6.9 (Alpine, dev container).

Recorded during a wire spike by a logging stub listening on 127.0.0.1:1344
while curl drove requests through the bumping proxy.

What the captures establish, and which the parser tests rely on:

- Squid sends ``Allow: 206, trailers`` on OPTIONS and ``Allow: 204, trailers``
  on small body-bearing REQMOD requests; for payloads it cannot buffer (a
  5 MB POST, or a chunked upload) the ``204`` token is absent (``Allow:
  trailers``).  A ``204`` reply is therefore only safe when the token is there.
- ``Preview`` is absent because ``icap_preview_enable off``: Squid sends the
  whole request in one REQMOD.
- Plain-HTTP proxied requests use an **absolute-form** request line
  (``GET http://host:port/echo HTTP/1.1``); bumped HTTPS requests use the
  origin-form path.
- Squid does not send CONNECT through REQMOD.
"""

from __future__ import annotations

# Header blocks exactly as logged (``raw head=b'...'``).
GET_HEAD = (
    b"GET http://127.0.0.1:8099/echo HTTP/1.1\r\n"
    b"Host: 127.0.0.1:8099\r\n"
    b"User-Agent: curl/8.23.0\r\n"
    b"Accept: */*\r\n"
    b"Authorization: Bearer cs-fireworks\r\n"
    b"\r\n"
)

POST_HEAD = (
    b"POST http://127.0.0.1:8099/echo HTTP/1.1\r\n"
    b"Host: 127.0.0.1:8099\r\n"
    b"User-Agent: curl/8.23.0\r\n"
    b"Accept: */*\r\n"
    b"Content-Length: 1024\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"\r\n"
)

LARGE_POST_HEAD = (
    b"POST http://127.0.0.1:8099/echo HTTP/1.1\r\n"
    b"Host: 127.0.0.1:8099\r\n"
    b"User-Agent: curl/8.23.0\r\n"
    b"Accept: */*\r\n"
    b"Content-Length: 5242880\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Expect: 100-continue\r\n"
    b"\r\n"
)

OPTIONS = (
    b"OPTIONS icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
    b"Host: 127.0.0.1:1344\r\n"
    b"Allow: 206, trailers\r\n"
    b"\r\n"
)

# Observed ``Encapsulated`` offsets for GET_HEAD, POST_HEAD, LARGE_POST_HEAD.
GET_REQMOD = (
    b"REQMOD icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
    b"Host: 127.0.0.1:1344\r\n"
    b"Date: Wed, 23 Dec 2026 11:17:40 GMT\r\n"
    b"Encapsulated: req-hdr=0, null-body=139\r\n"
    b"Allow: 204, trailers\r\n"
    b"\r\n" + GET_HEAD
)

POST_REQMOD = (
    b"REQMOD icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
    b"Host: 127.0.0.1:1344\r\n"
    b"Date: Wed, 23 Dec 2026 11:17:40 GMT\r\n"
    b"Encapsulated: req-hdr=0, req-body=175\r\n"
    b"Allow: 204, trailers\r\n"
    b"\r\n" + POST_HEAD
)

LARGE_POST_REQMOD = (
    b"REQMOD icap://127.0.0.1:1344/sentinel ICAP/1.0\r\n"
    b"Host: 127.0.0.1:1344\r\n"
    b"Date: Wed, 23 Dec 2026 11:19:39 GMT\r\n"
    b"Encapsulated: req-hdr=0, req-body=200\r\n"
    b"Allow: trailers\r\n"
    b"\r\n" + LARGE_POST_HEAD
)
