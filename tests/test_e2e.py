"""End-to-end tests: real Squid (dev container) + the real ICAP server.

Skipped automatically when Docker is not usable. The TLS half (ssl_bump) is
gated behind ``SENTINEL_E2E_TLS=1`` and needs the dev certificates exported by
``deploy/dev/export-certs.sh``.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

REPO = Path(__file__).resolve().parent.parent
POLICY_FILE = REPO / "policy.example.toml"
DEV = REPO / "deploy" / "dev"
CERTS = DEV / "certs"
COMPOSE = ["docker", "compose", "-f", str(DEV / "compose.yaml")]

PROXY = ("127.0.0.1", 3128)
ICAP_PORT = 1344

#: Secrets the ICAP server should have. Absent variables are popped from the
#: server's environment so the "missing environment variable" path is covered.
ICAP_ENV = {
    "FIREWORKS_API_KEY": "real-fireworks-secret",
    "GITHUB_TOKEN": "real-github-token",
    "GITLAB_TOKEN": "real-gitlab-token",
    "DOCKER_API_KEY": "real-docker-secret",
}
UNSET_ENV = ["OPENCODE_API_KEY", "CONTEXT7_API_KEY", "OPENROUTER_API_KEY"]

TLS_ENABLED = os.environ.get("SENTINEL_E2E_TLS") == "1"


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    return (
        subprocess.run(["docker", "info"], check=False, capture_output=True).returncode
        == 0
    )


pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(not _docker_available(), reason="docker is not usable"),
]


# --- local echo origin ------------------------------------------------------


class EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().strip().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _echo(self) -> None:
        body = self._read_body()
        record = {
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body_len": len(body),
        }
        self.server.requests.append(record)  # type: ignore[attr-defined]
        payload = json.dumps(record).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _echo
    do_POST = _echo
    do_PUT = _echo

    def log_message(self, format: str, *args: object) -> None:
        pass


@dataclass
class Origin:
    port: int
    server: ThreadingHTTPServer
    requests: list[dict] = field(default_factory=list)

    def last(self) -> dict:
        assert self.requests, "origin saw no requests"
        return self.requests[-1]


@contextmanager
def origin(tls_pem: Path | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    server.requests = []  # type: ignore[attr-defined]
    if tls_pem is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(tls_pem))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Origin(server.server_address[1], server, server.requests)  # type: ignore[arg-type]
    finally:
        server.shutdown()
        server.server_close()


# --- ICAP server process ----------------------------------------------------


def _wait_for_port(port: int, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


@dataclass
class Stack:
    origin: Origin
    icap: subprocess.Popen
    icap_log: Path
    tls_origin: Origin | None = None

    def stop_icap(self) -> None:
        self.icap.terminate()
        self.icap.wait(timeout=10)

    def start_icap(self) -> None:
        self.icap = _spawn_icap(self.icap_log)
        _wait_for_port(ICAP_PORT)


def _spawn_icap(log_path: Path) -> subprocess.Popen:
    env = {**os.environ, **ICAP_ENV}
    for name in UNSET_ENV:
        env.pop(name, None)
    log = log_path.open("wb")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sentinel_icap",
            "--port",
            str(ICAP_PORT),
            "--config",
            str(POLICY_FILE),
        ],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    log.close()
    _wait_for_port(ICAP_PORT)
    return proc


# --- proxy helpers ----------------------------------------------------------


def proxy_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    """Plain HTTP request through the proxy (absolute-form request line)."""
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(*PROXY, timeout=timeout)
    try:
        conn.request(
            method,
            f"http://{parts.netloc}{parts.path or '/'}",
            body=body,
            headers={"Host": parts.netloc, **(headers or {})},
        )
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def proxy_https_request(
    host: str,
    port: int,
    *,
    method: str = "GET",
    path: str = "/echo",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    """HTTPS request through the bumping proxy, trusting the dev CA."""
    context = ssl.create_default_context(cafile=str(CERTS / "sentinel-ca.crt"))
    conn = http.client.HTTPSConnection(*PROXY, timeout=timeout, context=context)
    conn.set_tunnel(host, port)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def basic(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {token}"


def wait_until_ready(port: int, timeout: float = 120.0) -> None:
    """Wait until Squid + ICAP substitute the sentinel end to end."""
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            status, _, body = proxy_request(
                "GET",
                f"http://api.fireworks.ai:{port}/ready",
                headers={"Authorization": "Bearer cs-fireworks"},
                timeout=5,
            )
            last = f"status={status} body={body[:120]!r}"
            if status == 200:
                echoed = json.loads(body)["headers"]
                if echoed.get("authorization") == "Bearer real-fireworks-secret":
                    return
        except Exception as error:  # noqa: BLE001 - readiness polling
            last = repr(error)
        time.sleep(0.5)
    raise RuntimeError(f"proxy did not become ready: {last}")


# --- fixtures ---------------------------------------------------------------


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    bundle = DEV / "ca-bundle.pem"
    if not bundle.exists():
        bundle.touch()

    icap_log = tmp_path_factory.mktemp("icap") / "icap.log"
    icap = _spawn_icap(icap_log)
    compose = subprocess.run(
        COMPOSE + ["up", "-d", "--build", "--force-recreate"],
        cwd=REPO,
        check=False,
        capture_output=True,
        text=True,
    )
    if compose.returncode != 0:
        icap.terminate()
        pytest.fail(f"docker compose up failed:\n{compose.stdout}\n{compose.stderr}")

    tls_enabled = TLS_ENABLED
    if tls_enabled:
        export = subprocess.run(
            [str(DEV / "export-certs.sh")],
            cwd=REPO,
            check=False,
            capture_output=True,
            text=True,
        )
        if export.returncode != 0:
            icap.terminate()
            pytest.fail(f"export-certs.sh failed:\n{export.stdout}\n{export.stderr}")

    tls_pem = CERTS / "origin.pem" if tls_enabled else None
    with origin() as plain, origin(tls_pem) as secure:
        wait_until_ready(plain.port)
        instance = Stack(
            origin=plain,
            icap=icap,
            icap_log=icap_log,
            tls_origin=secure if tls_enabled else None,
        )
        try:
            yield instance
        finally:
            if instance.icap.poll() is None:
                instance.icap.terminate()
                instance.icap.wait(timeout=10)
            subprocess.run(
                COMPOSE + ["down"], cwd=REPO, check=False, capture_output=True
            )


# --- HTTP end-to-end scenarios ----------------------------------------------


def test_bearer_sentinel_is_substituted(stack):
    status, _, _ = proxy_request(
        "GET",
        f"http://api.fireworks.ai:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    assert status == 200
    assert stack.origin.last()["headers"]["authorization"] == (
        "Bearer real-fireworks-secret"
    )


def test_raw_api_key_sentinel_is_substituted(stack):
    status, _, _ = proxy_request(
        "GET",
        f"http://api.fireworks.ai:{stack.origin.port}/echo",
        headers={"x-api-key": "cs-fireworks"},
    )

    assert status == 200
    assert stack.origin.last()["headers"]["x-api-key"] == "real-fireworks-secret"
    assert "authorization" not in stack.origin.last()["headers"]


def test_basic_sentinel_is_substituted_preserving_username(stack):
    status, _, _ = proxy_request(
        "GET",
        f"http://github.com:{stack.origin.port}/echo",
        headers={"Authorization": basic("octocat", "cs-github")},
    )

    assert status == 200
    assert stack.origin.last()["headers"]["authorization"] == basic(
        "octocat", "real-github-token"
    )


def test_unmatched_credential_is_blocked(stack):
    status, _, body = proxy_request(
        "GET",
        f"http://github.com:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer someone-elses-token"},
    )

    assert status == 403
    assert b"Blocked: GET github.com" in body
    assert b"auth header matched no configured credential strategy" in body


def test_missing_environment_variable_is_blocked_and_named(stack):
    status, _, body = proxy_request(
        "GET",
        f"http://api.fireworks.ai:{stack.origin.port}/echo",
        headers={"x-api-key": "cs-fireworks"},
    )
    # sanity: with the variable present this same request is substituted
    assert status == 200

    status, _, body = proxy_request(
        "GET",
        f"http://opencode.ai:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer cs-opencode"},
    )

    assert status == 403
    assert b"OPENCODE_API_KEY" in body


def test_unlisted_host_allows_get_but_blocks_post(stack):
    before = len(stack.origin.requests)

    get_status, _, _ = proxy_request("GET", f"http://127.0.0.1:{stack.origin.port}/echo")

    assert get_status == 200
    assert len(stack.origin.requests) == before + 1

    post_status, _, body = proxy_request(
        "POST",
        f"http://127.0.0.1:{stack.origin.port}/echo",
        body=b"data",
    )

    assert post_status == 403
    assert b"method POST is not allowed for unlisted hosts" in body
    assert len(stack.origin.requests) == before + 1  # never reached the origin


def test_allow_anonymous_host_forwards_unauthenticated_post(stack):
    status, _, _ = proxy_request(
        "POST", f"http://github.com:{stack.origin.port}/echo", body=b"payload"
    )

    assert status == 200
    assert stack.origin.last()["body_len"] == len("payload")
    assert "authorization" not in stack.origin.last()["headers"]


def test_docker_registry_token_passes_through_untouched(stack):
    status, _, _ = proxy_request(
        "GET",
        f"http://registry-1.docker.io:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer real-registry-token"},
    )

    assert status == 200
    assert stack.origin.last()["headers"]["authorization"] == (
        "Bearer real-registry-token"
    )


def test_blocked_request_does_not_reach_origin_and_is_not_cached(stack):
    before = len(stack.origin.requests)

    for _ in range(2):
        status, _, body = proxy_request(
            "GET",
            "http://google.com/",
            headers={"Authorization": "Bearer anything"},
        )
        assert status == 403
        assert b"Blocked: GET google.com" in body

    assert len(stack.origin.requests) == before


def test_squid_adds_no_forwarding_headers(stack):
    proxy_request("GET", f"http://api.fireworks.ai:{stack.origin.port}/echo")

    headers = stack.origin.last()["headers"]
    assert "x-forwarded-for" not in headers
    assert "via" not in headers


def test_rewrite_with_body_keeps_payload(stack):
    body = b"x" * 100_000
    status, _, _ = proxy_request(
        "POST",
        f"http://github.com:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer cs-github"},
        body=body,
    )

    assert status == 200
    assert stack.origin.last()["body_len"] == len(body)
    assert stack.origin.last()["headers"]["authorization"] == (
        "Bearer real-github-token"
    )


# --- TLS end-to-end scenarios (ssl_bump) ------------------------------------


needs_tls = pytest.mark.skipif(
    not TLS_ENABLED,
    reason="set SENTINEL_E2E_TLS=1 to run the ssl_bump tests "
    "(needs the certs exported by deploy/dev/export-certs.sh)",
)


@needs_tls
def test_https_request_is_decrypted_and_substituted(stack):
    assert stack.tls_origin is not None
    status, _, body = proxy_https_request(
        "api.fireworks.ai",
        stack.tls_origin.port,
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    assert status == 200
    assert json.loads(body)["headers"]["authorization"] == (
        "Bearer real-fireworks-secret"
    )


@needs_tls
def test_https_block_is_returned_to_the_client(stack):
    assert stack.tls_origin is not None
    before = len(stack.tls_origin.requests)
    status, _, body = proxy_https_request(
        "github.com",
        stack.tls_origin.port,
        headers={"Authorization": "Bearer someone-elses-token"},
    )

    assert status == 403
    assert b"Blocked: GET github.com" in body
    assert len(stack.tls_origin.requests) == before


@needs_tls
def test_https_post_body_survives_substitution(stack):
    assert stack.tls_origin is not None
    status, _, body = proxy_https_request(
        "api.fireworks.ai",
        stack.tls_origin.port,
        method="POST",
        headers={"x-api-key": "cs-fireworks"},
        body=b"tls-payload",
    )

    assert status == 200
    echoed = json.loads(body)
    assert echoed["headers"]["x-api-key"] == "real-fireworks-secret"
    assert echoed["body_len"] == len("tls-payload")


# --- last on purpose: leaves the essential ICAP service down ----------------


def test_icap_outage_fails_closed(stack):
    """With the ICAP service down the sentinel must never reach the origin.

    Must stay last: Squid marks an essential ICAP service down and only
    retries after ``icap_service_revival_delay`` (30 s), so every later test
    would see Squid's error page instead of a proxy response.
    """
    stack.stop_icap()
    before = len(stack.origin.requests)

    status, _, body = proxy_request(
        "GET",
        f"http://api.fireworks.ai:{stack.origin.port}/echo",
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    assert status >= 500, f"expected a Squid error page, got {status}"
    assert len(stack.origin.requests) == before, "request leaked to the origin"
    assert b"cs-fireworks" not in body
