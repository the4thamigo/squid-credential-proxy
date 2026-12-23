"""NixOS 26.11 Docker deployment test.

Builds a NixOS 26.11 Docker image from ``tests/nixos/default.nix``, boots it
with systemd, and checks that ``services.sentinel-icap``, the Squid CA helper
and Squid work together inside the deployed system.

The image build is heavy, so the test is opt-in like the TLS end-to-end tests:
set ``SENTINEL_NIXOS_E2E=1``. It also needs both Nix and a usable Docker daemon.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import pytest

REPO = Path(__file__).resolve().parent.parent
NIXOS_DIR = REPO / "tests" / "nixos"

SYSTEM_PATH = "/run/current-system/sw/bin:/run/current-system/sw/sbin"
ECHO_PORT = 18080
ORIGIN_HOSTS = ("api.fireworks.ai", "github.com", "opencode.ai", "api.openrouter.ai")

ECHO_SERVER_SCRIPT = """
import http.server
import json

class Echo(http.server.BaseHTTPRequestHandler):
    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        body = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _echo
    do_POST = _echo

    def log_message(self, format, *args):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", 18080), Echo).serve_forever()
"""

ICAP_OPTIONS_SCRIPT = """
import socket

connection = socket.create_connection(("127.0.0.1", 1344), timeout=5)
connection.sendall(
    b"OPTIONS icap://127.0.0.1:1344/sentinel ICAP/1.0\\r\\n"
    b"Host: 127.0.0.1:1344\\r\\n"
    b"Connection: close\\r\\n"
    b"\\r\\n"
)
connection.settimeout(2)
chunks = []
try:
    while True:
        chunk = connection.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
except TimeoutError:
    pass
print(b"".join(chunks).decode("latin-1"))
"""


def _skip_reason() -> str | None:
    if os.environ.get("SENTINEL_NIXOS_E2E") != "1":
        return "set SENTINEL_NIXOS_E2E=1 to run the NixOS Docker deployment test"
    if shutil.which("nix") is None:
        return "nix is not available"
    if shutil.which("docker") is None:
        return "docker is not available"
    docker = subprocess.run(
        ["docker", "info"], check=False, capture_output=True, text=True
    )
    if docker.returncode != 0:
        return "docker is not usable"
    return None


_SKIP_REASON = _skip_reason()
pytestmark = [
    pytest.mark.e2e,
    pytest.mark.nixos,
    pytest.mark.skipif(_SKIP_REASON is not None, reason=_SKIP_REASON or ""),
]


@dataclass(frozen=True, slots=True)
class Deployment:
    container: str
    image: str
    proxy_port: int


def _run(
    command: list[str], *, cwd: Path | None = None, timeout: float = 600.0
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def _exec(
    container: str, *command: str, timeout: float = 60.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker",
            "exec",
            "-e",
            f"PATH={SYSTEM_PATH}",
            container,
            *command,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _exec_shell(
    container: str, script: str, *, timeout: float = 60.0
) -> subprocess.CompletedProcess[str]:
    result = _exec(container, "sh", "-c", script, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed in container: {script}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def _spawn_in_container(container: str, *command: str) -> None:
    _run(
        ["docker", "exec", "-d", "-e", f"PATH={SYSTEM_PATH}", container, *command],
        timeout=60,
    )


def _wait_for_services(container: str, timeout: float = 90.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        result = _exec(
            container,
            "systemctl",
            "is-active",
            "sentinel-icap",
            "sentinel-squid-ca",
            "squid",
        )
        last = f"rc={result.returncode} out={result.stdout!r} err={result.stderr!r}"
        if result.returncode == 0 and result.stdout.split() == [
            "active",
            "active",
            "active",
        ]:
            return
        time.sleep(0.5)
    raise RuntimeError(f"NixOS services did not become active: {last}")


def _wait_for_echo_server(container: str, timeout: float = 15.0) -> None:
    probe = "import socket; socket.create_connection(('127.0.0.1', 18080), 0.5).close()"
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        result = _exec(container, "python3", "-c", probe, timeout=10)
        if result.returncode == 0:
            return
        last = result.stderr
        time.sleep(0.2)
    raise RuntimeError(f"echo origin did not start inside the container: {last}")


def _proxy_request(
    proxy_port: int,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    parts = urlsplit(url)
    connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    try:
        connection.request(
            method,
            f"http://{parts.netloc}{parts.path or '/'}",
            body=body,
            headers={"Host": parts.netloc, **(headers or {})},
        )
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def _wait_until_proxy_ready(proxy_port: int, timeout: float = 120.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            status, _, body = _proxy_request(
                proxy_port,
                "GET",
                f"http://api.fireworks.ai:{ECHO_PORT}/ready",
                headers={"Authorization": "Bearer cs-fireworks"},
                timeout=5,
            )
            last = f"status={status} body={body[:120]!r}"
            if status == 200:
                echoed = json.loads(body)
                if echoed.get("authorization") == "Bearer test-fireworks-key":
                    return
        except (OSError, ValueError, http.client.HTTPException) as error:
            last = repr(error)
        time.sleep(0.5)
    raise RuntimeError(f"NixOS proxy did not become ready: {last}")


def _container_port(container: str, container_port: int) -> int:
    output = _run(["docker", "port", container, f"{container_port}/tcp"]).stdout.strip()
    binding = output.splitlines()[0]
    return int(binding.rsplit(":", 1)[1])


@pytest.fixture(scope="module")
def deployment() -> Iterator[Deployment]:
    suffix = uuid.uuid4().hex[:8]
    image = f"sentinel-nixos-test:{suffix}"
    container = f"sentinel-nixos-test-{suffix}"

    try:
        archive = _run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "flake",
                "archive",
                "--json",
            ],
            cwd=REPO,
            timeout=600,
        )
        archived = json.loads(archive.stdout)
        nixpkgs_path = archived["inputs"]["nixpkgs"]["path"]
        sentinel_path = archived["path"]

        build = _run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "build",
                "--no-link",
                "--print-out-paths",
                "-f",
                str(NIXOS_DIR / "default.nix"),
                "--argstr",
                "nixpkgsPath",
                nixpkgs_path,
                "--argstr",
                "sentinelPath",
                sentinel_path,
            ],
            cwd=REPO,
            timeout=3600,
        )
        out_paths = [line for line in build.stdout.splitlines() if line.strip()]
        if not out_paths:
            raise RuntimeError(f"nix build produced no output path: {build.stderr}")
        tarballs = sorted((Path(out_paths[-1]) / "tarball").glob("*.tar.xz"))
        if not tarballs:
            raise RuntimeError(f"no NixOS Docker tarball under {out_paths[-1]}/tarball")

        _run(
            [
                "docker",
                "import",
                "--change",
                'ENTRYPOINT ["/init"]',
                str(tarballs[0]),
                image,
            ],
            timeout=900,
        )
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container,
                "--privileged",
                "--cgroupns=host",
                "-p",
                "127.0.0.1::3128",
                image,
            ],
            timeout=120,
        )

        _wait_for_services(container)
        proxy_port = _container_port(container, 3128)

        _spawn_in_container(container, "python3", "-c", ECHO_SERVER_SCRIPT)
        _wait_for_echo_server(container)

        # Squid reads /etc/hosts on startup; restart after adding the origin
        # aliases so it resolves them to the in-container echo server.
        hosts = " ".join(ORIGIN_HOSTS)
        _exec_shell(container, f'printf "\\n127.0.0.1 {hosts}\\n" >> /etc/hosts')
        _exec_shell(container, "systemctl restart squid")
        _wait_for_services(container)
        _wait_until_proxy_ready(proxy_port)

        yield Deployment(container=container, image=image, proxy_port=proxy_port)
    finally:
        subprocess.run(
            ["docker", "rm", "-f", container], check=False, capture_output=True
        )
        subprocess.run(["docker", "rmi", image], check=False, capture_output=True)


def test_services_are_active(deployment: Deployment) -> None:
    result = _exec(
        deployment.container,
        "systemctl",
        "is-active",
        "sentinel-icap",
        "sentinel-squid-ca",
        "squid",
    )

    assert result.returncode == 0
    assert result.stdout.split() == ["active", "active", "active"]


def test_ca_and_cert_db_are_generated(deployment: Deployment) -> None:
    _exec_shell(
        deployment.container,
        """\
test -s /etc/squid/certs/sentinel-ca.crt &&
test -s /etc/squid/certs/sentinel-ca.pem &&
test -f /var/lib/squid/ssl_db/index.txt &&
test -L /etc/squid/bin/security_file_certgen
""",
    )


def test_icap_options_advertises_reqmod(deployment: Deployment) -> None:
    result = _exec(deployment.container, "python3", "-c", ICAP_OPTIONS_SCRIPT)
    output = result.stdout

    assert result.returncode == 0, result.stderr
    assert "ICAP/1.0 200 OK" in output
    assert "Methods: REQMOD" in output
    assert "Allow: 204" in output
    assert 'ISTag: "' in output


def test_bearer_sentinel_is_substituted(deployment: Deployment) -> None:
    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://api.fireworks.ai:{ECHO_PORT}/echo",
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    assert status == 200
    assert json.loads(body)["authorization"] == "Bearer test-fireworks-key"


def test_raw_api_key_sentinel_is_substituted(deployment: Deployment) -> None:
    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://api.fireworks.ai:{ECHO_PORT}/echo",
        headers={"x-api-key": "cs-fireworks"},
    )

    assert status == 200
    echoed = json.loads(body)
    assert echoed["x-api-key"] == "test-fireworks-key"
    assert "authorization" not in echoed


def test_basic_sentinel_is_substituted(deployment: Deployment) -> None:
    sentinel = base64.b64encode(b"octocat:cs-github").decode()
    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://github.com:{ECHO_PORT}/echo",
        headers={"Authorization": f"Basic {sentinel}"},
    )

    expected = base64.b64encode(b"octocat:test-github-token").decode()
    assert status == 200
    assert json.loads(body)["authorization"] == f"Basic {expected}"


def test_unmatched_credential_is_blocked(deployment: Deployment) -> None:
    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://github.com:{ECHO_PORT}/echo",
        headers={"Authorization": "Bearer someone-elses-token"},
    )

    assert status == 403
    assert b"Blocked: GET github.com" in body
    assert b"auth header matched no configured credential strategy" in body


def test_missing_secret_is_blocked_and_named(deployment: Deployment) -> None:
    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://opencode.ai:{ECHO_PORT}/echo",
        headers={"Authorization": "Bearer cs-opencode"},
    )

    assert status == 403
    assert b"OPENCODE_API_KEY" in body


def test_unlisted_host_allows_get_but_blocks_post(deployment: Deployment) -> None:
    get_status, _, _ = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://127.0.0.1:{ECHO_PORT}/echo",
    )
    assert get_status == 200

    post_status, _, body = _proxy_request(
        deployment.proxy_port,
        "POST",
        f"http://127.0.0.1:{ECHO_PORT}/echo",
        body=b"data",
    )
    assert post_status == 403
    assert b"method POST is not allowed for unlisted hosts" in body


# --- last on purpose: leaves the essential ICAP service down ----------------


def test_icap_outage_fails_closed(deployment: Deployment) -> None:
    """With the ICAP service stopped the sentinel must never reach the origin.

    Must stay last: Squid marks an essential ICAP service down and only retries
    after ``icap_service_revival_delay`` (30 s), so later tests would see
    Squid's error page instead of a proxy response.
    """
    _exec_shell(deployment.container, "systemctl stop sentinel-icap")

    status, _, body = _proxy_request(
        deployment.proxy_port,
        "GET",
        f"http://api.fireworks.ai:{ECHO_PORT}/echo",
        headers={"Authorization": "Bearer cs-fireworks"},
    )

    assert status >= 500, f"expected a Squid error page, got {status}"
    assert b"cs-fireworks" not in body
