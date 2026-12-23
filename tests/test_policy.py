"""Unit tests for sentinel_icap.policy: the decision rules."""

import base64
import re

import pytest

from sentinel_icap import policy
from sentinel_icap.policy import Block, Pass, Rewrite, block_body, decide


class Headers:
    """Case-insensitive header view used by the tests.

    ``get`` joins duplicate values with ", ".
    """

    def __init__(self, values: dict[str, str] | None = None):
        self._items = list((values or {}).items())

    def get(self, name: str, default: str | None = None) -> str | None:
        matches = [v for k, v in self._items if k.lower() == name.lower()]
        return ", ".join(matches) if matches else default

    def __contains__(self, name: str) -> bool:
        return any(k.lower() == name.lower() for k, _ in self._items)


def decide_for(
    method: str = "GET",
    host: str = "example.com",
    headers: dict[str, str] | None = None,
) -> policy.Decision:
    return decide(method, host, Headers(headers))


def basic_header(username: str, password: str) -> str:
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {encoded}"


def assert_blocked(decision: policy.Decision, *, reason_contains: str = "") -> Block:
    assert isinstance(decision, Block), f"expected Block, got {decision!r}"
    assert reason_contains in decision.reason
    return decision


def assert_forwarded(decision: policy.Decision) -> None:
    assert isinstance(decision, Pass), f"expected Pass, got {decision!r}"


def assert_rewritten(
    decision: policy.Decision, header: str, value: str
) -> None:
    assert isinstance(decision, Rewrite), f"expected Rewrite, got {decision!r}"
    assert decision.header == header
    assert decision.value == value


# --- sentinel substitution -------------------------------------------------


def test_bearer_substitution(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = decide_for(
        host="fireworks.ai", headers={"Authorization": "Bearer cs-fireworks"}
    )

    assert_rewritten(decision, "Authorization", "Bearer real-fireworks-secret")


def test_bearer_keeps_client_scheme_casing(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = decide_for(
        host="fireworks.ai", headers={"Authorization": "bearer cs-fireworks"}
    )

    assert_rewritten(decision, "Authorization", "bearer real-fireworks-secret")


def test_bearer_subdomain_host_matches(monkeypatch):
    monkeypatch.setenv("CONTEXT7_API_KEY", "real-context7-secret")

    decision = decide_for(
        host="mcp.context7.com", headers={"Authorization": "Bearer cs-context7"}
    )

    assert_rewritten(decision, "Authorization", "Bearer real-context7-secret")


def test_basic_substitution_preserves_username(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "real-github-token")

    decision = decide_for(
        host="github.com",
        headers={"Authorization": basic_header("octocat", "cs-github")},
    )

    assert_rewritten(
        decision, "Authorization", basic_header("octocat", "real-github-token")
    )


def test_basic_invalid_encoding_not_matched():
    # github.com allows anonymous, but a present header must match a strategy.
    decision = decide_for(
        host="github.com", headers={"Authorization": "Basic !not-base64!"}
    )

    assert_blocked(decision)


def test_gitlab_sentinel_regression(monkeypatch):
    """Regression: gitlab.com expects the cs-gitlab sentinel (was cs-github)."""
    monkeypatch.setenv("GITLAB_TOKEN", "real-gitlab-token")

    decision = decide_for(
        host="gitlab.com",
        headers={"Authorization": basic_header("user", "cs-gitlab")},
    )

    assert_rewritten(
        decision, "Authorization", basic_header("user", "real-gitlab-token")
    )


# --- custom auth headers (type: raw) -----------------------------------------


@pytest.fixture
def raw_host(monkeypatch):
    """Register a test-only host whose credential lives in x-api-key."""
    monkeypatch.setitem(
        policy.ALLOWED_HOSTS,
        "rawtest",
        {
            "pattern": re.compile(r"^(?:[^.]+\.)*rawtest\.example$"),
            "auth": [
                {
                    "type": "raw",
                    "header": "x-api-key",
                    "sentinel": "cs-rawtest",
                    "environment": "RAWTEST_API_KEY",
                },
            ],
        },
    )


def test_raw_header_substitution(raw_host, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(host="rawtest.example", headers={"x-api-key": "cs-rawtest"})

    assert_rewritten(decision, "x-api-key", "real-rawtest-secret")


def test_raw_header_matches_despite_surrounding_whitespace(raw_host, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        host="rawtest.example", headers={"x-api-key": " cs-rawtest "}
    )

    assert_rewritten(decision, "x-api-key", "real-rawtest-secret")


def test_raw_header_unmatched_value_blocked(raw_host, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        host="rawtest.example", headers={"x-api-key": "random-garbage"}
    )

    assert_blocked(decision)


def test_raw_header_host_without_auth_headers_anonymous_rules(raw_host):
    # No allow_anonymous on the test entry: unauthenticated GET is forwarded
    # by the safe-method rule, not the strategy.
    decision = decide_for(host="rawtest.example")

    assert_forwarded(decision)


def test_raw_header_missing_environment_blocked_and_named(raw_host, monkeypatch):
    monkeypatch.delenv("RAWTEST_API_KEY", raising=False)

    decision = decide_for(host="rawtest.example", headers={"x-api-key": "cs-rawtest"})

    block = assert_blocked(decision, reason_contains="RAWTEST_API_KEY")
    assert "RAWTEST_API_KEY" in block_body("POST", "rawtest.example", block.reason).decode()


# --- blocking ---------------------------------------------------------------


def test_non_sentinel_authorization_blocked(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = decide_for(
        host="fireworks.ai",
        headers={"Authorization": "Bearer real-fireworks-secret"},
    )

    assert_blocked(decision)


def test_missing_environment_blocked_and_named(monkeypatch):
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)

    decision = decide_for(
        host="fireworks.ai", headers={"Authorization": "Bearer cs-fireworks"}
    )

    block = assert_blocked(decision, reason_contains="FIREWORKS_API_KEY")
    body = block_body("GET", "fireworks.ai", block.reason).decode()
    assert body == (
        "Blocked: GET fireworks.ai\n"
        "Environment variable 'FIREWORKS_API_KEY' is not set\n"
    )


def test_empty_environment_blocked(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "")

    decision = decide_for(
        host="fireworks.ai", headers={"Authorization": "Bearer cs-fireworks"}
    )

    assert_blocked(decision)


def test_google_authorization_header_blocked():
    decision = decide_for(
        host="google.com", headers={"Authorization": "Bearer anything"}
    )

    assert_blocked(decision)


def test_no_host_blocked():
    decision = decide("GET", "", Headers())

    assert_blocked(decision, reason_contains="no host")


# --- host policies ----------------------------------------------------------


def test_unknown_host_safe_method_forwarded():
    assert_forwarded(decide_for(host="example.com", method="GET"))


def test_unknown_host_unsafe_method_blocked():
    decision = decide_for(host="example.com", method="POST")

    assert_blocked(
        decision, reason_contains="method POST is not allowed for unlisted hosts"
    )


def test_allow_anonymous_unauthenticated_request_forwarded():
    assert_forwarded(decide_for(host="github.com"))


def test_docker_passthru_forwards_unrecognized_header():
    decision = decide_for(
        host="registry-1.docker.io",
        headers={"Authorization": "Bearer real-registry-token"},
    )

    assert_forwarded(decision)


def test_opencode_strict_host_pattern(monkeypatch):
    monkeypatch.setenv("OPENCODE_API_KEY", "real-opencode-secret")

    decision = decide_for(
        host="opencode.ai", headers={"Authorization": "Bearer cs-opencode"}
    )

    assert_rewritten(decision, "Authorization", "Bearer real-opencode-secret")


def test_opencode_subdomain_does_not_match(monkeypatch):
    """The opencode entry is strict: a subdomain is treated as an unknown host.

    Safe methods still pass (the sentinel is simply not substituted); unsafe
    methods are blocked by the safe-method rule for unknown hosts.
    """
    monkeypatch.setenv("OPENCODE_API_KEY", "real-opencode-secret")

    get = decide_for(
        host="api.opencode.ai", headers={"Authorization": "Bearer cs-opencode"}
    )
    post = decide_for(
        method="POST",
        host="api.opencode.ai",
        headers={"Authorization": "Bearer cs-opencode"},
    )

    assert_forwarded(get)
    assert_blocked(post, reason_contains="method POST is not allowed for unlisted hosts")


# --- ICAP-specific edge cases -----------------------------------------------


def test_lowercase_header_name_matches_strategy(monkeypatch):
    """Header lookups are case-insensitive."""
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = decide_for(
        host="fireworks.ai", headers={"authorization": "Bearer cs-fireworks"}
    )

    assert_rewritten(decision, "Authorization", "Bearer real-fireworks-secret")


def test_lowercase_raw_header_name_matches_strategy(raw_host, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(host="rawtest.example", headers={"X-API-KEY": "cs-rawtest"})

    assert_rewritten(decision, "x-api-key", "real-rawtest-secret")


def test_duplicate_auth_headers_are_joined(monkeypatch):
    """Two Authorization headers are seen as "a, b", so no sentinel matches."""
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    class Duplicates(Headers):
        def get(self, name: str, default: str | None = None) -> str | None:
            matches = [v for k, v in self._items if k.lower() == name.lower()]
            return ", ".join(matches) if matches else default

    headers = Duplicates({"Authorization": "Bearer cs-fireworks"})
    headers._items.append(("Authorization", "Bearer cs-fireworks"))

    assert_blocked(decide("GET", "fireworks.ai", headers))


def test_connect_method_passes_through():
    """CONNECT only sets up the tunnel; the inner request is judged instead."""
    assert_forwarded(decide_for(host="example.com", method="CONNECT"))
    assert_forwarded(decide_for(host="fireworks.ai", method="CONNECT"))


@pytest.mark.parametrize(
    ("authority", "expected"),
    [
        ("api.fireworks.ai:443", "api.fireworks.ai"),
        ("API.Fireworks.ai", "api.fireworks.ai"),
        ("[::1]:443", "::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("example.com.", "example.com."),
        ("  example.com  ", "example.com"),
    ],
)
def test_normalize_host(authority, expected):
    assert policy.normalize_host(authority) == expected


def test_host_with_port_decides_like_bare_host(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = decide(
        "GET",
        policy.normalize_host("api.fireworks.ai:443"),
        Headers({"Authorization": "Bearer cs-fireworks"}),
    )

    assert_rewritten(decision, "Authorization", "Bearer real-fireworks-secret")


def test_http_vs_https_scheme_does_not_matter(monkeypatch):
    """The policy only looks at method/host/headers, never the scheme."""
    monkeypatch.setenv("GITHUB_TOKEN", "real-github-token")

    decision = decide_for(
        host="github.com", headers={"Authorization": "Bearer cs-github"}
    )

    assert_rewritten(decision, "Authorization", "Bearer real-github-token")
