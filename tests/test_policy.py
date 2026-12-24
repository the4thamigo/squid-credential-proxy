"""Unit tests for sentinel_icap.policy: the decision rules and the loader."""

import base64
from pathlib import Path

import pytest
from support import POLICY_FILE, repo_policy

from sentinel_icap import policy
from sentinel_icap.policy import (
    Block,
    Pass,
    Policy,
    PolicyError,
    Rewrite,
    block_body,
    load_policy,
    normalize_host,
    parse_policy,
)

POLICY = repo_policy()

RAW_HOST_TOML = """
[hosts."rawtest"]
pattern = '^(?:[^.]+\\.)*rawtest\\.example$'
auth = [
  { type = "raw", header = "x-api-key", sentinel = "cs-rawtest", env = "RAWTEST_API_KEY" },
]
"""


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
    policy_obj: Policy = POLICY,
) -> policy.Decision:
    return policy_obj.decide(method, host, Headers(headers))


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
def raw_policy() -> Policy:
    """A policy whose only host takes its credential in x-api-key."""
    return parse_policy(RAW_HOST_TOML, source="raw-test.toml")


def test_raw_header_substitution(raw_policy, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        policy_obj=raw_policy,
        host="rawtest.example",
        headers={"x-api-key": "cs-rawtest"},
    )

    assert_rewritten(decision, "x-api-key", "real-rawtest-secret")


def test_raw_header_matches_despite_surrounding_whitespace(raw_policy, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        policy_obj=raw_policy,
        host="rawtest.example",
        headers={"x-api-key": " cs-rawtest "},
    )

    assert_rewritten(decision, "x-api-key", "real-rawtest-secret")


def test_raw_header_unmatched_value_blocked(raw_policy, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        policy_obj=raw_policy,
        host="rawtest.example",
        headers={"x-api-key": "random-garbage"},
    )

    assert_blocked(decision)


def test_raw_header_host_without_auth_headers_anonymous_rules(raw_policy):
    # No allow_anonymous on the test entry: unauthenticated GET is forwarded
    # by the safe-method rule, not the strategy.
    decision = decide_for(policy_obj=raw_policy, host="rawtest.example")

    assert_forwarded(decision)


def test_raw_header_missing_environment_blocked_and_named(raw_policy, monkeypatch):
    monkeypatch.delenv("RAWTEST_API_KEY", raising=False)

    decision = decide_for(
        policy_obj=raw_policy,
        host="rawtest.example",
        headers={"x-api-key": "cs-rawtest"},
    )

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
    decision = POLICY.decide("GET", "", Headers())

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


def test_lowercase_raw_header_name_matches_strategy(raw_policy, monkeypatch):
    monkeypatch.setenv("RAWTEST_API_KEY", "real-rawtest-secret")

    decision = decide_for(
        policy_obj=raw_policy,
        host="rawtest.example",
        headers={"X-API-KEY": "cs-rawtest"},
    )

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

    assert_blocked(POLICY.decide("GET", "fireworks.ai", headers))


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
    assert normalize_host(authority) == expected


def test_host_with_port_decides_like_bare_host(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "real-fireworks-secret")

    decision = POLICY.decide(
        "GET",
        normalize_host("api.fireworks.ai:443"),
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


# --- loading the example policy file ----------------------------------------


def test_example_policy_declares_every_host():
    names = [rule.name for rule in POLICY.hosts]

    assert names == [
        "fireworks.ai",
        "openrouter.ai",
        "cloudflare",
        "opencode",
        "github.com",
        "githubcopilot.com",
        "gitlab.com",
        "context7.com",
        "atlassian",
        "exa",
        "docker",
        "google.com",
        "snap",
        "gandalf",
    ]


def test_load_policy_reads_a_file(tmp_path: Path):
    path = tmp_path / "policy.toml"
    path.write_text(RAW_HOST_TOML)

    loaded = load_policy(path)

    assert [rule.name for rule in loaded.hosts] == ["rawtest"]


def test_load_policy_missing_file_raises_policy_error(tmp_path: Path):
    with pytest.raises(PolicyError, match="cannot read policy file"):
        load_policy(tmp_path / "missing.toml")


# --- parsing and validation -------------------------------------------------


def test_parse_minimal_entry_defaults(monkeypatch):
    parsed = parse_policy(RAW_HOST_TOML, source="test.toml")
    [rule] = parsed.hosts

    assert rule.name == "rawtest"
    assert rule.pattern.pattern == r"^(?:[^.]+\.)*rawtest\.example$"
    assert rule.allow_anonymous is False
    assert rule.allow_passthru is False
    assert len(rule.auth) == 1

    strategy = rule.auth[0]
    assert strategy.type == "raw"
    assert strategy.sentinel == "cs-rawtest"
    assert strategy.environment == "RAWTEST_API_KEY"
    assert strategy.header == "x-api-key"


def test_parse_default_header_is_authorization():
    parsed = parse_policy(
        """
        [hosts."example"]
        pattern = '^example\\\\.com$'
        auth = [
          { type = "bearer", sentinel = "cs-example", env = "EXAMPLE_API_KEY" },
        ]
        """
    )

    assert parsed.hosts[0].auth[0].header == "Authorization"


def test_parse_empty_policy_has_no_hosts():
    assert parse_policy("").hosts == ()


def test_parse_invalid_toml_reports_source():
    with pytest.raises(PolicyError, match=r"test\.toml: invalid TOML"):
        parse_policy("[hosts.", source="test.toml")


def test_parse_unknown_top_level_key():
    with pytest.raises(PolicyError, match="unknown key 'host'"):
        parse_policy("host = 1")


def test_parse_unknown_host_key_names_host_and_key():
    with pytest.raises(
        PolicyError, match=r'\[hosts\."example"\]: unknown key \'sentinal\''
    ):
        parse_policy(
            """
            [hosts."example"]
            pattern = '^example\\\\.com$'
            auth = []
            sentinal = "typo"
            """
        )


def test_parse_missing_pattern():
    with pytest.raises(PolicyError, match="missing required key 'pattern'"):
        parse_policy('[hosts."example"]\nauth = []\n')


def test_parse_missing_auth():
    with pytest.raises(PolicyError, match="missing required key 'auth'"):
        parse_policy("[hosts.\"example\"]\npattern = '^example\\\\.com$'\n")


def test_parse_invalid_pattern():
    with pytest.raises(PolicyError, match="invalid 'pattern'"):
        parse_policy(
            "[hosts.\"example\"]\npattern = '^example('\nauth = []\n"
        )


def test_parse_empty_pattern_rejected():
    with pytest.raises(PolicyError, match="'pattern' must be a non-empty string"):
        parse_policy("[hosts.\"example\"]\npattern = ''\nauth = []\n")


def test_parse_unknown_strategy_type():
    with pytest.raises(PolicyError, match="'type' must be one of basic, bearer, raw"):
        parse_policy(
            """
            [hosts."example"]
            pattern = '^example\\\\.com$'
            auth = [
              { type = "digest", sentinel = "cs-example", env = "EXAMPLE_API_KEY" },
            ]
            """
        )


@pytest.mark.parametrize("key", ["sentinel", "env"])
def test_parse_missing_strategy_key(key):
    entry = {"type": "bearer", "sentinel": "cs-example", "env": "EXAMPLE_API_KEY"}
    del entry[key]
    inline = ", ".join(f'{k} = "{v}"' for k, v in entry.items())
    with pytest.raises(PolicyError, match=f"missing required key '{key}'"):
        parse_policy(
            f"""
            [hosts."example"]
            pattern = '^example\\\\.com$'
            auth = [ {{ {inline} }} ]
            """
        )


def test_parse_auth_must_be_an_array():
    with pytest.raises(PolicyError, match="'auth' must be an array of strategies"):
        parse_policy(
            """
            [hosts."example"]
            pattern = '^example\\\\.com$'
            auth = { type = "bearer", sentinel = "cs-example", env = "EXAMPLE_API_KEY" }
            """
        )


def test_parse_booleans_must_be_boolean():
    with pytest.raises(PolicyError, match="'allow_anonymous' must be a boolean"):
        parse_policy(
            """
            [hosts."example"]
            pattern = '^example\\\\.com$'
            auth = []
            allow_anonymous = "yes"
            """
        )


# --- istag ------------------------------------------------------------------


def test_istag_is_stable_and_derived_from_policy():
    policy_a = parse_policy(RAW_HOST_TOML)
    policy_b = parse_policy(RAW_HOST_TOML)

    assert policy_a.istag() == policy_b.istag()

    changed = parse_policy(
        """
        [hosts."rawtest"]
        pattern = '^rawtest\\\\.example$'
        auth = []
        """
    )
    assert changed.istag() != policy_a.istag()


def test_example_policy_file_exists():
    assert POLICY_FILE.is_file()
