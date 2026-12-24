"""NixOS module evaluation tests for ``services.sentinel-icap``.

These evaluate the module with the flake's pinned nixpkgs and inspect the
resulting ``sentinel-squid-ca`` oneshot script. No image is built and no
Docker daemon is needed, so they are cheap enough to run whenever ``nix`` is
available.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

pytestmark = [
    pytest.mark.nixos,
    pytest.mark.skipif(shutil.which("nix") is None, reason="nix is not available"),
]

# Evaluates the module for one of three CA configurations and prints the
# failing assertions plus the sentinel-squid-ca script.
EVAL_EXPRESSION = """
{ nixpkgsPath, sentinelPath, mode, squidPort ? "", icapPort ? "", squidBind ? "", httpInterceptPort ? "", httpsInterceptPort ? "", allowedClients ? "", useCustomPolicy ? "", omitPolicy ? "" }:

let
  fakeCert = builtins.toFile "sentinel-ca.crt" "-----BEGIN CERTIFICATE-----\\nfake\\n-----END CERTIFICATE-----\\n";
  fakeKey = builtins.toFile "sentinel-ca.key" "-----BEGIN PRIVATE KEY-----\\nfake\\n-----END PRIVATE KEY-----\\n";

  nixos = import (nixpkgsPath + "/nixos");
  evaluated = nixos {
    system = builtins.currentSystem;
    configuration = {
      imports = [ (sentinelPath + "/deploy/nixos/sentinel-icap.nix") ];
      system.stateVersion = "26.11";
      services.sentinel-icap = {
        enable = true;
        environmentFile = "/etc/sentinel.env";
      } // (
        if mode == "both" then { caCert = fakeCert; caKey = fakeKey; }
        else if mode == "cert-only" then { caCert = fakeCert; }
        else {}
      ) // (
        if squidPort != "" then { squidPort = builtins.fromJSON squidPort; } else {}
      ) // (
        if icapPort != "" then { port = builtins.fromJSON icapPort; } else {}
      ) // (
        if squidBind == "" then {} else if squidBind == "null" then { squidBindAddress = null; } else { squidBindAddress = squidBind; }
      ) // (
        if httpInterceptPort != "" then { squidHttpInterceptPort = builtins.fromJSON httpInterceptPort; } else {}
      ) // (
        if httpsInterceptPort != "" then { squidHttpsInterceptPort = builtins.fromJSON httpsInterceptPort; } else {}
      ) // (
        if allowedClients != "" then { allowedClients = builtins.fromJSON allowedClients; } else {}
      ) // (
        if omitPolicy == "1" then {}
        else if useCustomPolicy == "1" then { policyFile = ./custom-policy.toml; }
        else { policyFile = /. + sentinelPath + "/policy.example.toml"; }
      );
    };
  };
  cfg = evaluated.config;
in
{
  failedAssertions = map (a: a.message) (builtins.filter (a: !a.assertion) cfg.assertions);
  script = cfg.systemd.services.sentinel-squid-ca.script;
  squidConfig = cfg.services.squid.configText;
  localConf = cfg.environment.etc."squid/conf.d/00-local.conf".text;
  squidRestartTriggers = map toString cfg.systemd.services.squid.restartTriggers;
  execStart = cfg.systemd.services.sentinel-icap.serviceConfig.ExecStart;
  policyFile = "${cfg.services.sentinel-icap.policyFile}";
  paths = { cert = "${fakeCert}"; key = "${fakeKey}"; };
}
"""


@pytest.fixture(scope="module")
def flake_paths() -> tuple[str, str]:
    archive = subprocess.run(
        [
            "nix",
            "--extra-experimental-features",
            "nix-command flakes",
            "flake",
            "archive",
            "--json",
        ],
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
        timeout=600,
    )
    archived = json.loads(archive.stdout)
    return (archived["inputs"]["nixpkgs"]["path"], archived["path"])


def _evaluate(
    tmp_path: Path,
    flake_paths: tuple[str, str],
    mode: str,
    *,
    squid_port: int | None = None,
    icap_port: int | None = None,
    squid_bind: str | None = None,
    http_intercept_port: int | None = None,
    https_intercept_port: int | None = None,
    allowed_clients: list[str] | None = None,
    custom_policy: bool = False,
    omit_policy: bool = False,
) -> dict:
    nixpkgs_path, sentinel_path = flake_paths
    clients_slug = "acl" if allowed_clients else "noacl"
    policy_slug = "custom-policy" if custom_policy else "default-policy"
    if custom_policy:
        (tmp_path / "custom-policy.toml").write_text(
            '[hosts."custom.example"]\npattern = \'^custom\\.example$\'\nauth = []\n'
        )
    expression = tmp_path / (
        f"eval-{mode}-{squid_port}-{icap_port}-{squid_bind}-"
        f"{http_intercept_port}-{https_intercept_port}-{clients_slug}-{policy_slug}.nix"
    )
    expression.write_text(EVAL_EXPRESSION)
    result = subprocess.run(
        [
            "nix-instantiate",
            "--eval",
            "--strict",
            "--json",
            "--argstr",
            "nixpkgsPath",
            nixpkgs_path,
            "--argstr",
            "sentinelPath",
            sentinel_path,
            "--argstr",
            "mode",
            mode,
            "--argstr",
            "squidPort",
            "" if squid_port is None else str(squid_port),
            "--argstr",
            "icapPort",
            "" if icap_port is None else str(icap_port),
            "--argstr",
            "squidBind",
            "" if squid_bind is None else squid_bind,
            "--argstr",
            "httpInterceptPort",
            "" if http_intercept_port is None else str(http_intercept_port),
            "--argstr",
            "httpsInterceptPort",
            "" if https_intercept_port is None else str(https_intercept_port),
            "--argstr",
            "allowedClients",
            "" if allowed_clients is None else json.dumps(allowed_clients),
            "--argstr",
            "useCustomPolicy",
            "1" if custom_policy else "",
            "--argstr",
            "omitPolicy",
            "1" if omit_policy else "",
            str(expression),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=600,
    )
    return json.loads(result.stdout)


def _sentinel_assertions(evaluated: dict) -> list[str]:
    """Failing assertions owned by this module.

    A bare NixOS configuration also trips the generic ``fileSystems`` /
    bootloader assertions, which are irrelevant here.
    """
    return [
        message
        for message in evaluated["failedAssertions"]
        if "services.sentinel-icap" in message
    ]


def test_supplied_ca_is_installed_verbatim(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "both")
    script = evaluated["script"]

    assert _sentinel_assertions(evaluated) == []
    assert "install -m 0644" in script
    assert evaluated["paths"]["cert"] in script
    assert evaluated["paths"]["key"] in script
    # The self-signed fallback must not run when a CA is supplied.
    assert "genrsa" not in script


def test_ca_cert_without_key_fails_evaluation(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "cert-only")

    assert _sentinel_assertions(evaluated) == [
        "services.sentinel-icap.caCert and caKey must be set together."
    ]


def test_default_generates_a_self_signed_ca(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "none")
    script = evaluated["script"]

    assert _sentinel_assertions(evaluated) == []
    assert "genrsa" in script
    assert "install -m 0644" not in script


def test_default_ports_are_used_in_squid_config(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "none")
    config = evaluated["squidConfig"]

    # Squid binds loopback only by default.
    assert "http_port 127.0.0.1:3128 ssl-bump" in config
    assert "http_port 127.0.0.1:8080 intercept" in config
    assert "https_port 127.0.0.1:8443 intercept ssl-bump" in config
    assert "icap://127.0.0.1:1344/sentinel" in config


def test_custom_ports_are_substituted_into_squid_config(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(
        tmp_path, flake_paths, "none", squid_port=2525, icap_port=2312
    )
    config = evaluated["squidConfig"]

    assert _sentinel_assertions(evaluated) == []
    assert "http_port 127.0.0.1:2525 ssl-bump" in config
    assert "http_port 127.0.0.1:8080 intercept" in config
    assert "https_port 127.0.0.1:8443 intercept ssl-bump" in config
    assert "icap://127.0.0.1:2312/sentinel" in config
    assert "3128" not in config
    assert "1344" not in config


def test_custom_intercept_ports_are_substituted_into_squid_config(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(
        tmp_path,
        flake_paths,
        "none",
        http_intercept_port=18080,
        https_intercept_port=18443,
    )
    config = evaluated["squidConfig"]

    assert _sentinel_assertions(evaluated) == []
    assert "http_port 127.0.0.1:18080 intercept" in config
    assert "https_port 127.0.0.1:18443 intercept ssl-bump" in config
    assert "http_port 127.0.0.1:8080 intercept" not in config
    assert "https_port 127.0.0.1:8443 intercept ssl-bump" not in config


@pytest.mark.parametrize(
    ("bind_address", "expected"),
    [
        (
            "192.168.1.10",
            [
                "http_port 192.168.1.10:3128 ssl-bump",
                "http_port 192.168.1.10:8080 intercept",
                "https_port 192.168.1.10:8443 intercept ssl-bump",
            ],
        ),
        (
            "::1",
            [
                "http_port [::1]:3128 ssl-bump",
                "http_port [::1]:8080 intercept",
                "https_port [::1]:8443 intercept ssl-bump",
            ],
        ),
        (
            "null",
            [
                "http_port 3128 ssl-bump",
                "http_port 8080 intercept",
                "https_port 8443 intercept ssl-bump",
            ],
        ),
    ],
)
def test_squid_bind_address(
    tmp_path: Path,
    flake_paths: tuple[str, str],
    bind_address: str,
    expected: list[str],
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "none", squid_bind=bind_address)
    config = evaluated["squidConfig"]

    assert _sentinel_assertions(evaluated) == []
    for line in expected:
        assert line in config
    if bind_address == "null":
        assert "127.0.0.1:3128" not in config
        assert "127.0.0.1:8080" not in config
        assert "127.0.0.1:8443" not in config


def test_allowed_clients_are_rendered_into_local_squid_config(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(
        tmp_path,
        flake_paths,
        "none",
        allowed_clients=["192.168.1.0/24", "10.0.0.0/8"],
    )

    assert _sentinel_assertions(evaluated) == []
    assert "acl allowed_clients src 192.168.1.0/24 10.0.0.0/8" in evaluated["localConf"]


def test_default_local_squid_config_omits_allowed_clients_acl(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "none")

    assert "acl allowed_clients" not in evaluated["localConf"]


def test_policy_file_is_passed_to_the_service(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    evaluated = _evaluate(tmp_path, flake_paths, "none")

    assert _sentinel_assertions(evaluated) == []
    assert evaluated["policyFile"].startswith("/nix/store/")
    assert evaluated["policyFile"].endswith("policy.example.toml")
    assert f"--config {evaluated['policyFile']}" in evaluated["execStart"]


def test_missing_policy_file_fails_evaluation(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as error:
        _evaluate(tmp_path, flake_paths, "none", omit_policy=True)

    assert "services.sentinel-icap.policyFile" in error.value.stderr


def test_custom_policy_file_is_copied_to_the_store(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    example = _evaluate(tmp_path, flake_paths, "none")
    custom = _evaluate(tmp_path, flake_paths, "none", custom_policy=True)

    assert _sentinel_assertions(custom) == []
    assert custom["policyFile"].startswith("/nix/store/")
    assert custom["policyFile"].endswith("custom-policy.toml")
    assert custom["policyFile"] != example["policyFile"]
    assert f"--config {custom['policyFile']}" in custom["execStart"]


def test_allowed_clients_change_restarts_squid(
    tmp_path: Path, flake_paths: tuple[str, str]
) -> None:
    """Squid reads conf.d only at startup, so NixOS must restart it when the
    rendered local config changes - otherwise the ACL never takes effect."""
    default = _evaluate(tmp_path, flake_paths, "none")
    with_clients = _evaluate(
        tmp_path,
        flake_paths,
        "none",
        allowed_clients=["192.168.1.0/24"],
    )
    other_clients = _evaluate(
        tmp_path,
        flake_paths,
        "none",
        allowed_clients=["10.0.0.0/8"],
    )

    triggers = with_clients["squidRestartTriggers"]

    assert _sentinel_assertions(with_clients) == []
    assert len(triggers) == 1
    assert triggers[0].endswith("-sentinel-00-local.conf")
    # A different ACL changes the trigger path, which is what makes NixOS
    # restart Squid on the next switch.
    assert triggers != default["squidRestartTriggers"]
    assert triggers != other_clients["squidRestartTriggers"]
