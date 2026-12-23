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
{ nixpkgsPath, sentinelPath, mode }:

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
      );
    };
  };
  cfg = evaluated.config;
in
{
  failedAssertions = map (a: a.message) (builtins.filter (a: !a.assertion) cfg.assertions);
  script = cfg.systemd.services.sentinel-squid-ca.script;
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


def _evaluate(tmp_path: Path, flake_paths: tuple[str, str], mode: str) -> dict:
    nixpkgs_path, sentinel_path = flake_paths
    expression = tmp_path / f"eval-{mode}.nix"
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
