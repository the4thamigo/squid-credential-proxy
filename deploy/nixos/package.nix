{ lib
, python3Packages
  # Named sentinelSrc so callPackage does not bind it to nixpkgs' `src`
  # package (simple-revision-control).
, sentinelSrc ? lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../pyproject.toml
      ../../src
    ];
  }
}:

python3Packages.buildPythonApplication {
  pname = "sentinel-icap";
  version = "0.1.0";

  src = sentinelSrc;

  pyproject = true;
  build-system = [ python3Packages.hatchling ];

  # The unit tests are run with `uv run pytest`; the end-to-end tests need
  # Docker and a running dev Squid. Neither belongs in the package build.
  doCheck = false;
  pythonImportsCheck = [ "sentinel_icap" ];

  meta = {
    description = "ICAP credential substitution service for Squid";
    mainProgram = "sentinel-icap";
  };
}
