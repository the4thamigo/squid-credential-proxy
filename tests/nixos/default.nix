# Build the NixOS 26.11 Docker image tarball used by tests/test_nixos_deploy.py.
#
# The test resolves the root flake's locked input paths with `nix flake
# archive --json` and passes them in:
#   nix build --no-link --print-out-paths -f tests/nixos/default.nix \
#     --argstr nixpkgsPath /nix/store/...-source \
#     --argstr sentinelPath /nix/store/...-source

{ nixpkgsPath, sentinelPath }:

let
  configuration = import (nixpkgsPath + "/nixos") {
    system = builtins.currentSystem;
    configuration = {
      imports = [
        (nixpkgsPath + "/nixos/modules/virtualisation/docker-image.nix")
        (sentinelPath + "/deploy/nixos/sentinel-icap.nix")
        ./configuration.nix
      ];
      # The example policy covers the hosts exercised by the deployment test;
      # real deployments set their own policyFile (it has no default).
      services.sentinel-icap.policyFile = /. + sentinelPath + "/policy.example.toml";
    };
  };
in
configuration.config.system.build.tarball
