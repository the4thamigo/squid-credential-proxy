{
  description = "sentinel: ICAP credential substitution service for Squid";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        sentinel-icap = pkgs.callPackage ./deploy/nixos/package.nix { };
        default = sentinel-icap;
      });

      nixosModules.sentinel-icap = import ./deploy/nixos/sentinel-icap.nix;
      nixosModules.default = self.nixosModules.sentinel-icap;

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.sentinel-icap;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.python3
            pkgs.uv
          ];
        };
      });
    };
}
