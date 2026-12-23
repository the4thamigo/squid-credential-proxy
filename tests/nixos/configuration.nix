# NixOS 26.11 container used by tests/test_nixos_deploy.py.
#
# Booted with systemd inside Docker by the test harness. The environment file
# holds test-only dummy secrets; real deployments point environmentFile at a
# secret store.

{ pkgs, ... }:

{
  system.stateVersion = "26.11";

  services.sentinel-icap = {
    enable = true;
    environmentFile = "/etc/sentinel/sentinel.env";
    # Docker publishes the port via the container's eth0, so the image must
    # not bind Squid to loopback (the production default). Loopback binding is
    # covered by the module evaluation tests in tests/test_nixos_module.py.
    squidBindAddress = null;
  };

  environment.etc."sentinel/sentinel.env" = {
    text = ''
      FIREWORKS_API_KEY=test-fireworks-key
      GITHUB_TOKEN=test-github-token
    '';
    mode = "0400";
  };

  # Used by the test harness to run an echo origin and HTTP probes inside the
  # container.
  environment.systemPackages = with pkgs; [
    curl
    python3
  ];
}
