{ config, lib, pkgs, ... }:

# NixOS module: run the sentinel ICAP service and point the Squid proxy at it.
#
# The Squid configuration is the very same deploy/squid.conf the dev container
# tests with. Two directories have to be created at runtime because command
# line flags in that file reference them:
#
#   /etc/squid/certs            symlink to /var/lib/sentinel-icap/certs (the CA
#                               is generated on the machine, never in the store)
#   /etc/squid/bin/security_file_certgen
#                               symlink to Squid's certificate helper
#   /var/lib/squid/ssl_db       the generated-certificate database

let
  cfg = config.services.sentinel-icap;

  certsDir = "/var/lib/sentinel-icap/certs";
  sslDbDir = "/var/lib/squid/ssl_db";

  squidConf = builtins.readFile ../squid.conf;
in
{
  options.services.sentinel-icap = {
    enable = lib.mkEnableOption "the sentinel ICAP credential substitution service";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "sentinel-icap";
      description = "The sentinel ICAP service package.";
    };

    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = ''
        Address to bind. The ICAP protocol carries no authentication and the
        service handles secrets, so keep it on loopback.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 1344;
      description = "Port for the ICAP service; must match squid.conf.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Environment file declaring the secrets the policy substitutes
        (FIREWORKS_API_KEY, GITHUB_TOKEN, ...). Point it at your secret store
        (sops-nix, agenix, ...). Secrets must never be placed in the Nix
        store.
      '';
    };

    configureSquid = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Configure services.squid with deploy/squid.conf (ssl_bump + ICAP
        REQMOD) and provision its CA and certificate database.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null;
        message = "services.sentinel-icap.environmentFile must point at the file holding the API keys.";
      }
    ];

    users.users.sentinel-icap = {
      isSystemUser = true;
      group = "sentinel-icap";
      description = "sentinel ICAP service";
    };
    users.groups.sentinel-icap = { };

    systemd.services.sentinel-icap = {
      description = "Sentinel ICAP credential substitution service";
      after = [ "network.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} --host ${cfg.host} --port ${toString cfg.port}";
        User = "sentinel-icap";
        Group = "sentinel-icap";
        EnvironmentFile = cfg.environmentFile;
        Restart = "always";
        RestartSec = 2;

        # The process only needs loopback sockets and its environment.
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ];
        RestrictNamespaces = true;
        LockPersonality = true;
      };
    };

    services.squid.enable = lib.mkIf cfg.configureSquid true;
    services.squid.configText = lib.mkIf cfg.configureSquid squidConf;

    # `squid -k parse` runs at build time; the CA and certificate database only
    # exist on the target machine.
    services.squid.validateConfig = lib.mkIf cfg.configureSquid false;

    environment.etc = lib.mkIf cfg.configureSquid {
      "squid/conf.d/00-local.conf".text = "# site-local Squid overrides\n";
      "squid/bin/security_file_certgen".source = "${pkgs.squid}/libexec/security_file_certgen";
      "squid/certs".source = certsDir;
    };

    systemd.tmpfiles.rules = lib.mkIf cfg.configureSquid [
      "d ${certsDir} 0700 squid squid -"
      "d /var/lib/squid 0755 root root -"
      "d ${sslDbDir} 0700 squid squid -"
      "d /var/log/squid 0755 squid squid -"
      "d /var/spool/squid 0755 squid squid -"
    ];

    systemd.services.sentinel-squid-ca = lib.mkIf cfg.configureSquid {
      description = "Generate the Squid ssl_bump CA and certificate database if missing";
      before = [ "squid.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        set -eu

        if [ ! -s ${certsDir}/sentinel-ca.pem ]; then
          ${pkgs.openssl}/bin/openssl genrsa -out ${certsDir}/sentinel-ca.key 3072
          ${pkgs.openssl}/bin/openssl req -x509 -new -nodes \
            -key ${certsDir}/sentinel-ca.key -sha256 -days 3650 \
            -subj "/CN=sentinel Squid CA" -out ${certsDir}/sentinel-ca.crt \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign"
          cat ${certsDir}/sentinel-ca.crt ${certsDir}/sentinel-ca.key \
            > ${certsDir}/sentinel-ca.pem
          rm -f ${certsDir}/sentinel-ca.key
        fi

        if [ ! -f ${sslDbDir}/index.txt ]; then
          # security_file_certgen -c refuses to run on an existing directory.
          seed="$(mktemp -d)"
          ${pkgs.squid}/libexec/security_file_certgen -c -s "$seed/db" -M 4MB
          cp -a "$seed/db"/. ${sslDbDir}/
          rm -rf "$seed"
        fi

        chown -R squid:squid ${certsDir} ${sslDbDir}
        chmod 600 ${certsDir}/sentinel-ca.pem
      '';
    };

    systemd.services.squid = lib.mkIf cfg.configureSquid {
      after = [ "sentinel-icap.service" "sentinel-squid-ca.service" ];
      wants = [ "sentinel-icap.service" "sentinel-squid-ca.service" ];
    };
  };
}
