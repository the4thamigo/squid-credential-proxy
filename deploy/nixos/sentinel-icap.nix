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

  # String interpolation (unlike `toString`) copies a path literal into the Nix
  # store. The service then reads an immutable copy, and editing the policy
  # changes this store path, the unit's ExecStart and restarts it on switch.
  policyPath = "${cfg.policyFile}";

  caSupplied = cfg.caCert != null && cfg.caKey != null;
  caPartial = (cfg.caCert == null) != (cfg.caKey == null);

  squidConfBase = builtins.readFile ../squid.conf;

  # deploy/squid.conf is shared verbatim with the dev container, where the
  # ports are fixed (3128/8080/8443/1344) and Squid listens on all interfaces.
  # Rewrite the port hooks so the NixOS options below stay in sync with Squid's
  # config, and bind every listener to squidBindAddress (loopback by default).
  bindFor = port:
    let
      address = cfg.squidBindAddress;
      host =
        if address == null then ""
        else if lib.hasInfix ":" address then "[${address}]"
        else address;
    in
    if host == "" then toString port else "${host}:${toString port}";

  squidConf = lib.replaceStrings
    [
      "http_port 3128 "
      "http_port 8080 intercept"
      "https_port 8443 intercept"
      "icap://127.0.0.1:1344/sentinel"
    ]
    [
      "http_port ${bindFor cfg.squidPort} "
      "http_port ${bindFor cfg.squidHttpInterceptPort} intercept"
      "https_port ${bindFor cfg.squidHttpsInterceptPort} intercept"
      "icap://127.0.0.1:${toString cfg.port}/sentinel"
    ]
    squidConfBase;

  # Rendered to /etc/squid/conf.d/00-local.conf, which deploy/squid.conf
  # includes. It stays outside `configText` so the shared config remains
  # site-agnostic, but that also means changing it does not change Squid's unit
  # definition: `restartTriggers` below is what makes NixOS restart Squid for a
  # changed ACL (Squid reads conf.d only at startup).
  localConf = ''
    # Site-local Squid overrides.
    # The default squid.conf accepts loopback clients only. Additional
    # clients come from services.sentinel-icap.allowedClients (rendered
    # below; repeating the ACL name ORs the entries together).
  '' + lib.optionalString (cfg.allowedClients != [ ]) "acl allowed_clients src ${lib.concatStringsSep " " cfg.allowedClients}\n";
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
      description = ''
        Port for the ICAP service. Squid's `icap_service` line is rewritten
        to match when `configureSquid` is true, so the two stay in sync.
      '';
    };

    squidPort = lib.mkOption {
      type = lib.types.port;
      default = 3128;
      description = ''
        Port for the Squid forward proxy (`http_port` in deploy/squid.conf:
        plain HTTP proxying and TLS-bumped HTTPS via CONNECT). The transparent
        intercept listeners use `squidHttpInterceptPort` and
        `squidHttpsInterceptPort`; see `squidBindAddress`. Only used when
        `configureSquid` is true; open it in `networking.firewall` yourself if
        clients are not on loopback.
      '';
    };

    squidHttpInterceptPort = lib.mkOption {
      type = lib.types.port;
      default = 8080;
      description = ''
        Port for the transparent plain-HTTP intercept listener (`http_port ...
        intercept` in deploy/squid.conf). Redirect LAN port 80 here with a
        netfilter NAT redirect (see the README's transparent interception
        section). Squid cannot share one port between intercepted HTTP and
        TLS, hence a separate port from `squidHttpsInterceptPort`. Only used
        when `configureSquid` is true; open it in `networking.firewall` if
        intercepting traffic is not loopback.
      '';
    };

    squidHttpsInterceptPort = lib.mkOption {
      type = lib.types.port;
      default = 8443;
      description = ''
        Port for the transparent HTTPS intercept listener (`https_port ...
        intercept ssl-bump` in deploy/squid.conf). Redirect LAN port 443 here
        with a netfilter NAT redirect (see the README's transparent
        interception section). Only used when `configureSquid` is true; open
        it in `networking.firewall` if intercepting traffic is not loopback.
      '';
    };

    squidBindAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = "127.0.0.1";
      example = "192.168.1.10";
      description = ''
        Address Squid's listeners (`http_port` and `https_port`) bind to.
        Defaults to loopback, so the proxy is not reachable from the network.
        Set to `null` to bind all interfaces, or to a specific local address to
        bind that interface only. For transparent interception of LAN traffic
        (netfilter `redirect` from ports 80/443 to `squidHttpInterceptPort` and
        `squidHttpsInterceptPort`), bind a non-loopback address (`null` or the
        LAN address), open both intercept ports in `networking.firewall`, and
        set `allowedClients` (the shared `deploy/squid.conf` denies
        non-loopback clients by ACL).
      '';
    };

    allowedClients = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "192.168.1.0/24" ];
      description = ''
        Additional client addresses or networks allowed to use Squid, rendered
        as `acl allowed_clients src ...` in
        `/etc/squid/conf.d/00-local.conf`. Loopback clients (`127.0.0.1`,
        `::1`) are always allowed by the shared `deploy/squid.conf`; repeated
        ACL definitions are OR'd together. Needed for remote clients and for
        transparently intercepted traffic, whose source address is preserved.
        Squid reads `conf.d` only at startup, so the rendered file doubles as a
        Squid `restartTriggers` entry: changing this option restarts Squid on
        the next switch. Only used when `configureSquid` is true.
      '';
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

    policyFile = lib.mkOption {
      type = lib.types.path;
      example = lib.literalExpression "./policy.toml";
      description = ''
        TOML allowlist of hosts and credential strategies. Required: there is
        no default, so each deployment chooses its own policy (the repo's
        `policy.example.toml` is a documented starting point). Pass a Nix
        path literal (for example `./policy.toml`): it is copied into the
        Nix store and passed to `sentinel-icap --config`, so editing the file
        changes its store path and NixOS restarts the service on the next
        switch. The file must never contain secrets - it only names the
        environment variables declared in `environmentFile`.
      '';
    };

    caCert = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/sentinel-ca.crt";
      description = ''
        Path to a PEM certificate to use as the Squid ssl_bump CA instead of
        the self-signed one generated on first boot. Must be provided together
        with `caKey`.

        This is a runtime path, not a Nix path: pass a string pointing at a
        file created at boot (sops-nix, agenix, ...). A path literal would be
        copied into the world-readable Nix store, which must never hold the CA
        key.
      '';
    };

    caKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/sentinel-ca.key";
      description = ''
        Path to the unencrypted PEM private key matching `caCert`. Squid's
        `security_file_certgen` helper cannot prompt for a passphrase.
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
      {
        assertion = !caPartial;
        message = "services.sentinel-icap.caCert and caKey must be set together.";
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
        # Quoted: cfg.host is interpolated into an ExecStart line, which
        # systemd splits on whitespace.
        ExecStart = "${lib.getExe cfg.package} --host \"${cfg.host}\" --port ${toString cfg.port} --config ${lib.escapeShellArg policyPath}";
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
      "squid/conf.d/00-local.conf".text = localConf;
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
      description = "Install or generate the Squid ssl_bump CA and provision the certificate database";
      before = [ "squid.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        set -eu

        ${lib.optionalString caSupplied ''
        # Operator-supplied CA. Reinstalled on every boot so rotating the secret
        # takes effect; a changed CA invalidates the certificate database,
        # which holds leaves signed by the previous CA.
        if [ -s ${certsDir}/sentinel-ca.crt ] \
          && [ "$(cat ${certsDir}/sentinel-ca.crt)" != "$(cat ${cfg.caCert})" ]; then
          rm -rf ${sslDbDir}
        fi
        install -m 0644 ${cfg.caCert} ${certsDir}/sentinel-ca.crt
        cat ${cfg.caCert} ${cfg.caKey} > ${certsDir}/sentinel-ca.pem
        ''}

        ${lib.optionalString (cfg.caCert == null) ''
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
        ''}

        if [ ! -f ${sslDbDir}/index.txt ]; then
          mkdir -p ${sslDbDir}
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
      # Squid reads /etc/squid/conf.d/*.conf once at startup, and NixOS restarts
      # a unit only when its definition changes. An `allowedClients` edit changes
      # this store path, so the switch restarts Squid with the new ACL instead
      # of leaving the running process on the old one (which then denies
      # clients).
      restartTriggers = [ (pkgs.writeText "sentinel-00-local.conf" localConf) ];
    };
  };
}
