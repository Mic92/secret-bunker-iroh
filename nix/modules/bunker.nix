{ packagesFor }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.bunker;
  dir = "/var/lib/secret-bunker";
  exe = lib.getExe cfg.package;
  keys = "--operational-key ${dir}/operational.key";
in
{
  options.services.bunker = {
    enable = lib.mkEnableOption "the secret-bunker-iroh server";

    package = lib.mkOption {
      type = lib.types.package;
      default = (packagesFor pkgs).secret-bunker-iroh;
      defaultText = lib.literalExpression "secret-bunker-iroh from its flake";
      description = "The secret-bunker-iroh package.";
    };

    port = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = null;
      description = "UDP port to listen on. Unset picks a free one on every start.";
    };

    endpointKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        The server's endpoint key. With a key that you made yourself you
        know the EndpointId of the bunker before its first start. When
        this is not set, a key is generated in ${dir}.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open `port` in the firewall.";
    };

    init = lib.mkOption {
      default = null;
      description = ''
        Initialize the database on first start. When unset, run
        `secret-bunker-iroh init --db ${dir}/bunker.sqlite` by hand.
      '';
      type = lib.types.nullOr (
        lib.types.submodule {
          options = {
            adminId = lib.mkOption {
              type = lib.types.str;
              description = "EndpointId of the first service admin.";
            };
            adminName = lib.mkOption {
              type = lib.types.str;
              default = "admin";
              description = "Identity name of the first service admin.";
            };
            backupPubkey = lib.mkOption {
              type = lib.types.str;
              description = "age recipient of the offline disaster-recovery key.";
            };
          };
        }
      );
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "--no-relay" ];
      description = "Additional arguments for `secret-bunker-iroh serve`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.openFirewall -> cfg.port != null;
        message = "services.bunker.openFirewall needs services.bunker.port";
      }
    ];

    environment.systemPackages = [ cfg.package ];
    networking.firewall.allowedUDPPorts = lib.optional cfg.openFirewall cfg.port;

    systemd.services.bunker = {
      description = "secret-bunker-iroh server";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      preStart = ''
        [ -e ${dir}/operational.key ] || ${exe} keygen-age --out ${dir}/operational.key
      ''
      + lib.optionalString (cfg.endpointKeyFile == null) ''
        [ -e ${dir}/server.key ] || ${exe} keygen-endpoint --out ${dir}/server.key
      ''
      + lib.optionalString (cfg.init != null) ''
        if [ ! -e ${dir}/bunker.sqlite ]; then
          ${exe} init --db ${dir}/bunker.sqlite ${keys} \
            --admin-id ${lib.escapeShellArg cfg.init.adminId} \
            --admin-name ${lib.escapeShellArg cfg.init.adminName} \
            --backup-pubkey ${lib.escapeShellArg cfg.init.backupPubkey}
        fi
      '';
      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [
            exe
            "serve"
            "--db"
            "${dir}/bunker.sqlite"
            "--endpoint-key"
            (if cfg.endpointKeyFile == null then "${dir}/server.key" else "%d/server.key")
            "--operational-key"
            "${dir}/operational.key"
          ]
          ++ lib.optionals (cfg.port != null) [
            "--port"
            (toString cfg.port)
          ]
          ++ cfg.extraArgs
        );
        LoadCredential = lib.optional (cfg.endpointKeyFile != null) "server.key:${cfg.endpointKeyFile}";
        DynamicUser = true;
        StateDirectory = "secret-bunker";
        StateDirectoryMode = "0700";
        Restart = "on-failure";
        NoNewPrivileges = true;
        ProtectHome = true;
        PrivateDevices = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
        ];
      };
    };
  };
}
