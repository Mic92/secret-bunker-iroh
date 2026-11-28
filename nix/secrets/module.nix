{
  lib,
  config,
  ...
}:
let
  inherit (lib) mkOption types;
  instance = types.addCheck types.raw (v: v._type or null == "bunker-instance") // {
    description = "secret instance (the result of a kind)";
  };
  # Records where an instance is stored, so that it can be used as an
  # input of another instance.
  place =
    value: group: name:
    value // { _placed = { inherit group name; }; };
  # A credential of a unit. An instance that is already stored somewhere
  # is not stored again. The unit loads it as `<name>@<group>`, and the
  # option has to be named like that, so that the name in the
  # configuration is the name the unit sees.
  consume =
    host: app: cred: value:
    let
      loaded = "${value._placed.name}@${value._placed.group}";
      # Every output but the first is stored as `<name>.<output>`.
      outputs = map (output: "${value._placed.name}.${output}@${value._placed.group}") (
        lib.tail value.outputs
      );
      option = "hosts.${host}.consumers.${app}";
      # The instances of a template unit share one group.
      group = config.hosts.${host}.units.${app}.group or (lib.head (lib.splitString "@" app));
    in
    if value ? _placed then
      # A unit that reads the group of another unit loads its secrets
      # under their own names.
      if
        value._placed == {
          inherit group;
          name = cred;
        }
      then
        value
      else if lib.hasInfix "/" value._placed.name then
        throw "bunker secrets: ${option}.${cred} is the credential of one unit on one host (${value._placed.group}/${value._placed.name}), and no other unit can load it"
      else if cred != loaded && !lib.elem cred outputs then
        throw "bunker secrets: ${option}.${cred} is already stored as ${value._placed.group}/${value._placed.name}. Name the credential ${option}.\"${loaded}\" to load it from there"
      else
        value
    else if lib.hasInfix "@" cred then
      throw "bunker secrets: ${option}.\"${cred}\" names a group, so it has to be assigned an instance that is stored there"
    else if value.scope == "host" then
      place value "host-${host}" "${app}.service/${cred}"
    else
      place value group cred;
in
{
  options = {
    bunker = {
      id = mkOption {
        type = types.str;
        description = "EndpointId of the bunker.";
      };
      addr = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Direct addresses of the bunker. Empty means discovery by EndpointId.";
      };
    };

    identities = mkOption {
      default = { };
      description = "Keys known to the bunker: hosts, people and other clients.";
      type = types.attrsOf (
        types.submodule (
          { config, ... }:
          {
            options = {
              id = mkOption {
                type = types.nullOr types.str;
                default =
                  if config.idFile != null && builtins.pathExists config.idFile then
                    lib.trim (builtins.readFile config.idFile)
                  else
                    null;
                defaultText = "contents of idFile";
                description = ''
                  EndpointId of the key. `apply` skips an identity without
                  an id until the id is known.
                '';
              };
              idFile = mkOption {
                type = types.nullOr types.path;
                default = null;
                description = "File that contains the id. It may not exist yet.";
              };
              serviceAdmin = mkOption {
                type = types.bool;
                default = false;
                description = "Whether the identity may administer the whole bunker.";
              };
            };
          }
        )
      );
    };

    hosts = mkOption {
      default = { };
      description = "Hosts that run bunker-creds. Each needs an identity of the same name.";
      type = types.attrsOf (
        types.submodule (
          { name, ... }:
          {
            options.provisionKey = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Let `apply` create the key of this host and keep it in
                the bunker, as `hostkeys/<host>`. An installer fetches it
                from there and puts it on the host. `apply` reads the id
                from the bunker, so the identity needs no `id`.
              '';
            };
            options.units = mkOption {
              default = { };
              example = lib.literalExpression ''{ myapp-setup.group = "myapp"; }'';
              description = ''
                Units that read the group of another unit instead of the
                group that is named after them. Use it when two units load
                the same secrets under the same names.
              '';
              type = types.attrsOf (
                types.submodule {
                  options.group = mkOption {
                    type = types.str;
                    description = "The group that the unit reads its credentials from.";
                  };
                }
              );
            };
            options.consumers = mkOption {
              default = { };
              example = lib.literalExpression "{ myapp.db-password = kinds.password { }; }";
              description = ''
                Credentials per app, as `<app>.<credential> = <instance>`.
                The unit `<app>.service` on this host can load them.
              '';
              type = types.attrsOf (types.attrsOf instance);
              apply = lib.mapAttrs (app: lib.mapAttrs (consume name app));
            };
          }
        )
      );
    };

    shared = mkOption {
      default = { };
      description = ''
        Instances that are not a credential of a unit, for example a CA
        that signs certificates. They are stored in the group `shared`.
      '';
      type = types.attrsOf instance;
      apply = lib.mapAttrs (name: value: place value "shared" name);
    };

    groups = mkOption {
      default = { };
      description = ''
        Grants in addition to those the hosts get for their consumers,
        and secrets that are stored in a group without being the
        credential of its unit.
      '';
      type = types.attrsOf (
        types.submodule (
          { name, ... }:
          {
            options.secrets = mkOption {
              type = types.attrsOf instance;
              default = { };
              example = lib.literalExpression "{ env = kinds.password { }; }";
              description = ''
                Instances stored as `<group>/<name>`. A unit loads one as
                the credential `<name>@<group>`.
              '';
              apply = lib.mapAttrs (secret: value: place value name secret);
            };
            options.grants = mkOption {
              type = types.attrsOf types.str;
              default = { };
              example = {
                ci = "rw";
              };
              description = "Permissions (`r`, `rw` or `rwa`) per identity.";
            };
          }
        )
      );
    };

    kinds = mkOption {
      type = types.attrsOf types.raw;
      default = { };
      description = "Additional kinds. They are passed to modules together with the built-in ones.";
    };
  };

  config._module.args.kinds = config._module.args.builtinKinds // config.kinds;
}
