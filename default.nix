# Entry point for use without flakes. With `pkgs = null` only the parts
# that need no package set are usable (modules, mkKind, evalSecrets for a
# policy).
{
  pkgs ? import <nixpkgs> { },
  lib ? pkgs.lib,
  # The source of crane. Without flakes it is the one of flake.lock.
  crane ?
    let
      inherit ((lib.importJSON ./flake.lock).nodes.crane) locked;
    in
    fetchTarball {
      url = "https://github.com/${locked.owner}/${locked.repo}/archive/${locked.rev}.tar.gz";
      sha256 = locked.narHash;
    },
}:
let
  packagesFor =
    pkgs:
    import ./nix/packages.nix {
      inherit pkgs;
      craneLib = import crane { inherit pkgs; };
    };
  secrets = import ./nix/secrets { inherit lib packagesFor; };
in
{
  packages = packagesFor pkgs;

  nixosModules = {
    bunker-creds = import ./nix/modules/bunker-creds.nix { inherit packagesFor; };
    bunker = import ./nix/modules/bunker.nix { inherit packagesFor; };
  };

  darwinModules.bunker-creds = import ./nix/modules/bunker-creds-darwin.nix { inherit packagesFor; };

  lib = {
    inherit (secrets) mkKind;
    # Without a package set only `policy` can be evaluated.
    evalSecrets =
      args: secrets.evalSecrets (lib.optionalAttrs (pkgs != null) { inherit pkgs; } // args);
    secretsApps = import ./nix/secrets/apps.nix {
      inherit (secrets) evalSecrets;
      inherit packagesFor;
    };
    kinds = import ./nix/secrets/kinds.nix {
      inherit lib pkgs;
      inherit (secrets) mkKind;
    };
  };
}
