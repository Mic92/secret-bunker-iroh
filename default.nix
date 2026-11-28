# Entry point for use without flakes. With `pkgs = null` only the parts
# that need no package set are usable (the NixOS modules).
{
  pkgs ? import <nixpkgs> { },
  lib ? pkgs.lib,
}:
let
  packagesFor = pkgs: import ./nix/packages.nix { inherit pkgs; };
in
{
  packages = packagesFor pkgs;

  nixosModules = {
    bunker-creds = import ./nix/modules/bunker-creds.nix { inherit packagesFor; };
    bunker = import ./nix/modules/bunker.nix { inherit packagesFor; };
  };
}
