{
  description = "secret-bunker-iroh";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

    systems.url = "github:nix-systems/default";

    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, systems, crane, ... }:
    let
      eachSystem = f:
        nixpkgs.lib.genAttrs (import systems)
        (system: f system nixpkgs.legacyPackages.${system});
    in {

      devShells = eachSystem (system: pkgs: {
        default = pkgs.mkShell {
          shellHook = ''
            # Set here the env vars you want to be available in the shell
          '';

          packages = with pkgs; [ rustc cargo rustfmt clippy rust-analyzer kind kubectl kubernetes-helm ];
        };
      });

      packages = eachSystem (system: pkgs:
        let
          bunker = import ./. { inherit pkgs crane; };
        in
        {
          inherit (bunker.packages) secret-bunker-iroh bunker-creds operator secret-bunker-tui;
          default = bunker.packages.secret-bunker-iroh;
        });

      inherit (import ./. { pkgs = null; inherit (nixpkgs) lib; inherit crane; }) nixosModules darwinModules lib;

      checks.x86_64-linux =
        let
          pkgs = nixpkgs.legacyPackages.x86_64-linux;
          bunker = import ./. { inherit pkgs crane; };
        in
        {
          bunker-creds = pkgs.testers.runNixOSTest (import ./nix/tests/bunker-creds.nix { inherit self; });
          secrets = import ./nix/tests/secrets.nix { inherit pkgs bunker; };
        };
    };
}
