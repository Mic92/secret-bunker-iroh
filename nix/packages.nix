{ pkgs }:
let
  inherit (pkgs) lib;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../tests
      ../operator
      ../bunker-creds
    ];
  };
  inherit ((lib.importTOML ../Cargo.toml).package) version;
  common = {
    inherit src version;
    cargoLock.lockFile = ../Cargo.lock;
    # Newer nixpkgs tell libsqlite3-sys to link the system library
    # instead of building its own copy.
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.sqlite ];
    # The tests open UDP sockets, which does not work in the Nix sandbox.
    # CI runs them with cargo instead.
    doCheck = false;
  };
in
{
  secret-bunker-iroh = pkgs.rustPlatform.buildRustPackage (
    common
    // {
      pname = "secret-bunker-iroh";
      cargoBuildFlags = [
        "--package"
        "secret-bunker-iroh"
      ];
      meta.mainProgram = "secret-bunker-iroh";
    }
  );

  bunker-creds = pkgs.rustPlatform.buildRustPackage (
    common
    // {
      pname = "bunker-creds";
      buildAndTestSubdir = "bunker-creds";
      nativeBuildInputs =
        common.nativeBuildInputs ++ lib.optional pkgs.stdenv.hostPlatform.isDarwin pkgs.swift;
      postInstall =
        if pkgs.stdenv.hostPlatform.isDarwin then
          ''
            mkdir -p "$out/libexec"
            swiftc -O bunker-creds/macos/seal.swift -o "$out/libexec/bunker-creds-seal"
          ''
        else
          ''
            for unit in bunker-creds/systemd/*; do
              install -Dm644 "$unit" -t "$out/lib/systemd/system"
            done
            substituteInPlace "$out"/lib/systemd/system/*.service \
              --replace-fail @bindir@ "$out/bin"
          '';
      meta.mainProgram = "bunker-creds";
    }
  );
}
