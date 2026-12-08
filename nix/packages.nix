{ pkgs, craneLib }:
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
      ../tui
    ];
  };
  inherit ((lib.importTOML ../Cargo.toml).package) version;
  common = {
    inherit src version;
    strictDeps = true;
    # libsqlite3-sys links the system library instead of building its
    # own copy.
    env.LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.sqlite ];
    # The tests open UDP sockets, which does not work in the Nix sandbox.
    # CI runs them with cargo instead.
    doCheck = false;
  };
  # The dependencies of the bunker and bunker-creds. They are built once
  # and only again when Cargo.lock changes. The operator and the TUI
  # build what they need beyond that themselves, so a host that only
  # runs the bunker does not compile Kubernetes and terminal libraries.
  cargoArtifacts = craneLib.buildDepsOnly (
    common
    // {
      pname = "secret-bunker";
      cargoExtraArgs = "--locked --package secret-bunker-iroh --package bunker-creds";
      # No derivation checks or lints with these artifacts, so the extra
      # pass over all crates would be wasted.
      cargoCheckCommand = "true";
    }
  );
  package =
    pname: args:
    craneLib.buildPackage (
      common
      // {
        inherit pname cargoArtifacts;
        cargoExtraArgs = "--locked --package ${pname}";
        meta.mainProgram = pname;
      }
      // args
    );
in
{
  secret-bunker-iroh = package "secret-bunker-iroh" { };

  operator = package "secret-bunker-operator" { meta.mainProgram = "operator"; };

  secret-bunker-tui = package "secret-bunker-tui" { };

  bunker-creds = package "bunker-creds" {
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
  };
}
