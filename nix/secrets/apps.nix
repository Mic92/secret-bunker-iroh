# Flake apps that run the CLI with the JSON generated from a secrets file.
{ evalSecrets, packagesFor }:
{ pkgs, modules }:
let
  inherit (pkgs) lib;
  secrets = evalSecrets { inherit pkgs modules; };
  cli = lib.getExe (packagesFor pkgs).secret-bunker-iroh;
  server = lib.escapeShellArgs (
    [
      "--server"
      secrets.policy.bunker.id
    ]
    ++ lib.concatMap (addr: [
      "--server-addr"
      addr
    ]) secrets.policy.bunker.addr
  );
  inherit (pkgs.stdenv.hostPlatform) isLinux;
  sandbox = lib.optionalString isLinux "PATH=${lib.makeBinPath [ pkgs.bubblewrap ]}:$PATH";
  app = name: text: {
    type = "app";
    program = "${pkgs.writeShellScript name text}";
  };
in
{
  bunker-apply = app "bunker-apply" ''
    ${sandbox}
    exec ${cli} apply ${lib.optionalString (!isLinux) "--no-sandbox"} --file ${secrets.file} "$@"
  '';
  # The plain client, connected to the bunker of the secrets file. Scripts use it to
  # read single secrets, for example a host key for an installer.
  bunker = app "bunker" ''
    exec ${cli} client ${server} "$@"
  '';
}
