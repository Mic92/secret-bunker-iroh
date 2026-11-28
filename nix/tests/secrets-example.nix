# A secrets file that uses every built-in kind.
{
  config,
  kinds,
  mkKind,
  pkgs,
  ...
}:
{
  bunker.id = "8b9196ea2185c970dedd809426a28e6832a89dab392ce1508aee4ca5c1c1fb20";

  identities = {
    web1.id = "1111111111111111111111111111111111111111111111111111111111111111";
    web2.idFile = ./does-not-exist;
    alice = {
      id = "2222222222222222222222222222222222222222222222222222222222222222";
      serviceAdmin = true;
    };
    ci.id = "3333333333333333333333333333333333333333333333333333333333333333";
  };

  kinds.htpasswd =
    { user }:
    mkKind {
      inputs.pw = kinds.password { };
      runtimeInputs = [ pkgs.apacheHttpd ];
      script = ''
        htpasswd -nbB ${user} "$(cat "$in/pw")" > "$out/value"
      '';
    };

  hosts.web1.consumers = {
    myapp.db-password = kinds.password {
      length = 24;
      rotate = "90d";
    };
    myapp.session-key = kinds.random {
      bytes = 64;
      format = "base64";
    };
    myapp.api-key = kinds.random { };
    myapp.signing = kinds.jwt { };
    nginx.tls = kinds.tlsCert {
      ca = config.shared.internal-ca;
      names = [
        "web1.internal"
        "www.internal"
      ];
    };
    nginx.htpasswd = kinds.htpasswd { user = "admin"; };
    backup.ssh = kinds.sshKey { };
    # Every host has its own key and the others can read its public half.
    backup.age = kinds.ageKey {
      scope = "host";
      publish.public-key = "backup-keys";
    };
    postfix.smtp-pass = kinds.prompt { description = "SMTP relay password"; };
    vpn.key = kinds.wireguardKey { scope = "host"; };
    sso.issuer-key = kinds.rsaKey { bits = 2048; };
    login.hash = kinds.passwordHash { password = config.groups.admin.secrets.password; };
    myapp.env = kinds.envFile { DB_PASSWORD = config.hosts.web1.consumers.myapp.db-password; };
    legacy.token = kinds.external { };
    # A second unit reads the same password.
    # A secret in a group that is not named after a unit.
    sidecar."token@tokens" = config.groups.tokens.secrets.token;
    sidecar."ssh.public-key@backup" = config.hosts.web1.consumers.backup.ssh;
    sidecar."db-password@myapp" = config.hosts.web1.consumers.myapp.db-password;
    # A secret that is stored by hand can be an input.
    legacy.env = mkKind {
      inputs.token = config.hosts.web1.consumers.legacy.token;
      script = ''
        printf 'TOKEN=%s' "$(cat "$in/token")" > "$out/value"
      '';
    };
  };
  hosts.web2.consumers = {
    myapp.db-password = kinds.password {
      length = 24;
      rotate = "90d";
    };
    "worker@a".token = kinds.random { };
    "worker@b".token = kinds.random { };
  };

  shared.internal-ca = kinds.tlsCa {
    subject = "Internal CA";
    rotate = "5y";
  };

  groups.tokens.secrets.token = kinds.random { };
  groups.admin.secrets.password = kinds.passphrase { };
  groups.myapp.grants = {
    ci = "rw";
    alice = "rwa";
  };
}
