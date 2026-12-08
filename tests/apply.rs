//! `apply` against a bunker running in this process.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use age::x25519::Identity;
use anyhow::Result;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use secret_bunker_iroh::apply::{self, Options, Outcome};
use secret_bunker_iroh::client::Client;
use secret_bunker_iroh::proto::{ALPN, Request, Response};
use secret_bunker_iroh::secrets_file::SecretsFile;
use secret_bunker_iroh::server::Bunker;
use secret_bunker_iroh::store::Store;
use serde_json::{Value, json};
use tokio::time::sleep;

struct Fixture {
    dir: tempfile::TempDir,
    router: Router,
    addr: EndpointAddr,
    admin: Client,
    admin_id: EndpointId,
    admin_key: SecretKey,
}

async fn connect(secret: SecretKey, addr: &EndpointAddr) -> Client {
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .bind()
        .await
        .unwrap();
    Client::with_endpoint(endpoint, addr.clone()).await.unwrap()
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let op = Identity::generate();
    let backup = Identity::generate();
    let admin_key = SecretKey::generate();
    let admin_id = admin_key.public();
    let mut store = Store::open(&dir.path().join("bunker.sqlite")).unwrap();
    store
        .init(
            &op.to_public().to_string(),
            &backup.to_public().to_string(),
            &admin_id.to_string(),
            "alice",
        )
        .unwrap();
    let bunker = Bunker::new(store, op).unwrap();
    let endpoint = Endpoint::bind(presets::Minimal).await.unwrap();
    let router = Router::builder(endpoint).accept(ALPN, bunker).spawn();
    let addr = router.endpoint().addr();
    let admin = connect(admin_key.clone(), &addr).await;
    Fixture {
        dir,
        router,
        addr,
        admin,
        admin_id,
        admin_key,
    }
}

/// Scripts run without the sandbox and nobody is asked for input.
fn options() -> Options {
    Options {
        no_sandbox: true,
        no_prompt: true,
        ..Options::default()
    }
}

fn prune() -> Options {
    Options {
        prune: true,
        ..options()
    }
}

fn dry_run() -> Options {
    Options {
        dry_run: true,
        ..options()
    }
}

fn regenerate(path: &str) -> Options {
    Options {
        regenerate: vec![path.parse().unwrap()],
        ..options()
    }
}

fn id() -> String {
    SecretKey::generate().public().to_string()
}

fn plan(outcome: &Outcome) -> Vec<String> {
    outcome.actions.iter().map(ToString::to_string).collect()
}

fn generated(outcome: &Outcome) -> Vec<String> {
    outcome.generated.iter().map(ToString::to_string).collect()
}

fn failed(outcome: &Outcome) -> BTreeMap<String, String> {
    let failed = outcome.failed.iter();
    failed
        .map(|(path, err)| (path.to_string(), format!("{err:#}")))
        .collect()
}

impl Fixture {
    /// Applies a secrets file. The bunker and the admin are filled in.
    async fn try_apply(&self, file: &Value, options: Options) -> Result<Outcome> {
        let mut file = file.clone();
        file["bunker"] = json!({ "id": self.addr.id.to_string() });
        if file["identities"]["alice"].is_null() {
            file["identities"]["alice"] =
                json!({ "id": self.admin_id.to_string(), "serviceAdmin": true });
        }
        let file = SecretsFile::parse(&file.to_string(), self.dir.path())?;
        apply::run(&self.admin, &self.admin_id, &file, &options).await
    }

    async fn apply(&self, file: &Value, options: Options) -> Outcome {
        self.try_apply(file, options).await.unwrap()
    }

    async fn acl(&self, group: &str) -> BTreeMap<String, u8> {
        let request = Request::GroupAcl {
            group: group.into(),
        };
        match self.admin.request(&request).await.unwrap() {
            Response::Acl(entries) => entries.into_iter().collect(),
            // The group does not exist.
            Response::Denied => BTreeMap::new(),
            other => panic!("{other:?}"),
        }
    }

    async fn get(&self, group: &str, name: &str) -> Option<(String, u64)> {
        let request = Request::Get {
            group: group.into(),
            name: name.into(),
        };
        match self.admin.request(&request).await.unwrap() {
            Response::Secret { value, version } => {
                Some((String::from_utf8(value).unwrap(), version))
            }
            Response::Denied => None,
            other => panic!("{other:?}"),
        }
    }

    /// Stores a secret by hand, the way `client put` does.
    async fn put(&self, group: &str, name: &str, value: &str) {
        let create = Request::CreateGroup { name: group.into() };
        self.admin.request(&create).await.unwrap();
        let version = self
            .get(group, name)
            .await
            .map_or(0, |(_, version)| version);
        let request = Request::Put {
            group: group.into(),
            name: name.into(),
            value: value.into(),
            expected_version: version,
        };
        let response = self.admin.request(&request).await.unwrap();
        let version = version + 1;
        assert_eq!(response, Response::Version { version });
    }

    /// Writes an executable generator script and returns its file name.
    fn script(&self, name: &str, body: &str) -> String {
        let path = self.dir.path().join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        name.into()
    }

    async fn shutdown(self) {
        self.admin.close().await;
        self.router.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn creates_what_the_file_describes() {
    let f = fixture().await;
    let (web1, ci) = (id(), id());
    let file = json!({
        "identities": { "web1": { "id": web1 }, "web2": { "id": null }, "ci": { "id": ci } },
        "hosts": {
            "web1": { "consumers": { "myapp": ["db-password"] } },
            "web2": { "consumers": { "myapp@a": ["db-password"] } },
        },
        "groups": { "myapp": { "grants": { "ci": "rw", "alice": "rwa" } } },
    });

    let first = f.apply(&file, options()).await;
    assert_eq!(
        plan(&first),
        [
            format!("+ identity ci {ci}"),
            format!("+ identity web1 {web1}"),
            "+ group host-web1".into(),
            "~ grant host-web1 web1 r-- (was ---)".into(),
            "+ group host-web2".into(),
            "+ group myapp".into(),
            "~ grant myapp ci rw- (was ---)".into(),
            "~ grant myapp web1 r-- (was ---)".into(),
        ]
    );
    let expected = [("alice", 7), ("ci", 3), ("web1", 1)].map(|(n, p)| (n.to_string(), p));
    assert_eq!(f.acl("myapp").await, BTreeMap::from(expected));
    // The pending host got its group but no identity and no grant.
    assert_eq!(
        f.acl("host-web2").await.keys().collect::<Vec<_>>(),
        ["alice"]
    );

    assert!(!f.apply(&file, options()).await.changed());
    f.shutdown().await;
}

#[tokio::test]
async fn makes_listed_groups_exact_and_leaves_others_alone() {
    let f = fixture().await;
    let (ci, old) = (id(), id());
    let before = json!({
        "identities": { "ci": { "id": ci }, "old": { "id": old } },
        "groups": {
            "myapp": { "grants": { "ci": "rw", "old": "r" } },
            "other": { "grants": { "old": "r" } },
        },
    });
    f.apply(&before, options()).await;

    let new_ci = id();
    let after = json!({
        "identities": { "ci": { "id": new_ci } },
        "groups": { "myapp": { "grants": { "ci": "r" } } },
    });
    assert_eq!(
        plan(&f.apply(&after, options()).await),
        [
            "- identity ci (key changed)".to_string(),
            format!("+ identity ci {new_ci}"),
            "~ grant myapp ci r-- (was ---)".into(),
            "~ grant myapp old --- (was r--)".into(),
        ]
    );
    assert_eq!(f.acl("other").await.get("old"), Some(&1));

    assert_eq!(
        plan(&f.apply(&after, prune()).await),
        ["- identity old (not in the file)"]
    );
    assert!(!f.acl("other").await.contains_key("old"));
    f.shutdown().await;
}

/// The id file of a host may be missing on the machine that runs `apply`.
#[tokio::test]
async fn leaves_a_registered_identity_alone_when_its_id_is_unknown() {
    let f = fixture().await;
    let file = |web1: Value| {
        json!({
            "identities": { "web1": { "id": web1 } },
            "hosts": { "web1": { "consumers": { "myapp": ["pw"] } } },
        })
    };
    f.apply(&file(json!(id())), options()).await;
    assert!(!f.apply(&file(json!(null)), prune()).await.changed());
    assert_eq!(f.acl("myapp").await.get("web1"), Some(&1));
    f.shutdown().await;
}

#[tokio::test]
async fn reads_the_id_of_a_host_from_the_bunker() {
    let f = fixture().await;
    let file = json!({
        "identities": { "web1": { "idSecret": "hostkeys/web1.id" } },
        "hosts": { "web1": { "consumers": { "myapp": ["pw"] } } },
        "groups": { "hostkeys": {} },
    });
    f.apply(&file, options()).await;
    assert!(!f.acl("myapp").await.contains_key("web1"), "no key yet");

    let web1 = id();
    f.put("hostkeys", "web1.id", &format!("{web1}\n")).await;
    let registered = f.apply(&file, options()).await;
    assert_eq!(plan(&registered)[0], format!("+ identity web1 {web1}"));
    assert_eq!(f.acl("myapp").await.get("web1"), Some(&1));
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_without_scripts_serves_a_dry_run() {
    let f = fixture().await;
    let script = f.script("pw", "echo secret > $out/value");
    let entry = |script: Option<&str>| {
        let mut entry = json!({ "group": "app", "name": "pw", "outputs": ["value"] });
        if let Some(script) = script {
            entry["script"] = json!(script);
        }
        json!({ "groups": { "app": {} }, "secrets": [entry] })
    };

    let planned = f.apply(&entry(None), dry_run()).await;
    assert_eq!(generated(&planned), ["app/pw"]);
    let run = f.apply(&entry(None), options()).await;
    assert!(failed(&run)["app/pw"].contains("only serves a dry run"));

    f.apply(&entry(Some(&script)), options()).await;
    assert!(!f.apply(&entry(None), dry_run()).await.changed());
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn registers_a_host_whose_key_it_generates() {
    let f = fixture().await;
    let web1 = id();
    let keygen = f.script(
        "hostkey",
        &format!("echo key > $out/value; echo {web1} > $out/id"),
    );
    let file = json!({
        "identities": { "web1": { "idSecret": "hostkeys/web1.id" } },
        "hosts": { "web1": { "consumers": { "myapp": ["pw"] } } },
        "secrets": [
            { "group": "hostkeys", "name": "web1", "outputs": ["value", "id"], "script": keygen },
        ],
    });

    assert!(f.apply(&file, dry_run()).await.changed());
    assert_eq!(f.get("hostkeys", "web1").await, None);

    let first = f.apply(&file, options()).await;
    assert_eq!(failed(&first), BTreeMap::new());
    assert_eq!(f.acl("myapp").await.get("web1"), Some(&1));

    assert!(!f.apply(&file, options()).await.changed());
    assert!(!f.apply(&file, dry_run()).await.changed());
    f.shutdown().await;
}

#[tokio::test]
async fn renames_an_identity_only_with_prune() {
    let f = fixture().await;
    let key = id();
    let file = |name: &str| {
        json!({
            "identities": { name: { "id": key } },
            "groups": { "myapp": { "grants": { name: "r" } } },
        })
    };
    f.apply(&file("old"), options()).await;

    let err = f.try_apply(&file("new"), options()).await.unwrap_err();
    assert!(err.to_string().contains("knows as 'old'"), "{err}");

    assert_eq!(
        plan(&f.apply(&file("new"), prune()).await),
        [
            "- identity old (renamed to new)".into(),
            format!("+ identity new {key}"),
            "~ grant myapp new r-- (was ---)".into(),
        ]
    );
    f.shutdown().await;
}

/// These are refused before anything is changed.
#[tokio::test]
async fn refuses_changes_that_would_lock_the_caller_out() {
    let f = fixture().await;
    let same = id();
    let same_key = json!({ "identities": { "a": { "id": same }, "b": { "id": same } } });
    // Without service admin the rest of the plan could not be applied.
    let demotes_caller = json!({ "identities": { "alice": { "id": f.admin_id.to_string() } } });
    let no_admin_left = json!({
        "identities": { "ci": { "id": id() } },
        "groups": { "g": { "grants": { "alice": "r", "ci": "rw" } } },
    });
    for file in [same_key, demotes_caller, no_admin_left] {
        assert!(f.try_apply(&file, options()).await.is_err(), "{file}");
    }
    assert_eq!(f.acl("g").await, BTreeMap::new(), "nothing was created");

    let stranger = Fixture {
        admin: connect(SecretKey::generate(), &f.addr).await,
        admin_id: SecretKey::generate().public(),
        ..f
    };
    assert!(stranger.try_apply(&json!({}), options()).await.is_err());
    stranger.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fills_missing_secrets_and_cascades() {
    let f = fixture().await;
    // Each run of the script produces a different value.
    let counter = f.dir.path().join("counter");
    let key = f.script(
        "key.sh",
        &format!(
            "n=$(cat {c} 2>/dev/null || echo 0); n=$((n + 1)); echo $n > {c}\n\
             printf 'key%s' $n > $out/value; printf 'pub%s' $n > $out/public",
            c = counter.display()
        ),
    );
    let derived = f.script(
        "derived.sh",
        "printf 'from-%s' \"$(cat $in/key)\" > $out/value",
    );
    // The groups `app` and `peers` are created because secrets are
    // stored in them.
    let file = json!({ "secrets": [
        { "group": "app", "name": "derived",
          "inputs": { "key": "app/key.public" }, "script": derived },
        { "group": "app", "name": "key", "outputs": ["value", "public"],
          "publish": { "public": "peers/web1" }, "script": key },
    ] });

    let first = f.apply(&file, options()).await;
    assert_eq!(generated(&first), ["app/key", "app/derived"]);
    assert_eq!(f.get("app", "key").await.unwrap(), ("key1".into(), 1));
    assert_eq!(f.get("app", "key.public").await.unwrap().0, "pub1");
    assert_eq!(f.get("peers", "web1").await.unwrap().0, "pub1");
    assert_eq!(f.get("app", "derived").await.unwrap().0, "from-pub1");

    assert!(!f.apply(&file, options()).await.changed());

    let dry = Options {
        dry_run: true,
        ..regenerate("app/key")
    };
    let dry = f.apply(&file, dry).await;
    assert_eq!(generated(&dry), ["app/key", "app/derived"]);
    assert_eq!(f.get("app", "key").await.unwrap().1, 1);

    f.apply(&file, regenerate("app/key")).await;
    assert_eq!(f.get("app", "key").await.unwrap(), ("key2".into(), 2));
    assert_eq!(f.get("peers", "web1").await.unwrap(), ("pub2".into(), 2));
    assert_eq!(
        f.get("app", "derived").await.unwrap(),
        ("from-pub2".into(), 2)
    );
    f.shutdown().await;
}

/// A secret that is made from one nobody has stored yet is not a failure.
/// It is reported with what it waits for, also in a dry run.
#[tokio::test(flavor = "multi_thread")]
async fn waits_for_secrets_that_have_to_be_stored_by_hand() {
    let f = fixture().await;
    let copy = f.script("copy.sh", "cat $in/from > $out/value");
    let file = json!({ "secrets": [
        { "group": "app", "name": "token" },
        { "group": "app", "name": "env", "inputs": { "from": "app/token" }, "script": copy },
        { "group": "app", "name": "twice", "inputs": { "from": "app/env" }, "script": copy },
    ] });
    let waiting = |outcome: &Outcome| -> Vec<(String, Vec<String>)> {
        let waiting = outcome.waiting.iter();
        waiting
            .map(|w| {
                (
                    w.secret.to_string(),
                    w.needs.iter().map(ToString::to_string).collect(),
                )
            })
            .collect()
    };
    let expected = [
        ("app/env".to_string(), vec!["app/token".to_string()]),
        ("app/twice".to_string(), vec!["app/token".to_string()]),
    ];

    for options in [dry_run(), options()] {
        let outcome = f.apply(&file, options).await;
        assert_eq!(waiting(&outcome), expected);
        assert_eq!(generated(&outcome), [] as [&str; 0]);
        assert_eq!(failed(&outcome).len(), 0);
    }
    assert_eq!(
        serde_json::to_value(f.apply(&file, dry_run()).await.report()).unwrap(),
        json!({
            "generated": [],
            "waiting": [
                { "secret": "app/env", "needs": ["app/token"] },
                { "secret": "app/twice", "needs": ["app/token"] },
            ],
            "missing": ["app/token"],
            "failed": [],
            "deleted": [],
        })
    );

    f.put("app", "token", "one").await;
    let outcome = f.apply(&file, options()).await;
    assert_eq!(generated(&outcome), ["app/env", "app/twice"]);
    assert!(outcome.waiting.is_empty());
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn regenerates_when_validation_or_a_secret_stored_by_hand_changes() {
    let f = fixture().await;
    let env = f.script(
        "env.sh",
        "printf 'TOKEN=%s' \"$(cat $in/token)\" > $out/value",
    );
    let file = |validation: &str| {
        json!({ "secrets": [
            { "group": "app", "name": "token" },
            { "group": "app", "name": "env", "inputs": { "token": "app/token" },
              "validation": validation, "script": env },
        ] })
    };

    let first = f.apply(&file("a"), options()).await;
    assert_eq!(first.missing[0].to_string(), "app/token");
    assert_eq!(failed(&first).len(), 0);

    f.put("app", "token", "one").await;
    let second = f.apply(&file("a"), options()).await;
    assert_eq!(second.missing, []);
    assert_eq!(f.get("app", "env").await.unwrap().0, "TOKEN=one");
    assert!(!f.apply(&file("a"), prune()).await.changed());

    f.put("app", "token", "two").await;
    assert!(f.apply(&file("a"), dry_run()).await.changed());
    f.apply(&file("a"), options()).await;
    assert_eq!(f.get("app", "env").await.unwrap(), ("TOKEN=two".into(), 2));

    assert_eq!(
        generated(&f.apply(&file("b"), options()).await),
        ["app/env"]
    );
    assert_eq!(f.get("app", "env").await.unwrap().1, 3);
    assert!(!f.apply(&file("b"), options()).await.changed());
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keeps_a_value_that_was_stored_before_the_file_described_it() {
    let f = fixture().await;
    let env = f.script("env.sh", "cat $in/token > $out/value");
    let file = json!({ "secrets": [
        { "group": "app", "name": "token" },
        { "group": "app", "name": "env", "inputs": { "token": "app/token" }, "script": env },
    ] });
    f.put("app", "token", "one").await;
    f.put("app", "env", "imported").await;

    assert!(!f.apply(&file, dry_run()).await.changed());
    assert!(!f.apply(&file, options()).await.changed());
    assert_eq!(f.get("app", "env").await.unwrap().0, "imported");

    f.put("app", "token", "two").await;
    assert_eq!(generated(&f.apply(&file, options()).await), ["app/env"]);
    assert_eq!(f.get("app", "env").await.unwrap().0, "two");
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn does_not_pass_its_environment_to_scripts() {
    let f = fixture().await;
    assert!(env::var_os("CARGO_MANIFEST_DIR").is_some());
    let script = f.script(
        "env.sh",
        r#"[ -z "${CARGO_MANIFEST_DIR:-}" ] && [ "$HOME" = "$PWD" ] && echo x > "$out/value""#,
    );
    let file = json!({ "secrets": [{ "group": "app", "name": "x", "script": script }] });
    assert_eq!(failed(&f.apply(&file, options()).await), BTreeMap::new());
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotates_only_what_is_due() {
    let f = fixture().await;
    let script = f.script("pw.sh", "date +%s%N > $out/value");
    let file = json!({ "secrets": [
        { "group": "app", "name": "due", "rotate": "0s", "script": script },
        { "group": "app", "name": "fresh", "rotate": "90d", "script": script },
        { "group": "app", "name": "never", "script": script },
    ] });
    f.apply(&file, options()).await;
    assert!(!f.apply(&file, options()).await.changed());

    let rotate = Options {
        rotate_due: true,
        ..options()
    };
    assert_eq!(generated(&f.apply(&file, rotate).await), ["app/due"]);
    assert_eq!(f.get("app", "due").await.unwrap().1, 2);
    assert_eq!(f.get("app", "fresh").await.unwrap().1, 1);
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_failures_and_skips_what_depends_on_them() {
    let f = fixture().await;
    let ok = f.script("ok.sh", "echo ok > $out/value");
    let file = json!({ "secrets": [
        { "group": "app", "name": "asks",
          "prompts": [{ "name": "pw", "description": "SMTP password" }], "script": ok },
        { "group": "app", "name": "uses-asks", "inputs": { "x": "app/asks" }, "script": ok },
        { "group": "app", "name": "forgets", "outputs": ["value", "extra"], "script": ok },
        { "group": "app", "name": "crashes", "script": f.script("crash.sh", "exit 3") },
        { "group": "app", "name": "empty", "script": f.script("empty.sh", ": > $out/value") },
        { "group": "app", "name": "reads", "inputs": { "x": "app/nothing" }, "script": ok },
        { "group": "app", "name": "fine", "script": ok },
    ] });
    f.put("app", "stale", "x").await;

    let outcome = f.apply(&file, prune()).await;
    assert_eq!(generated(&outcome), ["app/fine"]);
    let failed = failed(&outcome);
    assert!(failed["app/asks"].contains("--no-prompt"));
    assert!(failed["app/uses-asks"].contains("input failed"));
    assert!(failed["app/forgets"].contains("'extra'"));
    assert!(failed["app/crashes"].contains("failed"));
    assert!(failed["app/empty"].contains("empty"));
    assert!(failed["app/reads"].contains("app/nothing"));
    assert_eq!(f.get("app", "forgets").await, None, "no partial write");
    assert_eq!(f.get("app", "empty").await, None);
    // A secret that looks stale may belong to an entry that failed.
    assert!(f.get("app", "stale").await.is_some(), "nothing is pruned");
    f.shutdown().await;
}

/// Another writer creates the secret while the script is still running.
#[tokio::test(flavor = "multi_thread")]
async fn does_not_overwrite_a_concurrent_change() {
    let f = fixture().await;
    let started = f.dir.path().join("started");
    let release = f.dir.path().join("release");
    let script = f.script(
        "pw.sh",
        &format!(
            "touch {}; while [ ! -e {} ]; do sleep 0.05; done; echo ours > $out/value",
            started.display(),
            release.display()
        ),
    );
    let file = json!({ "secrets": [{ "group": "app", "name": "pw", "script": script }] });

    // A separate task, because `apply` blocks its own task while the
    // script runs.
    let other = connect(f.admin_key.clone(), &f.addr).await;
    let other_writer = tokio::spawn(async move {
        while !started.exists() {
            sleep(Duration::from_millis(20)).await;
        }
        let request = Request::Put {
            group: "app".into(),
            name: "pw".into(),
            value: b"theirs".to_vec(),
            expected_version: 0,
        };
        let response = other.request(&request).await.unwrap();
        assert_eq!(response, Response::Version { version: 1 });
        fs::write(&release, "").unwrap();
        other.close().await;
    });
    let outcome = f.apply(&file, options()).await;
    other_writer.await.unwrap();

    assert!(failed(&outcome)["app/pw"].contains("changed by someone else"));
    assert_eq!(f.get("app", "pw").await.unwrap(), ("theirs".into(), 1));
    f.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prunes_secrets_the_file_does_not_account_for() {
    let f = fixture().await;
    let pw = f.script("pw.sh", "echo generated > $out/value");
    let derive = f.script("derive.sh", "cat $in/key > $out/value");
    let file = json!({
        "groups": { "empty": {} },
        "secrets": [
            { "group": "app", "name": "pw", "script": pw },
            { "group": "app", "name": "derived", "inputs": { "key": "app/read" }, "script": derive },
            { "group": "app", "name": "by-hand" },
        ],
    });
    let kept = [
        ("app", "by-hand"),
        ("app", "read"),
        ("other", "unmentioned"),
    ];
    for (group, name) in kept
        .into_iter()
        .chain([("app", "stale"), ("empty", "stale")])
    {
        f.put(group, name, "x").await;
    }

    assert_eq!(f.apply(&file, options()).await.deleted, []);
    assert_eq!(
        f.apply(
            &file,
            Options {
                dry_run: true,
                ..prune()
            }
        )
        .await
        .deleted
        .len(),
        2
    );
    assert!(
        f.get("app", "stale").await.is_some(),
        "a dry run deletes nothing"
    );

    let pruned = f.apply(&file, prune()).await;
    let deleted: Vec<_> = pruned.deleted.iter().map(ToString::to_string).collect();
    assert_eq!(deleted, ["app/stale", "empty/stale"]);
    assert_eq!(f.get("app", "stale").await, None);
    for (group, name) in kept.into_iter().chain([("app", "pw"), ("app", "derived")]) {
        assert!(f.get(group, name).await.is_some(), "{group}/{name}");
    }
    assert!(!f.apply(&file, prune()).await.changed());
    f.shutdown().await;
}
