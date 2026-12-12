use super::{Fixture, Value, success};
use std::fs;
use std::io::Write;
use std::process::{Output, Stdio};

const BASE: &str = include_str!("../../../../examples/ingress-direct.yaml");
const EGRESS: &str = "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {bind: '127.0.0.1:7443'}\n";
const SUB: &str = "apiVersion: pathchord.io/v1\nkind: Subscription\nmetadata: {name: provider}\nspec: {source: {type: auto, url: 'https://example.invalid/secret-value'}}\n";

fn config(fixture: &Fixture, args: &[&str]) -> Output {
    fixture
        .command()
        .args(["-C", "conf", "config"])
        .args(args)
        .output()
        .unwrap()
}

fn stdin(fixture: &Fixture, args: &[&str], input: &str) -> Output {
    let mut child = fixture
        .command()
        .args(["-C", "conf", "config"])
        .args(args)
        .args(["-f", "-", "-o", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn selects_authored_kinds_by_exact_name_alias_and_namespace() {
    let f = Fixture::new();
    fs::create_dir(f.0.join("conf")).unwrap();
    fs::write(f.0.join("conf/base.yaml"), BASE).unwrap();
    let other = SUB.replace("name: provider", "name: provider, namespace: other");
    fs::write(f.0.join("conf/other.yaml"), format!("{SUB}---\n{other}")).unwrap();
    let default = config(&f, &["get", "SuBsCrIpTiOnS", "-o", "json"]);
    success(&default);
    assert_eq!(json(&default)["items"].as_array().unwrap().len(), 1);
    let all = config(&f, &["get", "subscription", "-A", "-o", "json"]);
    success(&all);
    let rows = json(&all);
    assert_eq!(rows["items"][0]["namespace"], "default");
    assert_eq!(rows["items"][1]["namespace"], "other");
    assert!(
        rows["items"][1]["source"]
            .as_str()
            .unwrap()
            .ends_with("other.yaml")
    );
    assert!(!rows.to_string().contains("secret-value"));
    let ambiguous = config(&f, &["get", "subscription", "-A", "-o", "name"]);
    assert!(!ambiguous.status.success() && ambiguous.stdout.is_empty());
    let message = String::from_utf8(ambiguous.stderr).unwrap();
    assert!(message.contains("-n NAMESPACE") && message.contains("-A -o json"));
    assert_eq!(
        config(&f, &["get", "subscription", "-n", "other", "-o", "name"]).stdout,
        b"Subscription/provider\n"
    );
    let named = config(
        &f,
        &[
            "get",
            "Subscriptions",
            "provider",
            "-n",
            "other",
            "-o",
            "json",
        ],
    );
    success(&named);
    assert_eq!(
        named.stdout,
        config(
            &f,
            &["get", "subscription/provider", "-n", "other", "-o", "json"]
        )
        .stdout
    );
    assert!(!json(&named).to_string().contains("secret-value"));
    for selector in [
        &["get", "subscription", "Provider"][..],
        &["get", "subscription/provider", "-A"],
        &["get", "subscription", "-n", "other", "-A"],
        &["get", "subscription", "provider", "-A"],
        &["get", "subscription/provider", "provider"],
        &["get", "subscription/"],
        &["get", "subscription/multi/part"],
        &["get", "subscription", "-o", "name", "--no-headers"],
        &["get", "subscription", "-o", "json", "--no-headers"],
        &["get", "EgressService"],
    ] {
        assert!(!config(&f, selector).status.success(), "{selector:?}");
    }
    let empty = config(&f, &["get", "egresses", "-o", "json"]);
    success(&empty);
    assert_eq!(json(&empty)["items"], serde_json::json!([]));
    let wide = config(&f, &["get", "Listener", "-o", "wide", "--no-headers"]);
    success(&wide);
    let table = String::from_utf8(wide.stdout).unwrap();
    assert!(!table.contains("NAMESPACE"));
    assert!(table.contains("authored"));
    assert_eq!(
        config(&f, &["get", "listeners", "-o", "name"]).stdout,
        b"Listener/local-mixed\n"
    );
}

#[test]
fn previews_replaces_without_pruning_and_repeats_byte_identically() {
    let f = Fixture::new();
    let dir = f.0.join("conf");
    let managed = dir.join("managed.yaml");
    fs::create_dir(&dir).unwrap();
    let desired = format!("{BASE}---\n{SUB}");
    fs::write(f.0.join("input.yaml"), &desired).unwrap();
    let diff = stdin(&f, &["diff"], &desired);
    assert_eq!(
        diff.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    assert_eq!(json(&diff)["changes"].as_array().unwrap().len(), 4);
    assert!(!json(&diff).to_string().contains("secret-value"));
    let preview = stdin(&f, &["apply", "--dry-run"], &desired);
    success(&preview);
    assert_eq!(preview.stdout, diff.stdout);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let applied = config(&f, &["apply", "-f", "input.yaml", "-o", "json"]);
    success(&applied);
    assert_eq!(json(&applied)["written"], true);
    let changed = SUB.replace("secret-value", "new-value");
    let diff = stdin(&f, &["diff"], &changed);
    assert_eq!(diff.status.code(), Some(1));
    let preview = json(&diff).to_string();
    assert!(preview.contains("spec.source.url"));
    assert!(preview.contains("[redacted]"));
    assert!(!preview.contains("secret-value") && !preview.contains("new-value"));
    let output = stdin(&f, &["apply"], &changed);
    success(&output);
    let authored = fs::read_to_string(&managed).unwrap() + "\n# keep on repeated apply\n";
    assert!(authored.contains("new-value") && authored.contains("local-mixed"));
    assert!(!authored.contains("secret-value"));
    fs::write(&managed, &authored).unwrap();
    success(&stdin(&f, &["diff"], &changed));
    let unchanged = stdin(&f, &["apply"], &changed);
    success(&unchanged);
    assert_eq!(json(&unchanged)["written"], false);
    assert_eq!(fs::read_to_string(&managed).unwrap(), authored);
}

#[test]
fn rejects_invalid_bundles_and_preserves_user_ownership() {
    let f = Fixture::new();
    let dir = f.0.join("conf");
    fs::create_dir(&dir).unwrap();
    let base = dir.join("base.yaml");
    let managed = dir.join("managed.yaml");
    fs::write(&base, BASE).unwrap();
    success(&stdin(&f, &["apply"], SUB));
    let before = fs::read(&managed).unwrap();
    let duplicate = format!("{SUB}---\n{SUB}");
    let invalid_ref = format!(
        "{SUB}---\napiVersion: pathchord.io/v1\nkind: EgressRule\nmetadata: {{name: missing}}\nspec: {{order: 1, catchAll: true, egressRef: missing}}\n"
    );
    for invalid in [&duplicate, &invalid_ref, BASE, EGRESS, "", "---\nkind: ["] {
        let diff = stdin(&f, &["diff"], invalid);
        assert_eq!(
            diff.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&diff.stderr)
        );
        let apply = stdin(&f, &["apply"], invalid);
        assert!(!apply.status.success());
        assert_eq!(fs::read(&managed).unwrap(), before);
        assert_eq!(fs::read_to_string(&base).unwrap(), BASE);
    }
    let conflict = stdin(&f, &["apply"], BASE);
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("adopt"));
    assert!(
        !f.run(&[
            "-c",
            "conf/base.yaml",
            "config",
            "apply",
            "-f",
            "conf/base.yaml"
        ])
        .status
        .success()
    );
}

#[test]
fn keeps_egress_isolated_and_reports_static_activation() {
    let f = Fixture::new();
    let dir = f.0.join("conf");
    fs::create_dir(&dir).unwrap();
    let role = ["apply", "--role", "egress"];
    let out = stdin(&f, &role, EGRESS);
    success(&out);
    assert_eq!(json(&out)["activation"], "restart required");
    let get = config(
        &f,
        &[
            "--role",
            "egress",
            "get",
            "EgressServices",
            "exit",
            "-o",
            "json",
        ],
    );
    success(&get);
    assert_eq!(json(&get)["resource"]["kind"], "EgressService");
    let before = fs::read(dir.join("managed.yaml")).unwrap();
    assert!(!stdin(&f, &role, BASE).status.success());
    assert!(
        !stdin(&f, &role, &EGRESS.replace("exit", "new"))
            .status
            .success()
    );
    assert_eq!(fs::read(dir.join("managed.yaml")).unwrap(), before);
}
