use super::*;
use std::time::Duration;

#[test]
fn grouped_help_examples_and_static_completion_are_offline() {
    let fixture = Fixture::new();
    for cmd in [&["--help"][..], &["get", "--help"], &["describe", "--help"]] {
        let output = fixture.run(cmd);
        success(&output);
        let text = String::from_utf8(output.stdout).unwrap();
        if cmd.len() == 1 {
            for heading in [
                "Runtime:",
                "Automation:",
                "Configuration and administration:",
                "Client:",
                "Examples:",
            ] {
                assert!(text.contains(heading));
            }
        }
        let examples = text.split_once("Examples:\n").unwrap().1;
        for example in examples
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pathchordctl "))
        {
            let mut argv: Vec<_> = example.split_whitespace().collect();
            if argv[0] != "help" {
                argv.push("--help");
            }
            success(&fixture.run(&argv));
        }
    }
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let output = fixture.run(&["completion", shell]);
        success(&output);
        let script = String::from_utf8(output.stdout).unwrap();
        let role_option = if shell == "fish" { "-l role" } else { "--role" };
        assert!(script.contains("is-connected") && script.contains(role_option));
        assert!(!script.contains(fixture.0.to_str().unwrap()));
    }
    let output = fixture.run(&["api-resources", "-o", "json", "--role", "egress"]);
    success(&output);
    let rows: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|r| r["role"] == "egress")
    );
    let failed = fixture.run(&["explain", "egress.spec.noSuchField"]);
    assert!(!failed.status.success());
}

#[test]
fn rejects_conflicts_and_bad_selectors_before_io() {
    let fixture = Fixture::new();
    for args in [
        &[
            "--role",
            "ingress",
            "enroll",
            "delete",
            "--ingress-id",
            "X",
            "--yes",
        ][..],
        &["get", "paths", "--role", "egress"],
        &["get", "enrollment/X", "Y"],
        &["get", "enrollment/"],
        &["describe", "paths"],
        &["status", "-w", "-o", "yaml"],
        &[
            "-o",
            "yaml",
            "export-diagnostics",
            "--file",
            "x",
            "-o",
            "json",
        ],
    ] {
        let out = fixture.run(args);
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("discover"));
    }
    let out = fixture.run(&["--socket", "missing.sock", "get", "status", "-o", "json"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("missing.sock")
            && err.contains("permissions")
            && err.contains("config paths")
            && out.stdout.is_empty()
    );
}

async fn reply(listener: &tokio::net::UnixListener, body: Value) -> RequestEnvelope {
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let req: RequestEnvelope = read_object(&mut stream).await.unwrap();
    let res = ResponseEnvelope::success(
        req.request_id.clone(),
        GenerationExpectation {
            scope: "authorization".into(),
            value: 4,
        },
        body,
    );
    write_object(&mut stream, &res).await.unwrap();
    req
}

#[tokio::test]
async fn export_separates_file_from_format_and_never_overwrites() {
    let f = Fixture::new();
    let listener = tokio::net::UnixListener::bind(f.0.join("local")).unwrap();
    for args in [
        &["export-diagnostics", "--output", "json"][..],
        &["export-diagnostics", "--file", "a", "--output", "yaml"],
        &["-o", "json", "export-diagnostics", "--file", "b"],
        &["export-diagnostics", "--file", "b"],
    ] {
        let mut cmd = f.command();
        cmd.args(["--socket", "local"]).args(args);
        let child = tokio::task::spawn_blocking(move || cmd.output().unwrap());
        let req = reply(&listener, json!({"diagnostics":{}})).await;
        assert_eq!(req.body, json!({"export":true}));
        let out = child.await.unwrap();
        if args.last() == Some(&"b") && args.len() == 3 {
            assert!(!out.status.success());
            assert_eq!(std::fs::read(f.0.join("b")).unwrap(), b"preserve");
            continue;
        }
        success(&out);
        let file = if args.len() == 3 {
            assert_eq!(out.stdout, b"json\n");
            assert!(String::from_utf8_lossy(&out.stderr).contains("--file"));
            "json"
        } else if args[0] == "-o" {
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["path"],
                "b"
            );
            "b"
        } else {
            assert_eq!(
                serde_yaml::from_slice::<Value>(&out.stdout).unwrap()["path"],
                "a"
            );
            "a"
        };
        let snapshot: Value =
            serde_json::from_slice(&std::fs::read(f.0.join(file)).unwrap()).unwrap();
        assert_eq!(snapshot["format_version"], 1);
        if file == "b" {
            std::fs::write(f.0.join(file), "preserve").unwrap();
        }
    }
}

#[tokio::test]
async fn enrollment_aliases_preserve_name_and_guard_deletion() {
    let f = Fixture::new();
    let listener = tokio::net::UnixListener::bind(f.0.join("local")).unwrap();
    for args in [
        &["get", "EnRollMent", "Case"][..],
        &["get", "enrollments/Case"],
        &["enroll", "get", "--ingress-id", "Case"],
        &["describe", "enrollment", "Case"],
        &["enroll", "delete", "--ingress-id", "Case"],
    ] {
        let mut cmd = f.command();
        cmd.args(["--socket", "local"]).args(args);
        let child = tokio::task::spawn_blocking(move || cmd.output().unwrap());
        reply(
            &listener,
            json!({"egress_id":"exit","authorization_generation":4}),
        )
        .await;
        if args[1] == "delete" {
            let out = tokio::time::timeout(Duration::from_secs(2), child)
                .await
                .unwrap()
                .unwrap();
            assert!(
                !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--yes")
            );
            continue;
        }
        let req = reply(
            &listener,
            json!({"ingress_id":"Case","administrator_labels":{"site":"東京"}}),
        )
        .await;
        assert_eq!(req.operation, "authorizations.get");
        assert_eq!(req.body["ingress_id"], "Case");
        let out = child.await.unwrap();
        success(&out);
        assert!(String::from_utf8_lossy(&out.stdout).contains("東京"));
    }
}

#[tokio::test]
async fn narrow_and_wide_tables_keep_labels_safe() {
    let f = Fixture::new();
    let listener = tokio::net::UnixListener::bind(f.0.join("local")).unwrap();
    for flags in [&["-o", "wide"][..], &["--no-headers"], &[]] {
        let mut cmd = f.command();
        cmd.args(["--socket", "local", "get", "enrollments"])
            .args(flags)
            .env("COLUMNS", if flags.is_empty() { "20" } else { "400" });
        let child = tokio::task::spawn_blocking(move || cmd.output().unwrap());
        reply(&listener, json!({"egress_id":"exit"})).await;
        reply(&listener,json!({"items":[{"ingress_id":"A","state":"active","administrator_labels":{"site":"東京\n","test":"z".repeat(190)}}]})).await;
        let out = child.await.unwrap();
        success(&out);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("東京\\n") && text.contains('…'));
        assert_eq!(text.contains("INGRESS ID:"), flags.is_empty());
        assert_eq!(text.contains("ACTIVE PATH COUNT"), flags.len() == 2);
        assert_eq!(text.contains("LABELS"), flags.len() != 1);
    }
}

#[tokio::test]
async fn typed_yaml_failure_keeps_remediation_out_of_the_envelope() {
    let f = Fixture::new();
    let listener = tokio::net::UnixListener::bind(f.0.join("local")).unwrap();
    let mut cmd = f.command();
    cmd.args([
        "--socket",
        "local",
        "enroll",
        "enable",
        "--ingress-id",
        "Case",
        "--expected-generation",
        "3",
        "-o",
        "yaml",
    ]);
    let child = tokio::task::spawn_blocking(move || cmd.output().unwrap());
    reply(
        &listener,
        json!({"egress_id":"exit","authorization_generation":4}),
    )
    .await;
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let req: RequestEnvelope = read_object(&mut stream).await.unwrap();
    let res = ResponseEnvelope::failure(
        req.request_id,
        GenerationExpectation {
            scope: "authorization".into(),
            value: 4,
        },
        pathchord_control::ErrorBody {
            code: ErrorCode::GenerationConflict,
            message: "stale".into(),
            details: None,
        },
    );
    write_object(&mut stream, &res).await.unwrap();
    let out = child.await.unwrap();
    assert!(!out.status.success());
    assert_eq!(
        serde_yaml::from_slice::<ResponseEnvelope>(&out.stdout).unwrap(),
        res
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("current generation 4") && stderr.contains("Read the resource again"));
}

#[test]
fn describe_help_excludes_get_only_options_and_errors_preserve_role() {
    let f = Fixture::new();
    let help = f.run(&["describe", "--help"]);
    success(&help);
    for option in ["--page-size", "--page-token", "--watch"] {
        assert!(!String::from_utf8_lossy(&help.stdout).contains(option));
    }
    let failed = f.run(&["--role", "egress", "--socket", "missing.sock", "status"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("config paths --role egress"));
}

#[test]
fn offline_commands_honor_structured_output() {
    let f = Fixture::new();
    let raw = f.run(&["completion", "bash"]);
    success(&raw);
    let wrapped = f.run(&["completion", "bash", "-o", "json"]);
    success(&wrapped);
    let document: Value = serde_json::from_slice(&wrapped.stdout).unwrap();
    assert_eq!(document["script"], String::from_utf8(raw.stdout).unwrap());
    let version = f.run(&["-o", "yaml", "version"]);
    success(&version);
    assert_eq!(
        serde_yaml::from_slice::<Value>(&version.stdout).unwrap()["version"],
        option_env!("PATHCHORD_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
    );
}
