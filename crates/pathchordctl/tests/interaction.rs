#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pathchord_control::{
    ErrorCode, GenerationExpectation, RequestEnvelope, ResponseEnvelope, read_object, write_object,
};
use serde_json::{Value, json};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pc-ctl-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pathchordctl"));
        command
            .current_dir(&self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env_remove("PATHCHORD_CONFIG")
            .env_remove("PATHCHORD_CONFIG_DIR");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rejects_subscription_cache_aliases_before_validation_or_edit_commit() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config");
    std::fs::create_dir(&config).unwrap();
    let original = format!(
        "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {{name: ingress}}\nspec: {{dataDir: '../state'}}\n---\n{}",
        include_str!("../../../examples/ingress-subscriptions.yaml")
    );
    let base = config.join("base.yaml");
    std::fs::write(&base, &original).unwrap();
    let candidate = |name: &str| {
        let path = fixture.0.join("state/subscriptions").join(name);
        format!(
            "apiVersion: pathchord.io/v1\nkind: Subscription\nmetadata: {{name: second}}\nspec:\n  source: {{type: auto, url: 'https://provider.example/other'}}\n  cache: {{path: '{}'}}\n",
            path.display()
        )
    };
    let validate = ["-C", "config", "config", "validate", "-o", "json"];
    success(&fixture.run(&validate));
    let alias = candidate("provider.json");
    let extra = config.join("extra.yaml");
    std::fs::write(&extra, &alias).unwrap();
    let result = fixture.run(&validate);
    assert!(!result.status.success());
    let diagnostic: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(diagnostic["valid"], false);
    assert!(
        diagnostic["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cache path")
    );
    std::fs::remove_file(extra).unwrap();

    let input = fixture.0.join("second.yaml");
    let create = ["-C", "config", "config", "create", "-f", "second.yaml"];
    std::fs::write(&input, alias).unwrap();
    assert!(!fixture.run(&create).status.success());
    assert!(!config.join("managed.yaml").exists());
    assert_eq!(std::fs::read_to_string(base).unwrap(), original);
    assert!(!fixture.0.join("state").exists());
    std::fs::write(input, candidate("distinct.json")).unwrap();
    success(&fixture.run(&create));
    success(&fixture.run(&validate));
}

#[test]
fn selects_explicit_and_environment_sources_without_merging_conflicts() {
    let fixture = Fixture::new();
    let service = fixture.0.join("egress.yaml");
    std::fs::write(
        &service,
        "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {}\n",
    )
    .unwrap();
    let validate = ["config", "--role", "egress", "validate", "-o", "json"];
    let mut command = fixture.command();
    command.env("PATHCHORD_CONFIG", &service);
    let output = command.args(validate).output().unwrap();
    success(&output);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["source"],
        service.to_str().unwrap()
    );

    let run_with_both = |args: &[&str]| {
        fixture
            .command()
            .env("PATHCHORD_CONFIG", "missing.yaml")
            .env("PATHCHORD_CONFIG_DIR", "missing.d")
            .args(args)
            .args(validate)
            .output()
            .unwrap()
    };
    let conflict = run_with_both(&[]);
    assert!(!conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr)
            .contains("set only one of PATHCHORD_CONFIG and PATHCHORD_CONFIG_DIR")
    );
    success(&run_with_both(&["--config", service.to_str().unwrap()]));
}

#[test]
fn keygen_preserves_an_existing_identity() {
    let fixture = Fixture::new();
    let args = ["keygen", "--identity-file", "identity.key", "-o", "json"];
    let generated = fixture.run(&args);
    success(&generated);
    let original = std::fs::read(fixture.0.join("identity.key")).unwrap();
    assert!(original.starts_with(b"PATHCHORD-IDENTITY-V2\n-----BEGIN CERTIFICATE-----"));
    let pin = serde_json::from_slice::<Value>(&generated.stdout).unwrap();
    assert_eq!(pin.as_object().unwrap().len(), 1);
    assert_eq!(pin["public_key"].as_str().unwrap().len(), 43);
    assert!(!fixture.run(&args).status.success());
    assert_eq!(
        std::fs::read(fixture.0.join("identity.key")).unwrap(),
        original
    );
}

#[test]
fn refuses_obsolete_or_untagged_path_identities() {
    let fixture = Fixture::new();
    let file = fixture.0.join("identity.key");
    success(&fixture.run(&["keygen", "--identity-file", "identity.key"]));
    let pem = pathchord_config::read_path_identity(&file).unwrap();
    assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    for contents in [
        b"PATHCHORD-IDENTITY-V1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n".as_slice(),
        pathchord_config::IDENTITY_FILE_HEADER,
        pem.as_slice(),
    ] {
        std::fs::write(&file, contents).unwrap();
        assert!(matches!(
            pathchord_config::read_path_identity(&file),
            Err(pathchord_config::PrivateFileError::Invalid)
        ));
    }
}

#[test]
fn manages_one_egress_service_without_a_running_daemon() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(fixture.0.join("service.yml"), "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {bind: '127.0.0.1:7443', web: {tokenFile: '../token'}}\n").unwrap();
    let run = |tail: &[&str]| {
        fixture
            .command()
            .args(["-C", "config", "config", "--role", "egress"])
            .args(tail)
            .output()
            .unwrap()
    };
    let output = run(&["create", "-f", "service.yml"]);
    success(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("restart required"));
    let original = std::fs::read(config.join("managed.yaml")).unwrap();
    assert!(!run(&["create", "-f", "service.yml"]).status.success());
    assert!(!run(&["delete", "EgressService/exit"]).status.success());
    assert_eq!(
        std::fs::read(config.join("managed.yaml")).unwrap(),
        original
    );
    success(&run(&["validate"]));
    let paths = run(&["paths", "-o", "json"]);
    success(&paths);
    let paths: Value = serde_json::from_slice(&paths.stdout).unwrap();
    assert_eq!(paths["egress_id"], "exit");
    let view = run(&["view", "-o", "yaml"]);
    success(&view);
    assert!(String::from_utf8_lossy(&view.stdout).contains("[redacted]"));
    assert!(!run(&["view", "--reveal-secrets"]).status.success());
    assert!(
        !run(&["view", "--reveal-secrets", "-o", "json"])
            .status
            .success()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn shows_status_in_human_json_and_yaml_and_reports_typed_errors() {
    let fixture = Fixture::new();
    let runtime = fixture.0.join("pathchord");
    std::fs::create_dir(&runtime).unwrap();
    let listener = tokio::net::UnixListener::bind(runtime.join("ingress.sock")).unwrap();
    let server = tokio::spawn(async move {
        for index in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
            let generation = GenerationExpectation {
                scope: "observation".into(),
                value: 5,
            };
            let response = if index == 3 {
                ResponseEnvelope::failure(
                    request.request_id,
                    generation,
                    pathchord_control::ErrorBody {
                        code: ErrorCode::CapabilityDenied,
                        message: "denied".into(),
                        details: None,
                    },
                )
            } else {
                ResponseEnvelope::success(
                    request.request_id,
                    generation,
                    json!({"configuration_generation": 3, "ingress": {"state": "running"}}),
                )
            };
            write_object(&mut stream, &response).await.unwrap();
        }
    });
    let output = tokio::task::spawn_blocking(move || {
        let human = fixture.run(&["get", "status"]);
        let json = fixture.run(&["status", "-o", "json"]);
        let yaml = fixture.run(&["describe", "status", "-o", "yaml"]);
        // Discovery may continue to an installed daemon after a rejected probe.
        // The error assertion must target the fixture that returned the rejection.
        let socket = runtime.join("ingress.sock");
        let failure = fixture.run(&["--socket", socket.to_str().unwrap(), "status", "-o", "json"]);
        (human, json, yaml, failure)
    })
    .await
    .unwrap();
    server.await.unwrap();
    success(&output.0);
    assert!(String::from_utf8_lossy(&output.0.stdout).contains("Role: Ingress"));
    assert!(serde_json::from_slice::<Value>(&output.0.stdout).is_err());
    success(&output.1);
    success(&output.2);
    let json: Value = serde_json::from_slice(&output.1.stdout).unwrap();
    let yaml: Value = serde_yaml::from_slice(&output.2.stdout).unwrap();
    assert_eq!(json["result"], yaml["result"]);
    assert!(!output.3.status.success());
    let failure: Value = serde_json::from_slice(&output.3.stdout).unwrap();
    assert_eq!(failure["error"]["code"], "CAPABILITY_DENIED");
}

#[tokio::test(flavor = "current_thread")]
async fn falls_back_before_mutation_but_never_resends_after_response_loss() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join("pathchord")).unwrap();
    let fallback = fixture.0.join("pathchord/egress.sock");
    std::fs::write(fixture.0.join("egress.yaml"),
        "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {controlSocket: custom.sock}\n"
    ).unwrap();

    let listener = tokio::net::UnixListener::bind(&fallback).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
        assert_eq!(request.operation, "status.get");
        write_object(
            &mut stream,
            &ResponseEnvelope::success(
                request.request_id,
                GenerationExpectation {
                    scope: "authorization".into(),
                    value: 4,
                },
                json!({"egress_id": "exit", "authorization_generation": 4}),
            ),
        )
        .await
        .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
        assert_eq!(request.operation, "authorizations.revoke");
        assert_eq!(request.expected_generation.unwrap().value, 4);
        drop(stream);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
    });
    let output = tokio::task::spawn_blocking(move || {
        fixture.run(&[
            "-c",
            "egress.yaml",
            "enroll",
            "revoke",
            "--ingress-id",
            "entry",
            "--yes",
        ])
    })
    .await
    .unwrap();
    server.await.unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("mutation outcome is uncertain"));
}

#[test]
fn rejects_single_file_edits_and_invalid_output_and_reports_missing_socket() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.0.join("config.yaml"),
        "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {}\n",
    )
    .unwrap();
    let single = fixture.run(&[
        "-c",
        "config.yaml",
        "config",
        "--role",
        "egress",
        "delete",
        "EgressService/exit",
    ]);
    assert!(!single.status.success());
    assert!(String::from_utf8_lossy(&single.stderr).contains("require a configuration directory"));
    let invalid = fixture.run(&["-o", "xml", "status"]);
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid value"));
    let absent = fixture.run(&["-c", "config.yaml", "enroll", "list"]);
    assert!(!absent.status.success());
    assert!(
        String::from_utf8_lossy(&absent.stderr)
            .contains("could not discover a local egress endpoint")
    );
}

async fn serve_one(args: &[&str], data: Value) -> Output {
    let fixture = Fixture::new();
    let socket = fixture.0.join("fixture.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let mut command = fixture.command();
    command.arg("--socket").arg(socket).args(args);
    let child = tokio::task::spawn_blocking(move || command.output().unwrap());
    let (mut stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
    let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
    write_object(
        &mut stream,
        &ResponseEnvelope::success(
            request.request_id,
            GenerationExpectation {
                scope: "observation".into(),
                value: 1,
            },
            data,
        ),
    )
    .await
    .unwrap();
    child.await.unwrap()
}

#[tokio::test]
async fn displays_nested_failures_and_role_specific_diagnostics() {
    let diagnostics = json!({"last_path_termination":{"state":"failed","reason":"timeout"},"path_terminations":{"timeout":7}});
    for data in [
        json!({"diagnostics":diagnostics}),
        json!({"path_diagnostics":diagnostics,"runtime":{"ready_paths":0}}),
    ] {
        let output = serve_one(&["get", "diagnostics"], data).await;
        success(&output);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("timeout: 7") && text.contains("reason: timeout"),
            "{text}"
        );
    }
    let output=serve_one(&["describe","status"],json!({"configuration_generation":1,"ingress":{"state":"running"},"observations":{"state":"degraded"},"configuration_reload":{"reason":"错误\u{1b}[31m"}})).await;
    success(&output);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("错误") && text.contains("degraded") && !text.contains('\u{1b}'),
        "{text}"
    );
}

#[path = "interaction/health.rs"]
mod health;

#[path = "interaction/runtime.rs"]
mod runtime;

#[path = "interaction/configuration.rs"]
mod configuration;

#[path = "interaction/terminal.rs"]
mod terminal;

#[path = "interaction/terminal_qr.rs"]
mod terminal_qr;

#[path = "interaction/sync.rs"]
mod sync;
