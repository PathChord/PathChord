use super::*;
use std::os::unix::fs::PermissionsExt;
const NS: &str = "00000000-0000-4000-8000-000000000001";
const EPOCH: &str = "00000000-0000-4000-8000-000000000002";
const ID: &str = "00000000-0000-4000-8000-000000000003";
const SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub(super) fn invitation() -> Value {
    json!({"kind":"pathchord-sync-invitation","version":1,"origin":"https://sync.invalid",
    "namespaceId":NS,"epoch":EPOCH,"invitationId":ID,"expiresAt":"2099-01-01T00:00:00Z",
    "grant":{"name":"sample","permission":"read","expiresAt":null},
    "baseline":null,"verification":"unverified","secret":SECRET})
}
pub(super) fn private(f: &Fixture, name: &str, bytes: impl AsRef<[u8]>) {
    let path = f.0.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
async fn serve(
    f: &Fixture,
    args: &[&str],
    responses: &[(&str, &str, Value)],
) -> (Output, Vec<RequestEnvelope>) {
    let socket = f.0.join(format!(
        "ctl-{}.sock",
        std::fs::read_dir(&f.0).unwrap().count()
    ));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let mut command = f.command();
    command.arg("--socket").arg(socket).args(args);
    let child = tokio::task::spawn_blocking(move || command.output().unwrap());
    let mut requests = vec![];
    for (operation, scope, data) in responses {
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(12), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
        assert_eq!(request.operation, *operation);
        write_object(
            &mut stream,
            &ResponseEnvelope::success(
                request.request_id.clone(),
                GenerationExpectation {
                    scope: (*scope).to_string(),
                    value: 3,
                },
                data.clone(),
            ),
        )
        .await
        .unwrap();
        requests.push(request);
    }
    (child.await.unwrap(), requests)
}
fn redacted(o: &Output) {
    for text in [&o.stdout, &o.stderr] {
        assert!(!String::from_utf8_lossy(text).contains(SECRET));
    }
}

#[test]
fn rejects_wrong_kind_credentials_in_locators_redirected_qr_and_invalid_files_before_discovery() {
    let f = Fixture::new();
    let key = f.0.join("peer.sock");
    let pending = std::os::unix::net::UnixListener::bind(&key).unwrap();
    pending.set_nonblocking(true).unwrap();
    let mut other = invitation();
    other["kind"] = json!("pathchord-pairing-invitation");
    private(&f, "other", other.to_string());
    private(&f, "secret", SECRET);
    private(&f, "body", r#"{"source":"one","source":"two"}"#);
    private(&f, "readable", invitation().to_string());
    std::fs::set_permissions(f.0.join("readable"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let leaked = format!(
        "pathchord://sync/join?origin=https%3A%2F%2Fsync.invalid&namespace={NS}&epoch={EPOCH}&id={ID}&secret={SECRET}"
    );
    for args in [
        vec!["join", "--invitation", "other", "--yes"],
        vec!["join", "--invitation", "readable", "--yes"],
        vec![
            "join",
            "--link",
            &leaked,
            "--secret-file",
            "secret",
            "--yes",
        ],
        vec!["invite", "--source", NS, "--qr"],
        vec!["status", "--file", "body"],
        vec![
            "sign",
            "--source",
            NS,
            "--commit-id",
            ID,
            "--key",
            "not-read",
        ],
    ] {
        let out = f
            .command()
            .arg("--socket")
            .arg(&key)
            .arg("sync")
            .args(&args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        redacted(&out);
        assert!(out.stdout.is_empty());
        assert!(matches!(pending.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    }
}

#[tokio::test]
async fn joins_versioned_files_and_locator_secrets_without_sending_secrets_to_output() {
    let f = Fixture::new();
    private(&f, "secret", SECRET);
    private(&f, "invite", invitation().to_string());
    let link = format!(
        "pathchord://sync/join?origin=https%3A%2F%2Fsync.invalid&namespace={NS}&epoch={EPOCH}&id={ID}"
    );
    for flags in [
        vec!["--link", &link, "--secret-file", "secret"],
        vec!["--invitation", "invite"],
    ] {
        let mut args = vec![
            "sync",
            "join",
            "--yes",
            "--expected-generation",
            "3",
            "-o",
            "json",
        ];
        args.extend(flags);
        let (out, requests) = serve(
            &f,
            &args,
            &[(
                "sync.join",
                "sync",
                json!({"token":SECRET,"nested":{"proxy_password":SECRET},"source":NS}),
            )],
        )
        .await;
        success(&out);
        redacted(&out);
        let req = &requests[0];
        assert_eq!(req.body["invitation"]["secret"], SECRET);
        assert_eq!(req.body["invitation"]["origin"], "https://sync.invalid");
        assert_eq!(req.expected_generation.as_ref().unwrap().scope, "sync");
        assert_eq!(req.actor.capabilities, ["sync:admin"]);
    }
}

#[tokio::test]
async fn manual_configuration_uses_current_sync_generation_and_redacts_private_inputs() {
    let f = Fixture::new();
    private(&f, "token", SECRET);
    let (o, requests) = serve(
        &f,
        &[
            "sync",
            "configure",
            "--source",
            NS,
            "--origin",
            "https://sync.invalid",
            "--token-file",
            "token",
            "-o",
            "json",
        ],
        &[
            ("sync.status", "sync", json!({})),
            (
                "sync.configure",
                "sync",
                json!({"source":NS,"token":SECRET}),
            ),
        ],
    )
    .await;
    success(&o);
    redacted(&o);
    let request = &requests[1];
    assert_eq!(request.expected_generation.as_ref().unwrap().value, 3);
    assert_eq!(
        request.body["settings"],
        json!({"origin":"https://sync.invalid","direction":"manual","namespaceId":NS})
    );
    assert_eq!(request.body["token"], SECRET);
}

#[tokio::test]
async fn automatic_polling_keeps_the_device_token_private() {
    let f = Fixture::new();
    private(&f, "token", SECRET);
    let (o, requests) = serve(
        &f,
        &[
            "sync",
            "configure",
            "--source",
            NS,
            "--direction",
            "pull",
            "--interval-seconds",
            "90",
            "--origin",
            "https://sync.invalid",
            "--token-file",
            "token",
            "-o",
            "json",
        ],
        &[
            ("sync.status", "sync", json!({})),
            (
                "sync.configure",
                "sync",
                json!({"source":NS,"token":SECRET}),
            ),
        ],
    )
    .await;
    success(&o);
    redacted(&o);
    let request = &requests[1];
    assert_eq!(request.expected_generation.as_ref().unwrap().value, 3);
    assert_eq!(
        request.body["settings"],
        json!({"origin":"https://sync.invalid","direction":"pull","intervalSeconds":90,"namespaceId":NS})
    );
    assert_eq!(request.body["token"], SECRET);
}

#[tokio::test]
async fn invitation_file_is_private_single_use_output_and_only_redacted_status_is_printed() {
    let f = Fixture::new();
    let input = json!({"grant":invitation()["grant"],"expires_at":"2099-01-01T00:00:00Z"});
    private(&f, "request.json", input.to_string());
    let (o, _) = serve(
        &f,
        &[
            "sync",
            "invite",
            "--source",
            NS,
            "--file",
            "request.json",
            "--out",
            "invite.json",
            "--expected-generation",
            "3",
            "-o",
            "json",
        ],
        &[("sync.invite", "sync", json!({"invitation":invitation()}))],
    )
    .await;
    success(&o);
    redacted(&o);
    let path = f.0.join("invite.json");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
        0
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap(),
        invitation()
    );
}

#[tokio::test]
async fn preview_and_execution_use_the_same_role_and_actor_with_distinct_scopes() {
    let f = Fixture::new();
    private(
        &f,
        "move",
        json!({"destination":"https://target.invalid"}).to_string(),
    );
    let (o, requests) = serve(
        &f,
        &[
            "sync",
            "preview",
            "--operation",
            "migrate",
            "--source",
            NS,
            "--file",
            "move",
        ],
        &[("sync.preview", "sync", json!({"preview_id":ID}))],
    )
    .await;
    success(&o);
    let req = &requests[0];
    assert_eq!(req.actor.capabilities, ["sync:read", "sync:admin"]);
    assert_eq!(
        req.body,
        json!({"operation":"sync.migrate","body":{"source":NS,"destination":"https://target.invalid"}})
    );
    assert!(req.expected_generation.is_none());
    let (o, requests) = serve(
        &f,
        &[
            "sync",
            "migrate",
            "--preview-id",
            ID,
            "--expected-generation",
            "3",
            "--source",
            NS,
            "--file",
            "move",
        ],
        &[("sync.migrate", "sync", json!({"ok":true}))],
    )
    .await;
    success(&o);
    assert_eq!(requests[0].body["preview_id"], ID);
    assert_eq!(
        requests[0].expected_generation.as_ref().unwrap().scope,
        "sync"
    );
}

#[tokio::test]
async fn terminal_status_for_partial_delivery_is_nonzero_and_preserves_each_result() {
    let f = Fixture::new();
    let (o,_)=serve(&f,&["sync","push","--source",NS,"--commit-id",ID,"--expected-generation","3","-o","json"],
    &[("sync.push","sync",json!({"targets":[{"status":"accepted"},{"status":"refused"},{"status":"unconfirmed"}]}))]).await;
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["result"]["targets"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn targeted_key_mutations_check_exact_fingerprints_before_submitting() {
    let f = Fixture::new();
    for action in ["revoke-key", "remove-source"] {
        let operation = if action == "revoke-key" {
            "authorizations.revoke_key"
        } else {
            "authorizations.remove_source"
        };
        let mut args = vec![
            "enroll",
            action,
            "--ingress-id",
            "device",
            "--public-key",
            SECRET,
            "--yes",
        ];
        if action == "remove-source" {
            args.extend(["--source", NS])
        }
        let (o, requests) = serve(
            &f,
            &args,
            &[
                (
                    "status.get",
                    "authorization",
                    json!({"egress_id":"exit","authorization_generation":3}),
                ),
                (
                    "authorizations.get",
                    "authorization",
                    json!({"public_key":SECRET,"staged_public_key":null}),
                ),
                (operation, "authorization", json!({"cleanup_complete":true})),
            ],
        )
        .await;
        success(&o);
        assert_eq!(requests[2].expected_generation.as_ref().unwrap().value, 3);
        assert_eq!(requests[2].body["public_key"], SECRET);
        assert_eq!(
            requests[2].body.get("source").is_some(),
            action == "remove-source"
        );
    }
}

#[tokio::test]
async fn sign_requires_terminal_approval_and_transmits_only_signed_public_evidence() {
    use nix::pty::{Winsize, openpty};
    use pathchord_sync_protocol::{
        merkle::commit_statement,
        ssh::{PublicKey, Purpose},
    };
    use std::io::{Read, Write};
    let f = Fixture::new();
    let out = f.run(&[
        "sync",
        "keygen",
        "--unencrypted",
        "--out",
        "owner",
        "-o",
        "json",
    ]);
    success(&out);
    let owner = serde_json::from_slice::<Value>(&out.stdout).unwrap();
    let key = PublicKey::parse(owner["public_key"].as_str().unwrap()).unwrap();
    let checked = f.run(&["sync", "key-info", "--key", "owner", "-o", "json"]);
    success(&checked);
    assert_eq!(
        serde_json::from_slice::<Value>(&checked.stdout).unwrap(),
        owner
    );
    let socket = f.0.join("sign.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let pty = openpty(
        &Winsize {
            ws_col: 220,
            ws_row: 70,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
        None,
    )
    .unwrap();
    let terminal = std::fs::File::from(pty.slave);
    let child = f
        .command()
        .arg("--socket")
        .arg(socket)
        .args([
            "sync",
            "sign",
            "--source",
            NS,
            "--commit-id",
            ID,
            "--key",
            "owner",
            "--out",
            "signed.json",
            "-o",
            "json",
        ])
        .stdin(terminal.try_clone().unwrap())
        .stderr(terminal)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let reader = tokio::task::spawn_blocking(move || {
        let mut tty = std::fs::File::from(pty.master);
        let mut output = Vec::new();
        let mut data = [0u8; 2048];
        let mut approved = false;
        loop {
            match tty.read(&mut data) {
                Ok(0) => break,
                Ok(n) => {
                    output.extend_from_slice(&data[..n]);
                    if !approved && String::from_utf8_lossy(&output).contains("[y/N]") {
                        tty.write_all(b"yes\n").unwrap();
                        approved = true;
                    }
                }
                Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => break,
                Err(e) => panic!("{e}"),
            }
        }
        output
    });
    let fixtures: Value =
        serde_json::from_str(include_str!("../../../../sync/fixtures/publications.json")).unwrap();
    let mut commit = fixtures["legacy"]["body"]["commit"].clone();
    commit["namespaceId"] = json!(NS);
    commit["epoch"] = json!(EPOCH);
    commit["commitId"] = json!(ID);
    let statement = commit_statement(&commit).unwrap();
    for op in ["sync.preview", "sync.sign"] {
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(12), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let req: RequestEnvelope = read_object(&mut stream).await.unwrap();
        assert_eq!(req.operation, op);
        let result = if op == "sync.preview" {
            assert_eq!(
                req.body,
                json!({"operation":"sync.sign","body":{"source":NS,"commit_id":ID}})
            );
            json!({"source":NS,"preview_id":ID,"statement":statement})
        } else {
            assert_eq!(req.expected_generation.unwrap().value, 3);
            assert_eq!(req.body["preview_id"], ID);
            assert_eq!(req.body["keys"], json!([key.as_str()]));
            assert_eq!(
                req.body,
                serde_json::from_slice::<Value>(&std::fs::read(f.0.join("signed.json")).unwrap())
                    .unwrap()
            );
            assert!(!req.body.to_string().contains("PRIVATE KEY"));
            key.verify(Purpose::Commit, &statement, &req.body["signatures"][0])
                .unwrap();
            json!({"signed":true})
        };
        write_object(
            &mut stream,
            &ResponseEnvelope::success(
                req.request_id,
                GenerationExpectation {
                    scope: "sync".into(),
                    value: 3,
                },
                result,
            ),
        )
        .await
        .unwrap();
    }
    success(&child.wait_with_output().unwrap());
    let prompt = reader.await.unwrap();
    let text = String::from_utf8_lossy(&prompt);
    assert!(text.contains(&key.key_id()) && text.contains(NS) && text.contains("Review digest"));
}

#[tokio::test]
async fn signing_initialization_retries_the_exact_approval_and_redacts_publication() {
    let f = Fixture::new();
    let approval = json!({"source":NS,"preview_id":ID,"publication":{"operation":"genesis","commit":{"commitId":ID}}});
    private(&f, "approved.json", approval.to_string());
    let mut args = vec![
        "sync",
        "initialize-signing",
        "--file",
        "approved.json",
        "--expected-generation",
        "3",
        "-o",
        "json",
    ];
    let response = [(
        "sync.initialize_signing",
        "sync",
        json!({"confirmation_required":true,"publication":{"extra":SECRET}}),
    )];
    let (out, requests) = serve(&f, &args, &response).await;
    success(&out);
    redacted(&out);
    let original = &requests[0];
    assert_eq!(original.body, approval);
    assert_eq!(original.actor.capabilities, ["sync:admin", "sync:trust"]);
    let retry = format!("{}:3", original.request_id);
    args.extend(["--retry-request", &retry]);
    let missing_socket = f.run(&args);
    assert!(!missing_socket.status.success());
    assert!(String::from_utf8_lossy(&missing_socket.stderr).contains("requires --socket"));
    let (out, replay) = serve(&f, &args, &response).await;
    success(&out);
    redacted(&out);
    assert_eq!(replay[0], *original);
}

#[tokio::test]
async fn review_and_restore_submit_the_exact_previewed_group_and_hide_payloads() {
    let f = Fixture::new();
    let selection = json!({"source":NS,"commit_id":EPOCH,"group_id":ID});
    private(&f, "group", selection.to_string());
    for action in ["review", "restore"] {
        let op = format!("sync.{action}");
        let (out, requests) = serve(
            &f,
            &[
                "sync",
                "preview",
                "--operation",
                action,
                "--file",
                "group",
                "-o",
                "json",
            ],
            &[(
                "sync.preview",
                "sync",
                json!({"preview_id":ID,"changes":[{"content":SECRET}]}),
            )],
        )
        .await;
        success(&out);
        redacted(&out);
        assert_eq!(requests[0].body, json!({"operation":op,"body":selection}));
        let (out, submitted) = serve(
            &f,
            &[
                "sync",
                action,
                "--file",
                "group",
                "--preview-id",
                ID,
                "--expected-generation",
                "3",
                "-o",
                "json",
            ],
            &[(
                &op,
                "sync",
                json!({"activation":"pending_reload","payload":SECRET}),
            )],
        )
        .await;
        success(&out);
        redacted(&out);
        let mut expected = selection.clone();
        expected["preview_id"] = json!(ID);
        assert_eq!(submitted[0].body, expected);
        assert_eq!(submitted[0].actor.id, requests[0].actor.id);
        for req in [&submitted[0], &requests[0]] {
            assert!(req.actor.capabilities.iter().any(|s| s == "config:apply"));
        }
        let generation = submitted[0].expected_generation.as_ref().unwrap();
        assert_eq!(generation.scope, "sync");
        assert_eq!(generation.value, 3);
    }
}

#[tokio::test]
async fn recovery_actions_are_previewed_before_generation_bound_execution() {
    let f = Fixture::new();
    for action in ["inspect", "defer", "resume", "confirm"] {
        let (o, r) = serve(
            &f,
            &[
                "sync", "recover", "--action", action, "--source", NS, "-o", "json",
            ],
            &[(
                "sync.preview",
                "sync",
                json!({"preview_id":NS,"decision":"review_epoch","held":1}),
            )],
        )
        .await;
        success(&o);
        assert_eq!(r[0].body["body"]["action"], action);
        assert!(r[0].actor.capabilities.iter().any(|v| v == "config:apply"));
    }
    let (o, r) = serve(
        &f,
        &[
            "sync",
            "recover",
            "--action",
            "confirm",
            "--source",
            NS,
            "--expected-generation",
            "3",
            "--preview-id",
            NS,
        ],
        &[("sync.recover", "sync", json!({"phase":"confirmed"}))],
    )
    .await;
    success(&o);
    assert_eq!(r[0].expected_generation.as_ref().unwrap().value, 3);
}
