use super::*;
use sha2::{Digest, Sha256};

const REQUEST: &[&str] = &[
    "identity",
    "request",
    "--identity-file",
    "ingress.key",
    "--ingress-id",
    "phone-1",
];

// Interpret the actual terminal characters as 4 x 8 pixel cells. The reader
// shares no code with the production encoder or renderer.
fn decode(output: &Output, ascii: bool, invert: bool) -> Vec<u8> {
    success(output);
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(text.ends_with('\n'));
    let width = text.lines().next().unwrap().chars().count() * 4;
    let mut pixels = Vec::new();
    for line in text.lines() {
        assert_eq!(line.chars().count() * 4, width);
        if ascii {
            assert!(
                line.as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .all(|pair| pair == b"##" || pair == b"  ")
            );
        }
        for y in 0..8 {
            for cell in line.chars() {
                let ink = match cell {
                    ' ' => false,
                    '#' if ascii => true,
                    '█' if !ascii => true,
                    '▀' if !ascii => y < 4,
                    '▄' if !ascii => y >= 4,
                    unexpected => panic!("unexpected terminal output: {unexpected:?}"),
                };
                pixels.extend([if ink ^ invert { 0 } else { 255 }; 4]);
            }
        }
    }
    let height = pixels.len() / width;
    let module = if ascii { 8 } else { 4 };
    assert_eq!(height, if ascii { width } else { width + module });
    for (i, row) in pixels.chunks_exact(width).enumerate() {
        for (j, value) in row.iter().enumerate() {
            if i.min(j).min(width - 1 - j).min(height - 1 - i) < 4 * module {
                assert_eq!(*value, 255, "quiet zone interrupted at {j}, {i}");
            }
        }
    }
    let mut scanner = quircs::Quirc::default();
    let mut codes = scanner.identify(width, height, &pixels);
    let code = codes.next().unwrap().unwrap();
    assert!(codes.next().is_none());
    code.decode().unwrap().payload
}

fn with_identity() -> Fixture {
    let fixture = Fixture::new();
    success(&fixture.run(&["keygen", "--identity-file", "ingress.key"]));
    fixture
}

#[tokio::test]
async fn decodes_both_public_documents_from_printable_stdout() {
    let f = with_identity();
    success(
        &f.command()
            .args(REQUEST)
            .args(["--file", "request.json"])
            .output()
            .unwrap(),
    );
    let request = std::fs::read(f.0.join("request.json")).unwrap();
    let status = json!({
        "egress_id":"exit",
        "egress_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "authorization_generation":1,
    });
    let export = ["enroll", "export", "--endpoint", "exit.example.org:7443"];
    let card = f.0.join("connection.json");
    let args = [export.as_slice(), &["--file", card.to_str().unwrap()]].concat();
    success(&serve_one(&args, status.clone()).await);
    let connection = std::fs::read(card).unwrap();

    for ascii in [false, true] {
        for invert in [false, true] {
            let mut flags = vec!["--qr"];
            if ascii {
                flags.push("--ascii");
            }
            if invert {
                flags.push("--invert");
            }
            let out = f.command().args(REQUEST).args(&flags).output().unwrap();
            assert_eq!(decode(&out, ascii, invert), request);
            let args = [export.as_slice(), &flags].concat();
            let out = serve_one(&args, status.clone()).await;
            assert_eq!(decode(&out, ascii, invert), connection);
        }
    }
}

#[test]
fn checks_real_stdout_pty_dimensions_before_writing() {
    use nix::pty::{Winsize, openpty};
    use std::io::Read;
    let f = with_identity();
    for (ws_col, ws_row) in [(10, 100), (100, 10), (100, 100)] {
        let size = Winsize {
            ws_col,
            ws_row,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pty = openpty(&size, None).unwrap();
        let mut out = f
            .command()
            .args(REQUEST)
            .arg("--qr")
            .stdout(pty.slave)
            .output()
            .unwrap();
        let mut master = std::fs::File::from(pty.master);
        // Linux reports EIO after the last slave closes; BSD returns EOF.
        if let Err(error) = master.read_to_end(&mut out.stdout) {
            assert_eq!(error.raw_os_error(), Some(nix::libc::EIO));
        }
        if ws_col == 100 && ws_row == 100 {
            let doc: Value = serde_json::from_slice(&decode(&out, false, false)).unwrap();
            assert_eq!(doc["ingressId"], "phone-1");
        } else {
            assert!(!out.status.success());
            assert!(out.stdout.is_empty());
            let err = String::from_utf8(out.stderr).unwrap();
            assert!(
                err.contains("columns") && err.contains("rows") && err.contains("--file"),
                "{err}"
            );
        }
    }
}

#[tokio::test]
async fn oversized_connection_card_keeps_stdout_empty() {
    let endpoints: Vec<_> = (0..32)
        .map(|n| format!("{}-{n}.example.org:7443", "a".repeat(50)))
        .collect();
    let mut args = vec!["enroll", "export", "--qr"];
    for endpoint in &endpoints {
        args.extend(["--endpoint", endpoint]);
    }
    let out = serve_one(
        &args,
        json!({
            "egress_id":"exit",
            "egress_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "authorization_generation":1,
        }),
    )
    .await;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("capacity") && err.contains("--file"), "{err}");
}

#[test]
fn rejects_print_conflicts_and_redirected_invitation_before_issuance() {
    let f = with_identity();
    for options in [
        vec!["--file", "out.json", "--qr"],
        vec!["--ascii", "--file", "out.json"],
        vec!["--invert", "--file", "out.json"],
        vec!["--qr", "-o", "json"],
        vec!["--qr", "-o", "yaml"],
    ] {
        let out = f.command().args(REQUEST).args(options).output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!f.0.join("out.json").exists());
    }
    let out = f.run(&[
        "--socket",
        "missing.sock",
        "enroll",
        "invite",
        "--endpoint",
        "exit.test:443",
        "--qr",
    ]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));
}

#[tokio::test]
async fn invitation_displays_only_on_terminal_and_sends_only_digest() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nix::pty::{Winsize, openpty};
    use std::io::Read;
    let f = Fixture::new();
    let socket = f.0.join("invitation.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let pty = openpty(
        &Winsize {
            ws_col: 210,
            ws_row: 110,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
        None,
    )
    .unwrap();
    let child = f
        .command()
        .arg("--socket")
        .arg(socket)
        .args(["enroll", "invite", "--endpoint", "exit.test:7443", "--qr"])
        .stdout(pty.slave)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let reader = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        if let Err(e) = std::fs::File::from(pty.master).read_to_end(&mut bytes) {
            assert_eq!(e.raw_os_error(), Some(nix::libc::EIO));
        }
        bytes
    });
    let mut digest = String::new();
    for operation in ["status.get", "invite.create"] {
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let req: RequestEnvelope = read_object(&mut stream).await.unwrap();
        assert_eq!(req.operation, operation);
        let result = if operation == "status.get" {
            json!({"egress_id":"exit","egress_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","authorization_generation":7,"pairing_exchange_url":"https://pair.example"})
        } else {
            assert_eq!(req.expected_generation.unwrap().value, 7);
            assert_eq!(req.body.as_object().unwrap().len(), 2);
            digest = req.body["token_hash"].as_str().unwrap().to_string();
            json!({"state":"issued","id":req.body["id"]})
        };
        write_object(
            &mut stream,
            &ResponseEnvelope::success(
                req.request_id,
                GenerationExpectation {
                    scope: "authorization".to_string(),
                    value: 7,
                },
                result,
            ),
        )
        .await
        .unwrap();
    }
    let mut out = child.wait_with_output().unwrap();
    out.stdout = reader.await.unwrap();
    let decoded = decode(&out, false, false);
    let value: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(value["kind"], "invitation");
    assert_eq!(value["connection"]["egressId"], "exit");
    let token = URL_SAFE_NO_PAD
        .decode(value["token"].as_str().unwrap())
        .unwrap();
    let hash = Sha256::digest(&token);
    assert_eq!(digest, URL_SAFE_NO_PAD.encode(hash));
}

#[tokio::test]
async fn sync_invitation_round_trips_from_interactive_stdout_without_enrollment_fallback() {
    use nix::pty::{Winsize, openpty};
    use std::io::Read;
    let f = Fixture::new();
    let invitation = super::sync::invitation();
    let input = json!({"grant":invitation["grant"],"expires_at":invitation["expiresAt"]});
    super::sync::private(&f, "request.json", input.to_string());
    let socket = f.0.join("sync.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let pty = openpty(
        &Winsize {
            ws_col: 360,
            ws_row: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
        None,
    )
    .unwrap();
    let child = f
        .command()
        .arg("--socket")
        .arg(socket)
        .args([
            "sync",
            "invite",
            "--source",
            invitation["namespaceId"].as_str().unwrap(),
            "--file",
            "request.json",
            "--expected-generation",
            "3",
            "--qr",
        ])
        .stdout(pty.slave)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let reader = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        if let Err(e) = std::fs::File::from(pty.master).read_to_end(&mut bytes) {
            assert_eq!(e.raw_os_error(), Some(nix::libc::EIO));
        }
        bytes
    });
    let (mut stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(12), listener.accept())
            .await
            .unwrap()
            .unwrap();
    let req: RequestEnvelope = read_object(&mut stream).await.unwrap();
    assert_eq!(req.operation, "sync.invite");
    assert_eq!(req.body["source"], invitation["namespaceId"]);
    assert_eq!(req.body["grant"], invitation["grant"]);
    write_object(
        &mut stream,
        &ResponseEnvelope::success(
            req.request_id,
            GenerationExpectation {
                scope: "sync".into(),
                value: 4,
            },
            json!({"invitation":invitation}),
        ),
    )
    .await
    .unwrap();
    let mut out = child.wait_with_output().unwrap();
    out.stdout = reader.await.unwrap();
    let decoded = decode(&out, false, false);
    assert_eq!(
        serde_json::from_slice::<Value>(&decoded).unwrap(),
        invitation
    );
}
