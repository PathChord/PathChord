use super::{Fixture, success};
use pathchord_control::{
    ErrorBody, ErrorCode, GenerationExpectation, RequestEnvelope, ResponseEnvelope, read_object,
    write_object,
};
use serde_json::{Value, json};
use std::{process::Output, time::Duration};

async fn invoke(
    args: &[&str],
    status: Value,
    result: Result<Value, ErrorCode>,
) -> (Output, Option<RequestEnvelope>) {
    let fixture = Fixture::new();
    let socket = fixture.0.join("runtime.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let mut command = fixture.command();
    command.arg("--socket").arg(socket).args(args);
    let child = tokio::task::spawn_blocking(move || command.output().unwrap());
    let observed = || GenerationExpectation {
        scope: "observation".into(),
        value: 2,
    };
    let accept = async || {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
        (stream, request)
    };
    let (mut probe, request) = accept().await;
    assert_eq!(request.operation, "status.get");
    let is_egress = status.get("egress_id").is_some();
    write_object(
        &mut probe,
        &ResponseEnvelope::success(request.request_id, observed(), status),
    )
    .await
    .unwrap();
    drop(probe);
    if is_egress {
        drop(listener);
        return (child.await.unwrap(), None);
    }
    let (mut stream, request) = accept().await;
    let response = match result {
        Ok(data) => ResponseEnvelope::success(request.request_id.clone(), observed(), data),
        Err(code) => ResponseEnvelope::failure(
            request.request_id.clone(),
            observed(),
            ErrorBody {
                code,
                message: "operation is not supported".into(),
                details: None,
            },
        ),
    };
    write_object(&mut stream, &response).await.unwrap();
    (child.await.unwrap(), Some(request))
}

#[tokio::test]
async fn list_names_round_trip_through_each_detail_operation() {
    for (kind, list, detail, row, identity, name) in [
        (
            "sessions",
            "sessions.list",
            "sessions.get",
            json!({"session_id":"A"}),
            json!({"session_id":"A"}),
            "A",
        ),
        (
            "paths",
            "metrics.paths",
            "paths.get",
            json!({"session_id":"A","path_id":"B","rtt_ms":null}),
            json!({"session_id":"A","path_id":"B"}),
            "A:B",
        ),
        (
            "streams",
            "metrics.streams",
            "streams.get",
            json!({"session_id":"A","stream_id":"5","freshness":"stale"}),
            json!({"session_id":"A","stream_id":"5"}),
            "A:5",
        ),
        (
            "listeners",
            "listeners.list",
            "listeners.get",
            json!({"id":"ns/Edge"}),
            json!({"id":"ns/Edge"}),
            "ns/Edge",
        ),
        (
            "subscriptions",
            "subscriptions.list",
            "subscriptions.get",
            json!({"id":"Provider"}),
            json!({"id":"Provider"}),
            "Provider",
        ),
    ] {
        let status = json!({"configuration_generation":4});
        let (output, request) = invoke(
            &[
                "get",
                kind,
                "-o",
                "name",
                "--page-size",
                "1",
                "--page-token",
                "cursor",
            ],
            status.clone(),
            Ok(json!({"items":[row],"next_page_token":"next"})),
        )
        .await;
        success(&output);
        let request = request.unwrap();
        assert_eq!(request.operation, list);
        assert_eq!(request.body, json!({"page_size":1,"page_token":"cursor"}));
        let selector = String::from_utf8(output.stdout).unwrap();
        assert_eq!(selector, format!("{kind}/{name}\n"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--page-token next"));
        let (output, request) = invoke(
            &["describe", selector.trim(), "-o", "json"],
            status,
            Ok(row.clone()),
        )
        .await;
        success(&output);
        let request = request.unwrap();
        assert_eq!(request.operation, detail);
        assert_eq!(request.body, identity);
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["result"], row);
    }
}

#[tokio::test]
async fn rejects_wrong_role_and_reports_unsupported_detail_on_old_daemons() {
    let (output, _) = invoke(
        &["get", "paths"],
        json!({"egress_id":"other"}),
        Ok(json!({})),
    )
    .await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("ingress"));
    let (output, request) = invoke(
        &["get", "path", "A:B", "-o", "json"],
        json!({"configuration_generation":1}),
        Err(ErrorCode::UnsupportedOperation),
    )
    .await;
    assert_eq!(request.unwrap().operation, "paths.get");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("daemon version"));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["ok"],
        false
    );
}

// Keep the socket, capture files and child together so a failed assertion
// cannot leave a watcher polling a deleted fixture.
struct Watch {
    child: std::process::Child,
    listener: tokio::net::UnixListener,
    fixture: Fixture,
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Watch {
    fn start(args: &[&str], pipe: bool) -> Self {
        let fixture = Fixture::new();
        let socket = fixture.0.join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let stdout = if pipe {
            std::process::Stdio::piped()
        } else {
            std::fs::File::create(fixture.0.join("out")).unwrap().into()
        };
        let child = fixture
            .command()
            .arg("--socket")
            .arg(socket)
            .args(args)
            .stdout(stdout)
            .stderr(std::fs::File::create(fixture.0.join("err")).unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
            listener,
            fixture,
        }
    }

    fn captured(&self, file: &str) -> String {
        std::fs::read_to_string(self.fixture.0.join(file)).unwrap()
    }

    async fn accept(&self, operation: &str) -> (tokio::net::UnixStream, RequestEnvelope) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut stream, _) = self.listener.accept().await.unwrap();
            let request: RequestEnvelope = read_object(&mut stream).await.unwrap();
            assert_eq!(request.operation, operation);
            (stream, request)
        })
        .await
        .expect("watch request timed out")
    }

    async fn reply(&self, operation: &str, generation: u64, result: Value) -> RequestEnvelope {
        let (mut stream, request) = self.accept(operation).await;
        write_object(
            &mut stream,
            &ResponseEnvelope::success(
                request.request_id.clone(),
                GenerationExpectation {
                    scope: "observation".into(),
                    value: generation,
                },
                result,
            ),
        )
        .await
        .unwrap();
        request
    }

    async fn wait_for_exit(&mut self) -> std::process::ExitStatus {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watch failed to stop")
    }
}

#[tokio::test]
async fn status_watch_publishes_initial_snapshot_and_stops_when_cancelled() {
    use tokio::io::AsyncReadExt;
    let mut watch = Watch::start(&["status", "--watch"], false);
    let first = watch
        .reply("status.get", 8, json!({"configuration_generation":3}))
        .await;
    let start = std::time::Instant::now();
    let (mut pending, second) = watch.accept("status.get").await;
    assert!(start.elapsed() >= Duration::from_millis(800));
    assert_ne!(second.request_id, first.request_id);
    assert!(watch.captured("out").contains("generation 8"));
    // Hold one read across another interval. There must be no parallel probe.
    assert!(
        tokio::time::timeout(Duration::from_millis(1100), watch.listener.accept())
            .await
            .is_err()
    );
    watch.child.kill().unwrap();
    watch.wait_for_exit().await;
    assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn watch_recovers_from_a_reset_and_keeps_the_requested_page_bound() {
    let watch = Watch::start(
        &[
            "get",
            "paths",
            "-w",
            "--page-size",
            "2",
            "--page-token",
            "cursor",
        ],
        false,
    );
    watch
        .reply("status.get", 10, json!({"configuration_generation":3}))
        .await;
    let page = json!({"items":[],"next_page_token":null});
    let first = watch.reply("metrics.paths", 9, page.clone()).await;
    assert_eq!(first.body, json!({"page_size":2,"page_token":"cursor"}));
    let reset = watch.reply("metrics.paths", 1, page).await;
    assert_eq!(reset.body, first.body);
    let (_, refreshed) = watch.accept("metrics.paths").await;
    assert_eq!(refreshed.body, json!({"page_size":2}));
    assert!(watch.captured("out").contains("generation 9"));
    assert!(watch.captured("err").contains("generation reset"));
}

#[tokio::test]
async fn watch_retries_an_invalid_page_once_and_handles_closed_stdout() {
    let mut watch = Watch::start(
        &["get", "streams", "--watch", "--page-token", "expired"],
        true,
    );
    watch
        .reply("status.get", 1, json!({"configuration_generation":3}))
        .await;
    let (mut stream, rejected) = watch.accept("metrics.streams").await;
    assert_eq!(rejected.body, json!({"page_token":"expired"}));
    write_object(
        &mut stream,
        &ResponseEnvelope::failure(
            rejected.request_id.clone(),
            GenerationExpectation {
                scope: "observation".into(),
                value: 1,
            },
            ErrorBody {
                code: ErrorCode::ValidationFailed,
                message: "page_token is invalid".into(),
                details: None,
            },
        ),
    )
    .await
    .unwrap();
    drop(watch.child.stdout.take());
    let retry = watch.reply("metrics.streams", 1, json!({"items":[]})).await;
    assert_eq!(retry.body, json!({}));
    assert_ne!(retry.request_id, rejected.request_id);
    assert!(watch.wait_for_exit().await.success());
    assert!(watch.captured("err").contains("Page invalidated"));
}

#[tokio::test]
async fn watch_rejects_structured_output_before_discovery() {
    for args in [
        &["status", "-w", "-o", "json"][..],
        &["get", "sessions", "--watch", "--output", "yaml"],
    ] {
        let mut watch = Watch::start(args, false);
        assert!(!watch.wait_for_exit().await.success());
        assert!(watch.captured("out").is_empty());
        assert!(watch.captured("err").contains("output"));
        assert!(
            tokio::time::timeout(Duration::from_millis(25), watch.listener.accept())
                .await
                .is_err()
        );
    }
}
