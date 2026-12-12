use super::{Fixture, serve_one, success};
use serde_json::{Value, json};

#[tokio::test]
async fn health_checks_have_scriptable_exit_codes_and_clean_output() {
    let idle = json!({
        "ingress": {"state":"running"}, "control_plane":{"state":"running"},
        "runtime_snapshot":{"listeners":"fresh","listeners_ready":true,"data_plane":"fresh"},
        "sessions":0,"ready_paths":0
    });
    for (command, code) in [("is-active", 0), ("is-ready", 0), ("is-connected", 1)] {
        let output = serve_one(&[command, "--quiet"], idle.clone()).await;
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }
    let bare = serve_one(&["show", "--property=ReadyPaths", "--value"], idle.clone()).await;
    success(&bare);
    assert_eq!(bare.stdout, b"0\n");
    let human = serve_one(&["show"], idle.clone()).await;
    success(&human);
    assert!(
        String::from_utf8(human.stdout)
            .unwrap()
            .contains("Connected=false\n")
    );
    let output = serve_one(&["show", "--property=ActivePaths"], idle.clone()).await;
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty() && !output.stderr.is_empty());
    let ready = serve_one(&["wait", "--for=ready", "-o", "json"], idle.clone()).await;
    success(&ready);
    assert_eq!(
        serde_json::from_slice::<Value>(&ready.stdout).unwrap(),
        json!({"Ready":true})
    );
    let mut stale = idle;
    stale["runtime_snapshot"]["data_plane"] = json!("stale");
    let output = serve_one(&["is-connected", "--quiet"], stale).await;
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty() && String::from_utf8_lossy(&output.stderr).contains("stale"));
    let fixture = Fixture::new();
    for flags in [
        &["show", "--property=Invalid"][..],
        &["show", "--value"],
        &["show", "--property=Active", "--value", "-o", "yaml"],
        &["wait", "--for=ready", "--timeout=0s"],
        &["wait", "--for=connected", "--timeout=1d"],
    ] {
        let result = fixture.run(flags);
        assert_eq!(result.status.code(), Some(2), "{flags:?}");
        assert!(result.stdout.is_empty());
    }
    let result = fixture.run(&["--socket", "missing", "is-active"]);
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty() && !result.stderr.is_empty());
}

#[tokio::test]
async fn health_egress_observations_are_role_specific() {
    let data = json!({"egress_id":"eg", "runtime":{"running":true,"freshness":"fresh",
        "active_paths":2,"active_sessions":1,"listeners_ready":true,
        "egress":{"admission_allowed":false}}});
    let query = serve_one(&["show", "--role", "egress", "-o", "yaml"], data.clone()).await;
    success(&query);
    assert_eq!(
        serde_yaml::from_slice::<Value>(&query.stdout).unwrap(),
        json!({
            "Role":"egress","Active":true,"Ready":true,"Connected":true,"ActivePaths":2,"Sessions":1
        })
    );
    let result = serve_one(&["is-active", "--role", "ingress"], data).await;
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
}
