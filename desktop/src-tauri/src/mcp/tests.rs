use super::{
    catalog::{SCOPES, TOOLS},
    *,
};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const CLIENT: &str = "11111111111111111111111111111111";
const OTHER: &str = "22222222222222222222222222222222";
fn full() -> Access {
    Access {
        scopes: SCOPES.iter().map(|s| s.to_string()).collect(),
        review: BTreeSet::new(),
    }
}
fn host() -> Host {
    let path = std::env::temp_dir().join(format!("mgr-{}", identifier().unwrap()));
    Host::open(path).unwrap()
}
async fn call(h: &mut Host, client: &str, a: &Access, name: &str, args: Value) -> Result<Value> {
    let t = Tool::resolve(h, a, &json!({"name":name})).ok_or("denied")?;
    if !t.validate(&args) {
        return Err("invalid");
    }
    h.mcp_call(client, a, t, &args).await
}
#[test]
fn grants_cannot_reveal_or_call_other_scopes() {
    let mut h = host();
    let mut names = BTreeSet::new();
    for t in TOOLS {
        assert!(names.insert(t.name));
        assert!(SCOPES.contains(&t.scope));
        assert_eq!(t.schema()["inputSchema"]["additionalProperties"], false);
        let mut a = full();
        a.scopes.remove(t.scope);
        assert!(Tool::resolve(&h, &a, &json!({"name":t.name})).is_none());
        assert!(!Tool::available(&h, &a).any(|other| other.name == t.name));
        assert!(!t.validate(&json!({"unknown":"not-an-argument"})));
    }
    let injected = json!({"time":10,"client":"https://provider.invalid/?token=private-value",
        "action":"refresh_subscription","outcome":"failed","reason":"Bearer private-value"});
    std::fs::write(h.root.join("mcp-audit.jsonl"), injected.to_string()).unwrap();
    let projected = h.recent_events().unwrap().to_string();
    assert!(!projected.contains("private-value") && projected.contains("refresh_subscription"));
    let mut grant = Access::limited(false);
    grant.scopes.insert("admin:*".into());
    assert!(grant.check().is_err());
    h.attached = Some("independent".into());
    assert!(!Tool::available(&h, &full()).any(|t| t.mutation));
    let root = h.root.clone();
    drop(h);
    std::fs::remove_dir_all(root).unwrap()
}

#[test]
#[ignore = "requires packaged sidecars and an isolated account"]
fn drafts_approval_replay_and_recovery() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(exercise());
}

async fn exercise() {
    let mut h = host();
    let root = h.root.clone();
    let mut a = full();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let preview = h
        .preview(
            "Direct".into(),
            crate::profiles::DEFAULT.replace(":7890", &format!(":{port}")),
        )
        .unwrap();
    h.save(preview["token"].as_str().unwrap().into())
        .await
        .unwrap();
    let active = h.prefs.selected.clone();
    let copy = call(
        &mut h,
        CLIENT,
        &a,
        "clone_profile",
        json!({"name":"Copy","request_key":"clone"}),
    )
    .await
    .unwrap();
    call(
        &mut h,
        CLIENT,
        &a,
        "select_profile",
        json!({"profile":active,"request_key":"select"}),
    )
    .await
    .unwrap();
    call(
        &mut h,
        CLIENT,
        &a,
        "delete_profile",
        json!({"profile":copy["profile"],"request_key":"delete"}),
    )
    .await
    .unwrap();
    assert_eq!(h.prefs.profiles.len(), 1);
    let original = h.edit_source().unwrap();
    for read in [
        "get_status",
        "diagnose",
        "list_profiles",
        "list_routes",
        "get_dns",
        "list_geodata",
        "list_egresses",
        "get_enrollment_request",
        "get_config_summary",
        "get_capabilities",
    ] {
        let result = call(&mut h, CLIENT, &a, read, json!({})).await.unwrap();
        assert!(result.is_object() && !result.to_string().contains("identity.key"));
    }
    let flow = json!({"listener":"local-mixed","host":"example.org","port":443,"protocol":"tcp"});
    assert_eq!(
        call(&mut h, CLIENT, &a, "explain_route", flow)
            .await
            .unwrap()["decision"],
        "direct"
    );
    let invalid = json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"download_geodata","arguments":{"url":"http://example.org/?token=secret","site":true,"request_key":"bad-download"}}});
    let response = rpc(&mut h, &invalid, CLIENT, &a).await;
    assert_eq!(response["result"]["isError"], true);
    assert!(!response.to_string().contains("secret"));
    assert!(!h.recent_events().unwrap().to_string().contains("secret"));
    let snapshot = call(
        &mut h,
        CLIENT,
        &a,
        "create_snapshot",
        json!({"request_key":"snapshot"}),
    )
    .await
    .unwrap();
    let draft = call(&mut h, CLIENT, &a, "begin_transaction", json!({}))
        .await
        .unwrap()["draft"]
        .clone();
    let args = json!({"draft":draft});
    assert!(
        call(&mut h, OTHER, &a, "preview_changes", args.clone())
            .await
            .is_err()
    );
    let denied =
        json!({"draft":draft,"operation":"replace","index":2,"resource":{"kind":"IngressService"}});
    assert!(
        call(&mut h, CLIENT, &a, "stage_resource", denied)
            .await
            .is_err()
    );
    let edit = json!({"draft":draft,"operation":"replace","index":2,"resource":{"apiVersion":"pathchord.io/v1","kind":"FallbackPolicy","metadata":{"name":"fallback"},"spec":{"action":"reject"}}});
    let mut denied = a.clone();
    denied.scopes.remove("routing:write");
    assert_eq!(
        call(&mut h, CLIENT, &denied, "stage_resource", edit.clone()).await,
        Err("denied")
    );
    call(&mut h, CLIENT, &a, "stage_resource", edit)
        .await
        .unwrap();
    assert_eq!(h.edit_source().unwrap(), original);
    assert_eq!(
        call(&mut h, CLIENT, &a, "preview_changes", args)
            .await
            .unwrap()["valid"],
        true
    );
    let commit = json!({"draft":draft,"request_key":"publish"});
    a.review.insert("config:apply".into());
    let review = call(&mut h, CLIENT, &a, "commit_transaction", commit.clone())
        .await
        .unwrap();
    h.management
        .review(review["approval"].as_str().unwrap(), true)
        .unwrap();
    assert_eq!(
        call(
            &mut h,
            CLIENT,
            &denied,
            "commit_transaction",
            commit.clone()
        )
        .await,
        Err("denied")
    );
    let change = call(&mut h, CLIENT, &a, "commit_transaction", commit.clone())
        .await
        .unwrap();
    assert_eq!(change["state"], "pending");
    assert_eq!(
        call(&mut h, CLIENT, &a, "commit_transaction", commit.clone())
            .await
            .unwrap(),
        change
    );
    assert!(h.edit_source().unwrap().0.contains("reject"));
    let path = h.directory().unwrap().join("managed.yaml");
    let applied = std::fs::read_to_string(&path).unwrap();
    let external = format!("{applied}\n# independent change\n");
    std::fs::write(&path, &external).unwrap();
    assert_eq!(h.recover().await, Err("conflict"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
    std::fs::write(&path, &applied).unwrap();
    let blocked = call(
        &mut h,
        CLIENT,
        &a,
        "create_profile",
        json!({"name":"blocked","request_key":"blocked"}),
    )
    .await;
    assert_eq!(blocked, Err("conflict"));
    let confirm = json!({"transaction":change["transaction"],"generation":change["generation"]});
    assert!(
        call(&mut h, OTHER, &a, "confirm_transaction", confirm.clone())
            .await
            .is_err()
    );
    assert_eq!(
        call(&mut h, CLIENT, &a, "confirm_transaction", confirm)
            .await
            .unwrap()["state"],
        "confirmed"
    );
    assert_eq!(
        call(&mut h, CLIENT, &a, "commit_transaction", commit)
            .await
            .unwrap()["state"],
        "confirmed"
    );
    let restore = json!({"snapshot":snapshot["snapshot"],"request_key":"restore"});
    let p = call(&mut h, CLIENT, &a, "restore_snapshot", restore.clone())
        .await
        .unwrap();
    assert_eq!(h.edit_source().unwrap(), original);
    h.management.timer = Some(Instant::now() - Duration::from_secs(120));
    assert!(h.expired());
    let late = json!({"transaction":p["transaction"],"generation":p["generation"]});
    assert_eq!(
        call(&mut h, CLIENT, &a, "confirm_transaction", late)
            .await
            .unwrap()["state"],
        "rolled_back"
    );
    assert_eq!(
        call(&mut h, CLIENT, &a, "restore_snapshot", restore)
            .await
            .unwrap()["state"],
        "rolled_back"
    );
    assert!(h.edit_source().unwrap().0.contains("reject"));
    let restore = json!({"snapshot":snapshot["snapshot"],"request_key":"restore-2"});
    call(&mut h, CLIENT, &a, "restore_snapshot", restore)
        .await
        .unwrap();
    assert!(h.guarded());
    drop(h);
    let mut h = Host::open(root.clone()).unwrap();
    h.resume_recovery().await.unwrap();
    assert!(!h.guarded());
    assert!(h.edit_source().unwrap().0.contains("reject"));
    let old = call(
        &mut h,
        CLIENT,
        &a,
        "restore_snapshot",
        json!({"snapshot":snapshot["snapshot"],"request_key":"restore-2"}),
    )
    .await
    .unwrap();
    assert_eq!(old["state"], "rolled_back");
    let started = call(
        &mut h,
        CLIENT,
        &a,
        "start_service",
        json!({"request_key":"start"}),
    )
    .await
    .unwrap();
    let generation = started["generation"].clone();
    for read in [
        "list_connections",
        "get_metrics",
        "list_sessions",
        "list_paths",
        "list_nodes",
        "list_subscriptions",
    ] {
        let v = call(&mut h, CLIENT, &a, read, json!({})).await;
        assert!(v.is_ok(), "{read} {v:?}");
    }
    call(
        &mut h,
        CLIENT,
        &a,
        "confirm_transaction",
        json!({"transaction":started["transaction"],"generation":generation}),
    )
    .await
    .unwrap();
    #[cfg(windows)]
    {
        let proxy = call(&mut h, CLIENT, &a, "get_system_proxy", json!({}))
            .await
            .unwrap();
        assert!(proxy.get("enabled").is_some());
    }
    let mut review = full();
    for t in TOOLS
        .iter()
        .filter(|t| {
            t.mutation
                && Tool::available(&h, &a).any(|item| item.name == t.name)
                && !matches!(t.name, "restore_snapshot" | "commit_transaction")
        })
        .collect::<Vec<_>>()
    {
        review.review.insert(t.scope.into());
        let mut args = json!({"request_key":t.name});
        for k in t.args.split_whitespace() {
            args[k] = match k {
                "generation" | "revision" => json!(1),
                "site" => json!(true),
                _ => json!("fixture"),
            };
        }
        let request = call(&mut h, CLIENT, &review, t.name, args).await.unwrap();
        assert_eq!(request["state"], "approval_required", "{}", t.name);
        h.management
            .review(request["approval"].as_str().unwrap(), false)
            .unwrap();
        assert!(h.owned.is_some());
    }
    let stop = call(
        &mut h,
        CLIENT,
        &a,
        "stop_service",
        json!({"generation":generation,"request_key":"stop"}),
    )
    .await
    .unwrap();
    assert!(h.owned.is_none());
    assert_eq!(stop["state"], "pending");
    let shared = Arc::new(Mutex::new(h));
    recovery::supervise(&shared);
    shared.lock().await.management.timer = Some(Instant::now() - Duration::from_secs(120));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut h = shared.lock().await;
    assert!(!h.guarded() && h.owned.is_some());
    let generation = h.state().await.unwrap()["generation"].clone();
    let quit = call(
        &mut h,
        CLIENT,
        &a,
        "stop_service",
        json!({"request_key":"quit","generation":generation}),
    )
    .await
    .unwrap();
    assert_eq!(quit["state"], "pending");
    h.close_management().await.unwrap();
    assert!(!h.guarded() && h.owned.is_none());
    assert_eq!(
        h.management.receipts[&format!("{CLIENT}/quit")].1["state"],
        "rolled_back"
    );
    drop(h);
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn typed_resource_scopes_and_private_draft_projection() {
    let mut h = host();
    let root = h.root.clone();
    let full = full();
    for (kind, scope) in [
        ("Egress", "enrollment:write"),
        ("DNSPolicy", "dns:write"),
        ("Subscription", "subscriptions:write"),
        ("TransitProxy", "nodes:write"),
        ("GeoSiteDatabase", "geodata:write"),
        ("Listener", "profiles:write"),
        ("ProxyRule", "routing:write"),
    ] {
        let row = json!({"kind":kind,"metadata":{"name":"entry","annotations":{"secret":"private-value"}},"spec":{"source":{"url":"https://example.org/private-value"},"options":{"token":"private-value"}}});
        let mut denied = full.clone();
        denied.scopes.remove(scope);
        let mut state = operations::Management::default();
        state.test_draft(CLIENT);
        h.management = state;
        let args = json!({"draft":"draft","operation":"insert","index":0,"resource":row});
        let tool = Tool::resolve(&h, &full, &json!({"name":"stage_resource"})).unwrap();
        assert!(!h.allowed_for(&denied, tool, &args, CLIENT));
        assert!(h.allowed_for(&full, tool, &args, CLIENT));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let view = runtime
            .block_on(call(&mut h, CLIENT, &full, "stage_resource", args))
            .unwrap();
        assert!(!view.to_string().contains("private-value"));
    }
    drop(h);
    std::fs::remove_dir_all(root).unwrap();
}
