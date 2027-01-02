use super::remote::Call;
use super::*;
use crate::source::{Document, Read};
use pathchord_core::management::{Actor, LOCAL_API_VERSION};
use std::sync::atomic::{AtomicUsize, Ordering};
const NS: &str = "11111111-1111-4111-8111-111111111111";
const EPOCH: &str = "22222222-2222-4222-8222-222222222222";
const TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECRET: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
#[derive(Default)]
struct Host {
    calls: AtomicUsize,
    scoped: std::sync::atomic::AtomicBool,
    publications: AtomicUsize,
    frozen: std::sync::atomic::AtomicBool,
}
#[async_trait::async_trait]
impl Remote for Host {
    async fn call(&self, b: &Binding, call: Call<'_>) -> Result<Document> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(b.settings.namespace_id, NS);
        let body = match call {
            Call::Get(Read::Manifest, None) => {
                json!({"namespaceId":NS,"epoch":EPOCH,"mode":"unsigned","frozen":self.frozen.load(Ordering::Relaxed),"cursor":"opaque"})
            }
            Call::Get(Read::Access, None) => {
                if self.scoped.load(Ordering::Relaxed) {
                    json!({"fullAdmin":true,"grant":{"permission":"admin","scope":{"kinds":["DNSPolicy"]}}})
                } else {
                    json!({"fullAdmin":true,"grant":{"permission":"admin"}})
                }
            }
            Call::Get(Read::Candidate, None) => {
                json!({"mode":"unsigned","candidate":{"namespaceId":NS,"epoch":EPOCH,"revision":1},"head":null})
            }
            Call::Get(Read::Revocations, None) => {
                json!({"namespaceId":NS,"epoch":EPOCH,"items":[],"directoryVersion":0,"directoryDigest":hash(&json!([]))?,"nextCursor":null})
            }
            Call::Get(Read::Changes, None) => {
                let mut items = Vec::new();
                for (kind, rid, last) in
                    [("Subscription", NS, false), ("TrafficPolicy", EPOCH, true)]
                {
                    let content = json!({"resource":{"kind":kind}});
                    items.push(json!({"revision":1,"commitId":NS,"groupEnd":last,"truncated":false,
                        "change":{"groupId":EPOCH,"resourceId":rid,"kind":kind,"operation":"create",
                            "metadata":{"name":"sample","namespace":"default"},"digest":hash(&content)?,"content":content}}));
                }
                json!({"namespaceId":NS,"epoch":EPOCH,"items":items,"nextCursor":null})
            }
            Call::Post("redeem", data, _, None) => {
                assert_eq!(data["secret"], SECRET);
                json!({"token":TOKEN})
            }
            Call::Post("invitations", data, _, None) => {
                json!({"info":{"invitationId":NS,"request":data},"secret":SECRET})
            }
            Call::Post("publications", data, _, Some("etag")) => {
                self.publications.fetch_add(1, Ordering::Relaxed);
                json!({"namespaceId":NS,"epoch":EPOCH,"revision":1,"commitId":data["commit"]["commitId"],"digest":hash(data)?})
            }
            _ => return Err(INVALID),
        };
        Ok(Document {
            body,
            etag: Some("etag".into()),
        })
    }
}
fn setup() -> (tempfile::TempDir, Controller, Arc<Host>) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join("manual.yaml"),
        include_str!("../../../../examples/ingress-direct.yaml"),
    )
    .unwrap();
    let mut controller = Controller::new(Role::Ingress, dir.path().join("private"), config, || {
        Some((1, 2))
    });
    let host = Arc::new(Host::default());
    controller.remote = host.clone();
    (dir, controller, host)
}
fn request(op: Op, body: Value, n: u64) -> RequestEnvelope {
    RequestEnvelope {
        api_version: LOCAL_API_VERSION.into(),
        actor: Actor {
            id: "local".into(),
            capabilities: [
                "sync:read",
                "sync:write",
                "sync:admin",
                "sync:trust",
                "config:read",
                "config:apply",
                "enrollment:write",
            ]
            .map(String::from)
            .into(),
        },
        operation: op.as_str().into(),
        body,
        request_id: uuid().unwrap(),
        expected_generation: op.is_mutation().then_some(scope(n)),
    }
}
async fn send(controller: &Controller, r: RequestEnvelope) -> ResponseEnvelope {
    let reply = controller.dispatch_sync(r, ManagementSource::Local).await;
    assert!(!serde_json::to_string(&reply).unwrap().contains(TOKEN));
    reply
}
async fn configure(controller: &Controller) {
    let settings = json!({"namespaceId":NS,"origin":"https://sync.invalid","direction":"manual"});
    let req = request(Op::Configure, json!({"settings":settings,"token":TOKEN}), 0);
    let first = send(controller, req.clone()).await;
    assert!(first.ok, "{first:?}");
    assert_eq!(send(controller, req).await, first);
    assert_eq!(first.observed_generation.value, 1);
}

#[tokio::test]
async fn invite_is_one_shot_and_replay_must_still_be_authorized() {
    let (_dir, c, host) = setup();
    configure(&c).await;
    let r = request(
        Op::Invite,
        json!({"source":NS,"grant":{"name":"tablet","permission":"read","expiresAt":null},"expires_at":"2099-01-01T00:00:00Z"}),
        1,
    );
    let result = send(&c, r.clone()).await.result.unwrap();
    assert_eq!(result["invitation"]["secret"], SECRET);
    let replay = send(&c, r.clone()).await;
    assert!(replay.ok);
    assert!(!serde_json::to_string(&replay).unwrap().contains(SECRET));
    let mut denied = r.clone();
    denied.actor.capabilities.clear();
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    let mut changed = r;
    changed.body["grant"]["name"] = json!("other");
    assert_eq!(
        send(&c, changed).await.error.unwrap().code,
        Code::IdempotencyConflict
    );
    assert_eq!(host.calls.load(Ordering::Relaxed), 2);
    let status = send(&c, request(Op::Status, json!({}), 0)).await;
    assert_eq!(status.observed_generation.value, 2);
    assert_eq!(status.result.unwrap()["sources"][0]["source"], NS);
}

#[tokio::test]
async fn invalid_invitation_and_wrong_scope_fail_before_redemption() {
    let (_dir, c, host) = setup();
    let mut inv = json!({"kind":"pathchord-pairing-invitation","version":1,"origin":"https://sync.invalid","namespaceId":NS,"epoch":EPOCH,"invitationId":NS,"secret":SECRET});
    assert!(
        !send(&c, request(Op::Join, json!({"invitation":inv}), 0))
            .await
            .ok
    );
    inv["kind"] = json!("pathchord-sync-invitation");
    assert!(
        !send(
            &c,
            request(Op::Join, json!({"source":EPOCH,"invitation":inv}), 0)
        )
        .await
        .ok
    );
    assert_eq!(host.calls.load(Ordering::Relaxed), 0);
    assert!(
        send(&c, request(Op::Join, json!({"invitation":inv}), 0))
            .await
            .ok
    );
    assert_eq!(host.calls.load(Ordering::Relaxed), 2);
    assert!(
        send(&c, request(Op::Fetch, json!({"source":NS}), 1))
            .await
            .ok
    );
}

#[tokio::test]
async fn previews_bind_actor_body_owners_and_disk_even_without_reload() {
    let (_dir, c, _) = setup();
    configure(&c).await;
    let key = pathchord_sync_protocol::ssh::PublicKey::parse(
        serde_json::from_str::<Value>(include_str!("../../../../sync/fixtures/publications.json"))
            .unwrap()["owner"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let input = json!({"source":NS,"owner":key.as_str(),"owner_fingerprint":key.key_id()});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.trust","body":input}),
        1,
    );
    let mut body = input.clone();
    body["preview_id"] = send(&c, preview.clone()).await.result.unwrap()["preview_id"].clone();
    let execute = request(Op::Trust, body.clone(), 1);
    let mut other = execute.clone();
    other.actor.id = "different".into();
    let mut changed = execute.clone();
    changed.body["change"] = json!(true);
    for stale in [other, changed] {
        assert_eq!(
            send(&c, stale).await.error.unwrap().code,
            Code::GenerationConflict
        )
    }
    let mut moved = c.clone();
    moved.owners = Arc::new(|| Some((1, 3)));
    assert_eq!(
        send(&moved, execute.clone()).await.error.unwrap().code,
        Code::GenerationConflict
    );
    std::fs::write(c.config.join("added.yaml"), "# before reload").unwrap();
    assert_eq!(
        send(&c, execute.clone()).await.error.unwrap().code,
        Code::GenerationConflict
    );
    body["preview_id"] = send(&c, preview).await.result.unwrap()["preview_id"].clone();
    let execution = request(Op::Trust, body, 1);
    let db = c.open().unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON sync_receipts
        BEGIN SELECT RAISE(ABORT,'interrupt trust receipt'); END;",
    )
    .unwrap();
    assert_eq!(
        send(&c, execution.clone()).await.error.unwrap().code,
        Code::PersistenceUnavailable
    );
    assert!(
        db.query_row(
            "SELECT owner IS NULL FROM sync_bindings WHERE ns=?",
            [NS],
            |row| row.get::<_, bool>(0)
        )
        .unwrap()
    );
    assert_eq!(generation(&db).unwrap(), 1);
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let done = send(&c, execution.clone()).await;
    assert!(done.ok);
    std::fs::write(c.config.join("manual.yaml"), "# changed").unwrap();
    assert_eq!(send(&c, execution).await, done);
}

#[tokio::test]
async fn withholding_one_sensitive_member_prevents_partial_application() {
    let (_dir, c, _) = setup();
    configure(&c).await;
    let fetched = send(&c, request(Op::Fetch, json!({"source":NS}), 1)).await;
    assert_eq!(fetched.result.unwrap()["staged"], 1);
    let history = send(&c, request(Op::History, json!({"source":NS}), 2))
        .await
        .result
        .unwrap();
    assert_eq!(history["items"][0]["truncated"], true);
    assert!(!history.to_string().contains("Subscription"));
    let preview = send(
        &c,
        request(
            Op::Preview,
            json!({"operation":"sync.review","body":{"source":NS,"commit_id":NS,"group_id":EPOCH}}),
            2,
        ),
    )
    .await;
    assert!(!preview.ok);
    assert_eq!(generation(&c.open().unwrap()).unwrap(), 2);
}

#[tokio::test]
async fn original_genesis_needs_both_local_capabilities_and_both_owner_approvals() {
    use pathchord_sync_protocol::{
        approval::{Policy, sign_checkpoint, sign_commit},
        ssh::{KeyType, Protection, Signer},
    };
    let (dir, c, host) = setup();
    configure(&c).await;
    let owner = Signer::generate(
        dir.path().join("owner"),
        KeyType::Ed25519,
        Protection::Unencrypted,
    )
    .unwrap();
    let mut input = json!({"source":NS,"owner":owner.public_key().as_str(),"recovery_key":null});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.initialize_signing","body":input}),
        1,
    );
    for cap in ["sync:trust", "sync:admin"] {
        let mut denied = preview.clone();
        denied.actor.capabilities.retain(|s| s != cap);
        assert_eq!(
            send(&c, denied).await.error.unwrap().code,
            Code::CapabilityDenied
        );
    }
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
    host.scoped.store(true, Ordering::Relaxed);
    assert_eq!(
        send(&c, preview.clone()).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    host.scoped.store(false, Ordering::Relaxed);
    let detail = send(&c, preview).await.result.unwrap();
    input["preview_id"] = detail["preview_id"].clone();
    let mut publication = detail["publication"].clone();
    let policy = Policy::default();
    publication["commit"]["signatures"] =
        json!([sign_commit(&owner, &publication["commit"], &policy).unwrap()]);
    input["publication"] = publication.clone();
    assert!(
        !send(&c, request(Op::InitializeSigning, input.clone(), 1))
            .await
            .ok
    );
    publication["checkpoint"]["signatures"] =
        json!([sign_checkpoint(&owner, &publication["checkpoint"], &policy).unwrap()]);
    input["publication"] = publication;
    let execution = request(Op::InitializeSigning, input, 1);
    for cap in ["sync:trust", "sync:admin"] {
        let mut denied = execution.clone();
        denied.actor.capabilities.retain(|s| s != cap);
        assert_eq!(
            send(&c, denied).await.error.unwrap().code,
            Code::CapabilityDenied
        );
    }
    host.scoped.store(true, Ordering::Relaxed);
    assert_eq!(
        send(&c, execution.clone()).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    host.scoped.store(false, Ordering::Relaxed);
    let mut changed = execution.clone();
    changed.body["recovery_key"] = changed.body["owner"].clone();
    let mut stale = execution.clone();
    stale.expected_generation = Some(scope(0));
    for rejected in [changed, stale] {
        assert_eq!(
            send(&c, rejected).await.error.unwrap().code,
            Code::GenerationConflict
        );
    }
    assert_eq!(host.publications.load(Ordering::Relaxed), 0);
    let done = send(&c, execution.clone()).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(done.result.as_ref().unwrap()["confirmation_required"], true);
    assert!(!serde_json::to_string(&done).unwrap().contains("signatures"));
    let mut denied = execution.clone();
    denied.actor.capabilities.retain(|s| s != "sync:trust");
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    let calls = host.calls.load(Ordering::Relaxed);
    assert_eq!(send(&c, execution).await, done);
    assert_eq!(host.publications.load(Ordering::Relaxed), 1);
    let db = c.open().unwrap();
    let outcomes: (i64,i64) = db.query_row("SELECT SUM(outcome='rejected'), SUM(outcome='ok') FROM sync_audit WHERE actor='local/local' AND operation='sync.initialize_signing'",[],|r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(outcomes, (4, 2));
    assert_eq!(host.calls.load(Ordering::Relaxed), calls);
}

#[tokio::test]
async fn reviewed_workspace_recovers_before_replaying_the_actor_receipt() {
    let (_dir, c, _) = setup();
    configure(&c).await;
    let manual = c.config.join("manual.yaml");
    let listener = include_str!("../../../../examples/ingress-direct.yaml");
    let resource = json!({"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"direct"},"spec":{"protocol":"direct"}});
    let key = Key::from_resource(&resource).unwrap();
    let yaml = c.config.join(crate::workspace::relative(&key).unwrap());
    let content = json!({"resource":resource});
    let item = json!({"revision":1,"commitId":NS,"groupEnd":true,"truncated":false,
        "change":{"groupId":EPOCH,"resourceId":NS,"kind":"TransitProxy","operation":"create",
            "metadata":resource["metadata"],"digest":hash(&content).unwrap(),"content":content}});
    let db = c.open().unwrap();
    db.execute(
        "INSERT INTO sync_inbox VALUES(?,?,1,?,?)",
        params![NS, EPOCH, NS, item.to_string()],
    )
    .unwrap();
    let execute = reviewed_request(&c, Op::Review, 1).await;
    let mut denied = execute.clone();
    denied.actor.capabilities.retain(|s| s != "config:apply");
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    let mut stale = execute.clone();
    stale.expected_generation = Some(scope(0));
    assert_eq!(
        send(&c, stale).await.error.unwrap().code,
        Code::GenerationConflict
    );
    let mut moved = c.clone();
    moved.owners = Arc::new(|| Some((2, 2)));
    assert_eq!(
        send(&moved, execute.clone()).await.error.unwrap().code,
        Code::GenerationConflict
    );
    std::fs::write(&manual, format!("{listener}# pending edit\n")).unwrap();
    assert_eq!(
        send(&c, execute.clone()).await.error.unwrap().code,
        Code::GenerationConflict
    );
    std::fs::write(&manual, listener).unwrap();

    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON sync_receipts
        BEGIN SELECT RAISE(ABORT,'interrupt receipt'); END;",
    )
    .unwrap();
    let failed = send(&c, execute.clone()).await;
    assert_eq!(failed.error.unwrap().code, Code::PersistenceUnavailable);
    assert_eq!(generation(&db).unwrap(), 1);
    assert!(Catalog::load(&db).unwrap().entry(&key).is_none());
    assert!(!yaml.exists());
    db.execute_batch(
        "DROP TRIGGER interrupt;
        CREATE TRIGGER interrupt BEFORE UPDATE OF previous ON workspace
        WHEN OLD.previous IS NOT NULL AND NEW.previous IS NULL
        BEGIN SELECT RAISE(ABORT,'interrupt acknowledgement'); END;",
    )
    .unwrap();
    let interrupted = send(&c, execute.clone()).await;
    assert!(!interrupted.ok);
    let published = std::fs::read(&yaml).unwrap_or_else(|e| panic!("{e}: {interrupted:?}"));
    assert!(!send(&c, execute.clone()).await.ok);
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    drop(db);
    let restarted = Controller::new(Role::Ingress, c.data.clone(), c.config.clone(), || {
        Some((1, 2))
    });
    let done = send(&restarted, execute.clone()).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(done.observed_generation.value, 2);
    assert_eq!(done.result.as_ref().unwrap()["workspace_generation"], 1);
    assert_eq!(send(&restarted, execute.clone()).await, done);
    let mut other = execute.clone();
    other.actor.id = "other".into();
    other.expected_generation = Some(scope(2));
    let mut reused = execute;
    reused.request_id = uuid().unwrap();
    reused.expected_generation = Some(scope(2));
    for rejected in [other, reused] {
        assert_eq!(
            send(&restarted, rejected).await.error.unwrap().code,
            Code::GenerationConflict
        );
    }
    assert_eq!(generation(&restarted.open().unwrap()).unwrap(), 2);
    assert_eq!(std::fs::read(&yaml).unwrap(), published);
    assert_eq!(std::fs::read_to_string(manual).unwrap(), listener);

    let source = ConfigurationSource::bind(c.config.clone()).await.unwrap();
    let mut db = restarted.open().unwrap();
    let mut workspace =
        crate::workspace::Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
    let mut edited = resource.clone();
    edited["spec"]["weight"] = json!(3);
    workspace
        .edit_resource(1, &key, Some(edited), false)
        .await
        .unwrap();
    let restore = reviewed_request(&restarted, Op::Restore, 2).await;
    let restored = send(&restarted, restore.clone()).await;
    assert!(restored.ok, "{restored:?}");
    assert_eq!(send(&restarted, restore).await, restored);
    assert_eq!(std::fs::read(&yaml).unwrap(), published);
    assert!(!Catalog::load(&db).unwrap().entry(&key).unwrap().dirty);
    let mut workspace =
        crate::workspace::Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
    workspace.edit_resource(3, &key, None, false).await.unwrap();
    assert!(!yaml.exists());
    let restore = reviewed_request(&restarted, Op::Restore, 3).await;
    assert!(send(&restarted, restore).await.ok);
    assert_eq!(std::fs::read(yaml).unwrap(), published);
    let catalog = Catalog::load(&db).unwrap();
    let current = catalog.entry(&key).unwrap();
    assert!(!current.dirty && !current.pending_delete);
}

async fn reviewed_request(controller: &Controller, op: Op, n: u64) -> RequestEnvelope {
    let mut input = json!({"source":NS,"commit_id":NS,"group_id":EPOCH});
    let preview = request(
        Op::Preview,
        json!({"operation":op.as_str(),"body":input}),
        n,
    );
    let detail = send(controller, preview).await.result.unwrap();
    if op == Op::Restore {
        assert_eq!(detail["discarded_edits"][0]["pending_delete"], n == 3);
    }
    input["preview_id"] = detail["preview_id"].clone();
    request(op, input, n)
}

#[tokio::test]
async fn push_observes_a_freeze_before_submitting_and_keeps_the_pause_after_restart() {
    let (_dir, c, host) = setup();
    configure(&c).await;
    host.frozen.store(true, Ordering::Relaxed);
    let push = request(Op::Push, json!({"source":NS,"commit_id":EPOCH}), 1);
    assert!(!send(&c, push.clone()).await.ok);
    let db = c.open().unwrap();
    assert_eq!(
        recovery::authorize(
            &db,
            &Binding::load(&db, NS).unwrap().settings,
            EPOCH,
            TOKEN,
            Transfer::Payload
        ),
        Err(recovery::Error::Frozen)
    );
    let calls = host.calls.load(Ordering::Relaxed);
    host.frozen.store(false, Ordering::Relaxed);
    let mut restarted = Controller::new(Role::Ingress, c.data.clone(), c.config.clone(), || {
        Some((1, 2))
    });
    restarted.remote = host.clone();
    assert!(!send(&restarted, push).await.ok);
    assert_eq!(host.calls.load(Ordering::Relaxed), calls);
    assert_eq!(host.publications.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn detach_retries_only_the_pending_grant_acknowledgement_after_restart() {
    let (_dir, c, host) = setup();
    let c = c.with_grant_check(|_| true);
    configure(&c).await;
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.detach","body":{"source":NS}}),
        1,
    );
    let detail = send(&c, preview).await.result.unwrap();
    let execute = request(
        Op::Detach,
        json!({"source":NS,"preview_id":detail["preview_id"]}),
        1,
    );
    let db = c.open().unwrap();
    let mut changed = c.clone();
    changed.owners = Arc::new(|| Some((1, 3)));
    assert_eq!(
        send(&changed, execute.clone()).await.error.unwrap().code,
        Code::GenerationConflict
    );
    assert!(Binding::load(&db, NS).is_ok());
    assert_eq!(generation(&db).unwrap(), 1);
    db.execute_batch("CREATE TRIGGER interrupt BEFORE UPDATE ON sync_receipts BEGIN SELECT RAISE(ABORT,'lost acknowledgement'); END;").unwrap();
    assert!(!send(&c, execute.clone()).await.ok);
    assert!(Binding::load(&db, NS).is_err());
    assert!(Catalog::load(&db).unwrap().pending_detach(NS).is_some());
    assert_eq!(generation(&db).unwrap(), 2);
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let mut restarted = Controller::new(Role::Ingress, c.data.clone(), c.config.clone(), || {
        Some((1, 2))
    });
    restarted.remote = host.clone();
    for cap in ["sync:admin", "config:apply"] {
        let mut denied = execute.clone();
        denied.actor.capabilities.retain(|s| s != cap);
        assert_eq!(
            send(&restarted, denied).await.error.unwrap().code,
            Code::CapabilityDenied
        );
    }
    let mut other = execute.clone();
    other.actor.id = "another".into();
    assert!(!send(&restarted, other).await.ok);
    let mut different = execute.clone();
    different.body["source"] = json!(EPOCH);
    assert_eq!(
        send(&restarted, different).await.error.unwrap().code,
        Code::IdempotencyConflict
    );
    assert!(!send(&restarted, execute.clone()).await.ok);
    assert!(!send(&changed, execute.clone()).await.ok);
    assert!(Catalog::load(&db).unwrap().pending_detach(NS).is_some());
    let restarted = restarted.with_grant_check(|_| true);
    let done = send(&restarted, execute.clone()).await;
    assert!(done.ok, "{done:?}");
    assert!(
        done.result
            .as_ref()
            .unwrap()
            .get("pending_detach")
            .is_none()
    );
    assert_eq!(done.observed_generation.value, 2);
    assert!(Catalog::load(&db).unwrap().pending_detach(NS).is_none());
    assert_eq!(send(&c, execute).await, done);
    assert_eq!(generation(&db).unwrap(), 2);
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn localize_retains_the_private_binding_without_creating_peer_grants() {
    use crate::ownership::{Carrier, Change, Choice, Definition, Incoming, Pair, Policy};
    use crate::workspace::{Workspace, relative};
    let (_dir, c, host) = setup();
    configure(&c).await;
    let source = ConfigurationSource::bind(c.config.clone()).await.unwrap();
    let mut db = c.open().unwrap();
    let definition=Definition::projected(&json!({"resource":{"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"bound"},"spec":{"protocol":"direct"}}}), Some([7;32])).unwrap();
    let key = definition.key().unwrap();
    let pair = Pair {
        namespace_id: NS.into(),
        resource_id: EPOCH.into(),
    };
    let incoming = Incoming {
        pair: pair.clone(),
        version: Version {
            namespace_id: NS.into(),
            epoch: EPOCH.into(),
            revision: 1,
        },
        verified: None,
    };
    Workspace::open(&mut db, &source, Role::Ingress, None)
        .unwrap()
        .apply(
            0,
            &[Change::Apply {
                incoming,
                definition,
                choice: Choice::Automatic,
                restore: false,
            }],
            &Policy::default(),
            |_, e| Some(e.definition.resource().clone()),
        )
        .await
        .unwrap();
    let path = c.config.join(relative(&key).unwrap());
    let original = std::fs::read(&path).unwrap();
    let mut body = json!({"source":NS,"resource":key});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.localize","body":body}),
        1,
    );
    let detail = send(&c, preview).await.result.unwrap();
    body["preview_id"] = detail["preview_id"].clone();
    let mut localize = request(Op::Localize, body, 1);
    localize.actor.capabilities = vec!["sync:write".into(), "config:apply".into()];
    let done = send(&c, localize).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(std::fs::read(path).unwrap(), original);
    let catalog = Catalog::load(&db).unwrap();
    let local = catalog.entry(&key).unwrap();
    assert_eq!(local.carrier, Carrier::Localized);
    assert_eq!(local.definition.binding(), Some([7; 32]));
    assert!(catalog.is_unlinked(&pair));
    assert_eq!(catalog.sources(&key).count(), 0);
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
    assert!(
        db.query_row(
            "SELECT owner IS NULL FROM sync_bindings WHERE ns=?",
            [NS],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}

#[tokio::test]
async fn migration_replays_a_redacted_decision_and_requires_new_destination_review() {
    let (_dir, c, host) = setup();
    configure(&c).await;
    let mut input = json!({"source":NS,"settings":{"namespaceId":NS,"origin":"https://replacement.invalid","direction":"manual"},"token":SECRET});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.migrate","body":input}),
        1,
    );
    let detail = send(&c, preview).await.result.unwrap();
    assert_eq!(detail["uploads_paused"], true);
    assert!(!detail.to_string().contains(SECRET));
    input["preview_id"] = detail["preview_id"].clone();
    let execution = request(Op::Migrate, input, 1);
    let db = c.open().unwrap();
    db.execute_batch("CREATE TRIGGER interrupt BEFORE INSERT ON sync_receipts BEGIN SELECT RAISE(ABORT,'migration interrupted'); END;").unwrap();
    assert!(!send(&c, execution.clone()).await.ok);
    assert_eq!(
        Binding::load(&db, NS).unwrap().settings.origin,
        "https://sync.invalid"
    );
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let done = send(&c, execution.clone()).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(send(&c, execution).await, done);
    let binding = Binding::load(&db, NS).unwrap();
    assert_eq!(binding.settings.origin, "https://replacement.invalid");
    assert!(binding.allow(&db, Transfer::Payload).is_err());
    let status = send(&c, request(Op::Status, json!({}), 2))
        .await
        .result
        .unwrap();
    assert!(!status.to_string().contains(SECRET));
    assert_eq!(status["sources"][0]["uploads_paused"], true);
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn embedded_peer_approval_binds_target_fingerprint_and_authority_without_yaml_on_disk() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let (_dir, c, _) = setup();
    let manual = c.config.join("manual.yaml");
    let profile = Zeroizing::new(std::fs::read(&manual).unwrap());
    std::fs::remove_file(&manual).unwrap();
    let grants = Arc::new(AtomicUsize::new(0));
    let applied = grants.clone();
    let c = c.with_embedded_profile(profile).with_peer_owner(
        "local-ingress".into(),
        move |generation, approved, _, _| {
            assert_eq!(approved.fingerprint(), [7; 32]);
            assert_eq!(approved.peer(), "exit");
            assert_eq!(generation, 2);
            applied.fetch_add(1, Ordering::SeqCst);
            async { Some(3) }
        },
    );
    configure(&c).await;
    let db = c.open().unwrap();
    let content = json!({"role":"egress","target":"local-ingress","peer":"exit","displayName":"Exit",
        "fingerprint":vec![7;32],"action":{"type":"add"},"expiresAtMs":null});
    let item = json!({"revision":1,"commitId":NS,"groupEnd":true,"truncated":false,"change":{
        "operation":"create","kind":"DeviceGrant","resourceId":NS,"groupId":EPOCH,
        "metadata":{"name":"exit","namespace":"default"},"content":content,"digest":hash(&content).unwrap()}});
    db.execute(
        "INSERT INTO sync_inbox VALUES(?,?,1,?,?)",
        params![NS, EPOCH, NS, item.to_string()],
    )
    .unwrap();
    let directory = |items: Vec<Value>| {
        let pages =
            json!([{"namespaceId":NS,"epoch":EPOCH,"directoryVersion":items.len(),"items":items}]);
        db.execute(
            "INSERT OR REPLACE INTO sync_directory VALUES(?,?)",
            params![NS, pages.to_string()],
        )
        .unwrap();
    };
    directory(vec![]);
    let mut input = json!({"source":NS,"commit_id":NS,"group_id":EPOCH,"identity":true});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.review","body":input}),
        1,
    );
    let mut denied = preview.clone();
    denied
        .actor
        .capabilities
        .retain(|s| s != "enrollment:write");
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    let detail = send(&c, preview).await.result.unwrap();
    let fingerprint = URL_SAFE_NO_PAD.encode([7; 32]);
    assert_eq!(detail["identity"]["fingerprint"], fingerprint);
    input["preview_id"] = detail["preview_id"].clone();
    let approval = request(Op::Review, input, 1);
    let mut denied = approval.clone();
    denied
        .actor
        .capabilities
        .retain(|s| s != "enrollment:write");
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    assert_eq!(grants.load(Ordering::SeqCst), 0);
    let done = send(&c, approval.clone()).await;
    assert!(done.ok, "{done:?}");
    assert_eq!(send(&c, approval).await, done);
    assert_eq!(grants.load(Ordering::SeqCst), 1);
    directory(vec![json!({"fingerprint":fingerprint})]);
    let denied = request(
        Op::Preview,
        json!({"operation":"sync.review","body":{"source":NS,"commit_id":NS,"group_id":EPOCH,"identity":true}}),
        2,
    );
    assert_eq!(
        send(&c, denied).await.error.unwrap().code,
        Code::CapabilityDenied
    );
    assert_eq!(grants.load(Ordering::SeqCst), 1);
    assert!(!manual.exists());
    assert!(!c.config.join("ingress.yaml").exists());
}

async fn automatic_source(c: &Controller, direction: &str) {
    let settings = json!({"namespaceId":NS,"origin":"https://sync.invalid","direction":direction});
    assert!(
        send(
            c,
            request(Op::Configure, json!({"settings":settings,"token":TOKEN}), 0)
        )
        .await
        .ok
    );
}

async fn wait_poll(c: &Controller, expected: &str) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        loop {
            let status = send(c, request(Op::Status, json!({}), 0))
                .await
                .result
                .unwrap();
            if status["sources"][0]["polling"]["status"] == expected {
                return status["sources"][0].clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("scheduled refresh")
}

#[tokio::test]
async fn startup_and_reconnect_stage_without_applying_or_invalidating_unchanged_previews() {
    let (_dir, c, host) = setup();
    automatic_source(&c, "pull").await;
    let (network, rx) = tokio::sync::watch::channel(());
    let monitor = c.clone();
    let task = tokio::spawn(async move { monitor.run_polling(Some(rx)).await });
    let status = wait_poll(&c, "ready").await;
    assert_eq!(status["staged"], 1);
    assert_eq!(status["head"], 0);
    assert_eq!(
        status["polling"]["next_attempt"].as_i64().unwrap()
            - status["polling"]["last_success"].as_i64().unwrap(),
        300
    );
    let calls = host.calls.load(Ordering::Relaxed);
    assert_eq!(generation(&c.open().unwrap()).unwrap(), 2);
    network.send_replace(());
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while host.calls.load(Ordering::Relaxed) < calls + 5 {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    host.frozen.store(true, Ordering::Relaxed);
    network.send_replace(());
    let paused = wait_poll(&c, "blocked").await;
    assert_eq!(paused["uploads_paused"], true);
    assert_eq!(generation(&c.open().unwrap()).unwrap(), 3);
    assert_eq!(host.publications.load(Ordering::Relaxed), 0);
    task.abort();
}

#[tokio::test]
async fn manual_sources_do_not_poll_and_push_only_does_not_fetch_changes() {
    let (_dir, c, host) = setup();
    configure(&c).await;
    let monitor = c.clone();
    let (network, rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(async move { monitor.run_polling(Some(rx)).await });
    network.send_replace(());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
    task.abort();

    let (_dir, c, host) = setup();
    let monitor = c.clone();
    let task = tokio::spawn(async move { monitor.run_polling::<()>(None).await });
    automatic_source(&c, "push").await;
    let status = wait_poll(&c, "ready").await;
    assert_eq!(status["staged"], 0);
    assert_eq!(host.calls.load(Ordering::Relaxed), 5);
    assert_eq!(host.publications.load(Ordering::Relaxed), 0);
    task.abort();
}

struct Throttled;
#[async_trait::async_trait]
impl Remote for Throttled {
    async fn call(&self, _: &Binding, _: Call<'_>) -> Result<Document> {
        Err(source::Error::Transient(Some(std::time::Duration::from_secs(120))).into())
    }
}

#[tokio::test]
async fn scheduled_network_retry_respects_service_delay() {
    let (_dir, mut c, _) = setup();
    automatic_source(&c, "bidirectional").await;
    c.remote = Arc::new(Throttled);
    let monitor = c.clone();
    let task = tokio::spawn(async move { monitor.run_polling::<()>(None).await });
    let status = wait_poll(&c, "backoff").await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(status["polling"]["next_attempt"].as_u64().unwrap() >= now + 118);
    assert!(status["polling"]["last_success"].is_null());
    assert_eq!(generation(&c.open().unwrap()).unwrap(), 1);
    task.abort();
}

struct BlockFirst {
    base: Arc<Host>,
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
    blocked: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl Remote for BlockFirst {
    async fn call(&self, b: &Binding, call: Call<'_>) -> Result<Document> {
        if matches!(call, Call::Get(Read::Access, _)) && !self.blocked.swap(true, Ordering::Relaxed)
        {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        self.base.call(b, call).await
    }
}

#[tokio::test]
async fn migration_cancels_slow_poll_without_blocking_controls_or_staging_old_history() {
    let (_dir, mut c, base) = setup();
    automatic_source(&c, "pull").await;
    let remote = Arc::new(BlockFirst {
        base,
        arrived: Default::default(),
        release: Default::default(),
        blocked: Default::default(),
    });
    c.remote = remote.clone();
    let monitor = c.clone();
    let task = tokio::spawn(async move { monitor.run_polling::<()>(None).await });
    tokio::time::timeout(std::time::Duration::from_secs(3),async{
        remote.arrived.notified().await;
        let mut input=json!({"source":NS,"settings":{"namespaceId":NS,"origin":"https://new.invalid","direction":"pull"},"token":SECRET});
        let preview=send(&c,request(Op::Preview,json!({"operation":"sync.migrate","body":input}),1)).await;
        input["preview_id"]=preview.result.unwrap()["preview_id"].clone();
        assert!(send(&c,request(Op::Migrate,input,1)).await.ok);
        remote.release.notify_one();
    }).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let reply = send(&c, request(Op::Status, json!({}), 0)).await;
    assert_eq!(reply.observed_generation.value, 2);
    let status = &reply.result.unwrap()["sources"][0];
    assert_eq!(status["origin"], "https://new.invalid");
    assert_eq!(status["staged"], 0);
    assert!(status["polling"].is_null());
    assert_eq!(status["uploads_paused"], true);
    task.abort();
}

#[tokio::test]
async fn local_credential_review_binds_target_and_slot_without_disclosing_or_uploading_it() {
    use std::sync::atomic::AtomicBool;
    let (_dir, c, host) = setup();
    let present = Arc::new(AtomicBool::new(false));
    let exists = present.clone();
    let c = c.with_private_references(move |slot| {
        slot == "private-slot" && exists.load(Ordering::Relaxed)
    });
    configure(&c).await;
    let mut input =
        json!({"source":NS,"commit_id":NS,"group_id":EPOCH,"credentials":{(NS):"private-slot"}});
    let db = c.open().unwrap();
    let stage = |host: &str, n: i64| {
        let doc = json!({"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"secure","namespace":"default"},"spec":{"protocol":"socks5","host":host,"port":1080}});
        let content = json!({"resource":doc,"requires":["spec.credentialsRef"]});
        let item = json!({"revision":n,"commitId":NS,"groupEnd":true,"truncated":false,
            "change":{"groupId":EPOCH,"resourceId":NS,"kind":"TransitProxy","operation":if n==1{"create"}else{"update"},
            "metadata":doc["metadata"],"digest":hash(&content).unwrap(),"content":content}});
        db.execute("DELETE FROM sync_inbox", []).unwrap();
        db.execute(
            "INSERT INTO sync_inbox VALUES(?,?,?,?,?)",
            params![NS, EPOCH, n, NS, item.to_string()],
        )
        .unwrap();
    };
    let preview = |input: &Value| {
        request(
            Op::Preview,
            json!({"operation":"sync.review","body":input}),
            0,
        )
    };
    stage("first.invalid", 1);
    assert!(!send(&c, preview(&input)).await.ok);
    present.store(true, Ordering::Relaxed);
    let mut limited = preview(&input);
    limited.actor.capabilities.retain(|s| s != "sync:write");
    assert!(!send(&c, limited).await.ok);
    assert!(
        !c.dispatch_sync(preview(&input), ManagementSource::Web)
            .await
            .ok
    );
    let first = send(&c, preview(&input)).await.result.unwrap();
    assert_eq!(first["binding_targets"][0]["host"], "first.invalid");
    assert!(!first.to_string().contains("private-slot"));
    input["preview_id"] = first["preview_id"].clone();
    let run = request(Op::Review, input.clone(), 1);
    let mut altered = run.clone();
    altered.body["credentials"][NS] = json!("different");
    assert!(!send(&c, altered).await.ok);
    present.store(false, Ordering::Relaxed);
    assert!(!send(&c, run.clone()).await.ok);
    let file = c.config.join("synced/default/transit-proxy/secure.yaml");
    assert!(!file.exists());
    present.store(true, Ordering::Relaxed);
    db.execute_batch("CREATE TRIGGER reject_bound BEFORE INSERT ON sync_receipts BEGIN SELECT RAISE(ABORT,'rollback'); END;").unwrap();
    assert!(!send(&c, run.clone()).await.ok);
    assert!(!file.exists());
    db.execute_batch("DROP TRIGGER reject_bound").unwrap();
    let reply = send(&c, run).await;
    assert!(reply.ok, "{reply:?}");
    let doc = std::fs::read_to_string(&file).unwrap();
    assert!(doc.contains("private-slot"));
    stage("other.invalid", 2);
    let mut no_binding = input.clone();
    no_binding.as_object_mut().unwrap().remove("credentials");
    no_binding.as_object_mut().unwrap().remove("preview_id");
    no_binding["preview_id"] =
        send(&c, preview(&no_binding)).await.result.unwrap()["preview_id"].clone();
    assert!(!send(&c, request(Op::Review, no_binding, 2)).await.ok);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), doc);
    input.as_object_mut().unwrap().remove("preview_id");
    let second = send(&c, preview(&input)).await.result.unwrap();
    assert_eq!(second["binding_targets"][0]["host"], "other.invalid");
    input["preview_id"] = second["preview_id"].clone();
    assert!(send(&c, request(Op::Review, input, 2)).await.ok);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("other.invalid")
    );
    for table in ["sync_receipts", "sync_previews", "sync_inbox", "sync_audit"] {
        let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..row.as_ref().column_count() {
                assert!(
                    !row.get::<_, String>(i)
                        .unwrap_or_default()
                        .contains("private-slot")
                );
            }
        }
    }
    assert_eq!(host.calls.load(Ordering::Relaxed), 1);
}

struct RetiredHost(Arc<Host>);
#[async_trait::async_trait]
impl Remote for RetiredHost {
    async fn call(&self, b: &Binding, call: Call<'_>) -> Result<Document> {
        if b.settings.namespace_id == NS {
            return Err(source::Error::Access.into());
        }
        let mut proxy = Binding {
            sharing: vec![],
            settings: b.settings.clone(),
            epoch: b.epoch.clone(),
            token: b.token.clone(),
            mode: b.mode.clone(),
        };
        proxy.settings.namespace_id = NS.into();
        let mut doc = self.0.call(&proxy, call).await?;
        if doc.body["namespaceId"] == NS {
            doc.body["namespaceId"] = json!(b.settings.namespace_id);
        }
        Ok(doc)
    }
}

#[tokio::test]
async fn retired_source_preserves_private_state_while_another_source_fetches() {
    use pathchord_sync_protocol::{
        recovery::{Denial, DirectoryHead, Invitation, TrustStore},
        trust::Fingerprint,
    };
    let (dir, mut c, host) = setup();
    configure(&c).await;
    let path = dir.path().join("trust");
    let mut trust = TrustStore::enroll(&path, "device", NS, EPOCH, Invitation::Unverified).unwrap();
    let denial = Denial::Namespace(Fingerprint([7; 32]));
    trust
        .record_revocation(
            NS,
            DirectoryHead::default(),
            DirectoryHead {
                version: 1,
                digest: [8; 32],
            },
            denial,
        )
        .unwrap();
    drop(trust);
    let file = c.config.join("manual.yaml");
    let before = std::fs::read(&file).unwrap();
    c.remote = Arc::new(RetiredHost(host));
    let failed = send(&c, request(Op::Fetch, json!({"source":NS}), 1)).await;
    assert_eq!(failed.error.unwrap().code, Code::CapabilityDenied);
    let settings =
        json!({"namespaceId":EPOCH,"origin":"https://other.invalid","direction":"manual"});
    assert!(
        send(
            &c,
            request(Op::Configure, json!({"settings":settings,"token":TOKEN}), 1)
        )
        .await
        .ok
    );
    assert!(
        send(&c, request(Op::Fetch, json!({"source":EPOCH}), 2))
            .await
            .ok
    );
    assert!(Binding::load(&c.open().unwrap(), NS).is_ok());
    assert_eq!(before, std::fs::read(file).unwrap());
    assert!(
        TrustStore::open(&path, "device", NS)
            .unwrap()
            .denials()
            .contains(&denial)
    );
}

async fn sharing(c: &Controller, direction: &str, enabled: bool, n: u64) -> RequestEnvelope {
    let mut input = json!({"source":NS,"sharing":{"class":"proxy_credentials","direction":direction,"enabled":enabled}});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.trust","body":input}),
        n,
    );
    let details = send(c, preview).await.result.unwrap();
    assert_eq!(details["warning"], crate::projection::Disclosure::WARNING);
    assert_eq!(details["origin"], "https://sync.invalid");
    input["preview_id"] = details["preview_id"].clone();
    request(Op::Trust, input, n)
}
#[tokio::test]
async fn sharing_requires_local_approval_and_is_cleared_on_migration() {
    let (_dir, c, _) = setup();
    configure(&c).await;
    let opt = sharing(&c, "send", true, 1).await;
    let permissions = || {
        let db = c.open().unwrap();
        credentials::permissions(&db, &Binding::load(&db, NS).unwrap().settings).unwrap()
    };
    assert!(permissions().is_empty());
    assert!(!c.dispatch_sync(opt.clone(), ManagementSource::Web).await.ok);
    assert!(send(&c, opt).await.ok);
    assert_eq!(permissions().len(), 1);
    assert!(send(&c, sharing(&c, "receive", true, 2).await).await.ok);
    assert!(send(&c, sharing(&c, "send", false, 3).await).await.ok);
    assert!(
        permissions()
            .iter()
            .all(|p| p.enabled == (p.direction == "receive"))
    );
    let mut input = json!({"source":NS,"settings":{"namespaceId":NS,"origin":"https://replacement.invalid","direction":"manual"},"token":SECRET});
    let p = send(
        &c,
        request(
            Op::Preview,
            json!({"operation":"sync.migrate","body":input}),
            4,
        ),
    )
    .await
    .result
    .unwrap();
    input["preview_id"] = p["preview_id"].clone();
    assert!(send(&c, request(Op::Migrate, input, 4)).await.ok);
    assert!(permissions().is_empty());
}

#[tokio::test]
async fn consented_projection_resolves_only_allowed_fields_from_the_local_provider() {
    use crate::projection::Origin;
    let (_dir, c, _) = setup();
    configure(&c).await;
    let c = c.with_private_provider(|slot| match slot {
        "good" => Some([("password".into(), "private-value".into())].into()),
        "raw" => Some([("engine_document".into(), "raw".into())].into()),
        _ => None,
    });
    let doc = |slot: &str| json!({"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"office"},"spec":{"protocol":"socks5","host":"example.invalid","port":1080,"credentialsRef":slot}});
    let projected = |slot: &str| {
        let b = Binding::load(&c.open().unwrap(), NS).unwrap();
        let p = b.projection(Role::Ingress, "send").unwrap();
        p.project(Origin::Declaration, &doc(slot), &c.references)
            .map(|v| v.content(&p).unwrap().clone())
    };
    assert_eq!(
        projected("good").unwrap()["requires"],
        json!(["spec.credentialsRef"])
    );
    assert!(send(&c, sharing(&c, "send", true, 1).await).await.ok);
    assert_eq!(
        projected("good").unwrap()["credentials"]["password"],
        "private-value"
    );
    assert!(projected("raw").is_err());
    assert!(projected("missing").is_err());
}

#[tokio::test]
async fn incoming_secret_uses_a_private_slot_and_rollback_keeps_the_previous_file() {
    let (dir, c, _) = setup();
    let root = dir.path().join("credentials");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("original"), "old").unwrap();
    let read = root.clone();
    let c = c
        .with_slot_directory(root.clone())
        .with_private_provider(move |slot| {
            serde_json::from_slice(&std::fs::read(read.join(slot)).ok()?).ok()
        });
    configure(&c).await;
    assert!(send(&c, sharing(&c, "receive", true, 1).await).await.ok);
    let content = json!({"resource":{"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"office","namespace":"default"},"spec":{"protocol":"socks5","host":"proxy.invalid","port":1080}},"credentials":{"password":"sensitive-value"}});
    let item = json!({"revision":1,"commitId":NS,"groupEnd":true,"truncated":false,"change":{"groupId":EPOCH,"resourceId":NS,"kind":"TransitProxy","operation":"create","metadata":content["resource"]["metadata"],"digest":hash(&content).unwrap(),"content":content}});
    let db = c.open().unwrap();
    db.execute(
        "INSERT INTO sync_inbox VALUES(?,?,1,?,?)",
        params![NS, EPOCH, NS, item.to_string()],
    )
    .unwrap();
    let mut body = json!({"source":NS,"commit_id":NS,"group_id":EPOCH,"accept_sensitive":true});
    let mut unsupported = c.clone();
    unsupported.slots = None;
    let refused = send(
        &unsupported,
        request(
            Op::Preview,
            json!({"operation":"sync.review","body":body}),
            2,
        ),
    )
    .await;
    assert!(!refused.ok);
    assert_eq!(generation(&db).unwrap(), 2);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    let preview = send(
        &c,
        request(
            Op::Preview,
            json!({"operation":"sync.review","body":body}),
            2,
        ),
    )
    .await
    .result
    .unwrap();
    assert!(!preview.to_string().contains("sensitive-value"));
    body["preview_id"] = preview["preview_id"].clone();
    let execute = request(Op::Review, body, 2);
    assert!(
        !c.dispatch_sync(execute.clone(), ManagementSource::Web)
            .await
            .ok
    );
    db.execute_batch("CREATE TRIGGER interrupt BEFORE INSERT ON sync_receipts BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    assert!(!send(&c, execute.clone()).await.ok);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let result = send(&c, execute).await;
    assert!(result.ok, "{result:?}");
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("sensitive-value")
    );
    let yaml =
        std::fs::read_to_string(c.config.join("synced/default/transit-proxy/office.yaml")).unwrap();
    assert!(!yaml.contains("sensitive-value"));
    let doc: Value = serde_yaml::from_str(&yaml).unwrap();
    let slot = doc["spec"]["credentialsRef"].as_str().unwrap();
    assert!(slot.starts_with("sync-"));
    assert_eq!(
        std::fs::read_to_string(root.join("original")).unwrap(),
        "old"
    );
    assert!(
        std::fs::read_to_string(root.join(slot))
            .unwrap()
            .contains("sensitive-value")
    );
}

#[tokio::test]
async fn queued_disclosure_stops_on_revocation_rotation_or_changed_target() {
    let (_dir, c, host) = setup();
    let rotated = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let live = rotated.clone();
    let c = c.with_private_provider(move |_| {
        Some(
            [(
                "password".into(),
                if live.load(Ordering::Relaxed) {
                    "changed"
                } else {
                    "test-value"
                }
                .into(),
            )]
            .into(),
        )
    });
    configure(&c).await;
    let yaml = "apiVersion: pathchord.io/v1\nkind: TransitProxy\nmetadata: {name: office}\nspec: {protocol: socks5, host: proxy.invalid, port: 1080, credentialsRef: local-slot}\n";
    let file = c.config.join("proxy.yaml");
    std::fs::write(&file, yaml).unwrap();
    assert!(send(&c, sharing(&c, "send", true, 1).await).await.ok);
    let mut db = c.open().unwrap();
    let b = Binding::load(&db, NS).unwrap();
    let src = ConfigurationSource::bind(c.config.clone()).await.unwrap();
    let policy = b.projection(Role::Ingress, "send").unwrap();
    let doc: Value = serde_yaml::from_str(yaml).unwrap();
    let projected = policy
        .project(crate::projection::Origin::Declaration, &doc, &c.references)
        .unwrap();
    let commit = json!({"changes":[{"kind":"TransitProxy","metadata":doc["metadata"],"operation":"create","content":projected.content(&policy).unwrap()}]});
    c.recheck_delivery(&mut db, &src, &b, &commit)
        .await
        .unwrap();
    std::fs::write(&file, yaml.replace("proxy.invalid", "moved.invalid")).unwrap();
    assert!(
        c.recheck_delivery(&mut db, &src, &b, &commit)
            .await
            .is_err()
    );
    std::fs::write(&file, yaml).unwrap();
    rotated.store(true, Ordering::Relaxed);
    assert!(
        c.recheck_delivery(&mut db, &src, &b, &commit)
            .await
            .is_err()
    );
    rotated.store(false, Ordering::Relaxed);
    assert!(send(&c, sharing(&c, "send", false, 2).await).await.ok);
    assert!(
        c.recheck_delivery(&mut db, &src, &b, &commit)
            .await
            .is_err()
    );
    assert_eq!(host.publications.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn two_local_clients_require_independent_subscription_consent_and_keep_fetches_local() {
    use crate::projection::{Origin, PrivateStore};
    let (_one, alice, _) = setup();
    let (two, bob, _) = setup();
    let alice = alice.with_private_provider(|slot| {
        (slot == "upstream").then(|| [("bearer_token".into(), "test-private-bearer".into())].into())
    });
    let folder = two.path().join("slots");
    let read = folder.clone();
    let bob = bob
        .with_slot_directory(folder)
        .with_private_provider(move |slot| {
            serde_json::from_slice(&std::fs::read(read.join(slot)).ok()?).ok()
        });
    let grant =
        |direction: &str| json!({"class":"subscription","direction":direction,"enabled":true});
    for c in [&alice, &bob] {
        configure(c).await
    }
    let db = alice.open().unwrap();
    let receiver = bob.open().unwrap();
    let settings = Binding::load(&db, NS).unwrap();
    let doc = json!({"apiVersion":"pathchord.io/v1","kind":"Subscription","metadata":{"name":"office"},"spec":{"source":{"type":"clash","url":"https://provider.invalid/list","credentialsRef":"upstream"},"refresh":{"intervalSeconds":3600},"cache":{"path":"local.snapshot","maxAgeSeconds":86400}}});
    let denied = settings.projection(Role::Ingress, "send").unwrap();
    assert!(
        denied
            .project(Origin::Declaration, &doc, &alice.references)
            .is_err()
    );
    credentials::Sharing::parse(&grant("send"))
        .unwrap()
        .apply(&db, &settings)
        .unwrap();
    let p = Binding::load(&db, NS)
        .unwrap()
        .projection(Role::Ingress, "send")
        .unwrap();
    let outbound = p
        .project(Origin::Declaration, &doc, &alice.references)
        .unwrap();
    let payload = outbound.content(&p).unwrap();
    assert!(!payload.to_string().contains("upstream"));
    assert!(!payload.to_string().contains("local.snapshot"));
    let before = Binding::load(&receiver, NS).unwrap();
    assert!(
        before
            .projection(Role::Ingress, "receive")
            .unwrap()
            .receive(payload, None, &bob.references)
            .is_err()
    );
    credentials::Sharing::parse(&grant("receive"))
        .unwrap()
        .apply(&receiver, &before)
        .unwrap();
    let after = Binding::load(&receiver, NS).unwrap();
    let mut slots = credentials::Slots {
        controller: &bob,
        db: &receiver,
    };
    let local = after
        .projection(Role::Ingress, "receive")
        .unwrap()
        .receive(payload, None, &slots)
        .unwrap()
        .materialize(&mut slots, || false)
        .unwrap();
    assert_eq!(local["spec"]["source"]["url"], doc["spec"]["source"]["url"]);
    let reference = local["spec"]["source"]["credentialsRef"].as_str().unwrap();
    assert_ne!(reference, "upstream");
    assert_eq!(
        slots.resolve(reference).unwrap()["bearer_token"],
        "test-private-bearer"
    );
    assert_ne!(local["spec"]["cache"]["path"], "local.snapshot");
    assert!(
        after
            .projection(Role::Ingress, "send")
            .unwrap()
            .project(Origin::Declaration, &local, &slots)
            .is_err()
    );
    assert!(
        p.project(Origin::SubscriptionCache, &local, &slots)
            .is_err()
    );
}

#[tokio::test]
async fn device_recovery_is_actor_bound_local_and_redacted() {
    let (_dir, c, _) = setup();
    configure(&c).await;
    let mut body = json!({"source":NS,"action":"defer"});
    let preview = request(
        Op::Preview,
        json!({"operation":"sync.recover","body":body}),
        1,
    );
    for cap in ["sync:trust", "sync:admin", "config:apply"] {
        let mut denied = preview.clone();
        denied.actor.capabilities.retain(|v| v != cap);
        assert!(!send(&c, denied).await.ok)
    }
    assert!(
        !c.dispatch_sync(preview.clone(), ManagementSource::Web)
            .await
            .ok
    );
    let p = send(&c, preview).await.result.unwrap();
    assert_eq!(p["previous"]["epoch"], EPOCH);
    assert!(p.get("token").is_none());
    body["preview_id"] = p["preview_id"].clone();
    let execute = request(Op::Recover, body, 1);
    let mut other = execute.clone();
    other.actor.id = "other".into();
    assert!(!send(&c, other).await.ok);
    assert_eq!(generation(&c.open().unwrap()).unwrap(), 1);
    let ok = send(&c, execute.clone()).await;
    assert!(ok.ok, "{ok:?}");
    assert_eq!(send(&c, execute).await, ok);
    let db = c.open().unwrap();
    let b = Binding::load(&db, NS).unwrap();
    assert!(b.allow(&db, Transfer::Payload).is_err());
    assert!(b.allow(&db, Transfer::Receipt).is_ok());
}

const NEXT_EPOCH: &str = "33333333-3333-4333-8333-333333333333";
struct RecoveredHost;
#[async_trait::async_trait]
impl Remote for RecoveredHost {
    async fn call(&self, _: &Binding, call: Call<'_>) -> Result<Document> {
        let body = match call {
            Call::Get(Read::Manifest, None) => {
                json!({"namespaceId":NS,"epoch":NEXT_EPOCH,"mode":"unsigned","frozen":false,"cursor":"recovery"})
            }
            Call::Get(Read::Epoch, Some(NEXT_EPOCH)) => {
                json!({"candidate":{"namespaceId":NS,"epoch":NEXT_EPOCH,"revision":101},"statement":{"namespaceId":NS,"epoch":NEXT_EPOCH,"transition":{"incomplete":true,"revision":101,"previousEpoch":EPOCH,"previousRevision":100,"previousDigest":"11".repeat(32),"previousCheckpoint":null,"decisionDigest":"22".repeat(32),"covered":[{"revision":100,"digest":"11".repeat(32)}]}},"checkpoint":null,"signatures":[]})
            }
            Call::Get(Read::Revocations | Read::Changes, None) => {
                json!({"namespaceId":NS,"epoch":NEXT_EPOCH,"items":[],"nextCursor":null})
            }
            _ => panic!("unexpected delivery during recovery"),
        };
        Ok(Document { body, etag: None })
    }
}
async fn recovery_request(c: &Controller, action: &str, n: u64) -> RequestEnvelope {
    let mut input = json!({"source":NS,"action":action});
    let p = send(
        c,
        request(
            Op::Preview,
            json!({"operation":"sync.recover","body":input}),
            n,
        ),
    )
    .await
    .result
    .unwrap();
    assert_eq!(p["decision"], "review_epoch");
    input["preview_id"] = p["preview_id"].clone();
    request(Op::Recover, input, n)
}
#[tokio::test]
async fn interrupted_confirmation_retains_the_old_outbox_until_one_atomic_retry() {
    let (_dir, mut c, _) = setup();
    configure(&c).await;
    c.remote = Arc::new(RecoveredHost);
    assert!(send(&c, recovery_request(&c, "defer", 1).await).await.ok);
    let confirm = recovery_request(&c, "confirm", 2).await;
    let db = c.open().unwrap();
    db.execute_batch("CREATE TRIGGER interrupt BEFORE INSERT ON sync_receipts BEGIN SELECT RAISE(ABORT,'interrupt'); END;").unwrap();
    assert!(!send(&c, confirm.clone()).await.ok);
    assert_eq!(Binding::load(&db, NS).unwrap().epoch, EPOCH);
    assert!(Outbox::open(&db, NS, NEXT_EPOCH).is_err());
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let mut restart = Controller::new(Role::Ingress, c.data.clone(), c.config.clone(), || {
        Some((1, 2))
    });
    restart.remote = Arc::new(RecoveredHost);
    let reply = send(&restart, confirm.clone()).await;
    assert!(reply.ok, "{reply:?}");
    assert_eq!(send(&restart, confirm).await, reply);
    assert_eq!(Binding::load(&db, NS).unwrap().epoch, NEXT_EPOCH);
    assert_eq!(
        Outbox::open(&db, NS, NEXT_EPOCH)
            .unwrap()
            .queue()
            .head()
            .revision,
        101
    );
    assert!(Outbox::open(&db, NS, EPOCH).is_ok());
}

#[tokio::test]
async fn recovery_on_one_device_never_approves_another_device_or_replays_old_work() {
    let (_first, mut a, _) = setup();
    let (_second, mut b, _) = setup();
    for c in [&mut a, &mut b] {
        configure(c).await;
        let mut db = c.open().unwrap();
        let base = Binding::load(&db, NS).unwrap();
        let content = json!({"resource":{"kind":"TransitProxy"}});
        let commit = json!({"namespaceId":NS,"epoch":EPOCH,"commitId":NS,"signatures":[],"changes":[{"groupId":NS,"resourceId":EPOCH,"kind":"TransitProxy","metadata":{"namespace":"default","name":"offline"},"operation":"create","base":null,"content":content,"digest":hash(&content).unwrap(),"nonce":"01".repeat(16)}]});
        base.outbox(&db).unwrap().enqueue(&mut db, commit).unwrap();
        c.remote = Arc::new(RecoveredHost);
    }
    let stale = recovery_request(&b, "confirm", 1).await;
    assert!(send(&b, recovery_request(&b, "defer", 1).await).await.ok);
    assert!(send(&a, recovery_request(&a, "confirm", 1).await).await.ok);
    assert!(!send(&b, stale).await.ok);
    for (c, epoch) in [(&a, NEXT_EPOCH), (&b, EPOCH)] {
        let db = c.open().unwrap();
        assert_eq!(Binding::load(&db, NS).unwrap().epoch, epoch);
        assert!(
            Outbox::open(&db, NS, EPOCH)
                .unwrap()
                .queue()
                .commit(NS)
                .is_some()
        );
    }
    assert!(
        Outbox::open(&a.open().unwrap(), NS, NEXT_EPOCH)
            .unwrap()
            .queue()
            .commit(NS)
            .is_none()
    );
    let request = recovery_request(&b, "confirm", 2).await;
    assert!(send(&b, request).await.ok);
}
