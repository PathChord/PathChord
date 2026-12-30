use pathchord_config::{
    ConfigurationSource, MAX_CONFIGURATION_BYTES, MAX_CONFIGURATION_DEPTH, MAX_CONFIGURATION_FILES,
    Role,
};
use pathchord_sync_client::{
    ownership::{Change, Choice, Definition, Incoming, Key, Pair, Policy},
    workspace::{Error, Mode, Usage, Workspace, relative},
};
use pathchord_sync_protocol::offline::Version;
use rusqlite::Connection;
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn apply(namespace: &str, id: u32, kind: &str, name: &str, spec: serde_json::Value) -> Change {
    Change::Apply{
        incoming:Incoming{
            pair:Pair{namespace_id:namespace.into(),resource_id:format!("00000000-0000-4000-8000-{id:012}")},
            version:Version{namespace_id:namespace.into(),epoch:"00000000-0000-4000-8000-000000000099".into(),revision:1},verified:None,
        },
        definition:Definition::projected(&json!({"resource":{"apiVersion":"pathchord.io/v1","kind":kind,"metadata":{"name":name},"spec":spec}}),None).unwrap(),
        choice:Choice::Automatic,restore:false,
    }
}
const A: &str = "00000000-0000-4000-8000-000000000001";
const B: &str = "00000000-0000-4000-8000-000000000002";
fn batch() -> Vec<Change> {
    vec![
        apply(A, 1, "DNSPolicy", "dns", json!({"defaultRoute":"blocked"})),
        apply(B, 1, "DNSPolicy", "dns", json!({"defaultRoute":"blocked"})),
        apply(
            A,
            2,
            "FallbackPolicy",
            "fallback",
            json!({"action":"direct"}),
        ),
    ]
}
const LISTENER: &str = "apiVersion: pathchord.io/v1\nkind: Listener\nmetadata: {name: local}\nspec: {type: mixed, platform: any, bind: '127.0.0.1:7890', protocols: [tcp, udp], authentication: disabled}\n";
#[tokio::test]
async fn both_modes_validate_one_combined_graph_and_restart_without_a_server() {
    for directory in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        let file = root.join("local.yaml");
        fs::write(&file, LISTENER).unwrap();
        let source = ConfigurationSource::bind(if directory {
            root.clone()
        } else {
            file.clone()
        })
        .await
        .unwrap();
        let path = tmp.path().join("workspace.db");
        let mut db = Connection::open(&path).unwrap();
        let mut workspace = Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
        assert_eq!(
            workspace.mode(),
            if directory {
                Mode::Directory
            } else {
                Mode::Managed
            }
        );
        let policy = Policy::default();
        let render = |_: &Key, entry: &pathchord_sync_client::ownership::Entry| {
            Some(entry.definition.resource().clone())
        };
        assert!(matches!(
            workspace.apply(0, &batch()[..1], &policy, render).await,
            Err(Error::Graph)
        ));
        assert!(!root.join("synced").exists());
        let published = workspace.apply(0, &batch(), &policy, render).await.unwrap();
        assert_eq!(published.documents.len(), 3);
        assert_eq!(published.generation, 1);
        use pathchord_sync_client::workspace::Reload;
        assert_eq!(workspace.generations().unwrap().active, None);
        workspace.acknowledge(1, Reload::NeedsRestart).unwrap();
        assert_eq!(workspace.generations().unwrap().pending_restart, Some(1));
        assert_eq!(workspace.generations().unwrap().active, None);
        assert!(workspace.acknowledge(0, Reload::Active).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), LISTENER);
        let dns = root.join("synced/default/dns-policy/dns.yaml");
        assert_eq!(dns.exists(), directory);
        assert_eq!(
            source.load().await.unwrap().files.len(),
            if directory { 3 } else { 1 }
        );
        assert!(matches!(
            workspace.apply(0, &[], &policy, render).await,
            Err(Error::Recovery)
        ));
        drop(db);
        let mut db = Connection::open(&path).unwrap();
        if directory {
            // Interrupted after durable catalog update and before file replacement.
            db.execute("UPDATE workspace SET previous=X'7b7d'", [])
                .unwrap();
            fs::remove_dir_all(root.join("synced")).unwrap();
        }
        let mut workspace = Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
        assert_eq!(
            workspace.load().await.unwrap().documents,
            published.documents
        );
        workspace.acknowledge(1, Reload::Active).unwrap();
        assert_eq!(workspace.generations().unwrap().active, Some(1));
        assert_eq!(workspace.generations().unwrap().pending_restart, None);
        if directory {
            fs::write(&dns, "independent edit").unwrap();
            assert!(matches!(
                workspace.apply(1, &[], &policy, render).await,
                Err(Error::Edited)
            ));
            assert_eq!(fs::read_to_string(&dns).unwrap(), "independent edit");
        }
    }
}

#[test]
fn combined_limits_check_every_boundary_and_saturate_overflow() {
    let usage = Usage {
        bytes: MAX_CONFIGURATION_BYTES,
        files: MAX_CONFIGURATION_FILES,
        depth: MAX_CONFIGURATION_DEPTH,
    };
    let old = Usage::default();
    old.preflight(usage).unwrap();
    for over in [
        Usage {
            bytes: usage.bytes + 1,
            ..usage
        },
        Usage {
            files: usage.files + 1,
            ..usage
        },
        Usage {
            depth: usage.depth + 1,
            ..usage
        },
    ] {
        assert!(
            matches!(old.preflight(over),Err(Error::Limits{current,projected}) if current==old&&projected==over)
        );
    }
    let path = PathBuf::from("a/".repeat(16) + "b.yaml");
    let size = Usage::of([(path.as_path(), u64::MAX), (Path::new("b.yaml"), 1)]);
    assert_eq!(size.bytes, u64::MAX);
    assert_eq!(size.depth, 16);
    let key = Key {
        kind: "TrafficPolicy".into(),
        name: "balanced".into(),
        namespace: "default".into(),
    };
    assert_eq!(
        relative(&key).unwrap(),
        Path::new("synced/default/traffic-policy/balanced.yaml")
    );
    for bad in ["..", "../escape", "A", "hidden.txt", "con"] {
        assert!(
            relative(&Key {
                name: bad.into(),
                ..key.clone()
            })
            .is_err()
        );
    }
}

#[tokio::test]
async fn exceeding_combined_file_count_keeps_the_old_generation_and_all_user_files() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::write(root.join("user.yaml"), LISTENER).unwrap();
    for i in 0..MAX_CONFIGURATION_FILES - 2 {
        fs::write(root.join(format!("user-{i}.yaml")), "# owned\n").unwrap();
    }
    let source = ConfigurationSource::bind(root.to_owned()).await.unwrap();
    let mut db = Connection::open_in_memory().unwrap();
    let mut workspace =
        Workspace::open(&mut db, &source, Role::Ingress, Some(Mode::Directory)).unwrap();
    let result = workspace
        .apply(0, &batch(), &Policy::default(), |_, e| {
            Some(e.definition.resource().clone())
        })
        .await;
    assert!(
        matches!(result,Err(Error::Limits{current,projected})if current.files==1023&&projected.files==1025)
    );
    assert!(!root.join("synced").exists());
    assert_eq!(
        fs::read_to_string(root.join("user.yaml")).unwrap(),
        LISTENER
    );
    assert_eq!(
        db.query_row("SELECT generation FROM workspace", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn editor_races_are_detected_and_unrelated_valid_edits_survive_publication() {
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("user.yaml");
    fs::write(&user, LISTENER).unwrap();
    let source = ConfigurationSource::bind(dir.path().into()).await.unwrap();
    let mut db = Connection::open_in_memory().unwrap();
    let mut w = Workspace::open(&mut db, &source, Role::Ingress, Some(Mode::Directory)).unwrap();
    let policy = Policy::default();
    let result = w
        .apply(0, &batch(), &policy, |_, e| {
            fs::write(&user, format!("{LISTENER}# racing user\n")).unwrap();
            Some(e.definition.resource().clone())
        })
        .await;
    assert!(matches!(result, Err(Error::Edited)));
    assert!(!dir.path().join("synced").exists());
    let render = |_: &Key, e: &pathchord_sync_client::ownership::Entry| {
        Some(e.definition.resource().clone())
    };
    w.apply(0, &batch(), &policy, render).await.unwrap();
    let dns = dir.path().join("synced/default/dns-policy/dns.yaml");
    let dirty = format!("{}\n# edited locally\n", fs::read_to_string(&dns).unwrap());
    fs::write(&dns, &dirty).unwrap();
    let mut change = apply(
        A,
        2,
        "FallbackPolicy",
        "fallback",
        json!({"action":"reject"}),
    );
    if let Change::Apply { incoming, .. } = &mut change {
        incoming.version.revision = 2;
    }
    let next = w.apply(1, &[change], &policy, render).await.unwrap();
    assert_eq!(fs::read_to_string(&dns).unwrap(), dirty);
    assert!(next.documents.contains(&dirty));
    assert!(next.documents.iter().any(|d| d.contains("reject")));
    let held = w
        .apply(2, &[], &policy, |key, e| {
            let mut doc = e.definition.resource().clone();
            if key.kind == "DNSPolicy" {
                doc["spec"]["defaultRoute"] = json!("local");
            }
            Some(doc)
        })
        .await;
    assert!(matches!(held, Err(Error::Edited)));
    assert_eq!(fs::read_to_string(&dns).unwrap(), dirty);
}

#[tokio::test]
async fn localized_edits_are_local_transactions_even_across_interrupted_materialization() {
    use pathchord_sync_client::ownership::{Carrier, Catalog, Entry};
    for mode in [Mode::Managed, Mode::Directory] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        fs::create_dir(&root).unwrap();
        let user = root.join("main.yaml");
        let original = include_str!("../../../examples/ingress-direct.yaml");
        fs::write(&user, original).unwrap();
        let source = ConfigurationSource::bind(root.clone()).await.unwrap();
        let database = dir.path().join("sync.db");
        let mut db = Connection::open(&database).unwrap();
        let proxy = apply(A, 3, "TransitProxy", "direct", json!({"protocol":"direct"}));
        let Change::Apply {
            ref definition,
            ref incoming,
            ..
        } = proxy
        else {
            unreachable!()
        };
        let key = definition.key().unwrap();
        let pair = incoming.pair.clone();
        let file = root.join(relative(&key).unwrap());
        let mut patched = definition.resource().clone();
        patched["spec"]["weight"] = json!(3);
        let edit = Change::Edit {
            key: key.clone(),
            definition: Definition::projected(&json!({"resource":patched}), None).unwrap(),
        };
        let render = |_: &Key, e: &Entry| Some(e.definition.resource().clone());
        let policy = Policy::default();
        let mut workspace = Workspace::open(&mut db, &source, Role::Ingress, Some(mode)).unwrap();
        workspace.apply(0, &[proxy], &policy, render).await.unwrap();
        workspace
            .apply(1, &[Change::Localize(key.clone())], &policy, render)
            .await
            .unwrap();
        workspace.apply(2, &[edit], &policy, render).await.unwrap();
        let mut generation = 3;
        if mode == Mode::Directory {
            let mut external = patched.clone();
            external["spec"]["weight"] = json!(11);
            fs::write(&file, serde_yaml::to_string(&external).unwrap()).unwrap();
            generation = workspace
                .ingest_localized(3, |v, _| {
                    Definition::projected(&json!({"resource":v}), None).ok()
                })
                .await
                .unwrap();
            assert_eq!(generation, 4);
        } else {
            assert!(!file.exists());
        }
        drop(db);
        let mut db = Connection::open(&database).unwrap();
        let catalog = Catalog::load(&db).unwrap();
        let entry = catalog.entry(&key).unwrap();
        assert_eq!(entry.carrier, Carrier::Localized);
        assert!(!entry.dirty && catalog.is_unlinked(&pair));
        assert_eq!(
            entry.definition.resource()["spec"]["weight"],
            if mode == Mode::Directory { 11 } else { 3 }
        );
        let mut workspace = Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
        let active = workspace.load().await.unwrap();
        assert_eq!(active.documents.len(), 2);
        let previous = if file.exists() {
            fs::read_to_string(&file).ok()
        } else {
            None
        };
        workspace
            .apply(
                generation,
                &[Change::DeleteLocal(key.clone())],
                &policy,
                render,
            )
            .await
            .unwrap();
        if let Some(old) = previous {
            fs::write(&file, &old).unwrap();
            let before = serde_json::to_vec(&std::collections::BTreeMap::from([(
                relative(&key).unwrap(),
                old,
            )]))
            .unwrap();
            db.execute("UPDATE workspace SET previous=?", [before])
                .unwrap();
            let workspace = Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
            assert_eq!(workspace.load().await.unwrap().documents.len(), 1);
        }
        assert!(!file.exists());
        assert!(Catalog::load(&db).unwrap().is_unlinked(&pair));
        assert!(Catalog::load(&db).unwrap().entry(&key).is_none());
        assert_eq!(fs::read_to_string(&user).unwrap(), original);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='sync_outbox'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn applying_an_unsigned_alternative_keeps_its_floor_when_another_candidate_wins() {
    use pathchord_sync_client::ownership::{Catalog, Entry};
    use pathchord_sync_protocol::{jcs::canonicalize, merkle::commit_statement};
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("user.yaml"),
        include_str!("../../../examples/ingress-direct.yaml"),
    )
    .unwrap();
    let source = ConfigurationSource::bind(dir.path().into()).await.unwrap();
    let mut db = Connection::open_in_memory().unwrap();
    let mut w = Workspace::open(&mut db, &source, Role::Ingress, Some(Mode::Managed)).unwrap();
    let render = |_: &Key, e: &Entry| Some(e.definition.resource().clone());
    let base = apply(
        A,
        5,
        "TrafficPolicy",
        "weight",
        json!({"scheduler":"effectiveCapacityWeighted","sessionReplicationBudgetBps":10}),
    );
    let Change::Apply {
        ref incoming,
        ref definition,
        ..
    } = base
    else {
        unreachable!()
    };
    let mut rival = incoming.clone();
    rival.version.revision = 2;
    let mut working = definition.resource().clone();
    let mut remote = working.clone();
    remote["spec"]["sessionReplicationBudgetBps"] = json!(25);
    working["metadata"]["labels"] = json!({"review":"yes"});
    let content = json!({"resource":working});
    let digest =
        Sha256::digest(canonicalize(&content).unwrap())
            .iter()
            .fold(String::new(), |mut s, b| {
                write!(s, "{b:02x}").unwrap();
                s
            });
    let draft = json!({"namespaceId":A,"epoch":rival.version.epoch,"commitId":"00000000-0000-4000-8000-000000000010","signatures":[],"changes":[{
      "resourceId":rival.pair.resource_id,"kind":"TrafficPolicy","metadata":working["metadata"],"content":content,"digest":digest,
      "operation":"update","base":{"revision":1},"groupId":"00000000-0000-4000-8000-000000000011","nonce":"00".repeat(16)
    }]});
    let approval = Sha256::digest(canonicalize(&commit_statement(&draft).unwrap()).unwrap()).into();
    w.apply(0, &[base], &Policy::default(), render)
        .await
        .unwrap();
    assert!(w.apply_proposal(1, &draft, [0; 32], render).await.is_err());
    w.apply_proposal(1, &draft, approval, render).await.unwrap();
    let catalog = Catalog::load(&db).unwrap();
    let link = catalog.association(&rival.pair).unwrap();
    assert!(catalog.entry(&link.key).unwrap().dirty);
    assert_eq!(link.version.as_ref().unwrap().revision, 1);
    let competitor = Definition::projected(&json!({"resource":remote}), None).unwrap();
    assert!(catalog.merge(&rival, Some(&competitor), |_| false).is_err());
    let candidate = catalog.merge(&rival, Some(&competitor), |_| true).unwrap();
    assert_eq!(candidate.base.revision, 2);
    assert_eq!(
        candidate.definition.resource()["metadata"]["labels"]["review"],
        "yes"
    );
    assert_eq!(
        candidate.definition.resource()["spec"]["sessionReplicationBudgetBps"],
        25
    );
    assert_eq!(
        Catalog::load(&db)
            .unwrap()
            .association(&rival.pair)
            .unwrap()
            .version
            .as_ref()
            .unwrap()
            .revision,
        1
    );
}
