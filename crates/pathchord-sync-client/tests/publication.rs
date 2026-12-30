use pathchord_config::Role;
use pathchord_sync_client::{
    outbox::{Outbox, Snapshot},
    ownership::{Catalog, Change, Choice, Definition, Incoming, Key, Pair},
    projection::{Credential, PrivateStore, Strategy, Withheld},
    publication::{
        Automation, Error, Group, Item, Publisher, Release, Scan, State, initialize, record_export,
    },
    source::Source,
};
use pathchord_sync_protocol::offline::{ResourceHead, Version};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::HashMap;

const NS: &str = "12345678-0000-4000-8000-000000000001";
const EPOCH: &str = "12345678-0000-4000-8000-000000000002";
const RESOURCE: &str = "12345678-0000-4000-8000-000000000003";
const BASE: &str = "12345678-0000-4000-8000-000000000004";
struct NoSecrets;
impl PrivateStore for NoSecrets {
    fn resolve(&self, _: &str) -> Option<Credential> {
        panic!("private slots may not be read without consent")
    }
    fn stage(&mut self, _: Credential) -> Option<String> {
        panic!("publishing must not write local secrets")
    }
}
fn publisher() -> Publisher {
    let settings = serde_json::from_value(
        json!({"origin":"https://sync.invalid","namespaceId":NS,"direction":"bidirectional"}),
    )
    .unwrap();
    Publisher::new(Role::Ingress, &Source::new(settings).unwrap())
}
fn document(kind: &str, spec: Value) -> Value {
    json!({"apiVersion":"pathchord.io/v1","kind":kind,"metadata":{"name":"example","namespace":"default"},"spec":spec})
}
fn dns(timeout: u64) -> Value {
    document(
        "DNSPolicy",
        json!({"defaultRoute":"blocked","timeoutSeconds":timeout}),
    )
}
fn fallback() -> Value {
    document("FallbackPolicy", json!({"action":"direct"}))
}
fn proxy() -> Value {
    document(
        "TransitProxy",
        json!({"protocol":"http","host":"node.invalid","port":80,"credentialsRef":"private-slot"}),
    )
}
fn key(v: &Value) -> Key {
    Key::from_resource(v).unwrap()
}
fn definition(v: &Value) -> Definition {
    Definition::projected(&json!({"resource":v}), None).unwrap()
}
fn register(db: &mut Connection, changes: &[Change]) {
    Catalog::reconcile(db, changes, &Default::default(), |_| true).unwrap();
}
fn version(revision: u64) -> Version {
    Version {
        namespace_id: NS.into(),
        epoch: EPOCH.into(),
        revision,
    }
}
fn init(db: &mut Connection, loaded: bool) {
    initialize(db).unwrap();
    let mut resources = HashMap::new();
    if loaded {
        resources.insert(
            RESOURCE.into(),
            ResourceHead {
                revision: 1,
                commit_id: BASE.into(),
                deleted: false,
            },
        );
    }
    Outbox::create(
        db,
        Snapshot {
            head: version(u64::from(loaded)),
            resources,
            checkpoint: None,
        },
    )
    .unwrap();
}
fn incoming(v: &Value) -> Change {
    Change::Apply {
        incoming: Incoming {
            pair: Pair {
                namespace_id: NS.into(),
                resource_id: RESOURCE.into(),
            },
            version: version(1),
            verified: Some([9; 32]),
        },
        definition: definition(v),
        choice: Choice::Automatic,
        restore: false,
    }
}
fn scan(db: &mut Connection, docs: &[String]) -> Scan {
    let tx = db.transaction().unwrap();
    let scan = Scan::observe(&tx, Role::Ingress, docs).unwrap();
    tx.commit().unwrap();
    scan
}
fn group<'a>(scan: &'a Scan, live: &'a [String], items: &'a [Item<'a>]) -> Group<'a> {
    Group {
        scan,
        live,
        epoch: EPOCH,
        items,
    }
}
fn auto(key: &Key) -> Item<'_> {
    Item {
        key,
        release: Release::Automatic,
        parent: None,
    }
}

#[test]
fn a_user_file_can_publish_multiple_unsigned_changes_but_only_after_validation() {
    let mut db = Connection::open_in_memory().unwrap();
    init(&mut db, false);
    let mut publisher = publisher();
    let dns_key = key(&dns(5));
    let fallback_key = key(&fallback());
    register(
        &mut db,
        &[
            Change::User(definition(&dns(5))),
            Change::User(definition(&fallback())),
        ],
    );
    let file = |timeout| vec![format!("{}\n---\n{}", dns(timeout), fallback())];
    let docs = file(5);
    let review = scan(&mut db, &docs);
    assert_eq!(review.state(&dns_key), Some(State::Edited));
    let selected = [auto(&dns_key), auto(&fallback_key)];
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &selected), &NoSecrets),
        Err(Error::Manual)
    ));
    publisher.automation.commit_user_yaml = true;
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &file(0), &selected), &NoSecrets),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &file(7), &selected), &NoSecrets),
        Err(Error::Stale)
    ));
    assert_eq!(
        Outbox::open(&db, NS, EPOCH).unwrap().queue().ids().count(),
        0
    );
    let first = publisher
        .commit(&mut db, group(&review, &docs, &selected), &NoSecrets)
        .unwrap();
    assert!(!first.schedule_push);
    assert_eq!(first.commit["signatures"], json!([]));
    let changes = first.commit["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["groupId"], changes[1]["groupId"]);
    assert_ne!(changes[0]["resourceId"], changes[1]["resourceId"]);
    let parent = first.commit["commitId"].as_str().unwrap();
    let docs = file(7);
    let review = scan(&mut db, &docs);
    assert_eq!(review.state(&dns_key), Some(State::Edited));
    assert_eq!(review.state(&fallback_key), Some(State::Clean));
    publisher.automation.push_after_commit = true;
    let mut update = auto(&dns_key);
    update.parent = Some(parent);
    let second = publisher
        .commit(&mut db, group(&review, &docs, &[update]), &NoSecrets)
        .unwrap();
    assert!(second.schedule_push);
    assert_eq!(
        second.commit["changes"][0]["base"],
        json!({"commitId":parent})
    );
    assert_eq!(second.commit["signatures"], json!([]));
    assert_ne!(second.commit["commitId"], parent);
    assert_eq!(
        Outbox::open(&db, NS, EPOCH).unwrap().queue().ids().count(),
        2
    );
}

#[test]
fn generated_exports_do_not_echo_and_dirty_files_only_block_their_group() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("client.db");
    let mut db = Connection::open(&path).unwrap();
    init(&mut db, true);
    let mut publisher = publisher();
    publisher.automation = Automation {
        commit_user_yaml: true,
        push_after_commit: true,
    };
    let key = key(&dns(5));
    let independent = Key::from_resource(&proxy()).unwrap();
    register(&mut db, &[incoming(&dns(5))]);
    let generated = serde_yaml::to_string(&dns(5)).unwrap();
    let tx = db.transaction().unwrap();
    record_export(&tx, &key, &generated).unwrap();
    tx.commit().unwrap();
    drop(db);
    let mut db = Connection::open(&path).unwrap();
    let docs = [generated.clone(), fallback().to_string()];
    let review = scan(&mut db, &docs);
    assert_eq!(review.state(&key), Some(State::Clean));
    let item = || Item {
        key: &key,
        release: Release::Commit,
        parent: None,
    };
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &[item()]), &NoSecrets),
        Err(Error::Unchanged)
    ));
    let comments = [
        format!("# local comment\n{generated}"),
        fallback().to_string(),
    ];
    assert_eq!(scan(&mut db, &comments).state(&key), Some(State::Clean));
    let docs = [dns(9).to_string(), fallback().to_string()];
    register(
        &mut db,
        &[Change::Edit {
            key: key.clone(),
            definition: definition(&dns(9)),
        }],
    );
    let review = scan(&mut db, &docs);
    assert!(review.blocked([&key, &independent]));
    assert!(!review.blocked([&independent]));
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &[auto(&key)]), &NoSecrets),
        Err(Error::Manual)
    ));
    db.execute_batch(
        "CREATE TRIGGER fault BEFORE UPDATE ON sync_outbox BEGIN SELECT RAISE(ABORT,'fault'); END",
    )
    .unwrap();
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &[item()]), &NoSecrets),
        Err(Error::Outbox(_))
    ));
    assert!(Catalog::load(&db).unwrap().entry(&key).unwrap().dirty);
    db.execute_batch("DROP TRIGGER fault").unwrap();
    let draft = publisher
        .commit(&mut db, group(&review, &docs, &[item()]), &NoSecrets)
        .unwrap();
    assert!(draft.schedule_push);
    assert_eq!(draft.commit["signatures"], json!([]));
    assert_eq!(draft.commit["changes"][0]["base"], json!({"revision":1}));
    let catalog = Catalog::load(&db).unwrap();
    assert!(!catalog.entry(&key).unwrap().dirty);
    let pair = catalog.sources(&key).next().unwrap();
    assert_eq!(catalog.association(pair).unwrap().evidence, Some([9; 32]));
    assert_eq!(catalog.association(pair).unwrap().version, Some(version(1)));
    assert_eq!(scan(&mut db, &docs).state(&key), Some(State::Clean));
}

#[test]
fn yaml_publication_projects_before_queuing_and_never_treats_removal_as_automatic_deletion() {
    let mut db = Connection::open_in_memory().unwrap();
    init(&mut db, false);
    let mut publisher = publisher();
    publisher.automation = Automation {
        commit_user_yaml: true,
        push_after_commit: true,
    };
    let proxy_key = key(&proxy());
    let dns_key = key(&dns(5));
    register(
        &mut db,
        &[
            Change::User(definition(&proxy())),
            Change::User(definition(&dns(5))),
        ],
    );
    let docs = [
        dns(5).to_string(),
        fallback().to_string(),
        proxy().to_string(),
    ];
    let review = scan(&mut db, &docs);
    publisher.strategy(Strategy::Skip);
    let items = [auto(&dns_key), auto(&proxy_key)];
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &items), &NoSecrets),
        Err(Error::Withheld(Withheld::Denied))
    ));
    assert_eq!(Catalog::load(&db).unwrap().sources(&dns_key).count(), 0);
    assert_eq!(
        Outbox::open(&db, NS, EPOCH).unwrap().queue().ids().count(),
        0
    );
    publisher.strategy(Strategy::Reference);
    let published = publisher
        .commit(&mut db, group(&review, &docs, &items), &NoSecrets)
        .unwrap();
    assert!(published.schedule_push);
    assert!(!published.commit.to_string().contains("private-slot"));
    assert_eq!(
        published.commit["changes"][1]["content"]["requires"],
        json!(["spec.credentialsRef"])
    );
    assert_eq!(published.commit["signatures"], json!([]));
    let parent = published.commit["commitId"].as_str();
    let reduced = &docs[..2];
    let review = scan(&mut db, reduced);
    assert_eq!(review.state(&proxy_key), Some(State::Removed));
    for (release, stale) in [
        (Release::Automatic, false),
        (Release::Commit, false),
        (Release::ConfirmDelete(&dns(5)), true),
    ] {
        let item = Item {
            key: &proxy_key,
            release,
            parent,
        };
        let attempt = publisher.commit(&mut db, group(&review, reduced, &[item]), &NoSecrets);
        if stale {
            assert!(matches!(attempt, Err(Error::Stale)))
        } else {
            assert!(matches!(attempt, Err(Error::ConfirmDeletion)))
        }
    }
    assert_eq!(
        Outbox::open(&db, NS, EPOCH).unwrap().queue().ids().count(),
        1
    );
    let prior = proxy();
    let item = Item {
        key: &proxy_key,
        release: Release::ConfirmDelete(&prior),
        parent,
    };
    let deleted = publisher
        .commit(&mut db, group(&review, reduced, &[item]), &NoSecrets)
        .unwrap();
    assert_eq!(deleted.commit["changes"][0]["operation"], "delete");
    assert_eq!(deleted.commit["changes"][0]["content"], Value::Null);
    assert!(!deleted.commit.to_string().contains("private-slot"));
    assert!(deleted.commit["signatures"].as_array().unwrap().is_empty());
}

#[test]
fn manual_publication_survives_restart_and_rechecks_the_reviewed_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("state.db");
    let mut db = Connection::open(&path).unwrap();
    init(&mut db, false);
    let publisher = publisher();
    let key = key(&dns(5));
    register(&mut db, &[Change::User(definition(&dns(5)))]);
    let docs = [dns(5).to_string(), fallback().to_string()];
    let review = scan(&mut db, &docs);
    let item = || Item {
        key: &key,
        release: Release::Commit,
        parent: None,
    };
    let first = publisher
        .commit(&mut db, group(&review, &docs, &[item()]), &NoSecrets)
        .unwrap();
    assert!(!first.schedule_push);
    assert_eq!(first.commit["signatures"], json!([]));
    drop(db);
    let mut db = Connection::open(&path).unwrap();
    initialize(&db).unwrap();
    let same = scan(&mut db, &docs);
    assert_eq!(same.state(&key), Some(State::Clean));
    assert!(matches!(
        publisher.commit(&mut db, group(&review, &docs, &[item()]), &NoSecrets),
        Err(Error::Stale)
    ));
    assert!(matches!(
        publisher.commit(&mut db, group(&same, &docs, &[item()]), &NoSecrets),
        Err(Error::Unchanged)
    ));
    assert_eq!(
        Outbox::open(&db, NS, EPOCH).unwrap().queue().ids().count(),
        1
    );
}

#[test]
fn each_new_target_requires_an_independent_review_after_source_membership_changes() {
    let mut db = Connection::open_in_memory().unwrap();
    init(&mut db, false);
    let second = "12345678-0000-4000-8000-000000000099";
    let mut head = version(0);
    head.namespace_id = second.into();
    Outbox::create(
        &mut db,
        Snapshot {
            head,
            resources: HashMap::new(),
            checkpoint: None,
        },
    )
    .unwrap();
    let settings = serde_json::from_value(
        json!({"origin":"https://two.invalid","namespaceId":second,"direction":"push"}),
    )
    .unwrap();
    let mut other = Publisher::new(Role::Ingress, &Source::new(settings).unwrap());
    other.automation.commit_user_yaml = true;
    let key = key(&dns(5));
    register(&mut db, &[Change::User(definition(&dns(5)))]);
    let live = [dns(5).to_string(), fallback().to_string()];
    let before = scan(&mut db, &live);
    let explicit = || Item {
        key: &key,
        release: Release::Commit,
        parent: None,
    };
    let first = publisher()
        .commit(&mut db, group(&before, &live, &[explicit()]), &NoSecrets)
        .unwrap();
    assert!(matches!(
        other.commit(&mut db, group(&before, &live, &[explicit()]), &NoSecrets),
        Err(Error::Stale)
    ));
    let approved = scan(&mut db, &live);
    assert!(matches!(
        other.commit(&mut db, group(&approved, &live, &[auto(&key)]), &NoSecrets),
        Err(Error::Destination)
    ));
    let next = other
        .commit(&mut db, group(&approved, &live, &[explicit()]), &NoSecrets)
        .unwrap();
    assert_ne!(
        next.commit["changes"][0]["resourceId"],
        first.commit["changes"][0]["resourceId"]
    );
    assert_eq!(next.commit["namespaceId"], second);
    assert_eq!(Catalog::load(&db).unwrap().sources(&key).count(), 2);
    let modified = [dns(10).to_string(), fallback().to_string()];
    let stale = scan(&mut db, &modified);
    register(
        &mut db,
        &[Change::Allocate {
            namespace_id: "12345678-0000-4000-8000-000000000098".into(),
            key: key.clone(),
        }],
    );
    assert!(matches!(
        other.commit(&mut db, group(&stale, &modified, &[explicit()]), &NoSecrets),
        Err(Error::Stale)
    ));
}
