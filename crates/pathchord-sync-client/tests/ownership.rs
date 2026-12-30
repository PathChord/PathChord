use pathchord_sync_client::ownership::{
    Carrier, Catalog, Change, Choice, Definition, Error, Incoming, Key, Pair, Policy, Status,
};
use pathchord_sync_protocol::offline::Version;
use rusqlite::Connection;
use serde_json::{Value, json};

const A: &str = "00000000-0000-4000-8000-000000000001";
const B: &str = "00000000-0000-4000-8000-000000000002";
const EPOCH: &str = "00000000-0000-4000-8000-000000000003";
const RESOURCE: &str = "00000000-0000-4000-8000-000000000004";
fn incoming(namespace: &str, revision: u64) -> Incoming {
    Incoming {
        pair: Pair {
            namespace_id: namespace.into(),
            resource_id: RESOURCE.into(),
        },
        version: Version {
            namespace_id: namespace.into(),
            epoch: EPOCH.into(),
            revision,
        },
        verified: Some([1; 32]),
    }
}
fn doc(raw: Value) -> Definition {
    Definition::projected(&json!({"resource":raw}), None).unwrap()
}
fn dns(name: &str, timeout: u64, count: u64) -> Definition {
    doc(
        json!({"apiVersion":"pathchord.io/v1","kind":"DNSPolicy","metadata":{"name":name},"spec":{"timeoutSeconds":timeout,"maxInflight":count}}),
    )
}
fn base() -> Definition {
    dns("main", 5, 1024)
}
fn key() -> Key {
    base().key().unwrap()
}
fn apply(v: Incoming, d: Definition) -> Change {
    Change::Apply {
        incoming: v,
        definition: d,
        choice: Choice::Automatic,
        restore: false,
    }
}
fn remote(namespace: &str, revision: u64) -> Change {
    apply(incoming(namespace, revision), base())
}
fn store() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    Catalog::initialize(&db).unwrap();
    db
}
fn edit(db: &mut Connection, changes: &[Change]) -> Result<Catalog, Error> {
    Catalog::reconcile(db, changes, &Policy::default(), |_| true)
}
fn load(db: &Connection) -> Catalog {
    Catalog::load(db).unwrap()
}

#[test]
fn identical_sources_share_a_declaration_and_differing_sources_need_a_choice() {
    let mut db = store();
    let shared = edit(&mut db, &[remote(A, 1), remote(B, 3)]).unwrap();
    assert_eq!(shared.materialized().count(), 1);
    assert_eq!(shared.sources(&key()).count(), 2);
    let different = || dns("main", 7, 1024);
    assert!(matches!(
        edit(&mut db, &[apply(incoming(B, 4), different())]),
        Err(Error::Conflict)
    ));
    assert_eq!(
        load(&db).entry(&key()).unwrap().definition.digest(),
        base().digest()
    );
    edit(
        &mut db,
        &[Change::Apply {
            incoming: incoming(B, 4),
            definition: different(),
            choice: Choice::Remember,
            restore: false,
        }],
    )
    .unwrap();
    assert!(matches!(
        edit(&mut db, &[remote(A, 2)]),
        Err(Error::Conflict)
    ));
    let selected = edit(&mut db, &[apply(incoming(B, 5), dns("main", 8, 1024))]).unwrap();
    assert_eq!(
        selected.entry(&key()).unwrap().preferred,
        Some(incoming(B, 1).pair)
    );
    assert_eq!(
        selected.association(&incoming(A, 1).pair).unwrap().version,
        Some(incoming(A, 1).version)
    );
    assert_eq!(selected.materialized().count(), 1);
}

#[test]
fn local_binding_identity_is_required_even_when_portable_references_match() {
    let mut db = store();
    let content = json!({"resource":base().resource(),"requires":["spec.credentialsRef"]});
    assert!(matches!(
        Definition::projected(&content, None),
        Err(Error::Conflict)
    ));
    let initial = Definition::projected(&content, Some([1; 32])).unwrap();
    let different = Definition::projected(&content, Some([2; 32])).unwrap();
    edit(&mut db, &[apply(incoming(A, 1), initial)]).unwrap();
    assert!(matches!(
        edit(&mut db, &[apply(incoming(B, 1), different)]),
        Err(Error::Conflict)
    ));
    assert_eq!(load(&db).sources(&key()).count(), 1);
}

#[test]
fn user_yaml_remains_the_only_carrier_until_explicit_transfer_or_unlink() {
    for transfer in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.db");
        let mut db = Connection::open(&path).unwrap();
        Catalog::initialize(&db).unwrap();
        let shared = edit(&mut db, &[Change::User(base()), remote(A, 1), remote(B, 1)]).unwrap();
        assert_eq!(shared.declarations().count(), 1);
        assert_eq!(shared.materialized().count(), 0);
        assert_eq!(shared.sources(&key()).count(), 2);
        let divergent = Change::Apply {
            incoming: incoming(B, 2),
            definition: dns("main", 9, 512),
            choice: Choice::Remember,
            restore: false,
        };
        assert!(matches!(edit(&mut db, &[divergent]), Err(Error::Conflict)));
        assert!(matches!(
            edit(&mut db, &[Change::Transfer(key())]),
            Err(Error::Conflict)
        ));
        edit(&mut db, &[Change::UserRemoved(key())]).unwrap();
        drop(db);
        let mut db = Connection::open(&path).unwrap();
        let missing = load(&db);
        assert_eq!(missing.declarations().count(), 0);
        assert_eq!(missing.entry(&key()).unwrap().carrier, Carrier::MissingUser);
        assert_eq!(missing.sources(&key()).count(), 2);
        assert!(matches!(
            edit(&mut db, &[remote(A, 2)]),
            Err(Error::MissingCarrier)
        ));
        let choice = if transfer {
            Change::Transfer(key())
        } else {
            Change::UnlinkMissing(key())
        };
        assert!(matches!(
            Catalog::reconcile(
                &mut db,
                std::slice::from_ref(&choice),
                &Policy::default(),
                |_| false
            ),
            Err(Error::Validation)
        ));
        assert_eq!(
            load(&db).entry(&key()).unwrap().carrier,
            Carrier::MissingUser
        );
        let result = edit(&mut db, &[choice]).unwrap();
        if transfer {
            assert_eq!(result.materialized().count(), 1);
            assert_eq!(result.entry(&key()).unwrap().carrier, Carrier::Synced);
            assert_eq!(result.sources(&key()).count(), 2);
        } else {
            assert_eq!(result.declarations().count(), 0);
            for source in [A, B] {
                assert!(result.is_unlinked(&incoming(source, 1).pair));
                assert!(matches!(
                    edit(&mut db, &[remote(source, 2)]),
                    Err(Error::Unlinked)
                ));
            }
        }
    }
}

#[test]
fn move_requires_explicit_recognition_and_a_valid_complete_graph() {
    let mut db = store();
    edit(&mut db, &[remote(A, 1)]).unwrap();
    let rename = |confirmed| Change::Move {
        from: key(),
        to: dns("renamed", 5, 1024),
        confirmed,
    };
    assert!(matches!(
        edit(&mut db, &[rename(false)]),
        Err(Error::Review)
    ));
    assert!(matches!(
        Catalog::reconcile(&mut db, &[rename(true)], &Policy::default(), |graph| graph
            .entry(&key())
            .is_some()),
        Err(Error::Validation)
    ));
    let id = incoming(A, 1).pair;
    assert!(load(&db).association(&id).unwrap().key == key());
    let moved = edit(&mut db, &[rename(true)]).unwrap();
    assert!(moved.entry(&key()).is_none());
    assert_eq!(moved.association(&id).unwrap().key.name, "renamed");
    assert!(moved.materialized().next().unwrap().1.dirty);
    assert!(matches!(
        edit(&mut db, &[remote(A, 2)]),
        Err(Error::Conflict)
    ));
}

#[test]
fn compatible_mapping_edits_yield_a_new_unsigned_candidate_without_advancing_the_floor() {
    let mut db = store();
    edit(
        &mut db,
        &[
            remote(A, 1),
            Change::Edit {
                key: key(),
                definition: dns("main", 8, 1024),
            },
        ],
    )
    .unwrap();
    let local = load(&db);
    let next = incoming(A, 2);
    let remote = dns("main", 5, 512);
    let first = local
        .merge(&next, Some(&remote), |graph| {
            graph.entry(&key()).unwrap().definition.digest() == dns("main", 8, 512).digest()
        })
        .unwrap();
    assert_eq!(first.definition.digest(), dns("main", 8, 512).digest());
    assert_eq!(first.base, next.version);
    assert_eq!(first.pair, next.pair);
    let second = local.merge(&next, Some(&remote), |_| true).unwrap();
    assert_ne!(first.commit_id, second.commit_id);
    assert_eq!(
        load(&db).association(&next.pair).unwrap().version,
        Some(incoming(A, 1).version)
    );
    assert!(matches!(
        local.merge(&next, Some(&remote), |_| false),
        Err(Error::Validation)
    ));
    assert!(matches!(
        local.merge(&incoming(B, 2), Some(&remote), |_| true),
        Err(Error::MissingBase)
    ));
    assert!(matches!(
        local.merge(&next, None, |_| true),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        local.merge(&next, Some(&dns("main", 9, 1024)), |_| true),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        edit(
            &mut db,
            &[Change::Delete {
                incoming: next,
                key: key(),
                confirmed: true
            }]
        ),
        Err(Error::Conflict)
    ));
}

#[test]
fn deletion_requires_local_policy_and_only_removes_one_origin_until_explicit_restore() {
    let mut db = store();
    edit(&mut db, &[remote(A, 1), remote(B, 1)]).unwrap();
    let delete = |v, confirmed| Change::Delete {
        incoming: v,
        key: key(),
        confirmed,
    };
    let tombstone = delete(incoming(A, 2), false);
    assert!(matches!(
        edit(&mut db, std::slice::from_ref(&tombstone)),
        Err(Error::Review)
    ));
    let policy = Policy {
        accept_signed_deletions: [A.into()].into(),
    };
    let mut unsigned = incoming(A, 2);
    unsigned.verified = None;
    assert!(matches!(
        Catalog::reconcile(&mut db, &[delete(unsigned, false)], &policy, |_| true),
        Err(Error::Review)
    ));
    assert!(matches!(
        Catalog::reconcile(&mut db, &[delete(incoming(B, 2), false)], &policy, |_| true),
        Err(Error::Review)
    ));
    let remaining = Catalog::reconcile(&mut db, &[tombstone], &policy, |_| true).unwrap();
    assert_eq!(remaining.materialized().count(), 1);
    assert_eq!(remaining.sources(&key()).next().unwrap().namespace_id, B);
    assert_eq!(
        remaining.association(&incoming(A, 1).pair).unwrap().status,
        Status::Deleted
    );
    assert!(matches!(edit(&mut db, &[remote(A, 1)]), Err(Error::Stale)));
    assert!(matches!(
        edit(&mut db, &[remote(A, 3)]),
        Err(Error::Deleted)
    ));
    let restore = |revision| Change::Apply {
        incoming: incoming(A, revision),
        definition: base(),
        choice: Choice::Automatic,
        restore: true,
    };
    assert!(matches!(edit(&mut db, &[restore(2)]), Err(Error::Stale)));
    let restored = edit(&mut db, &[restore(3)]).unwrap();
    assert_eq!(restored.sources(&key()).count(), 2);
    edit(&mut db, &[delete(incoming(B, 2), true)]).unwrap();
    let last = delete(incoming(A, 4), true);
    assert!(matches!(
        Catalog::reconcile(&mut db, std::slice::from_ref(&last), &policy, |c| c
            .entry(&key())
            .is_some()),
        Err(Error::Validation)
    ));
    assert!(edit(&mut db, &[last]).unwrap().entry(&key()).is_none());
    let mut fresh = incoming(A, 5);
    fresh.pair.resource_id = B.into();
    fresh.verified = None;
    assert!(matches!(
        edit(&mut db, &[apply(fresh.clone(), base())]),
        Err(Error::Conflict)
    ));
    let recreated = edit(
        &mut db,
        &[Change::Apply {
            incoming: fresh.clone(),
            definition: base(),
            choice: Choice::SelectOnce,
            restore: false,
        }],
    )
    .unwrap();
    assert_eq!(recreated.association(&fresh.pair).unwrap().evidence, None);
    assert_eq!(
        recreated.association(&incoming(A, 1).pair).unwrap().status,
        Status::Deleted
    );
    fresh.version.revision += 1;
    edit(&mut db, &[apply(fresh, dns("main", 7, 1024))]).unwrap();
}

#[test]
fn ordered_list_edits_and_authorization_changes_never_auto_merge() {
    for kind in ["DNSPolicy", "Egress", "Admin"] {
        let mut db = store();
        let item = |servers: Value| {
            doc(
                json!({"apiVersion":"pathchord.io/v1","kind":kind,"metadata":{"name":"main"},"spec":{"local":{"servers":servers}}}),
            )
        };
        let original = item(json!(["a", "b"]));
        let key = original.key().unwrap();
        edit(
            &mut db,
            &[
                apply(incoming(A, 1), original),
                Change::Edit {
                    key,
                    definition: item(json!(["b", "a"])),
                },
            ],
        )
        .unwrap();
        let remote = item(json!(["a", "c"]));
        assert!(matches!(
            load(&db).merge(&incoming(A, 2), Some(&remote), |_| true),
            Err(Error::Conflict)
        ));
    }
}

#[test]
fn per_target_uuids_and_unlink_decisions_survive_refresh_and_epoch_changes() {
    let mut db = store();
    let allocate = |ns: &str| Change::Allocate {
        namespace_id: ns.into(),
        key: key(),
    };
    let allocated = edit(&mut db, &[Change::User(base()), allocate(A), allocate(B)]).unwrap();
    let ids = allocated.sources(&key()).cloned().collect::<Vec<_>>();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0].resource_id, ids[1].resource_id);
    assert_eq!(
        edit(&mut db, &[allocate(A)])
            .unwrap()
            .sources(&key())
            .cloned()
            .collect::<Vec<_>>(),
        ids
    );
    let mut db = store();
    edit(
        &mut db,
        &[remote(A, 4), remote(B, 5), Change::Localize(key())],
    )
    .unwrap();
    let epoch = "00000000-0000-4000-8000-000000000007";
    edit(
        &mut db,
        &[Change::SwitchEpoch {
            namespace_id: A.into(),
            previous: EPOCH.into(),
            next: epoch.into(),
        }],
    )
    .unwrap();
    let mut v = incoming(A, 1);
    v.version.epoch = epoch.into();
    assert!(matches!(
        edit(&mut db, &[apply(v.clone(), dns("renamed", 6, 512))]),
        Err(Error::Unlinked)
    ));
    assert!(matches!(
        Catalog::reconcile(
            &mut db,
            &[Change::Link {
                incoming: v.clone(),
                definition: base()
            }],
            &Policy::default(),
            |_| false
        ),
        Err(Error::Validation)
    ));
    assert!(load(&db).is_unlinked(&v.pair));
    let linked = edit(
        &mut db,
        &[Change::Link {
            incoming: v.clone(),
            definition: base(),
        }],
    )
    .unwrap();
    assert!(!linked.is_unlinked(&v.pair));
    assert!(linked.is_unlinked(&incoming(B, 1).pair));
    assert_eq!(linked.materialized().count(), 1);
    assert!(matches!(edit(&mut db, &[remote(A, 6)]), Err(Error::Stale)));
    db.execute("DELETE FROM sync_ownership", []).unwrap();
    assert!(matches!(Catalog::initialize(&db), Err(Error::Store)));
}

#[test]
fn remote_move_and_dependent_updates_commit_together_and_user_declarations_never_lost_to_file_order()
 {
    let mut db = store();
    assert!(matches!(
        edit(
            &mut db,
            &[Change::User(base()), Change::User(dns("main", 9, 64))]
        ),
        Err(Error::Conflict)
    ));
    let mut follower = incoming(A, 1);
    follower.pair.resource_id = B.into();
    let dependent = |target: &str| {
        doc(
            json!({"apiVersion":"pathchord.io/v1","kind":"ProxyRule","metadata":{"name":"route"},"spec":{"proxy":target}}),
        )
    };
    let proxy = |name: &str| {
        doc(
            json!({"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":name},"spec":{"protocol":"direct"}}),
        )
    };
    let references = |state: &Catalog| {
        let target = &state
            .entry(&dependent("old").key().unwrap())
            .unwrap()
            .definition
            .resource()["spec"]["proxy"];
        state
            .entry(&proxy(target.as_str().unwrap()).key().unwrap())
            .is_some()
    };
    Catalog::reconcile(
        &mut db,
        &[
            apply(incoming(A, 1), proxy("old")),
            apply(follower.clone(), dependent("old")),
        ],
        &Policy::default(),
        references,
    )
    .unwrap();
    let renamed = apply(incoming(A, 2), proxy("new"));
    assert!(matches!(
        Catalog::reconcile(
            &mut db,
            std::slice::from_ref(&renamed),
            &Policy::default(),
            references
        ),
        Err(Error::Validation)
    ));
    let prior = load(&db);
    assert_eq!(
        prior.association(&incoming(A, 1).pair).unwrap().key.name,
        "old"
    );
    follower.version.revision = 2;
    let changes = [renamed, apply(follower, dependent("new"))];
    let tx = db.transaction().unwrap();
    Catalog::apply_in(&tx, &changes, &Policy::default(), references).unwrap();
    tx.rollback().unwrap();
    assert!(load(&db).entry(&proxy("old").key().unwrap()).is_some());
    let moved = Catalog::reconcile(&mut db, &changes, &Policy::default(), references).unwrap();
    assert_eq!(
        moved.association(&incoming(A, 1).pair).unwrap().key.name,
        "new"
    );
    assert!(moved.entry(&proxy("old").key().unwrap()).is_none());
    assert_eq!(moved.materialized().count(), 2);
}
