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

fn grant_snapshot(ns: &str) -> pathchord_sync_client::ownership::GrantSnapshot {
    pathchord_sync_client::ownership::GrantSnapshot {
        namespace_id: ns.into(),
        generation: 7,
        relations: ["peer-A".to_owned()].into(),
    }
}

#[test]
fn loss_of_access_and_reduced_scope_preserve_data_and_gate_retries_on_fresh_versions() {
    use pathchord_sync_client::source::{
        Access, Error as TransportError, Origin, Settings, Source, Status as SourceStatus, Trigger,
    };
    use std::time::Duration;
    let mut db = store();
    let r = incoming(A, 9);
    let catalog = edit(&mut db, &[remote(A, 9), remote(B, 12)]).unwrap();
    let settings: Settings = serde_json::from_value(
        json!({"origin":"https://sync.example.test","namespaceId":A,"direction":"bidirectional"}),
    )
    .unwrap();
    let mut source = Source::new(settings).unwrap();
    let mut login = source.begin(Trigger::Scheduled, Duration::ZERO).unwrap();
    let grant = || Access::from_api(&json!({"grant":{"permission":"write"}})).unwrap();
    let doc = base();
    login.reconciled(
        catalog
            .recheck_access(A, grant(), |id| {
                assert_eq!(id, &r.pair);
                Some(r.version.clone())
            })
            .unwrap(),
    );
    assert!(login.can_import(doc.resource()));
    login.finish(Duration::ZERO, Err(TransportError::Access));
    assert_eq!(source.status(), SourceStatus::AccessLost);
    assert!(source.next_check().is_none());
    let catalog = load(&db);
    assert_eq!(catalog.sources(&key()).count(), 2);
    assert!(catalog.pending_detach(A).is_none());
    let mut retry = source.begin(Trigger::Push, Duration::from_secs(1)).unwrap();
    assert!(!retry.can_publish(None, doc.resource(), Origin::LocalEdit));
    assert!(matches!(
        catalog.recheck_access(A, grant(), |_| None),
        Err(Error::Stale)
    ));
    assert!(matches!(
        catalog.recheck_access(A, grant(), |_| Some(incoming(A, 10).version)),
        Err(Error::Stale)
    ));
    let restricted =
        Access::from_api(&json!({"grant":{"permission":"read","scope":null}})).unwrap();
    retry.reconciled(
        catalog
            .recheck_access(A, restricted, |_| panic!("inaccessible resource"))
            .unwrap(),
    );
    assert!(!retry.can_publish(None, doc.resource(), Origin::LocalEdit));
    retry.reconciled(
        catalog
            .recheck_access(A, grant(), |_| Some(r.version.clone()))
            .unwrap(),
    );
    assert!(retry.can_publish(None, doc.resource(), Origin::LocalEdit));
    assert!(!retry.can_publish(None, doc.resource(), Origin::ImportedOrLocalized));
    retry.finish(Duration::from_secs(1), Ok(()));
    assert_eq!(source.status(), SourceStatus::Ready);
}

#[test]
fn default_detachment_keeps_bindings_and_local_denials_but_removes_only_departing_grants() {
    use pathchord_sync_client::ownership::{Disposition, GrantDisposition};
    use pathchord_sync_protocol::{
        recovery::{Denial, DirectoryHead, Invitation, TrustStore},
        trust::Fingerprint,
    };
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("catalog");
    let mut db = Connection::open(&path).unwrap();
    Catalog::initialize(&db).unwrap();
    let trust_path = temp.path().join("trust");
    let mut trust =
        TrustStore::enroll(&trust_path, "local", A, EPOCH, Invitation::Unverified).unwrap();
    let denied = Denial::Global(Fingerprint([7; 32]));
    trust
        .record_revocation(
            A,
            trust.directory(),
            DirectoryHead {
                version: 1,
                digest: [2; 32],
            },
            denied,
        )
        .unwrap();
    drop(trust);
    let grant_db = Connection::open_in_memory().unwrap();
    grant_db
        .execute_batch("CREATE TABLE grants(ns TEXT,grant_id TEXT);")
        .unwrap();
    for ns in [A, B, "local"] {
        grant_db
            .execute("INSERT INTO grants VALUES(?,?)", [ns, "peer-A"])
            .unwrap();
    }
    let doc = Definition::projected(
        &json!({"resource":base().resource(),"requires":["spec.credentialsRef"]}),
        Some([99; 32]),
    )
    .unwrap();
    let catalog = edit(&mut db, &[apply(incoming(A, 4), doc)]).unwrap();
    let before = grant_snapshot(A);
    let preview = catalog
        .preview_detach(before.clone(), Disposition::default())
        .unwrap();
    assert!(preview.exclusive.contains(&key()));
    let request = preview.grants().request_id.clone();
    let decision = preview.confirm(&before).unwrap();
    edit(&mut db, &[decision]).unwrap();
    drop(db);
    let mut db = Connection::open(&path).unwrap();
    let local = load(&db);
    assert_eq!(local.pending_detach(A).unwrap().request_id, request);
    assert!(local.is_unlinked(&incoming(A, 1).pair));
    assert_eq!(local.entry(&key()).unwrap().carrier, Carrier::Localized);
    assert_eq!(
        local.entry(&key()).unwrap().definition.binding(),
        Some([99; 32])
    );
    assert_eq!(local.materialized().count(), 1);
    assert!(matches!(
        Catalog::finish_detach(&mut db, A, &request, |_| Err(Error::Stale)),
        Err(Error::Stale)
    ));
    assert!(matches!(
        edit(&mut db, &[Change::Reattach(A.into())]),
        Err(Error::Detached)
    ));
    Catalog::finish_detach(&mut db, A, &request, |decision| {
        assert_eq!(decision.disposition, GrantDisposition::RemoveSource);
        assert_eq!(decision.expected, before);
        for id in &decision.expected.relations {
            grant_db
                .execute("DELETE FROM grants WHERE ns=? AND grant_id=?", [A, id])
                .unwrap();
        }
        Ok(())
    })
    .unwrap();
    Catalog::finish_detach(&mut db, A, &request, |_| panic!("duplicate delivery")).unwrap();
    assert_eq!(
        grant_db
            .query_row(
                "SELECT count(*) FROM grants WHERE ns IN (?,?)",
                [B, "local"],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(
        grant_db
            .query_row("SELECT count(*) FROM grants WHERE ns=?", [A], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(
        TrustStore::open(&trust_path, "local", A)
            .unwrap()
            .denials()
            .contains(&denied)
    );
    let yaml = load(&db)
        .export_yaml(&key(), |entry| Some(entry.definition.resource().clone()))
        .unwrap();
    assert!(!yaml.contains(A) && !yaml.contains(RESOURCE) && !yaml.contains("binding"));
    assert_eq!(
        serde_yaml::from_str::<Value>(&yaml).unwrap(),
        *base().resource()
    );
    assert!(matches!(
        edit(
            &mut db,
            &[Change::Allocate {
                namespace_id: B.into(),
                key: key()
            }]
        ),
        Err(Error::Conflict)
    ));
    assert!(load(&db).pending_detach(A).is_none());
}

#[test]
fn scoped_detach_validates_every_generation_and_never_deletes_another_owner() {
    use pathchord_sync_client::ownership::{
        ConfigurationDisposition, Disposition, GrantDisposition,
    };
    let mut db = store();
    let mut sole = incoming(A, 4);
    sole.pair.resource_id = B.into();
    let mut user = incoming(A, 5);
    user.pair.resource_id = EPOCH.into();
    let user_doc = dns("user", 5, 512);
    let user_key = user_doc.key().unwrap();
    let exclusive = dns("sole", 5, 512);
    let exclusive_key = exclusive.key().unwrap();
    let shared = edit(
        &mut db,
        &[
            Change::User(user_doc.clone()),
            apply(user, user_doc),
            remote(A, 1),
            remote(B, 2),
            apply(sole, exclusive),
        ],
    )
    .unwrap();
    let options = Disposition {
        configuration: ConfigurationDisposition::RemoveExclusive,
        grants: GrantDisposition::ConvertToLocal,
    };
    let snapshot = grant_snapshot(A);
    let mut changed = snapshot.clone();
    changed.generation += 1;
    assert!(matches!(
        shared
            .preview_detach(snapshot.clone(), options)
            .unwrap()
            .confirm(&changed),
        Err(Error::Stale)
    ));
    let old = shared
        .preview_detach(snapshot.clone(), options)
        .unwrap()
        .confirm(&snapshot)
        .unwrap();
    edit(&mut db, &[remote(A, 6)]).unwrap();
    assert!(matches!(edit(&mut db, &[old]), Err(Error::Stale)));
    let preview = load(&db).preview_detach(snapshot.clone(), options).unwrap();
    assert!(preview.shared.contains(&key()));
    assert!(preview.user.contains(&user_key));
    assert!(preview.exclusive.contains(&exclusive_key));
    assert_eq!(
        preview.grants().disposition,
        GrantDisposition::ConvertToLocal
    );
    let detach = preview.confirm(&snapshot).unwrap();
    assert!(matches!(
        Catalog::reconcile(
            &mut db,
            std::slice::from_ref(&detach),
            &Policy::default(),
            |graph| graph.entry(&exclusive_key).is_some()
        ),
        Err(Error::Validation)
    ));
    assert!(load(&db).pending_detach(A).is_none());
    let after = edit(&mut db, &[detach]).unwrap();
    assert!(after.entry(&exclusive_key).is_none());
    assert_eq!(after.entry(&user_key).unwrap().carrier, Carrier::User);
    assert_eq!(after.entry(&key()).unwrap().carrier, Carrier::Synced);
    assert_eq!(after.sources(&key()).next().unwrap().namespace_id, B);
    assert_eq!(
        after.pending_detach(A).unwrap().disposition,
        GrantDisposition::ConvertToLocal
    );
    assert!(after.pending_detach(B).is_none());
}

#[test]
fn unlink_outlives_local_edits_deletion_migration_remote_rename_and_recreation() {
    use pathchord_sync_client::ownership::Disposition;
    let path = tempfile::tempdir().unwrap();
    let open = || Connection::open(path.path().join("sync.db")).unwrap();
    let mut db = open();
    Catalog::initialize(&db).unwrap();
    edit(&mut db, &[remote(A, 1), remote(B, 1)]).unwrap();
    assert!(matches!(
        edit(&mut db, &[Change::DeleteLocal(key())]),
        Err(Error::Conflict)
    ));
    edit(&mut db, &[Change::Localize(key())]).unwrap();
    let local = dns("main", 13, 100);
    let hash = local.digest();
    let catalog = edit(
        &mut db,
        &[Change::Edit {
            key: key(),
            definition: local,
        }],
    )
    .unwrap();
    let entry = catalog.entry(&key()).unwrap();
    assert_eq!(entry.carrier, Carrier::Localized);
    assert_eq!(entry.definition.digest(), hash);
    assert!(!entry.dirty);
    assert!(matches!(
        edit(
            &mut db,
            &[Change::Commit {
                key: key(),
                expected: hash
            }]
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        Catalog::reconcile(
            &mut db,
            &[Change::DeleteLocal(key())],
            &Policy::default(),
            |_| false
        ),
        Err(Error::Validation)
    ));
    assert_eq!(load(&db).entry(&key()).unwrap().definition.digest(), hash);
    edit(&mut db, &[Change::DeleteLocal(key())]).unwrap();
    drop(db);
    let mut db = open();
    let baseline = load(&db);
    assert!(baseline.entry(&key()).is_none());
    for ns in [A, B] {
        assert!(baseline.is_unlinked(&incoming(ns, 1).pair));
    }
    let snapshot = grant_snapshot(A);
    let preview = baseline
        .preview_detach(snapshot.clone(), Disposition::default())
        .unwrap();
    assert!(preview.exclusive.is_empty());
    let id = preview.grants().request_id.clone();
    edit(&mut db, &[preview.confirm(&snapshot).unwrap()]).unwrap();
    Catalog::finish_detach(&mut db, A, &id, |_| Ok(())).unwrap();
    // A new address and credentials for the same Namespace never clear a marker.
    edit(&mut db, &[Change::Reattach(A.into())]).unwrap();
    assert!(matches!(
        edit(&mut db, &[remote(A, 2)]),
        Err(Error::Unlinked)
    ));
    let newer = "00000000-0000-4000-8000-000000000099".to_owned();
    edit(
        &mut db,
        &[Change::SwitchEpoch {
            namespace_id: A.into(),
            previous: EPOCH.into(),
            next: newer.clone(),
        }],
    )
    .unwrap();
    let mut moved = incoming(A, 1);
    moved.version.epoch = newer;
    let renamed = dns("renamed", 9, 256);
    assert!(matches!(
        edit(&mut db, &[apply(moved.clone(), renamed.clone())]),
        Err(Error::Unlinked)
    ));
    let mut fresh = moved.clone();
    fresh.pair.resource_id = EPOCH.into();
    edit(&mut db, &[Change::User(base())]).unwrap();
    assert!(matches!(
        edit(&mut db, &[apply(fresh.clone(), base())]),
        Err(Error::Conflict)
    ));
    edit(
        &mut db,
        &[Change::Apply {
            incoming: fresh,
            definition: base(),
            choice: Choice::SelectOnce,
            restore: false,
        }],
    )
    .unwrap();
    assert!(load(&db).is_unlinked(&moved.pair));
    assert!(matches!(
        Catalog::reconcile(
            &mut db,
            &[Change::Link {
                incoming: moved.clone(),
                definition: renamed.clone()
            }],
            &Policy::default(),
            |_| false
        ),
        Err(Error::Validation)
    ));
    assert!(load(&db).is_unlinked(&moved.pair));
    let after = edit(
        &mut db,
        &[Change::Link {
            incoming: moved.clone(),
            definition: renamed,
        }],
    )
    .unwrap();
    assert!(!after.is_unlinked(&moved.pair));
    assert!(after.is_unlinked(&incoming(B, 1).pair));
    assert_eq!(after.association(&moved.pair).unwrap().key.name, "renamed");
}

#[test]
fn committing_an_exact_dirty_draft_does_not_claim_remote_acceptance() {
    let mut db = store();
    let updated = dns("main", 42, 512);
    let expected = updated.digest();
    edit(
        &mut db,
        &[
            remote(A, 1),
            Change::Edit {
                key: key(),
                definition: updated,
            },
        ],
    )
    .unwrap();
    assert!(matches!(
        edit(
            &mut db,
            &[Change::Commit {
                key: key(),
                expected: base().digest()
            }]
        ),
        Err(Error::Stale)
    ));
    assert!(load(&db).entry(&key()).unwrap().dirty);
    let done = edit(
        &mut db,
        &[Change::Commit {
            key: key(),
            expected,
        }],
    )
    .unwrap();
    assert!(!done.entry(&key()).unwrap().dirty);
    let v = incoming(A, 1);
    let prior = done.association(&v.pair).unwrap();
    assert_eq!(prior.version, Some(v.version));
    assert_eq!(prior.base.as_ref().unwrap().digest(), base().digest());
    assert_eq!(prior.evidence, v.verified);
}

#[test]
fn upgrading_existing_ownership_keeps_explicit_exclusions() {
    let mut db = store();
    edit(&mut db, &[remote(A, 1), Change::Localize(key())]).unwrap();
    db.execute_batch("ALTER TABLE sync_ownership DROP COLUMN detached")
        .unwrap();
    Catalog::initialize(&db).unwrap();
    Catalog::initialize(&db).unwrap();
    assert!(load(&db).is_unlinked(&incoming(A, 1).pair));
    assert_eq!(load(&db).entry(&key()).unwrap().carrier, Carrier::Localized);
}

#[test]
fn restoring_history_keeps_the_formal_floor_until_explicit_publication() {
    let mut db = store();
    edit(&mut db, &[remote(A, 4)]).unwrap();
    let restore = |revision, definition| Change::RestoreReviewed {
        incoming: incoming(A, revision),
        definition,
    };
    let earlier = dns("main", 3, 512);
    let catalog = edit(&mut db, &[restore(2, earlier.clone())]).unwrap();
    let entry = catalog.entry(&key()).unwrap();
    assert!(entry.dirty);
    assert_eq!(entry.definition.digest(), earlier.digest());
    let pair = incoming(A, 4).pair;
    let link = catalog.association(&pair).unwrap();
    assert_eq!(link.version.as_ref().unwrap().revision, 4);
    for revision in [0, 4, 5] {
        assert!(matches!(
            edit(&mut db, &[restore(revision, earlier.clone())]),
            Err(Error::Stale)
        ));
    }
    let clean = edit(&mut db, &[restore(4, link.base.clone().unwrap())]).unwrap();
    assert!(!clean.entry(&key()).unwrap().dirty);
}
