use pathchord_sync_client::{
    outbox::{Error, Operation, Outbox, Snapshot, Submission, enqueue_in, hold_unlinked},
    ownership::{Catalog, Change, Choice, Definition, Incoming, Pair, Policy},
};
use pathchord_sync_protocol::{
    approval::Policy as Algorithms,
    jcs::{canonicalize, parse_strict},
    merkle::commit_statement,
    offline::{Error as QueueError, ResourceHead, Status, Version},
    ssh::PublicKey,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fmt::Write};

const OTHER: &str = "4086422f-656b-4c1f-bd8a-cc89366a0bf9";
fn fixtures() -> Value {
    parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap()
}
fn snapshot(v: &Value) -> Snapshot {
    let mut head: Version = serde_json::from_value(v["candidate"].clone()).unwrap();
    head.revision -= 1;
    Snapshot {
        head,
        checkpoint: v["checkpoint"]["parentDigest"].as_str().map(str::to_owned),
        resources: HashMap::new(),
    }
}
fn store() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    Catalog::initialize(&db).unwrap();
    db
}
fn id(body: &Value) -> &str {
    body["commit"]["commitId"].as_str().unwrap()
}
fn open(db: &Connection, base: &Snapshot) -> Outbox {
    Outbox::open(db, &base.head.namespace_id, &base.head.epoch).unwrap()
}
fn prepare(body: &Value) -> Submission {
    Submission::Publish {
        body: body.clone(),
        if_match: "\"original\"".into(),
    }
}
fn chain(db: &mut Connection, data: &Value) -> Outbox {
    let initial = snapshot(&data["history"][0]["body"]);
    let mut q = Outbox::create(db, initial).unwrap();
    for item in data["history"].as_array().unwrap() {
        q.enqueue(db, item["body"]["commit"].clone()).unwrap();
    }
    q
}
fn proposal_receipt(body: &Value) -> Value {
    let mut digest = String::new();
    for byte in Sha256::digest(canonicalize(&commit_statement(&body["commit"]).unwrap()).unwrap()) {
        write!(digest, "{byte:02x}").unwrap();
    }
    json!({"namespaceId":body["commit"]["namespaceId"],"epoch":body["commit"]["epoch"],"commitId":id(body),"digest":digest})
}

#[test]
fn offline_signatures_and_delivery_survive_restart_with_independent_proposal_and_formal_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("queue.sqlite");
    let data = fixtures();
    let first = &data["history"][0]["body"];
    let base = snapshot(first);
    let key = PublicKey::parse(data["owner"].as_str().unwrap()).unwrap();
    let mut db = Connection::open(&file).unwrap();
    Catalog::initialize(&db).unwrap();
    let mut q = Outbox::create(&mut db, base.clone()).unwrap();
    let mut unsigned = first["commit"].clone();
    unsigned["signatures"] = json!([]);
    q.enqueue(&mut db, unsigned).unwrap();
    q.attach(
        &mut db,
        first["commit"].clone(),
        &[key],
        &Algorithms::default(),
    )
    .unwrap();
    drop(db);
    let mut db = Connection::open(&file).unwrap();
    let mut q = open(&db, &base);
    assert_eq!(q.queue().commit(id(first)), Some(&first["commit"]));
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Err(Error::Denied)),
        Err(Error::Denied)
    ));
    assert!(q.lookup(id(first)).is_none());
    let proposal = q
        .prepare(&mut db, id(first), |head, commit| {
            assert_eq!(head, &base.head);
            assert_eq!(commit, &first["commit"]);
            Ok((base.clone(), Submission::Proposal))
        })
        .unwrap();
    assert_eq!(proposal.body, first["commit"]);
    let draft = proposal_receipt(first);
    assert_eq!(
        q.acknowledge(&mut db, &proposal.lookup, &data["history"][0]["receipt"]),
        Err(Error::Queue(QueueError::Receipt))
    );
    q.acknowledge(&mut db, &proposal.lookup, &draft).unwrap();
    assert_eq!(q.queue().head(), &base.head);
    assert_eq!(q.cancel(&mut db, id(first)), Err(Error::Accepted));
    let dispatch = q
        .prepare(&mut db, id(first), |_, _| {
            Ok((base.clone(), prepare(first)))
        })
        .unwrap();
    assert_eq!(dispatch.body, *first);
    assert_ne!(dispatch.lookup.request_id, proposal.lookup.request_id);
    drop(db);
    let mut db = Connection::open(&file).unwrap();
    let mut q = open(&db, &base);
    assert_eq!(q.lookup(id(first)), Some(&dispatch.lookup));
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| panic!()),
        Err(Error::Uncertain)
    ));
    let receipt = &data["history"][0]["receipt"];
    let mut wrong = receipt.clone();
    wrong["digest"] = json!("00".repeat(32));
    assert!(q.acknowledge(&mut db, &dispatch.lookup, &wrong).is_err());
    q.acknowledge(&mut db, &dispatch.lookup, receipt).unwrap();
    q.acknowledge(&mut db, &dispatch.lookup, receipt).unwrap();
    let q = open(&db, &base);
    assert_eq!(
        q.accepted(id(first), Operation::Proposal),
        Some(&proposal.lookup)
    );
    assert_eq!(
        q.accepted(id(first), Operation::Publish),
        Some(&dispatch.lookup)
    );
    assert_eq!(q.queue().status(id(first)), Some(Status::Published));
    assert_eq!(q.queue().head().revision, base.head.revision + 1);
}

#[test]
fn cancellation_and_rejected_or_pruned_ancestry_require_unsigned_reconstruction_before_resigning() {
    let data = fixtures();
    let mut db = store();
    let initial = &data["history"][0]["body"];
    let second = &data["history"][1]["body"];
    let third = &data["history"][2]["body"];
    let base = snapshot(initial);
    let mut q = chain(&mut db, &data);
    q.cancel(&mut db, id(third)).unwrap();
    let mut q = open(&db, &base);
    let first = q
        .prepare(&mut db, id(initial), |_, _| {
            Ok((base.clone(), prepare(initial)))
        })
        .unwrap();
    q.refused(&mut db, &first.lookup).unwrap();
    let mut q = open(&db, &base);
    assert_eq!(q.queue().status(id(initial)), Some(Status::Held));
    assert_eq!(q.queue().status(id(second)), Some(Status::Held));
    assert_eq!(q.queue().status(id(third)), Some(Status::Cancelled));
    let mut updated = second["commit"].clone();
    updated["commitId"] = json!(OTHER);
    updated["changes"][0]["base"] = Value::Null;
    updated["changes"][0]["operation"] = json!("create");
    assert!(q.reconstruct(&mut db, id(second), updated.clone()).is_err());
    let stale = updated.clone();
    updated["signatures"] = json!([]);
    q.reconstruct(&mut db, id(second), updated).unwrap();
    let key = PublicKey::parse(data["owner"].as_str().unwrap()).unwrap();
    assert_eq!(
        q.attach(&mut db, stale, &[key], &Algorithms::default()),
        Err(Error::Denied)
    );
    let mut q = open(&db, &base);
    assert_eq!(q.queue().replacement(id(second)), Some(OTHER));
    assert_eq!(q.queue().commit(id(second)), Some(&second["commit"]));
    let mut refreshed = base.clone();
    refreshed.head.revision += 1;
    refreshed.checkpoint = Some("00".repeat(32));
    refreshed.resources.insert(
        initial["commit"]["changes"][0]["resourceId"]
            .as_str()
            .unwrap()
            .into(),
        ResourceHead {
            revision: refreshed.head.revision,
            commit_id: id(third).into(),
            deleted: false,
        },
    );
    assert!(matches!(
        q.prepare(&mut db, OTHER, |_, _| Ok((refreshed, Submission::Proposal))),
        Err(Error::Queue(QueueError::Stale))
    ));
    assert_eq!(open(&db, &base).queue().status(OTHER), Some(Status::Held));
}

fn localize(db: &mut Connection, first: &Value, commit: bool) {
    let definition=Definition::projected(&json!({"resource":{"apiVersion":"pathchord.io/v1","kind":"Rule","metadata":{"name":"test"},"spec":{}}}),None).unwrap();
    // The unlinked member is not the one referenced by the next edit.
    let version = snapshot(first).head;
    let pair = Pair {
        namespace_id: version.namespace_id.clone(),
        resource_id: first["commit"]["changes"][1]["resourceId"]
            .as_str()
            .unwrap()
            .into(),
    };
    let incoming = Incoming {
        pair,
        version,
        verified: Some([1; 32]),
    };
    let ops = [
        Change::Apply {
            incoming: incoming.clone(),
            definition: definition.clone(),
            choice: Choice::Automatic,
            restore: false,
        },
        Change::Localize(definition.key().unwrap()),
    ];
    let tx = db.transaction().unwrap();
    let catalog = Catalog::apply_in(&tx, &ops, &Policy::default(), |_| true).unwrap();
    hold_unlinked(&tx, &catalog).unwrap();
    if !commit {
        tx.rollback().unwrap();
        return;
    }
    tx.commit().unwrap();
    // A later explicit rebind is a new review, never authorization to send
    // work which was held under the old association.
    Catalog::reconcile(
        db,
        &[Change::Link {
            incoming,
            definition,
        }],
        &Policy::default(),
        |_| true,
    )
    .unwrap();
}

#[test]
fn localizing_one_member_holds_the_whole_batch_and_descendants_without_blocking_other_targets() {
    let data = fixtures();
    let mut db = store();
    let first = &data["history"][0]["body"];
    let base = snapshot(first);
    let mut q = chain(&mut db, &data);
    let mut second = base.clone();
    second.head.namespace_id = OTHER.into();
    second.checkpoint = None;
    Outbox::create(&mut db, second.clone()).unwrap();
    let mut commit = first["commit"].clone();
    commit["namespaceId"] = json!(OTHER);
    commit["signatures"] = json!([]);
    let tx = db.transaction().unwrap();
    enqueue_in(&tx, commit).unwrap();
    tx.commit().unwrap();
    localize(&mut db, first, false);
    assert_eq!(
        open(&db, &base).queue().status(id(first)),
        Some(Status::Ready)
    );
    localize(&mut db, first, true);
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Ok((
            base.clone(),
            prepare(first)
        ))),
        Err(Error::Stale)
    ));
    let mut q = open(&db, &base);
    for item in data["history"].as_array().unwrap() {
        let body = &item["body"];
        assert_eq!(q.queue().status(id(body)), Some(Status::Held));
        assert_eq!(q.queue().commit(id(body)), Some(&body["commit"]));
        assert!(q.prepare(&mut db, id(body), |_, _| panic!()).is_err());
    }
    let mut other = open(&db, &second);
    let dispatch = other
        .prepare(&mut db, id(first), |_, _| {
            Ok((second.clone(), Submission::Proposal))
        })
        .unwrap();
    assert_eq!(dispatch.lookup.namespace_id, OTHER);
}

#[test]
fn unknown_publication_or_proposal_after_unlink_is_receipt_only() {
    let data = fixtures();
    let first = &data["history"][0]["body"];
    let base = snapshot(first);
    for kind in [Operation::Publish, Operation::Proposal] {
        let mut db = store();
        let mut q = chain(&mut db, &data);
        let request = q
            .prepare(&mut db, id(first), |_, _| {
                Ok((
                    base.clone(),
                    match kind {
                        Operation::Publish => prepare(first),
                        Operation::Proposal => Submission::Proposal,
                    },
                ))
            })
            .unwrap();
        localize(&mut db, first, true);
        let mut q = open(&db, &base);
        let lookup = q.lookup(id(first)).unwrap().clone();
        assert_eq!(lookup, request.lookup);
        assert!(lookup.path().contains("/receipts/"));
        assert!(!lookup.path().contains("changes"));
        assert_eq!(q.cancel(&mut db, id(first)), Err(Error::Uncertain));
        assert!(matches!(
            q.prepare(&mut db, id(first), |_, _| panic!()),
            Err(Error::Uncertain)
        ));
        let response = match kind {
            Operation::Publish => data["history"][0]["receipt"].clone(),
            Operation::Proposal => proposal_receipt(first),
        };
        q.acknowledge(&mut db, &lookup, &response).unwrap();
        let q = open(&db, &base);
        assert_eq!(
            q.queue().status(id(first)),
            Some(if kind == Operation::Proposal {
                Status::Held
            } else {
                Status::Published
            })
        );
        assert_eq!(
            q.queue().status(id(&data["history"][1]["body"])),
            Some(Status::Held)
        );
    }
}

#[test]
fn interrupted_delivery_never_returns_a_body_and_a_changed_candidate_needs_new_evidence() {
    let data = fixtures();
    let mut db = store();
    let first = &data["history"][0]["body"];
    let base = snapshot(first);
    let mut q = chain(&mut db, &data);
    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE UPDATE ON sync_outbox
       WHEN NEW.generation=5 BEGIN SELECT RAISE(ABORT,'injected'); END",
    )
    .unwrap();
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Ok((
            base.clone(),
            prepare(first)
        ))),
        Err(Error::Store)
    ));
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let mut q = open(&db, &base);
    assert!(q.lookup(id(first)).is_none());
    let mut advanced = base.clone();
    advanced.head.revision += 1;
    advanced.checkpoint = Some("11".repeat(32));
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Ok((
            advanced.clone(),
            prepare(first)
        ))),
        Err(Error::Queue(QueueError::Stale))
    ));
    let mut q = open(&db, &base);
    assert_eq!(q.queue().head(), &advanced.head);
    assert_eq!(q.queue().commit(id(first)), Some(&first["commit"]));
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Ok((
            base.clone(),
            prepare(first)
        ))),
        Err(Error::Queue(QueueError::Stale))
    ));
    let mut changed = first.clone();
    changed["candidate"]["revision"] = json!(advanced.head.revision + 1);
    assert!(matches!(
        q.prepare(&mut db, id(first), |_, _| Ok((
            advanced.clone(),
            prepare(&changed)
        ))),
        Err(Error::Queue(QueueError::Stale))
    ));
    assert_eq!(q.queue().status(id(first)), Some(Status::Ready));
    db.execute_batch("UPDATE sync_outbox SET checksum=zeroblob(32)")
        .unwrap();
    assert!(matches!(
        Outbox::open(&db, &base.head.namespace_id, &base.head.epoch),
        Err(Error::Store)
    ));
}
