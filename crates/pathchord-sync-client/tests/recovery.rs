use base64::{Engine as _, engine::general_purpose::STANDARD};
use pathchord_peer_trust::Role;
use pathchord_sync_client::{
    directory::{Binding, Switches},
    outbox::{Outbox, Snapshot, Submission, hold_unlinked},
    ownership::{Catalog, Change, Choice, Definition, Incoming, Pair, Policy},
    recovery::{
        self, Consent, Error, Transfer,
        archive::{Addition, Complete, FinalHead, Reconstruction},
        backup::{self, Stores},
    },
    source::{Settings, Source},
};
use pathchord_sync_protocol::{
    jcs::{canonicalize, parse_strict},
    offline::Version,
    recovery::{Access, Denial, DirectoryHead, Invitation, TrustStore},
    trust::Fingerprint,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write,
    fs,
};
const OTHER: &str = "4c3d9cce-ca6d-42cd-80be-ead0d28b5240";

fn fixtures() -> Value {
    parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap()
}
fn legacy() -> Value {
    fixtures()["legacy"]["body"].clone()
}
fn commit_id(body: &Value) -> &str {
    body["commit"]["commitId"].as_str().unwrap()
}
fn hex(digest: [u8; 32]) -> String {
    digest.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}
fn hash(data: &Value) -> [u8; 32] {
    Sha256::digest(canonicalize(data).unwrap()).into()
}
fn snapshot(body: &Value) -> Snapshot {
    let mut head: Version = serde_json::from_value(body["candidate"].clone()).unwrap();
    head.revision -= 1;
    Snapshot {
        head,
        resources: HashMap::new(),
        checkpoint: None,
    }
}
fn setup(db: &mut Connection, body: &Value) -> (Outbox, Settings, Snapshot) {
    let base = snapshot(body);
    let v = &base.head;
    let s=serde_json::from_value(json!({"origin":"https://old.invalid","namespaceId":v.namespace_id,"direction":"bidirectional"})).unwrap();
    Catalog::initialize(db).unwrap();
    recovery::bind(db, &s, &v.epoch, &"x".repeat(43)).unwrap();
    let mut q = Outbox::create(db, base.clone()).unwrap();
    q.enqueue(db, body["commit"].clone()).unwrap();
    (q, s, base)
}
fn unlink(db: &mut Connection, body: &Value) -> Pair {
    let v: Version = serde_json::from_value(body["candidate"].clone()).unwrap();
    let pair = Pair {
        namespace_id: v.namespace_id.clone(),
        resource_id: body["commit"]["changes"][0]["resourceId"]
            .as_str()
            .unwrap()
            .into(),
    };
    let doc=Definition::projected(&json!({"resource":{"apiVersion":"pathchord.io/v1","kind":"DNSPolicy","metadata":{"name":"dns"},"spec":{"defaultRoute":"blocked"}}}),None).unwrap();
    let incoming = Incoming {
        pair: pair.clone(),
        version: v,
        verified: None,
    };
    let tx = db.transaction().unwrap();
    let catalog = Catalog::apply_in(
        &tx,
        &[
            Change::Apply {
                incoming,
                choice: Choice::Automatic,
                definition: doc.clone(),
                restore: false,
            },
            Change::Localize(doc.key().unwrap()),
        ],
        &Policy::default(),
        |_| true,
    )
    .unwrap();
    hold_unlinked(&tx, &catalog).unwrap();
    tx.commit().unwrap();
    pair
}

#[test]
fn migration_reissues_credentials_and_never_sends_sensitive_queue_bytes_before_local_confirmation()
{
    let mut db = Connection::open_in_memory().unwrap();
    let mut body = legacy();
    let ch = &mut body["commit"]["changes"][0];
    ch["kind"] = json!("Subscription");
    ch["content"] = json!({"resource":{"kind":"Subscription","spec":{"source":{"url":"https://subscription.invalid/private"}}}});
    ch["digest"] = json!(hex(hash(&ch["content"])));
    let (mut q, s, base) = setup(&mut db, &body);
    let v = &base.head;
    let mut new = s.clone();
    new.origin = "https://new.invalid".into();
    let old_token = "x".repeat(43);
    let token = "y".repeat(43);
    let old_source = Source::new(s.clone()).unwrap();
    let new_source = Source::new(new.clone()).unwrap();
    let old = Binding {
        source: &old_source,
        target: "local",
        role: Role::Egress,
    };
    let switches = Switches {
        ingress: true,
        ..Default::default()
    };
    old.save_local(&db, switches).unwrap();
    assert_eq!(
        recovery::begin_migration(&db, &s, &new, &v.epoch, &old_token),
        Err(Error::Destination)
    );
    recovery::begin_migration(&db, &s, &new, &v.epoch, &token).unwrap();
    assert_eq!(
        Binding {
            source: &new_source,
            ..old
        }
        .local(&db)
        .unwrap(),
        switches
    );
    assert!(recovery::authorize(&db, &s, &v.epoch, &old_token, Transfer::Probe).is_err());
    assert!(recovery::authorize(&db, &new, &v.epoch, &old_token, Transfer::Probe).is_err());
    let mut changed_route = new.clone();
    changed_route.route = pathchord_sync_client::source::Route::System;
    assert!(
        recovery::authorize(&db, &changed_route, &v.epoch, &token, Transfer::Baseline).is_err()
    );
    let allowed =
        |db: &Connection, transfer| recovery::authorize(db, &new, &v.epoch, &token, transfer);
    for method in [Transfer::Probe, Transfer::Baseline, Transfer::Receipt] {
        allowed(&db, method).unwrap()
    }
    for method in [
        Transfer::AutoCommit,
        Transfer::AutoSign,
        Transfer::AutoPush,
        Transfer::Refresh,
        Transfer::Payload,
    ] {
        assert_eq!(allowed(&db, method), Err(Error::Review))
    }
    let id = commit_id(&body);
    assert!(
        q.prepare(&mut db, id, |_, _| panic!("payload exposed to transport"))
            .is_err()
    );
    let mut consent = Consent {
        confirm_origin: true,
        confirm_route: true,
        confirm_credentials: false,
        auto_push: true,
        ..Default::default()
    };
    assert!(recovery::review(&db, &new, &v.epoch, &token, &consent).is_err());
    consent.confirm_credentials = true;
    recovery::review(&db, &new, &v.epoch, &token, &consent).unwrap();
    assert!(recovery::reconcile(&db, &new, &v.epoch, &token, v, false).is_err());
    allowed(&db, Transfer::Refresh).unwrap();
    assert!(allowed(&db, Transfer::Payload).is_err());
    recovery::reconcile(&db, &new, &v.epoch, &token, v, true).unwrap();
    allowed(&db, Transfer::AutoPush).unwrap();
    for method in [Transfer::AutoCommit, Transfer::AutoSign] {
        assert!(allowed(&db, method).is_err())
    }
    assert!(
        q.prepare(&mut db, id, |_, _| panic!("stale payload exposed"))
            .is_err()
    );
    assert!(
        recovery::release_queued(&db, &new, &v.epoch, &token, id, |_| Ok(
            body["commit"].clone()
        ))
        .is_err()
    );
    assert!(
        q.prepare(&mut db, id, |_, _| panic!("consent missing"))
            .is_err()
    );
    assert!(recovery::begin_migration(&db, &new, &s, &v.epoch, &old_token).is_err());
    let next_token = "z".repeat(43);
    recovery::begin_migration(&db, &new, &s, &v.epoch, &next_token).unwrap();
    consent.sensitive = BTreeSet::from(["subscription".into()]);
    recovery::review(&db, &s, &v.epoch, &next_token, &consent).unwrap();
    recovery::reconcile(&db, &s, &v.epoch, &next_token, v, true).unwrap();
    assert!(
        recovery::release_queued(&db, &s, &v.epoch, &next_token, id, |_| Ok(
            json!({"changed":true})
        ))
        .is_err()
    );
    recovery::release_queued(&db, &s, &v.epoch, &next_token, id, |_| {
        Ok(body["commit"].clone())
    })
    .unwrap();
    let dispatch = q
        .prepare(&mut db, id, |_, _| Ok((base.clone(), Submission::Proposal)))
        .unwrap();
    assert_eq!(dispatch.body, body["commit"]);
}

#[test]
fn frozen_source_and_ambiguous_mappings_cannot_redirect_associations_or_queued_commits() {
    let tmp = tempfile::tempdir().unwrap();
    let stores = Stores::under(tmp.path());
    let mut db = Connection::open(&stores.workspace).unwrap();
    let body = legacy();
    let (_, s, base) = setup(&mut db, &body);
    let v = &base.head;
    let ns = &s.namespace_id;
    let id = commit_id(&body);
    let mut trust = TrustStore::enroll(
        &stores.trust,
        "device",
        ns,
        &v.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    let denial = Denial::Global(Fingerprint([88; 32]));
    trust
        .record_revocation(
            ns,
            DirectoryHead::default(),
            DirectoryHead {
                version: 1,
                digest: [8; 32],
            },
            denial,
        )
        .unwrap();
    drop(trust);
    Connection::open(&stores.grants)
        .unwrap()
        .execute_batch("CREATE TABLE trust(generation INTEGER); INSERT INTO trust VALUES(1);")
        .unwrap();
    let old = unlink(&mut db, &body);
    recovery::freeze(&db, ns, &v.epoch).unwrap();
    drop(db);
    let archive = tmp.path().join("archive");
    let seal = backup::capture(&stores, &archive, 1).unwrap();
    let restored =
        backup::stage(&archive, &seal, &tmp.path().join("restore"), "device", ns).unwrap();
    let mut db = Connection::open(&restored.workspace).unwrap();
    let mut q = Outbox::open(&db, ns, &v.epoch).unwrap();
    assert!(
        q.prepare(&mut db, id, |_, _| panic!("a frozen queue leaked data"))
            .is_err()
    );
    assert_eq!(
        recovery::authorize(&db, &s, &v.epoch, &"x".repeat(43), Transfer::AutoSign),
        Err(Error::Frozen)
    );
    assert!(recovery::bind(&db, &s, &v.epoch, &"z".repeat(43)).is_err());
    let genesis = fixtures()["empty"]["body"].clone();
    let other_base = snapshot(&genesis);
    let next = &other_base.head;
    let mut new = s.clone();
    new.namespace_id.clone_from(&next.namespace_id);
    recovery::bind(&db, &new, &next.epoch, &"y".repeat(43)).unwrap();
    let replacement = Pair {
        namespace_id: next.namespace_id.clone(),
        resource_id: old.resource_id.clone(),
    };
    recovery::stage_salvage(&db, ns, &replacement).unwrap();
    assert!(recovery::confirm_mapping(&mut db, &old, &replacement, false).is_err());
    let mut fresh = TrustStore::enroll(
        &tmp.path().join("replacement.sqlite"),
        "device",
        &next.namespace_id,
        &next.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    assert!(!fresh.automatic().unwrap());
    assert!(fresh.trust().roots().is_none());
    let owner = pathchord_sync_protocol::ssh::PublicKey::parse(
        genesis["commit"]["genesis"]["owner"].as_str().unwrap(),
    )
    .unwrap();
    let roots = pathchord_sync_protocol::trust::Roots {
        owner: owner.fingerprint(),
        recovery: None,
    };
    let keys = [owner];
    let policy = Default::default();
    assert!(
        fresh
            .receive(&genesis, &keys, &policy, hash(&json!({})), None, |_| None)
            .is_err()
    );
    assert!(fresh.trust().roots().is_none());
    let mut new_queue = Outbox::create(&mut db, other_base).unwrap();
    assert!(new_queue.queue().commit(id).is_none());
    let mut recovered = body["commit"].clone();
    recovered["namespaceId"] = json!(new.namespace_id);
    recovered["epoch"] = genesis["candidate"]["epoch"].clone();
    new_queue.enqueue(&mut db, recovered).unwrap();
    assert!(
        new_queue
            .prepare(&mut db, id, |_, _| panic!("unreviewed mapping"))
            .is_err()
    );
    recovery::confirm_mapping(&mut db, &old, &replacement, true).unwrap();
    let catalog = Catalog::load(&db).unwrap();
    for pair in [&old, &replacement] {
        assert!(catalog.is_unlinked(pair));
    }
    assert!(catalog.association(&replacement).unwrap().version.is_none());
    assert!(
        new_queue
            .prepare(&mut db, id, |_, _| panic!("unlinked resource"))
            .is_err()
    );
    assert_eq!(q.queue().commit(id), Some(&body["commit"]));
    let key = &catalog.association(&old).unwrap().key;
    assert_eq!(
        catalog.entry(key).unwrap().definition.resource()["spec"]["defaultRoute"],
        "blocked"
    );
    assert_eq!(catalog.sources(key).count(), 0);
    assert!(
        TrustStore::open(&restored.trust, "device", ns)
            .unwrap()
            .denials()
            .contains(&denial)
    );
    assert!(fresh.trust().roots().is_none());
    assert!(!fresh.automatic().unwrap());
    fresh
        .receive(
            &genesis,
            &keys,
            &policy,
            hash(&json!({})),
            Some(roots),
            |_| None,
        )
        .unwrap();
    assert_eq!(fresh.trust().roots(), Some(roots));
    assert!(
        new_queue
            .prepare(&mut db, id, |_, _| panic!(
                "mapping must not release a queue"
            ))
            .is_err()
    );
}

#[test]
fn protected_copy_restores_unlinks_uncertain_receipts_and_denials_without_reinitialization() {
    let tmp = tempfile::tempdir().unwrap();
    let stores = Stores::under(tmp.path());
    let mut db = Connection::open(&stores.workspace).unwrap();
    let body = legacy();
    let id = commit_id(&body);
    let (mut queue, s, base) = setup(&mut db, &body);
    let v = &base.head;
    let mut trust = TrustStore::enroll(
        &stores.trust,
        "device",
        &v.namespace_id,
        &v.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    let denied = Denial::Global(Fingerprint([77; 32]));
    trust
        .record_revocation(
            &v.namespace_id,
            DirectoryHead::default(),
            DirectoryHead {
                version: 1,
                digest: [3; 32],
            },
            denied,
        )
        .unwrap();
    let grants = Connection::open(&stores.grants).unwrap();
    grants
        .execute_batch("CREATE TABLE trust(generation INTEGER); INSERT INTO trust VALUES(10);")
        .unwrap();
    let earlier = tmp.path().join("before");
    let obsolete = backup::capture(&stores, &earlier, 1).unwrap();
    let sent = queue
        .prepare(&mut db, id, |_, _| Ok((base.clone(), Submission::Proposal)))
        .unwrap();
    let excluded = unlink(&mut db, &body);
    let private = Definition::projected(
        &json!({"resource":{
        "apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"private"},
        "spec":{"protocol":"direct"}},"requires":["spec.credentialsRef"]}),
        Some([42; 32]),
    )
    .unwrap();
    Catalog::reconcile(
        &mut db,
        &[Change::User(private)],
        &Policy::default(),
        |_| true,
    )
    .unwrap();
    let latest = tmp.path().join("after");
    let seal = backup::capture(&stores, &latest, 2).unwrap();
    assert_ne!(seal, obsolete);
    assert!(
        backup::stage(
            &earlier,
            &seal,
            &tmp.path().join("mismatch"),
            "device",
            &v.namespace_id
        )
        .is_err()
    );
    drop(db);
    let damaged = b"unreadable database";
    fs::write(&stores.workspace, damaged).unwrap();
    assert_eq!(
        backup::inspect(&stores.workspace, [0; 32]),
        backup::Condition::Damaged
    );
    let staged = backup::stage(
        &latest,
        &seal,
        &tmp.path().join("staged"),
        "device",
        &v.namespace_id,
    )
    .unwrap();
    let report = backup::review(&staged, "device", &trust, |key, digest| {
        assert_eq!(key.name, "private");
        assert_eq!(digest, [42; 32]);
        false
    })
    .unwrap();
    assert_eq!(report.missing_bindings, 1);
    assert_eq!(report.uncertain_deliveries, 1);
    assert_eq!(report.pending_deliveries, 0);
    assert_eq!(
        backup::review(&staged, "device", &trust, |_, _| true)
            .unwrap()
            .missing_bindings,
        0
    );
    // A newer local compromise invalidates this copy at the same Revision.
    trust.compromise(Fingerprint([99; 32])).unwrap();
    assert_eq!(
        backup::review(&staged, "device", &trust, |_, _| panic!("stale trust")),
        Err(Error::History)
    );
    let mut db = Connection::open(&staged.workspace).unwrap();
    assert!(Catalog::load(&db).unwrap().is_unlinked(&excluded));
    let mut outbox = Outbox::open(&db, &v.namespace_id, &v.epoch).unwrap();
    assert_eq!(outbox.lookup(id).unwrap(), &sent.lookup);
    assert!(
        outbox
            .prepare(&mut db, id, |_, _| panic!("must only check receipts"))
            .is_err()
    );
    assert!(recovery::authorize(&db, &s, &v.epoch, &"x".repeat(43), Transfer::Receipt).is_ok());
    for transfer in [Transfer::AutoSign, Transfer::Refresh, Transfer::Payload] {
        assert_eq!(
            recovery::authorize(&db, &s, &v.epoch, &"x".repeat(43), transfer),
            Err(Error::Review)
        );
    }
    let recovered = TrustStore::open(&staged.trust, "device", &v.namespace_id).unwrap();
    assert!(recovered.denials().contains(&denied));
    assert_eq!(fs::read(&stores.workspace).unwrap(), damaged);
    fs::write(Stores::under(&latest).trust, b"corrupt").unwrap();
    assert!(
        backup::stage(
            &latest,
            &seal,
            &tmp.path().join("bad"),
            "device",
            &v.namespace_id
        )
        .is_err()
    );
}

#[test]
fn reconstruction_preserves_every_epoch_and_conflicting_evidence_without_assigning_drafts_a_revision()
 {
    let mut inventory = Reconstruction::default();
    let mut a = fixtures()["history"][0].clone();
    a["body"]["candidate"]["revision"] = json!(101);
    let mut b = a.clone();
    b["body"]["candidate"]["epoch"] = json!(OTHER);
    b["body"]["commit"]["epoch"] = json!(OTHER);
    b["body"]["checkpoint"]["parentDigest"] = json!("de".repeat(32));
    let v = |item: &Value| {
        serde_json::from_value::<Version>(item["body"]["candidate"].clone()).unwrap()
    };
    let resource = a["body"]["commit"]["changes"][0]["resourceId"]
        .as_str()
        .unwrap();
    assert_eq!(inventory.observe(&a).unwrap(), Addition::New);
    assert_eq!(inventory.observe(&a).unwrap(), Addition::Duplicate);
    assert_eq!(inventory.observe(&b).unwrap(), Addition::New);
    assert_eq!(inventory.alternatives(&v(&a), resource), [&a]);
    assert_eq!(inventory.alternatives(&v(&b), resource), [&b]);
    let mut alternative = b.clone();
    alternative["body"]["commit"]["changes"][0]["content"] = json!({"conflicting":true});
    assert_eq!(inventory.observe(&alternative).unwrap(), Addition::Conflict);
    let mut different_receipt = b.clone();
    different_receipt["receipt"]["digest"] = json!("f0".repeat(32));
    assert_eq!(
        inventory.observe(&different_receipt).unwrap(),
        Addition::Conflict
    );
    assert_eq!(inventory.alternatives(&v(&b), resource).len(), 3);
    assert_eq!(inventory.conflicts(), 1);
    let draft = &b["body"]["commit"];
    assert_eq!(inventory.draft(draft).unwrap(), Addition::New);
    assert_eq!(
        inventory.drafts(&v(&b).namespace_id, OTHER, commit_id(&b["body"])),
        [draft]
    );
    let mut invalid = draft.clone();
    invalid["revision"] = json!(101);
    assert!(inventory.draft(&invalid).is_err());
}

fn archive(records: &[Value], head: &Version) -> Value {
    let mut payload = Vec::new();
    for record in records {
        payload.extend_from_slice(&canonicalize(record).unwrap());
        payload.push(b'\n')
    }
    let split = payload.iter().position(|&b| b >= 128).unwrap() + 1;
    let chunks = [&payload[..split], &payload[split..]];
    let digests = chunks.map(|chunk| hex(Sha256::digest(chunk).into()));
    let mut manifest = json!({"namespaceId":head.namespace_id,"epoch":head.epoch,"complete":true,"chunks":digests});
    manifest["digest"] = json!(hex(hash(&manifest)));
    json!({"archive":manifest,"chunks":chunks.map(|chunk|STANDARD.encode(chunk))})
}

#[test]
fn transfer_rechecks_destination_consent_after_integrity_and_complete_history_checks() {
    let (expected, mut rows) = legacy_archive();
    let v = expected.version.clone();
    let body = &legacy();
    let wrapper = archive(&rows, &v);
    let checked = Complete::verify(&wrapper, &expected, |candidate| candidate == body).unwrap();
    let host = "https://new.invalid";
    assert_eq!(
        checked.transfer(
            host,
            Access::FullAdmin,
            |shown, warning| {
                assert_eq!(shown, host);
                assert!(warning.contains("credentials"));
                false
            },
            |_, _, _| panic!("cancel must send no bytes")
        ),
        Err(Error::Review)
    );
    assert!(
        checked
            .transfer(
                host,
                Access::RestrictedAdmin,
                |_, _| true,
                |_, _, _| panic!("restricted")
            )
            .is_err()
    );
    let mut sent = 0;
    checked
        .transfer(
            host,
            Access::FullAdmin,
            |_, _| true,
            |_, index, bytes| {
                assert_eq!(index, sent);
                assert_eq!(STANDARD.encode(bytes), wrapper["chunks"][index]);
                sent += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sent, 2);
    let mut wrong = expected.clone();
    wrong.version.revision += 1;
    assert!(Complete::verify(&wrapper, &wrong, |_| true).is_err());
    assert!(Complete::verify(&wrapper, &expected, |_| false).is_err());
    let mut partial = wrapper.clone();
    partial["archive"]["complete"] = json!(false);
    assert!(Complete::verify(&partial, &expected, |_| true).is_err());
    let mut damaged = wrapper.clone();
    damaged["chunks"][0] = json!("AAAA");
    assert!(Complete::verify(&damaged, &expected, |_| true).is_err());
    rows.remove(2);
    assert!(Complete::verify(&archive(&rows, &v), &expected, |_| true).is_err());
}

fn legacy_archive() -> (FinalHead, Vec<Value>) {
    let item = fixtures()["legacy"].clone();
    let body = &item["body"];
    let id = commit_id(body);
    let v: Version = serde_json::from_value(body["candidate"].clone()).unwrap();
    let change = &body["commit"]["changes"][0];
    let receipt = &item["receipt"];
    let expected = FinalHead {
        version: v.clone(),
        publication: Some(hash(body)),
        checkpoint: None,
        denials: 0,
    };
    let rows = vec![
        json!({"section":"namespace","record":{"id":v.namespace_id,"name":"配置","epoch":v.epoch,"head":item["head"].to_string()}}),
        json!({"section":"publications","record":{"epoch":v.epoch,"revision":1,"commit_id":id,"body":body.to_string(),"receipt":receipt.to_string()}}),
        json!({"section":"resources","record":{"epoch":v.epoch,"id":change["resourceId"],"revision":1,"commit_id":id,"change":change.to_string()}}),
        json!({"section":"receipts","record":{"epoch":v.epoch,"actor":OTHER,"operation":"publish","request":OTHER,"fingerprint":receipt["digest"],"result":receipt.to_string()}}),
    ];
    (expected, rows)
}

#[test]
fn migration_requires_matching_old_writer_inventory_local_trust_and_fresh_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let (head, mut rows) = legacy_archive();
    let version = &head.version;
    let wrapper = archive(&rows, version);
    let verify =
        |wrapper: &Value| Complete::verify(wrapper, &head, |body| body == &legacy()).unwrap();
    let source = verify(&wrapper);
    let destination = verify(&wrapper);
    let mut db = Connection::open_in_memory().unwrap();
    let (mut queue, settings, _) = setup(&mut db, &legacy());
    let mut next = settings.clone();
    next.origin = "https://replacement.invalid".into();
    let token = "y".repeat(43);
    recovery::begin_migration(&db, &settings, &next, &version.epoch, &token).unwrap();
    let consent = Consent {
        confirm_origin: true,
        confirm_route: true,
        confirm_credentials: true,
        ..Default::default()
    };
    recovery::review(&db, &next, &version.epoch, &token, &consent).unwrap();
    let path = tmp.path().join("trusted");
    let mut trust = TrustStore::enroll(
        &path,
        "device",
        &version.namespace_id,
        &version.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    assert_eq!(
        source.reconcile_destination(&db, &next, &token, &trust, &head, &destination),
        Err(Error::History)
    );
    let digest = head.publication.unwrap();
    trust
        .review_unsigned(version, digest, Some(digest))
        .unwrap();
    let store = TrustStore::open(&path, "device", &version.namespace_id).unwrap();
    let reconcile = |credential: &str, old: &FinalHead, copy: &Complete| {
        source.reconcile_destination(&db, &next, credential, &store, old, copy)
    };
    for credential in ["", &"x".repeat(43)] {
        assert_eq!(
            reconcile(credential, &head, &destination),
            Err(Error::Destination)
        );
    }
    let mut conflicting = head.clone();
    conflicting.publication = Some([42; 32]);
    assert_eq!(
        reconcile(&token, &conflicting, &destination),
        Err(Error::History)
    );
    let mut advanced = head.clone();
    advanced.version.revision += 1;
    assert_eq!(
        reconcile(&token, &advanced, &destination),
        Err(Error::History)
    );
    rows[3]["record"]["request"] = json!(version.namespace_id);
    let changed = verify(&archive(&rows, version));
    assert_eq!(reconcile(&token, &head, &changed), Err(Error::History));
    assert!(recovery::needs_reconcile(&db, &next, &version.epoch, &token).unwrap());
    assert_eq!(store.trust().head().unwrap().digest, digest);
    reconcile(&token, &head, &destination).unwrap();
    assert!(!recovery::needs_reconcile(&db, &next, &version.epoch, &token).unwrap());
    assert!(!store.automatic().unwrap());
    assert!(
        queue
            .prepare(&mut db, commit_id(&legacy()), |_, _| panic!(
                "unreviewed queued work"
            ))
            .is_err()
    );
}

#[test]
fn epoch_archive_retains_previous_resource_identity_and_rejects_skipped_history() {
    let (mut head, mut rows) = legacy_archive();
    let previous = legacy();
    let mut change = previous["commit"]["changes"][0].clone();
    change["operation"] = json!("update");
    change["base"] = json!({"commitId":commit_id(&previous)});
    change["nonce"] = json!("ab".repeat(16));
    let id = "11111111-1111-4111-8111-111111111111";
    let old = hex(hash(&previous));
    let ns = head.version.namespace_id.clone();
    let transition = json!({"previousEpoch":head.version.epoch,"previousRevision":1,"previousDigest":old,
      "previousCheckpoint":null,"incomplete":true,"covered":[{"revision":1,"digest":old},{"revision":100,"digest":"22".repeat(32)}],
      "revision":101,"decisionDigest":"33".repeat(32)});
    head.version.epoch = OTHER.into();
    head.version.revision = 101;
    let body = json!({"operation":"epoch","candidate":head.version,"checkpoint":null,
       "commit":{"namespaceId":ns,"epoch":OTHER,"commitId":id,"changes":[change],"signatures":[],"transition":transition}});
    let statement = pathchord_sync_protocol::merkle::commit_statement(&body["commit"]).unwrap();
    assert_eq!(statement["transition"], transition);
    head.publication = Some(hash(&body));
    let digest = hex(hash(&body));
    let receipt =
        json!({"namespaceId":ns,"epoch":OTHER,"revision":101,"commitId":id,"digest":digest});
    rows[0]["record"]["epoch"] = json!(OTHER);
    rows[0]["record"]["head"]=json!(json!({"namespaceId":ns,"epoch":OTHER,"revision":101,"digest":digest,"checkpoint":null,"frozen":false}).to_string());
    rows.insert(2,json!({"section":"publications","record":{"epoch":OTHER,"revision":101,"commit_id":id,"body":body.to_string(),"receipt":receipt.to_string()}}));
    rows.insert(4,json!({"section":"resources","record":{"epoch":OTHER,"id":change["resourceId"],"revision":101,"commit_id":id,"change":change.to_string()}}));
    rows.push(json!({"section":"receipts","record":{"epoch":OTHER,"actor":OTHER,"operation":"epoch","request":OTHER,"fingerprint":digest,"result":receipt.to_string()}}));
    let verify = |rows: &[Value]| {
        Complete::verify(&archive(rows, &head.version), &head, |v| {
            v == &previous || v == &body
        })
    };
    verify(&rows).unwrap();
    for idx in [1, 2, 3, 4, 5, 6] {
        let mut partial = rows.clone();
        partial.remove(idx);
        assert!(verify(&partial).is_err());
    }
}
