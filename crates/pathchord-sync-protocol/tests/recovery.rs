//! Inputs reflect local signature verification. No network or server trust.
use pathchord_sync_protocol::{
    offline::Version,
    recovery::{
        Access, Decision, DeliveryHold, Denial, DirectoryHead, Error, History, Invitation,
        LocalContinuity, Pause, RecoveryPlan, Repair, Resolution, TrustStore,
    },
    trust::{
        Acceptance, Error as TrustError, Evidence, Fingerprint, Head, Operation, Roots, Scope,
    },
};
use rusqlite::Connection;
use std::path::Path;
use tempfile::tempdir;

const OWNER: Fingerprint = Fingerprint([1; 32]);
const ADMIN: Fingerprint = Fingerprint([2; 32]);
const ROOTS: Roots = Roots {
    owner: OWNER,
    recovery: Some(Fingerprint([3; 32])),
};
fn version(revision: u64) -> Version {
    Version {
        namespace_id: "namespace".into(),
        epoch: "A".into(),
        revision,
    }
}
fn evidence(v: &Version) -> Evidence<'_> {
    let revision = v.revision as u8;
    Evidence {
        version: v,
        checkpoint: [revision; 32],
        parent_digest: (revision > 1).then_some([revision - 1; 32]),
        unsigned_base: None,
        operation: if revision == 1 {
            Operation::Genesis(ROOTS)
        } else {
            Operation::Approve(Scope::Configuration)
        },
        commit_signers: &[OWNER],
        checkpoint_signers: &[OWNER],
    }
}
fn new(path: &Path, invitation: Invitation) -> TrustStore {
    TrustStore::enroll(path, "source", "namespace", "A", invitation).unwrap()
}
fn open(path: &Path) -> TrustStore {
    TrustStore::open(path, "source", "namespace").unwrap()
}
fn signed(path: &Path) -> TrustStore {
    let mut store = new(path, Invitation::Unverified);
    store
        .accept(
            &evidence(&version(1)),
            Some(ROOTS),
            [11; 32],
            DirectoryHead::default(),
        )
        .unwrap();
    store
}

#[test]
fn invitation_is_a_floor_but_never_confirms_the_initial_owner() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("trust");
    let baseline = Head {
        revision: 2,
        digest: [2; 32],
    };
    let mut store = new(&path, Invitation::Verified(baseline));
    assert!(matches!(
        store.accept(
            &evidence(&version(1)),
            None,
            [11; 32],
            DirectoryHead::default()
        ),
        Err(Error::Trust(TrustError::Review))
    ));
    assert_eq!(store.trust().roots(), None);
    drop(store);
    let mut store = open(&path);
    assert_eq!(store.pending_baseline(), Some(baseline));
    assert_eq!(
        store
            .accept(
                &evidence(&version(1)),
                Some(ROOTS),
                [11; 32],
                DirectoryHead::default()
            )
            .unwrap(),
        Acceptance::Genesis
    );
    assert!(!store.automatic().unwrap());
    let second = version(2);
    let grant = Evidence {
        operation: Operation::GrantAdmin {
            key: ADMIN,
            scope: Scope::Device,
        },
        ..evidence(&second)
    };
    store
        .accept(&grant, None, [12; 32], DirectoryHead::default())
        .unwrap();
    assert!(store.automatic().unwrap());
    drop(store);
    let mut store = open(&path);
    assert_eq!(store.pending_baseline(), None);
    assert_eq!(store.trust().admin_scope(ADMIN), Some(Scope::Device));
    assert_eq!(store.trust().head(), Some(baseline));
    assert!(matches!(
        store.observe_baseline(&version(1), [1; 32]),
        Err(Error::Trust(TrustError::Rollback))
    ));
    assert_eq!(store.trust().head(), Some(baseline));
    store.compromise(ADMIN).unwrap();
    assert!(
        !open(&path)
            .trust()
            .permits(ADMIN, Operation::Approve(Scope::Device))
    );
    let mut fork = new(&dir.path().join("other"), Invitation::Verified(baseline));
    fork.accept(
        &evidence(&version(1)),
        Some(ROOTS),
        [11; 32],
        DirectoryHead::default(),
    )
    .unwrap();
    assert!(matches!(
        fork.accept(
            &Evidence {
                checkpoint: [9; 32],
                ..grant
            },
            None,
            [13; 32],
            DirectoryHead::default()
        ),
        Err(Error::Trust(TrustError::Fork))
    ));
    assert_eq!(fork.trust().admin_scope(ADMIN), None);
    assert!(!fork.automatic().unwrap());
}

#[test]
fn concurrent_updates_and_storage_races_invalidate_signing_previews() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("trust");
    let mut one = signed(&path);
    let mut two = open(&path);
    let preview = one.signing_basis(&version(1), [11; 32]).unwrap();
    assert!(matches!(
        one.recheck(&preview, &version(1), [12; 32]),
        Err(Error::Stale)
    ));
    let second = version(2);
    one.accept(&evidence(&second), None, [12; 32], DirectoryHead::default())
        .unwrap();
    assert!(matches!(
        two.accept(&evidence(&second), None, [12; 32], DirectoryHead::default()),
        Err(Error::Stale)
    ));
    assert!(matches!(two.automatic(), Err(Error::Stale)));
    assert!(matches!(
        one.recheck(&preview, &second, [12; 32]),
        Err(Error::Stale)
    ));
    let fresh = one.signing_basis(&second, [12; 32]).unwrap();
    assert_eq!(fresh.parent, [2; 32]);
    assert_eq!(fresh.candidate, version(3));
    one.recheck(&fresh, &second, [12; 32]).unwrap();
}

#[test]
fn old_or_forked_checkpoints_freeze_only_the_affected_source_across_restarts() {
    for (revision, parent, reason) in [
        (1, 0, Pause::Rollback),
        (2, 1, Pause::Fork),
        (3, 9, Pause::Fork),
        (4, 2, Pause::Gap),
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("trust");
        let mut store = signed(&path);
        store
            .accept(
                &evidence(&version(2)),
                None,
                [12; 32],
                DirectoryHead::default(),
            )
            .unwrap();
        drop(store);
        let mut store = open(&path);
        let candidate = version(revision);
        let conflict = Evidence {
            checkpoint: [7; 32],
            parent_digest: Some([parent; 32]),
            ..evidence(&candidate)
        };
        assert!(
            store
                .accept(&conflict, None, [13; 32], DirectoryHead::default())
                .is_err()
        );
        drop(store);
        let mut store = open(&path);
        assert_eq!(store.incident().unwrap().reason, reason);
        assert_eq!(store.trust().head().unwrap().revision, 2);
        assert_eq!(store.trust().roots(), Some(ROOTS));
        assert!(!store.automatic().unwrap());
        assert!(matches!(
            store.signing_basis(&version(2), [12; 32]),
            Err(Error::Paused)
        ));
        if reason == Pause::Gap {
            store
                .accept(
                    &evidence(&version(3)),
                    None,
                    [13; 32],
                    DirectoryHead::default(),
                )
                .unwrap();
            assert!(!store.automatic().unwrap());
            store
                .accept(
                    &evidence(&version(4)),
                    None,
                    [14; 32],
                    DirectoryHead::default(),
                )
                .unwrap();
            assert!(store.automatic().unwrap());
        }
    }
}

#[test]
fn missing_or_damaged_trust_is_never_reinitialized_and_partial_writes_roll_back() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("trust");
    assert!(TrustStore::open(&path, "source", "namespace").is_err());
    assert!(!path.exists());
    let mut store = signed(&path);
    assert!(TrustStore::enroll(&path, "source", "namespace", "A", Invitation::Unverified).is_err());
    assert!(TrustStore::open(&path, "another", "namespace").is_err());
    assert!(TrustStore::open(&path, "source", "other").is_err());
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop BEFORE INSERT ON history BEGIN SELECT RAISE(ABORT,'interrupt'); END;",
    )
    .unwrap();
    assert!(
        store
            .accept(
                &evidence(&version(2)),
                None,
                [12; 32],
                DirectoryHead::default()
            )
            .is_err()
    );
    assert_eq!(store.trust().head().unwrap().revision, 1);
    assert_eq!(open(&path).trust().head().unwrap().revision, 1);
    db.execute_batch("UPDATE anchor SET checksum=zeroblob(32)")
        .unwrap();
    assert!(store.automatic().is_err());
    assert!(store.compromise(OWNER).is_err());
    assert!(matches!(
        TrustStore::open(&path, "source", "namespace"),
        Err(Error::Inconsistent)
    ));
}

#[test]
fn only_an_explicit_signed_repair_of_the_observed_invalid_tip_can_resume_a_device() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("one");
    let second = dir.path().join("two");
    let v = version(2);
    let invalid = Evidence {
        checkpoint_signers: &[ADMIN],
        ..evidence(&v)
    };
    for p in [&path, &second] {
        let mut device = signed(p);
        assert!(matches!(
            device.accept(&invalid, None, [12; 32], DirectoryHead::default()),
            Err(Error::Trust(TrustError::Unauthorized))
        ));
    }
    let mut device = open(&path);
    assert!(!device.automatic().unwrap());
    assert_eq!(device.trust().head().unwrap().revision, 1);
    assert!(matches!(
        device.signing_basis(&version(1), [11; 32]),
        Err(Error::Paused)
    ));
    let candidate = version(3);
    let authorized = Evidence {
        parent_digest: Some([1; 32]),
        ..evidence(&candidate)
    };
    let repair = Repair {
        observed: Head {
            revision: 2,
            digest: [12; 32],
        },
        parent: Head {
            revision: 1,
            digest: [1; 32],
        },
        evidence: &authorized,
        publication: [13; 32],
        directory: DirectoryHead::default(),
    };
    let unauthorized = Evidence {
        commit_signers: &[ADMIN],
        ..authorized
    };
    assert!(matches!(
        device.accept_repair(&Repair {
            evidence: &unauthorized,
            ..repair
        }),
        Err(Error::Trust(TrustError::Unauthorized))
    ));
    assert!(matches!(
        device.accept_repair(&Repair {
            observed: Head {
                revision: 2,
                digest: [9; 32]
            },
            ..repair
        }),
        Err(Error::Stale)
    ));
    assert!(matches!(
        device.accept(&authorized, None, [13; 32], DirectoryHead::default()),
        Err(Error::Paused)
    ));
    device.accept_repair(&repair).unwrap();
    let resumed = open(&path);
    assert!(resumed.automatic().unwrap());
    assert_eq!(resumed.trust().head().unwrap().revision, 3);
    let mut other = open(&second);
    assert!(!other.automatic().unwrap());
    assert_eq!(other.trust().head().unwrap().revision, 1);
    other.accept_repair(&repair).unwrap();
    assert!(other.automatic().unwrap());

    let mut fork = signed(&dir.path().join("fork"));
    let conflict = Evidence {
        parent_digest: Some([9; 32]),
        ..evidence(&v)
    };
    assert!(matches!(
        fork.accept(&conflict, None, [12; 32], DirectoryHead::default()),
        Err(Error::Trust(TrustError::Fork))
    ));
    assert!(matches!(fork.accept_repair(&repair), Err(Error::Stale)));
    assert!(!fork.automatic().unwrap());
}

#[test]
fn revocation_arriving_after_directory_read_holds_new_trust_until_the_exact_prefix_is_verified() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("trust");
    let mut store = signed(&path);
    let initial = store.directory();
    let update = DirectoryHead {
        version: 1,
        digest: [12; 32],
    };
    let denial = Denial::Namespace(Fingerprint([7; 32]));
    let v = version(2);
    let link = evidence(&v);
    assert!(matches!(
        store.accept(&link, None, [12; 32], update),
        Err(Error::Trust(TrustError::MissingHistory))
    ));
    assert_eq!(store.trust().head().unwrap().revision, 1);
    assert!(!store.automatic().unwrap());
    assert!(matches!(
        store.record_revocation("other", initial, update, denial),
        Err(Error::Trust(TrustError::WrongScope))
    ));
    store
        .record_revocation("namespace", initial, update, denial)
        .unwrap();
    drop(store);
    let mut store = open(&path);
    assert_eq!(store.directory(), update);
    assert!(store.denials().contains(&denial));
    assert!(!store.automatic().unwrap());
    store.accept(&link, None, [12; 32], update).unwrap();
    assert!(store.automatic().unwrap());
    let conflict = DirectoryHead {
        version: 1,
        digest: [99; 32],
    };
    assert!(matches!(
        store.accept(&evidence(&version(3)), None, [13; 32], conflict),
        Err(Error::Trust(TrustError::Fork))
    ));
    let later = DirectoryHead {
        version: 2,
        digest: [14; 32],
    };
    store
        .record_revocation("namespace", update, later, Denial::Global(ADMIN))
        .unwrap();
    assert!(!store.automatic().unwrap());
    assert_eq!(store.trust().head().unwrap().revision, 2);
    assert!(open(&path).denials().contains(&Denial::Global(ADMIN)));
}

fn local() -> LocalContinuity {
    LocalContinuity {
        mappings: [("resource".into(), "local".into())].into(),
        unlinked: ["unlinked".into()].into(),
        pending: [
            ("draft".into(), DeliveryHold::Review),
            ("sent".into(), DeliveryHold::ReceiptOnly),
        ]
        .into(),
    }
}
fn resolution() -> Resolution {
    Resolution {
        state: [240; 32],
        differences: [241; 32],
    }
}
fn decision<'a>(plan: &RecoveryPlan, evidence: Option<&'a Evidence<'a>>) -> Decision<'a> {
    Decision {
        digest: plan.digest(),
        publication: [202; 32],
        evidence,
    }
}

#[test]
fn branch_reconciliation_requires_coverage_authorization_and_per_device_confirmation() {
    let dir = tempdir().unwrap();
    let fork = |name: &str, id: u8| {
        let mut store = signed(&dir.path().join(name));
        store.preserve(local()).unwrap();
        let directory = DirectoryHead {
            version: 1,
            digest: [id; 32],
        };
        store
            .record_revocation(
                "namespace",
                store.directory(),
                directory,
                Denial::Namespace(Fingerprint([id; 32])),
            )
            .unwrap();
        let v = version(2);
        let link = Evidence {
            checkpoint: [id; 32],
            ..evidence(&v)
        };
        store.accept(&link, None, [id + 10; 32], directory).unwrap();
        store
    };
    let mut a = fork("a", 4);
    let mut b = fork("b", 5);
    let mut c = fork("c", 6);
    let plan = RecoveryPlan::initiate(
        Access::FullAdmin,
        History::Complete,
        a.branch().unwrap(),
        &[b.branch().unwrap()],
        resolution(),
    )
    .unwrap();
    assert_eq!(plan.candidate(), &version(3));
    assert_eq!(plan.covered().len(), 2);
    assert_eq!(plan.denials().len(), 2);
    let e = Evidence {
        parent_digest: Some(plan.selected().head.digest),
        operation: Operation::Approve(Scope::Both),
        ..evidence(plan.candidate())
    };
    let weak = Evidence {
        commit_signers: &[ADMIN],
        ..e
    };
    assert!(matches!(
        a.reconcile(&plan, &decision(&plan, Some(&weak)), None),
        Err(Error::Trust(TrustError::Unauthorized))
    ));
    let record = decision(&plan, Some(&e));
    a.reconcile(&plan, &record, None).unwrap();
    assert!(a.automatic().unwrap());
    assert_eq!(a.denials(), plan.denials());
    assert!(matches!(
        b.reconcile(&plan, &record, None),
        Err(Error::Trust(TrustError::Review))
    ));
    assert!(!open(&dir.path().join("b")).automatic().unwrap());
    assert_eq!(b.trust().head().unwrap().digest, [5; 32]);
    b.reconcile(&plan, &record, Some(plan.digest())).unwrap();
    assert_eq!(b.trust().head(), a.trust().head());
    assert_eq!(b.denials(), a.denials());
    assert!(matches!(
        c.reconcile(&plan, &record, Some(plan.digest())),
        Err(Error::Trust(TrustError::Fork))
    ));
    assert_eq!(c.trust().head().unwrap().digest, [6; 32]);
    assert!(!c.automatic().unwrap());
    for store in [&a, &b, &c] {
        assert_eq!(store.local(), &local());
    }
}

#[test]
fn reconstruction_changes_epoch_on_confirmation_and_never_compares_late_equal_numbers() {
    let dir = tempdir().unwrap();
    let at_100 = |name: &str| {
        let mut store = new(&dir.path().join(name), Invitation::Unverified);
        let v = version(100);
        let initial = Evidence {
            unsigned_base: Some(Head {
                revision: 99,
                digest: [77; 32],
            }),
            checkpoint: [100; 32],
            operation: Operation::Genesis(ROOTS),
            parent_digest: None,
            ..evidence(&v)
        };
        store
            .accept(&initial, Some(ROOTS), [99; 32], DirectoryHead::default())
            .unwrap();
        store.preserve(local()).unwrap();
        store
    };
    let mut a = at_100("a");
    let mut late = at_100("late");
    let plan = RecoveryPlan::initiate(
        Access::FullAdmin,
        History::Incomplete {
            new_epoch: "B".into(),
        },
        a.branch().unwrap(),
        &[],
        resolution(),
    )
    .unwrap();
    assert_eq!(
        a.migration_baseline(History::Complete, plan.selected())
            .unwrap(),
        version(100)
    );
    assert!(
        a.migration_baseline(
            History::Incomplete {
                new_epoch: "B".into()
            },
            plan.selected()
        )
        .is_err()
    );
    let wire = plan.epoch_transition().unwrap();
    assert_eq!(wire["previousEpoch"], "A");
    assert_eq!(wire["previousCheckpoint"], "64".repeat(32));
    assert_eq!(wire["previousDigest"], "63".repeat(32));
    assert_eq!(wire["revision"], 101);
    assert_eq!(plan.candidate().epoch, "B");
    assert_eq!(plan.candidate().revision, 101);
    let e = Evidence {
        operation: Operation::Approve(Scope::Both),
        ..evidence(plan.candidate())
    };
    let record = decision(&plan, Some(&e));
    assert!(matches!(
        a.reconcile(&plan, &record, None),
        Err(Error::Trust(TrustError::Review))
    ));
    assert_eq!(a.trust().epoch(), "A");
    assert!(!a.automatic().unwrap());
    a.reconcile(&plan, &record, Some(plan.digest())).unwrap();
    let mut restored = open(&dir.path().join("a"));
    assert_eq!(restored.trust().epoch(), "B");
    assert_eq!(restored.trust().roots(), Some(ROOTS));
    assert_eq!(restored.local(), &local());
    let old = version(101);
    let old_link = Evidence {
        checkpoint: [187; 32],
        ..evidence(&old)
    };
    late.accept(&old_link, None, [151; 32], DirectoryHead::default())
        .unwrap();
    assert!(matches!(
        late.reconcile(&plan, &record, Some(plan.digest())),
        Err(Error::Trust(TrustError::Fork))
    ));
    assert_eq!(late.trust().epoch(), "A");
    assert_eq!(late.trust().head().unwrap().revision, 101);
    assert_eq!(restored.trust().head().unwrap().revision, 101);
    assert!(matches!(
        restored.accept(&old_link, None, [151; 32], DirectoryHead::default()),
        Err(Error::Trust(TrustError::WrongScope))
    ));
    assert!(restored.automatic().unwrap());
    assert!(
        RecoveryPlan::initiate(
            Access::FullAdmin,
            History::Incomplete {
                new_epoch: "A".into()
            },
            restored.branch().unwrap(),
            &[],
            resolution()
        )
        .is_err()
    );
}

#[test]
fn unsigned_recovery_requires_full_admin_and_independent_review_including_withdrawal_reports() {
    let dir = tempdir().unwrap();
    let make = |name: &str, id: u8| {
        let mut store = new(&dir.path().join(name), Invitation::Unverified);
        store
            .review_unsigned(&version(4), [id; 32], Some([id; 32]))
            .unwrap();
        store
            .record_revocation(
                "namespace",
                store.directory(),
                DirectoryHead {
                    version: 1,
                    digest: [id; 32],
                },
                Denial::Namespace(Fingerprint([id; 32])),
            )
            .unwrap();
        store
    };
    let mut a = make("a", 11);
    let mut b = make("b", 12);
    for access in [
        Access::Root,
        Access::RestrictedAdmin,
        Access::Write,
        Access::Read,
    ] {
        assert!(matches!(
            RecoveryPlan::initiate(
                access,
                History::Complete,
                a.branch().unwrap(),
                &[b.branch().unwrap()],
                resolution()
            ),
            Err(Error::Trust(TrustError::Unauthorized))
        ));
    }
    let plan = RecoveryPlan::initiate(
        Access::FullAdmin,
        History::Complete,
        a.branch().unwrap(),
        &[b.branch().unwrap()],
        resolution(),
    )
    .unwrap();
    let record = decision(&plan, None);
    for device in [&mut a, &mut b] {
        assert!(matches!(
            device.reconcile(&plan, &record, None),
            Err(Error::Trust(TrustError::Review))
        ));
        assert_eq!(device.trust().roots(), None);
    }
    a.reconcile(&plan, &record, Some(plan.digest())).unwrap();
    assert_eq!(a.trust().head().unwrap().revision, 5);
    assert_eq!(b.trust().head().unwrap().revision, 4);
    assert_eq!(a.trust().roots(), None);
    assert!(!a.automatic().unwrap());
    assert!(b.incident().is_some());
    assert!(
        a.denials()
            .contains(&Denial::Namespace(Fingerprint([11; 32])))
    );
    let report = Denial::Namespace(Fingerprint([12; 32]));
    assert!(!a.denials().contains(&report));
    assert!(a.reports().contains(&report));
    a.confirm_report(report).unwrap();
    assert!(open(&dir.path().join("a")).denials().contains(&report));
    assert!(b.denials().contains(&report));
}

#[test]
fn signed_wire_repairs_bind_the_observed_publication_and_the_trusted_parent() {
    use pathchord_sync_protocol::{
        approval::{Policy, sign_checkpoint, sign_commit},
        jcs::{canonicalize, parse_strict},
        merkle::commit_statement,
        ssh::{KeyType, Protection, Signer},
    };
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};
    let dir = tempdir().unwrap();
    let key = Signer::generate(
        dir.path().join("owner"),
        KeyType::Ed25519,
        Protection::Unencrypted,
    )
    .unwrap();
    let keys = [key.public_key().clone()];
    let roots = Roots {
        owner: keys[0].fingerprint(),
        recovery: None,
    };
    let policy = Policy::default();
    let fixture = parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap();
    let mut genesis = fixture["populated"]["body"].clone();
    let scope: Version = serde_json::from_value(genesis["candidate"].clone()).unwrap();
    let mut device = TrustStore::enroll(
        &dir.path().join("anchor"),
        "local",
        &scope.namespace_id,
        &scope.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    let hash = |v: &Value| {
        use std::fmt::Write;
        let mut s = String::new();
        for b in Sha256::digest(canonicalize(v).unwrap()) {
            write!(s, "{b:02x}").unwrap();
        }
        s
    };
    let authority = hash(&json!({"owner":keys[0].as_str(),"recoveryKey":null}));
    let issue = |v: &mut Value| {
        v["checkpoint"]["root"] = commit_statement(&v["commit"]).unwrap()["root"].clone();
        v["checkpoint"]["authorityDigest"] = json!(authority);
        v["checkpoint"]["stateDigest"] = json!("00".repeat(32));
        v["commit"]["signatures"] = json!([sign_commit(&key, &v["commit"], &policy).unwrap()]);
        v["checkpoint"]["signatures"] =
            json!([sign_checkpoint(&key, &v["checkpoint"], &policy).unwrap()]);
    };
    for field in ["commit", "checkpoint"] {
        genesis[field]["genesis"]["owner"] = json!(keys[0].as_str());
    }
    issue(&mut genesis);
    device
        .receive(&genesis, &keys, &policy, [0; 32], Some(roots), |_| None)
        .unwrap();
    let mut cp = genesis["checkpoint"].clone();
    cp.as_object_mut().unwrap().remove("signatures");
    let parent = hash(&cp);
    let mut invalid = fixture["history"][0]["body"].clone();
    invalid["checkpoint"]["parentDigest"] = json!(parent);
    issue(&mut invalid);
    invalid["checkpoint"]["signatures"][0]["signature"] = json!("invalid");
    assert!(matches!(
        device.receive(&invalid, &keys, &policy, [0; 32], None, |_| Some(
            Scope::Configuration
        )),
        Err(Error::Signature(_))
    ));
    assert_eq!(device.incident().unwrap().reason, Pause::Invalid);
    let mut repair = fixture["history"][1]["body"].clone();
    repair["operation"] = json!("recover");
    repair["checkpoint"]["parentDigest"] = json!(parent);
    repair["commit"]["changes"] = json!([]);
    repair["commit"]["repair"] =
        json!({"parentRevision":2,"parentDigest":parent,"observedDigest":"dd".repeat(32)});
    issue(&mut repair);
    assert!(matches!(
        device.receive(&repair, &keys, &policy, [0; 32], None, |_| None),
        Err(Error::Stale)
    ));
    assert!(!device.automatic().unwrap());
    repair["commit"]["repair"]["observedDigest"] = json!(hash(&invalid));
    issue(&mut repair);
    device
        .receive(&repair, &keys, &policy, [0; 32], None, |_| None)
        .unwrap();
    assert_eq!(device.trust().head().unwrap().revision, 4);
    assert!(device.automatic().unwrap());
    let next = "ed0e0c44-4900-4b81-8257-315c326ead58";
    let plan = RecoveryPlan::initiate(
        Access::FullAdmin,
        History::Incomplete {
            new_epoch: next.into(),
        },
        device.branch().unwrap(),
        &[],
        Resolution {
            state: [0; 32],
            differences: [3; 32],
        },
    )
    .unwrap();
    let mut transition = repair.clone();
    transition["operation"] = json!("epoch");
    transition["candidate"] = json!(plan.candidate());
    transition["commit"]
        .as_object_mut()
        .unwrap()
        .remove("repair");
    transition["commit"]["transition"] = plan.epoch_transition().unwrap();
    let mut parent = repair["checkpoint"].clone();
    parent.as_object_mut().unwrap().remove("signatures");
    transition["checkpoint"]["parentDigest"] = json!(hash(&parent));
    transition["checkpoint"]["revision"] = json!(plan.candidate().revision);
    for part in ["commit", "checkpoint"] {
        transition[part]["epoch"] = json!(next);
        transition[part]["commitId"] = json!("1a332cf2-cd04-4955-b825-d1c09bc13446");
    }
    transition["commit"]["manifest"] = json!({"format":"epoch-segments-v1","segments":3,"bytes":1100000,"count":1025,"root":"41".repeat(32)});
    issue(&mut transition);
    let mut swapped = transition.clone();
    swapped["commit"]["manifest"]["root"] = json!("44".repeat(32));
    assert!(
        device
            .accept_epoch(&plan, &swapped, &keys, &policy, Some(plan.digest()))
            .is_err()
    );
    let mut wrong = transition.clone();
    wrong["commit"]["signatures"] = transition["checkpoint"]["signatures"].clone();
    assert!(
        device
            .accept_epoch(&plan, &wrong, &keys, &policy, Some(plan.digest()))
            .is_err()
    );
    let mut altered = transition.clone();
    altered["commit"]["transition"]["decisionDigest"] = json!("99".repeat(32));
    assert!(
        device
            .accept_epoch(&plan, &altered, &keys, &policy, Some(plan.digest()))
            .is_err()
    );
    for part in ["commit", "checkpoint"] {
        let mut unsigned = transition.clone();
        unsigned[part]["signatures"] = json!([]);
        assert!(
            device
                .accept_epoch(&plan, &unsigned, &keys, &policy, Some(plan.digest()))
                .is_err()
        );
    }
    assert!(
        device
            .accept_epoch(&plan, &transition, &keys, &policy, None)
            .is_err()
    );
    assert_eq!(device.trust().epoch(), scope.epoch);
    device
        .accept_epoch(&plan, &transition, &keys, &policy, Some(plan.digest()))
        .unwrap();
    assert_eq!(device.trust().epoch(), next);
    assert!(device.automatic().unwrap());
}
