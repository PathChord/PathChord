//! Policy tests use locally verified signer identities, not raw signatures.
//! Wire fixtures provide exact Namespace/Epoch binding and unsigned receipts.

use pathchord_sync_protocol::{
    jcs::parse_strict,
    offline::{Receipt, Version},
    trust::{
        Acceptance, Digest, Error, Evidence, Fingerprint, Head, LocalTrust, Operation, Roots, Scope,
    },
};
use serde_json::Value;

const OWNER: Fingerprint = Fingerprint([1; 32]);
const ADMIN: Fingerprint = Fingerprint([2; 32]);
const RECOVERY: Fingerprint = Fingerprint([3; 32]);
const NEXT: Fingerprint = Fingerprint([4; 32]);
const ROOTS: Roots = Roots {
    owner: OWNER,
    recovery: Some(RECOVERY),
};

fn version(revision: u64) -> Version {
    Version {
        namespace_id: "39561168-7b53-4ac7-b592-648dff353e9a".into(),
        epoch: "a0d1c8bf-22fc-4db1-9cef-57522c378819".into(),
        revision,
    }
}

fn local() -> LocalTrust {
    let v = version(1);
    LocalTrust::new(v.namespace_id, v.epoch)
}

fn digest(hex: &Value) -> Digest {
    let mut bytes = [0; 32];
    let text = hex.as_str().unwrap();
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    bytes
}

fn genesis(v: &Version) -> Evidence<'_> {
    Evidence {
        version: v,
        checkpoint: [1; 32],
        parent_digest: None,
        unsigned_base: None,
        operation: Operation::Genesis(ROOTS),
        commit_signers: &[OWNER],
        checkpoint_signers: &[OWNER],
    }
}

fn signed() -> LocalTrust {
    let mut trust = local();
    assert_eq!(
        trust.accept(&genesis(&version(1)), Some(ROOTS)),
        Ok(Acceptance::Genesis)
    );
    trust
}

fn advance(
    trust: &mut LocalTrust,
    operation: Operation,
    signer: Fingerprint,
) -> Result<Acceptance, Error> {
    let head = trust.head().unwrap();
    let v = version(head.revision + 1);
    trust.accept(
        &Evidence {
            version: &v,
            checkpoint: [v.revision as u8; 32],
            parent_digest: Some(head.digest),
            unsigned_base: None,
            operation,
            commit_signers: &[signer],
            checkpoint_signers: &[signer],
        },
        None,
    )
}

fn grant(trust: &mut LocalTrust) {
    advance(
        trust,
        Operation::GrantAdmin {
            key: ADMIN,
            scope: Scope::Configuration,
        },
        OWNER,
    )
    .unwrap();
}

#[test]
fn draft_review_never_allocates_a_revision_and_an_unsigned_receipt_still_needs_local_approval() {
    let fixtures = parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap();
    let unsigned = &fixtures["legacy"];
    let receipt: Receipt = serde_json::from_value(unsigned["receipt"].clone()).unwrap();
    let value = digest(&unsigned["receipt"]["digest"]);
    let v = &receipt.version;
    let mut recipient = LocalTrust::new(v.namespace_id.clone(), v.epoch.clone());
    let second = LocalTrust::new(v.namespace_id.clone(), v.epoch.clone());

    assert_eq!(
        recipient.review_draft(&v.namespace_id, &v.epoch, value, None),
        Err(Error::Review)
    );
    assert_eq!(
        recipient.review_draft(&v.namespace_id, &v.epoch, value, Some(value)),
        Ok(Acceptance::Draft)
    );
    assert_eq!(recipient.head(), None);
    for approval in [None, Some([0; 32])] {
        assert_eq!(
            recipient.review_unsigned(v, value, approval),
            Err(Error::Review)
        );
        assert_eq!(recipient.head(), None);
    }
    assert_eq!(
        recipient.review_unsigned(v, value, Some(value)),
        Ok(Acceptance::UnsignedPublication)
    );
    assert_eq!(
        recipient.review_unsigned(v, value, None),
        Ok(Acceptance::AlreadyAccepted)
    );
    assert_eq!(second.head(), None);
    assert_eq!(recipient.roots(), None);

    let initialized = &fixtures["populated"];
    let next: Version = serde_json::from_value(initialized["body"]["candidate"].clone()).unwrap();
    let mut evidence = genesis(&next);
    let previous = &initialized["body"]["commit"]["genesis"]["previous"];
    evidence.unsigned_base = Some(Head {
        revision: previous["revision"].as_u64().unwrap(),
        digest: digest(&previous["digest"]),
    });
    evidence.checkpoint = digest(&initialized["head"]["checkpoint"]);
    let before = recipient.head();
    assert_eq!(recipient.accept(&evidence, None), Err(Error::Review));
    assert_eq!(recipient.head(), before);
    assert_eq!(recipient.roots(), None);
    assert!(!recipient.suspended());
    assert_eq!(
        recipient.accept(&evidence, Some(ROOTS)),
        Ok(Acceptance::Genesis)
    );
    assert_eq!(recipient.head().unwrap().revision, next.revision);
    assert_eq!(
        recipient.review_unsigned(v, value, Some(value)),
        Err(Error::Downgrade)
    );
    let mut late = second;
    assert_eq!(late.accept(&evidence, None), Err(Error::Review));
    assert_eq!(late.accept(&evidence, Some(ROOTS)), Ok(Acceptance::Genesis));
}

#[test]
fn root_confirmation_and_both_initial_signatures_are_independent() {
    let v = version(1);
    let evidence = genesis(&v);
    let mut trust = local();
    for roots in [
        Roots {
            owner: NEXT,
            ..ROOTS
        },
        Roots {
            recovery: None,
            ..ROOTS
        },
    ] {
        assert_eq!(trust.accept(&evidence, Some(roots)), Err(Error::Review));
        assert_eq!(trust.roots(), None);
    }
    for (commit_signers, checkpoint_signers) in [(&[OWNER], &[ADMIN]), (&[ADMIN], &[OWNER])] {
        let mut untrusted = local();
        let bad = Evidence {
            commit_signers,
            checkpoint_signers,
            ..genesis(&v)
        };
        assert_eq!(
            untrusted.accept(&bad, Some(ROOTS)),
            Err(Error::Unauthorized)
        );
        assert!(untrusted.suspended());
        assert_eq!(untrusted.head(), None);
        assert_eq!(
            untrusted.review_unsigned(&v, [1; 32], Some([1; 32])),
            Err(Error::Suspended)
        );
    }
    let extra = Evidence {
        commit_signers: &[ADMIN, OWNER],
        checkpoint_signers: &[OWNER, NEXT],
        ..evidence
    };
    assert_eq!(trust.accept(&extra, Some(ROOTS)), Ok(Acceptance::Genesis));
    assert_eq!(trust.accept(&extra, None), Ok(Acceptance::AlreadyAccepted));
}

#[test]
fn only_the_predecessor_can_delegate_or_rotate() {
    let mut trust = signed();
    grant(&mut trust);
    advance(&mut trust, Operation::Approve(Scope::Configuration), ADMIN).unwrap();
    advance(&mut trust, Operation::RotateOwner(NEXT), OWNER).unwrap();
    assert_eq!(
        trust.roots(),
        Some(Roots {
            owner: NEXT,
            ..ROOTS
        })
    );
    assert_eq!(trust.admin_scope(ADMIN), Some(Scope::Configuration));
    advance(&mut trust, Operation::RemoveAdmin(ADMIN), NEXT).unwrap();
    assert_eq!(trust.admin_scope(ADMIN), None);
    let accepted = trust.head();
    assert_eq!(
        advance(&mut trust, Operation::Approve(Scope::Device), OWNER),
        Err(Error::Unauthorized)
    );
    assert_eq!(trust.head(), accepted);
    assert!(trust.suspended());
}

#[test]
fn administrators_cannot_elevate_or_exceed_scope_and_recovery_cannot_edit() {
    for (operation, signer) in [
        (Operation::RotateOwner(ADMIN), ADMIN),
        (Operation::Approve(Scope::Device), ADMIN),
        (Operation::Approve(Scope::Both), ADMIN),
        (Operation::Approve(Scope::Configuration), RECOVERY),
        (Operation::SetRecovery(None), OWNER),
        (Operation::SetRecovery(Some(NEXT)), OWNER),
        (
            Operation::RecoverOwner {
                owner: NEXT,
                clear_admins: true,
            },
            ADMIN,
        ),
    ] {
        let mut trust = signed();
        grant(&mut trust);
        assert_eq!(
            advance(&mut trust, operation, signer),
            Err(Error::Unauthorized)
        );
        assert_eq!(trust.roots(), Some(ROOTS));
    }
}

#[test]
fn optional_recovery_can_be_bound_once_then_only_recovery_can_replace_or_remove_it() {
    let roots = Roots {
        recovery: None,
        ..ROOTS
    };
    let mut trust = local();
    let v = version(1);
    let initial = Evidence {
        operation: Operation::Genesis(roots),
        ..genesis(&v)
    };
    trust.accept(&initial, Some(roots)).unwrap();
    advance(&mut trust, Operation::SetRecovery(Some(RECOVERY)), OWNER).unwrap();
    advance(&mut trust, Operation::SetRecovery(Some(NEXT)), RECOVERY).unwrap();
    advance(&mut trust, Operation::SetRecovery(None), NEXT).unwrap();
    assert_eq!(trust.roots(), Some(roots));
}

#[test]
fn recovery_selects_whether_to_retain_admins() {
    for clear_admins in [false, true] {
        let mut trust = signed();
        grant(&mut trust);
        advance(
            &mut trust,
            Operation::RecoverOwner {
                owner: NEXT,
                clear_admins,
            },
            RECOVERY,
        )
        .unwrap();
        assert_eq!(
            trust.roots(),
            Some(Roots {
                owner: NEXT,
                ..ROOTS
            })
        );
        assert_eq!(
            trust.admin_scope(ADMIN),
            (!clear_admins).then_some(Scope::Configuration)
        );
        assert_eq!(
            advance(&mut trust, Operation::RotateOwner(OWNER), OWNER),
            Err(Error::Unauthorized)
        );
    }
}

#[test]
fn foreign_or_missing_evidence_never_bootstraps_an_anchor() {
    let mut trust = local();
    for v in [
        Version {
            namespace_id: "other".into(),
            ..version(1)
        },
        Version {
            epoch: "old".into(),
            ..version(1)
        },
    ] {
        assert_eq!(
            trust.accept(&genesis(&v), Some(ROOTS)),
            Err(Error::WrongScope)
        );
    }
    let v = version(2);
    let missing = Evidence {
        operation: Operation::Approve(Scope::Device),
        parent_digest: Some([1; 32]),
        ..genesis(&v)
    };
    assert_eq!(trust.accept(&missing, None), Err(Error::MissingHistory));
    assert_eq!(trust.head(), None);
    assert!(!trust.suspended());
}

#[test]
fn regressions_and_incompatible_signed_histories_preserve_the_last_head() {
    for (revision, parent, reason) in [
        (1, 1, Error::Rollback),
        (2, 1, Error::Fork),
        (3, 7, Error::Fork),
        (4, 7, Error::MissingHistory),
    ] {
        let mut trust = signed();
        grant(&mut trust);
        let accepted = trust.head();
        let v = version(revision);
        let bad = Evidence {
            operation: Operation::Approve(Scope::Configuration),
            checkpoint: [9; 32],
            parent_digest: Some([parent; 32]),
            ..genesis(&v)
        };
        assert_eq!(trust.accept(&bad, None), Err(reason));
        assert_eq!(trust.suspended(), reason != Error::MissingHistory);
        assert_eq!(trust.head(), accepted);
    }
}

#[test]
fn mixed_operations_require_authority_for_every_operation_on_each_statement() {
    let mut trust = signed();
    grant(&mut trust);
    advance(
        &mut trust,
        Operation::GrantAdmin {
            key: NEXT,
            scope: Scope::Device,
        },
        OWNER,
    )
    .unwrap();
    let v = version(4);
    let first = Evidence {
        version: &v,
        checkpoint: [4; 32],
        parent_digest: Some([3; 32]),
        unsigned_base: None,
        operation: Operation::Approve(Scope::Both),
        commit_signers: &[NEXT, ADMIN],
        checkpoint_signers: &[OWNER],
    };
    assert_eq!(
        trust.accept(&first, None),
        Ok(Acceptance::SignedPublication)
    );
    let v = version(5);
    let next = Evidence {
        version: &v,
        checkpoint: [5; 32],
        parent_digest: Some([4; 32]),
        checkpoint_signers: &[ADMIN],
        ..first
    };
    assert_eq!(trust.accept(&next, None), Err(Error::Unauthorized));
    assert_eq!(trust.head().unwrap().revision, 4);
    assert!(trust.suspended());
}

#[test]
fn unsigned_conflict_cannot_replace_a_local_decision() {
    let v = version(1);
    let mut trust = local();
    trust.review_unsigned(&v, [1; 32], Some([1; 32])).unwrap();
    assert_eq!(
        trust.review_unsigned(&v, [2; 32], Some([2; 32])),
        Err(Error::Fork)
    );
    assert_eq!(trust.head().unwrap().digest, [1; 32]);
    assert!(trust.suspended());
}

#[test]
fn removal_needs_local_history_and_owner_compromise_preserves_applied_items_for_review() {
    use pathchord_sync_protocol::impact::{Decision, ReviewIndex, Subject};
    let tmp = tempfile::tempdir().unwrap();
    let mut trust = signed();
    let ns = trust.namespace_id().to_owned();
    let open = || {
        ReviewIndex::open(
            rusqlite::Connection::open(tmp.path().join("index")).unwrap(),
            &ns,
        )
        .unwrap()
    };
    let mut db = open();
    grant(&mut trust);
    let config = Subject {
        resource: "config".into(),
        digest: [1; 32],
        device: None,
    };
    let peer = Subject {
        resource: "peer".into(),
        digest: [2; 32],
        device: Some("device".into()),
    };
    advance(&mut trust, Operation::Approve(Scope::Configuration), ADMIN).unwrap();
    let earlier = trust.head().unwrap().digest;
    db.record(&trust, &config, ADMIN, true).unwrap();
    advance(&mut trust, Operation::RemoveAdmin(ADMIN), OWNER).unwrap();
    assert!(db.accepted_before_removal(&config, ADMIN, earlier).unwrap());
    assert!(
        !db.accepted_before_removal(&config, ADMIN, [77; 32])
            .unwrap()
    );
    assert!(db.record(&trust, &config, ADMIN, true).is_err());
    assert!(!db.report(ADMIN).unwrap().records[0].pending_review);
    advance(&mut trust, Operation::Approve(Scope::Both), OWNER).unwrap();
    db.record(&trust, &config, OWNER, true).unwrap();
    db.record(&trust, &peer, OWNER, true).unwrap();
    db.record(
        &trust,
        &Subject {
            resource: "outstanding".into(),
            ..config.clone()
        },
        OWNER,
        false,
    )
    .unwrap();
    let before = trust.clone();
    db.compromise(&mut trust, OWNER).unwrap();
    drop(db);
    let mut db = open();
    let mut trust = before;
    db.restore_denials(&mut trust).unwrap();
    assert!(!trust.permits(OWNER, Operation::Approve(Scope::Both)));
    advance(
        &mut trust,
        Operation::RecoverOwner {
            owner: NEXT,
            clear_admins: true,
        },
        RECOVERY,
    )
    .unwrap();
    let report = db.report(OWNER).unwrap();
    assert!(!report.complete);
    assert_eq!(report.records.len(), 3);
    assert!(
        report
            .records
            .iter()
            .all(|r| r.pending_review && !r.withdrawn)
    );
    let [a, b, c] = &report.records[..] else {
        panic!("incomplete report")
    };
    assert_eq!(b.subject, peer);
    assert!(a.applied && b.applied && !c.applied);
    assert!(db.review(&trust, &[a, c], Decision::Keep).is_err());
    assert!(db.report(OWNER).unwrap().records[0].pending_review);
    let head = trust.head().unwrap().digest;
    assert!(
        db.review(
            &trust,
            &[a, b],
            Decision::Reapprove {
                signer: OWNER,
                head
            }
        )
        .is_err()
    );
    db.review(&trust, &[a, b], Decision::Reapprove { signer: NEXT, head })
        .unwrap();
    db.review(&trust, &[c], Decision::Withdraw).unwrap();
    db.compromise(&mut trust, OWNER).unwrap();
    db.set_history_coverage(true).unwrap();
    assert!(db.report(NEXT).unwrap().complete);
    assert_eq!(db.report(NEXT).unwrap().records.len(), 2);
    let report = db.report(OWNER).unwrap();
    assert!(report.records.iter().all(|i| !i.pending_review));
    assert!(report.records[2].withdrawn);
    assert!(db.review(&trust, &[a], Decision::Keep).is_err());
}
