use pathchord_sync_protocol::{
    approval::{Error, Policy, Problem, Verifier, sign_checkpoint, sign_commit},
    jcs::parse_strict,
    merkle::commit_statement,
    ssh::{KeyType, Protection, PublicKey, Signer},
    trust::{Acceptance, LocalTrust, Operation, Roots, Scope},
};
use serde_json::{Value, json};

fn fixtures() -> Value {
    parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap()
}
fn trust(body: &Value) -> LocalTrust {
    let c = &body["commit"];
    LocalTrust::new(
        c["namespaceId"].as_str().unwrap().into(),
        c["epoch"].as_str().unwrap().into(),
    )
}
fn key(dir: &tempfile::TempDir, name: &str, kind: KeyType) -> Signer {
    Signer::generate(dir.path().join(name), kind, Protection::Unencrypted).unwrap()
}
fn issue(body: &mut Value, signer: &Signer) {
    let policy = Policy::default();
    if let Some(g) = body["commit"].get("genesis") {
        use sha2::{Digest, Sha256};
        use std::fmt::Write;
        let value = json!({"owner":g["owner"],"recoveryKey":g["recoveryKey"]});
        let mut digest = String::new();
        for b in Sha256::digest(pathchord_sync_protocol::jcs::canonicalize(&value).unwrap()) {
            write!(digest, "{b:02x}").unwrap();
        }
        body["checkpoint"]["authorityDigest"] = json!(digest);
    }
    body["checkpoint"]["root"] = commit_statement(&body["commit"]).unwrap()["root"].clone();
    body["commit"]["signatures"] = json!([sign_commit(signer, &body["commit"], &policy).unwrap()]);
    body["checkpoint"]["signatures"] =
        json!([sign_checkpoint(signer, &body["checkpoint"], &policy).unwrap()]);
}

#[test]
fn verifies_only_the_disclosed_leaf_and_rejects_hidden_metadata_or_binding_changes() {
    let fixtures = fixtures();
    let initial = &fixtures["populated"]["body"];
    let mut local = trust(initial);
    let keys = [PublicKey::parse(fixtures["owner"].as_str().unwrap()).unwrap()];
    let policy = Policy::default();
    let genesis = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    }
    .publication(initial, |_| None)
    .unwrap();
    let roots = Roots {
        owner: keys[0].fingerprint(),
        recovery: None,
    };
    assert_eq!(
        local.accept(&genesis.evidence(), Some(roots)),
        Ok(Acceptance::Genesis)
    );
    let batch = &fixtures["history"][0]["body"];
    let cp = &batch["checkpoint"];
    let commit = &batch["commit"];
    let verifier = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    };
    let item = json!({"commitId":commit["commitId"],"change":commit["changes"][0],
        "revision":cp["revision"],"root":cp["root"],"proof":fixtures["proofs"][0],"signatures":commit["signatures"]});
    let visible = verifier.scoped(&item, cp, Scope::Configuration).unwrap();
    let full = verifier
        .publication(batch, |_| Some(Scope::Configuration))
        .unwrap();
    assert_eq!(full.evidence().checkpoint, visible.evidence().checkpoint);
    assert_eq!(visible.evidence().commit_signers, &[roots.owner]);
    for (pointer, value) in [
        ("/change/metadata/name", json!("relabelled")),
        ("/change/operation", json!("delete")),
        ("/proof/index", json!(1)),
        ("/proof/siblings/0", json!("ab".repeat(32))),
        ("/proof/count", json!(4)),
        ("/commitId", json!("other")),
        ("/root", json!("11".repeat(32))),
        ("/revision", json!(999)),
        ("/signatures/0/purpose", json!("checkpoint")),
        ("/signatures/0/keyId", json!("forged")),
    ] {
        let mut wrong = item.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert!(
            verifier.scoped(&wrong, cp, Scope::Configuration).is_err(),
            "{pointer}"
        );
    }
    let mut extra = item.clone();
    extra["proof"]["hidden"] = json!({"secret":"unexpected"});
    assert!(matches!(
        verifier.scoped(&extra, cp, Scope::Configuration),
        Err(Error::Proof)
    ));
    let mut reordered = batch.clone();
    reordered["commit"]["changes"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert!(
        verifier
            .publication(&reordered, |_| Some(Scope::Configuration))
            .is_err()
    );
    let other = LocalTrust::new("another".into(), local.epoch().into());
    assert!(matches!(
        Verifier {
            trust: &other,
            ..verifier
        }
        .scoped(&item, cp, Scope::Configuration),
        Err(Error::Binding)
    ));
    assert_eq!(
        local.accept(&visible.evidence(), None),
        Ok(Acceptance::SignedPublication)
    );
}

#[test]
fn accepts_any_qualified_signature_on_each_required_statement_without_downgrade() {
    let fixtures = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let owner = key(&dir, "owner", KeyType::Ed25519);
    let other = key(&dir, "other", KeyType::Ecdsa256);
    let keys = [owner.public_key().clone(), other.public_key().clone()];
    let roots = Roots {
        owner: keys[0].fingerprint(),
        recovery: Some(keys[1].fingerprint()),
    };
    let policy = Policy::default();
    let mut genesis = fixtures["populated"]["body"].clone();
    for field in ["commit", "checkpoint"] {
        genesis[field]["genesis"]["owner"] = json!(keys[0].as_str());
        genesis[field]["genesis"]["recoveryKey"] = json!(keys[1].as_str());
    }
    let mut local = trust(&genesis);
    let ordinary = fixtures["history"][0]["body"].clone();
    let mut repair = ordinary.clone();
    repair["commit"]["changes"] = json!([]);
    repair["commit"]["repair"] = json!({"parentRevision":2,"parentDigest":ordinary["checkpoint"]["parentDigest"],"observedDigest":"11".repeat(32)});
    repair["operation"] = json!("recover");
    repair["candidate"]["revision"] = json!(4);
    repair["checkpoint"]["revision"] = json!(4);
    let mut recovery = ordinary.clone();
    recovery["commit"]["changes"] = json!([]);
    recovery["commit"]["authority"] =
        json!({"type":"recoverOwner","key":fixtures["owner"],"clearAdmins":true});
    for (mut body, authorized, denied) in [
        (genesis, &owner, &other),
        (ordinary, &owner, &other),
        (repair, &owner, &other),
        (recovery, &other, &owner),
    ] {
        issue(&mut body, authorized);
        let mut refused = body.clone();
        issue(&mut refused, denied);
        for field in ["commit", "checkpoint"] {
            let ok = body[field]["signatures"][0].clone();
            let mut invalid = ok.clone();
            invalid["signature"] = json!("not a signature");
            let mut unknown = ok.clone();
            unknown["keyId"] = json!("unknown");
            let mut unsupported = ok.clone();
            unsupported["algorithm"] = json!("ssh-dss");
            body[field]["signatures"] = json!([
                invalid,
                unknown,
                unsupported,
                refused[field]["signatures"][0],
                ok
            ]);
        }
        let verifier = Verifier {
            trust: &local,
            keys: &keys,
            policy: &policy,
        };
        let check = |body: &Value| verifier.publication(body, |_| Some(Scope::Configuration));
        let verified = check(&body).unwrap();
        for report in [&verified.reports.commit, &verified.reports.checkpoint] {
            assert_eq!(report.signers, [authorized.public_key().fingerprint()]);
            assert_eq!(
                report
                    .diagnostics
                    .iter()
                    .map(|d| d.problem)
                    .collect::<Vec<_>>(),
                [
                    Problem::Invalid,
                    Problem::UnknownKey,
                    Problem::Unsupported,
                    Problem::Unauthorized
                ]
            );
        }
        for field in ["commit", "checkpoint"] {
            let mut failed = body.clone();
            failed[field]["signatures"].as_array_mut().unwrap().pop();
            let Err(Error::Unauthorized(pair)) = check(&failed) else {
                panic!("failed {field} approved")
            };
            assert_eq!(pair.commit.signers.is_empty(), field == "commit");
            assert_eq!(pair.checkpoint.signers.is_empty(), field == "checkpoint");
            failed[field]["signatures"] = json!([]);
            assert!(matches!(check(&failed), Err(Error::Unauthorized(_))));
        }
        if body["operation"] == "genesis" {
            assert_eq!(
                local.accept(&verified.evidence(), Some(roots)),
                Ok(Acceptance::Genesis)
            );
        }
    }
}

#[test]
fn admin_scopes_apply_to_both_purposes_and_signers_cannot_promote_themselves() {
    let fixtures = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let owner = key(&dir, "owner", KeyType::Ed25519);
    let admin = key(&dir, "admin", KeyType::Ecdsa384);
    let keys = [owner.public_key().clone(), admin.public_key().clone()];
    let policy = Policy::default();
    let roots = Roots {
        owner: keys[0].fingerprint(),
        recovery: None,
    };
    let mut genesis = fixtures["populated"]["body"].clone();
    for field in ["commit", "checkpoint"] {
        genesis[field]["genesis"]["owner"] = json!(keys[0].as_str());
    }
    issue(&mut genesis, &owner);
    let mut local = trust(&genesis);
    let initial = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    }
    .publication(&genesis, |_| None)
    .unwrap();
    local.accept(&initial.evidence(), Some(roots)).unwrap();
    let mut grant = fixtures["history"][0]["body"].clone();
    use std::fmt::Write;
    let mut parent = String::new();
    for b in initial.evidence().checkpoint {
        write!(parent, "{b:02x}").unwrap();
    }
    grant["checkpoint"]["parentDigest"] = json!(parent);
    grant["commit"]["changes"] = json!([]);
    grant["commit"]["authority"] =
        json!({"type":"grant","scope":"configuration","key":keys[1].as_str()});
    issue(&mut grant, &owner);
    let delegated = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    }
    .publication(&grant, |_| None)
    .unwrap();
    assert_eq!(
        delegated.evidence().operation,
        Operation::GrantAdmin {
            key: keys[1].fingerprint(),
            scope: Scope::Configuration
        }
    );
    local.accept(&delegated.evidence(), None).unwrap();
    let verifier = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    };
    grant["commit"]["authority"]["scope"] = json!("both");
    issue(&mut grant, &admin);
    assert!(matches!(
        verifier.publication(&grant, |_| Some(Scope::Configuration)),
        Err(Error::Unauthorized(_))
    ));
    let mut batch = fixtures["history"][1]["body"].clone();
    issue(&mut batch, &admin);
    verifier
        .publication(&batch, |_| Some(Scope::Configuration))
        .unwrap();
    assert!(matches!(
        verifier.publication(&batch, |_| Some(Scope::Device)),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        verifier.publication(&batch, |_| None),
        Err(Error::Statement)
    ));
    let mut updated = batch.clone();
    issue(&mut updated, &owner);
    batch["commit"]["signatures"] = updated["commit"]["signatures"].clone();
    assert!(matches!(
        verifier.publication(&batch, |_| Some(Scope::Device)),
        Err(Error::Unauthorized(_))
    ));
}

#[test]
fn migrating_algorithms_can_disable_creation_before_retiring_historical_verification() {
    let fixtures = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let old = key(&dir, "old", KeyType::Ecdsa521);
    let new = key(&dir, "new", KeyType::Ed25519);
    let keys = [old.public_key().clone(), new.public_key().clone()];
    let commit = &fixtures["history"][0]["body"]["commit"];
    let mut policy = Policy::default();
    let historic = sign_commit(&old, commit, &policy).unwrap();
    policy.generate.remove("ecdsa-sha2-nistp521");
    assert!(matches!(
        sign_commit(&old, commit, &policy),
        Err(Error::Algorithm)
    ));
    let current = sign_commit(&new, commit, &policy).unwrap();
    let statement = commit_statement(commit).unwrap();
    let verify = |items: &Value, policy: &Policy| {
        pathchord_sync_protocol::approval::verify(
            pathchord_sync_protocol::ssh::Purpose::Commit,
            &statement,
            items,
            &keys,
            policy,
        )
        .unwrap()
    };
    let both = json!([historic, current]);
    assert_eq!(verify(&both, &policy).signers.len(), 2);
    policy.historical.remove("ecdsa-sha2-nistp521");
    let result = verify(&both, &policy);
    assert_eq!(result.signers, [keys[1].fingerprint()]);
    assert_eq!(result.diagnostics[0].problem, Problem::Unsupported);
    assert!(verify(&json!([historic]), &policy).signers.is_empty());
}

#[test]
fn scoped_segment_proofs_bind_the_local_leaf_to_the_signed_recovery() {
    use pathchord_sync_protocol::segments::{Descriptor, manifest};
    use sha2::{Digest, Sha256};
    let fixtures = fixtures();
    let dir = tempfile::tempdir().unwrap();
    let owner = key(&dir, "owner", KeyType::Ed25519);
    let keys = [owner.public_key().clone()];
    let policy = Policy::default();
    let mut genesis = fixtures["populated"]["body"].clone();
    for field in ["commit", "checkpoint"] {
        genesis[field]["genesis"]["owner"] = json!(keys[0].as_str());
    }
    issue(&mut genesis, &owner);
    let mut local = trust(&genesis);
    let initial = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    }
    .publication(&genesis, |_| None)
    .unwrap();
    local
        .accept(
            &initial.evidence(),
            Some(Roots {
                owner: keys[0].fingerprint(),
                recovery: None,
            }),
        )
        .unwrap();
    let mut batch = fixtures["history"][0]["body"].clone();
    let commit = batch["commit"].clone();
    let bytes = pathchord_sync_protocol::jcs::canonicalize(&commit["changes"]).unwrap();
    let d = Descriptor {
        index: 0,
        count: commit["changes"].as_array().unwrap().len(),
        bytes: bytes.len(),
        digest: Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        root: batch["checkpoint"]["root"].as_str().unwrap().into(),
    };
    let m = manifest(std::slice::from_ref(&d)).unwrap();
    let transition = json!({"revision":batch["checkpoint"]["revision"],"incomplete":true,"decisionDigest":"42".repeat(32)});
    batch["commit"]["changes"] = json!([]);
    batch["commit"]["manifest"] = m.clone();
    batch["commit"]["transition"] = transition.clone();
    issue(&mut batch, &owner);
    let mut item = json!({"commitId":commit["commitId"],"change":commit["changes"][0],"revision":batch["checkpoint"]["revision"],"root":d.root,"proof":fixtures["proofs"][0],"signatures":batch["commit"]["signatures"],"transition":transition,"segment":{"descriptor":d,"siblings":[],"manifest":m}});
    let verifier = Verifier {
        trust: &local,
        keys: &keys,
        policy: &policy,
    };
    verifier
        .scoped(&item, &batch["checkpoint"], Scope::Configuration)
        .unwrap();
    item["segment"]["descriptor"]["index"] = json!(1);
    assert!(
        verifier
            .scoped(&item, &batch["checkpoint"], Scope::Configuration)
            .is_err()
    );
}
