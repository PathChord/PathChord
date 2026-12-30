use pathchord_sync_protocol::{
    approval::{Policy, Verifier, sign_checkpoint, sign_commit},
    evidence::{Error, Pages, View, initialize, operation},
    jcs::{canonicalize, parse_strict},
    merkle::commit_statement,
    offline::Version,
    ssh::{KeyType, Protection, PublicKey, Signer},
    trust::{Head, LocalTrust, Operation, Roots, Scope},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hash(v: &Value) -> String {
    use std::fmt::Write;
    Sha256::digest(canonicalize(v).unwrap())
        .iter()
        .fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}
fn checkpoint_digest(cp: &Value) -> String {
    let mut value = cp.clone();
    value.as_object_mut().unwrap().remove("signatures");
    hash(&value)
}
fn fixtures() -> Value {
    parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap()
}
fn local(body: &Value) -> LocalTrust {
    LocalTrust::new(
        body["candidate"]["namespaceId"].as_str().unwrap().into(),
        body["candidate"]["epoch"].as_str().unwrap().into(),
    )
}
fn roots(body: &Value) -> Roots {
    let Some(Operation::Genesis(roots)) = operation(&body["commit"]) else {
        panic!("missing genesis")
    };
    roots
}

#[test]
fn genesis_requires_original_identity_and_independent_owner_review() {
    let vectors = fixtures();
    let policy = Policy::default();
    for body in [&vectors["empty"]["body"], &vectors["populated"]["body"]] {
        let mut trust = local(body);
        let confirmed = Some(roots(body));
        assert_eq!(
            initialize(&mut trust, None, false, confirmed, &policy),
            Err(Error::NotCommitted)
        );
        assert_eq!(
            initialize(&mut trust, None, true, confirmed, &policy),
            Err(Error::Missing)
        );
        assert!(!trust.suspended());
        assert_eq!(
            initialize(&mut trust, Some(body), true, None, &policy),
            Err(Error::Deferred)
        );
        assert!(trust.roots().is_none() && !trust.suspended());
        let original = initialize(&mut trust, Some(body), true, confirmed, &policy).unwrap();
        let head = trust.head();
        original.verify_copy(body, &policy).unwrap();
        let mut regenerated = body.clone();
        let signature = regenerated["commit"]["signatures"][0].clone();
        regenerated["commit"]["signatures"]
            .as_array_mut()
            .unwrap()
            .push(signature);
        assert_eq!(
            original.verify_copy(&regenerated, &policy),
            Err(Error::Replacement)
        );
        assert_eq!(trust.head(), head);
        for kind in ["commit", "checkpoint"] {
            let mut other = local(body);
            let mut invalid = body.clone();
            invalid[kind]["signatures"] = json!([]);
            assert_eq!(
                initialize(&mut other, Some(&invalid), true, confirmed, &policy),
                Err(Error::Invalid)
            );
            assert!(other.suspended() && other.roots().is_none());
        }
    }
}

struct History {
    actions: Vec<Value>,
    checkpoints: Vec<Value>,
    denials: Vec<Value>,
    directory: String,
    genesis: Value,
    initial: Roots,
    current: Roots,
}
fn sign(body: &mut Value, signer: &Signer) {
    let policy = Policy::default();
    body["commit"]["signatures"] = json!([sign_commit(signer, &body["commit"], &policy).unwrap()]);
    body["checkpoint"]["root"] = commit_statement(&body["commit"]).unwrap()["root"].clone();
    body["checkpoint"]["signatures"] =
        json!([sign_checkpoint(signer, &body["checkpoint"], &policy).unwrap()]);
}
impl History {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let generate = |name| {
            Signer::generate(
                dir.path().join(name),
                KeyType::Ed25519,
                Protection::Unencrypted,
            )
            .unwrap()
        };
        let owner = generate("first");
        let next = generate("next");
        let mut body = fixtures()["empty"]["body"].clone();
        let mut actions = vec![];
        let mut checkpoints = vec![];
        let mut denials = vec![];
        let mut directory = hash(&json!([]));
        let mut genesis = Value::Null;
        let mut parent = Value::Null;
        for i in 1..=4 {
            let id = format!("bd206005-a36e-462d-92f8-a6bc167ef97{i}");
            body["candidate"]["revision"] = json!(i);
            body["checkpoint"]["revision"] = json!(i);
            body["checkpoint"]["parentDigest"] = parent;
            body["checkpoint"]["commitId"] = json!(id);
            let signer = if i < 4 { &owner } else { &next };
            let active = if i < 3 { &owner } else { &next };
            body["checkpoint"]["authorityDigest"] = json!(hash(
                &json!({"owner":active.public_key().as_str(),"recoveryKey":null})
            ));
            let mut c = json!({"namespaceId":body["candidate"]["namespaceId"],"epoch":body["candidate"]["epoch"],"commitId":id,"changes":[],"signatures":[]});
            let mut item = json!({"version":body["candidate"],"commitId":id});
            match i {
                1 => {
                    c["genesis"] = json!({"owner":owner.public_key().as_str(),"recoveryKey":null,"previous":null});
                    body["checkpoint"]["genesis"] = c["genesis"].clone();
                    item["genesis"] = c["genesis"].clone();
                    item["type"] = json!("genesis");
                }
                2 => {
                    body["operation"] = json!("publish");
                    body["checkpoint"]
                        .as_object_mut()
                        .unwrap()
                        .remove("genesis");
                    c["changes"] = fixtures()["history"][0]["body"]["commit"]["changes"].clone();
                }
                3 => {
                    c["authority"] = json!({"type":"rotate","key":next.public_key().as_str()});
                    item["authority"] = c["authority"].clone();
                    item["type"] = json!("rotate");
                }
                _ => {
                    let r =
                        json!({"type":"compromise","scope":"global","fingerprint":"A".repeat(43)});
                    directory = hash(
                        &json!({"previous":directory,"version":body["candidate"],"commitId":id,"revocation":r}),
                    );
                    body["checkpoint"]["revocationVersion"] = json!(1);
                    body["checkpoint"]["revocationDigest"] = json!(directory);
                    item.as_object_mut()
                        .unwrap()
                        .extend(r.as_object().unwrap().clone());
                    c["revocation"] = r;
                }
            }
            body["commit"] = c;
            sign(&mut body, signer);
            if i == 1 {
                genesis = body.clone()
            }
            item["signatures"] = body["commit"]["signatures"].clone();
            if i == 4 {
                denials.push(item)
            } else if i != 2 {
                item["digest"] = json!(hash(&commit_statement(&body["commit"]).unwrap()));
                actions.push(item);
            }
            checkpoints.push(body["checkpoint"].clone());
            parent = json!(checkpoint_digest(&body["checkpoint"]));
        }
        Self {
            actions,
            checkpoints,
            denials,
            directory,
            initial: roots(&genesis),
            current: Roots {
                owner: next.public_key().fingerprint(),
                recovery: None,
            },
            genesis,
        }
    }
    fn fetch(&self, interrupt: bool) -> Result<Pages, Error> {
        let ns = self.genesis["candidate"]["namespaceId"].as_str().unwrap();
        let epoch = self.genesis["candidate"]["epoch"].as_str().unwrap();
        Pages::fetch(ns, epoch, |view, cursor| {
            let items = match view {
                View::Authority => &self.actions,
                View::Revocations => &self.denials,
                View::Checkpoints => &self.checkpoints,
            };
            let i = cursor
                .map(|s| s.parse::<usize>().unwrap())
                .unwrap_or_default();
            if interrupt && i > 0 {
                return Err(Error::Access);
            }
            let mut page = json!({"namespaceId":ns,"epoch":epoch,"items":[items[i]],"nextCursor":(i+1<items.len()).then(||(i+1).to_string())});
            if view == View::Revocations {
                page["directoryDigest"] = json!(self.directory);
                page["directoryVersion"] = json!(1)
            }
            Ok(page)
        })
    }
    fn verify(
        &self,
        floor: Option<Head>,
    ) -> Result<pathchord_sync_protocol::evidence::Chain, Error> {
        let local = local(&self.genesis);
        self.fetch(false)?.verify(
            local.namespace_id(),
            local.epoch(),
            self.initial,
            floor,
            &Policy::default(),
        )
    }
}

#[test]
fn empty_scope_bootstraps_rotation_and_denials_only_after_all_pages() {
    let mut history = History::new();
    assert!(matches!(history.fetch(true), Err(Error::Access)));
    let chain = history.verify(None).unwrap();
    assert_eq!(chain.roots, history.current);
    assert_eq!(chain.head.revision, 4);
    assert!(chain.denials.contains(&([0; 32], "global".into())));
    let pinned = history.verify(Some(chain.head)).unwrap();
    let [denial] = pinned.verified_denials() else {
        panic!("expected one verified denial")
    };
    assert_eq!(denial.baseline(), Some(chain.head));
    assert_eq!(denial.previous(), Default::default());
    assert_eq!(denial.current().version, 1);
    assert_eq!(denial.fingerprint().0, [0; 32]);
    assert!(denial.global_requested());
    assert!(
        history
            .verify(Some(Head {
                revision: 4,
                digest: [88; 32]
            }))
            .is_err()
    );
    let last = history.denials[0].clone();
    history.denials[0]["signatures"] = json!([]);
    assert!(history.verify(None).is_err());
    history.denials[0] = last;
    history.actions.pop();
    assert!(history.verify(None).is_err());
    history.checkpoints.remove(1);
    assert!(history.verify(None).is_err());
}

#[test]
fn populated_genesis_cannot_endorse_legacy_history_or_unreviewed_resources() {
    let vectors = fixtures();
    let policy = Policy::default();
    let body = &vectors["populated"]["body"];
    let legacy = &vectors["legacy"]["body"];
    let mut trust = local(body);
    let prior: Version = serde_json::from_value(legacy["candidate"].clone()).unwrap();
    let digest = Sha256::digest(canonicalize(legacy).unwrap()).into();
    trust.review_unsigned(&prior, digest, Some(digest)).unwrap();
    let before = trust.head();
    assert_eq!(
        initialize(&mut trust, Some(body), true, None, &policy),
        Err(Error::Deferred)
    );
    assert_eq!(trust.head(), before);
    initialize(&mut trust, Some(body), true, Some(roots(body)), &policy).unwrap();
    let keys = [PublicKey::parse(vectors["owner"].as_str().unwrap()).unwrap()];
    let verifier = Verifier {
        trust: &trust,
        keys: &keys,
        policy: &policy,
    };
    assert!(
        verifier
            .publication(legacy, |_| Some(Scope::Configuration))
            .is_err()
    );
    let mut reviewed = std::collections::BTreeSet::new();
    for item in vectors["history"].as_array().unwrap() {
        let body = &item["body"];
        let verified = Verifier {
            trust: &trust,
            keys: &keys,
            policy: &policy,
        }
        .publication(body, |_| Some(Scope::Configuration))
        .unwrap();
        trust.accept(&verified.evidence(), None).unwrap();
        for change in body["commit"]["changes"].as_array().unwrap() {
            reviewed.insert(change["resourceId"].as_str().unwrap());
        }
    }
    assert_eq!(reviewed.len(), 3);
    assert!(
        !reviewed.contains(
            legacy["commit"]["changes"][0]["resourceId"]
                .as_str()
                .unwrap()
        )
    );
}

#[test]
fn genesis_preserves_prior_manual_decisions_and_outstanding_deliveries_across_restart() {
    use pathchord_sync_protocol::{
        recovery::{DeliveryHold, Denial, DirectoryHead, Invitation, LocalContinuity, TrustStore},
        trust::Fingerprint,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors.db");
    let vectors = fixtures();
    let body = &vectors["populated"]["body"];
    let legacy = &vectors["legacy"]["body"];
    let prior: Version = serde_json::from_value(legacy["candidate"].clone()).unwrap();
    let mut store = TrustStore::enroll(
        &path,
        "source",
        &prior.namespace_id,
        &prior.epoch,
        Invitation::Unverified,
    )
    .unwrap();
    let digest = Sha256::digest(canonicalize(legacy).unwrap()).into();
    store.review_unsigned(&prior, digest, Some(digest)).unwrap();
    let mut local = LocalContinuity::default();
    local.pending.insert("draft".into(), DeliveryHold::Review);
    local
        .pending
        .insert("uncertain".into(), DeliveryHold::ReceiptOnly);
    local.mappings.insert("prior".into(), "local".into());
    store.preserve(local.clone()).unwrap();
    let denial = Denial::Namespace(Fingerprint([7; 32]));
    store
        .record_revocation(
            &prior.namespace_id,
            DirectoryHead::default(),
            DirectoryHead {
                version: 1,
                digest: [9; 32],
            },
            denial,
        )
        .unwrap();
    let verified = Verifier {
        trust: store.trust(),
        keys: &[PublicKey::parse(vectors["owner"].as_str().unwrap()).unwrap()],
        policy: &Policy::default(),
    }
    .publication(body, |_| None)
    .unwrap();
    let publication = Sha256::digest(canonicalize(body).unwrap()).into();
    assert!(
        store
            .accept(
                &verified.evidence(),
                None,
                publication,
                DirectoryHead::default()
            )
            .is_err()
    );
    assert!(!store.automatic().unwrap());
    assert_eq!(store.local(), &local);
    store
        .accept(
            &verified.evidence(),
            Some(roots(body)),
            publication,
            DirectoryHead::default(),
        )
        .unwrap();
    drop(store);
    let store = TrustStore::open(&path, "source", &prior.namespace_id).unwrap();
    assert!(store.denials().contains(&denial));
    assert_eq!(store.local(), &local);
    assert_eq!(store.trust().roots(), Some(roots(body)));
}
