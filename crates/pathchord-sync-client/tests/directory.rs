use pathchord_peer_trust::{Action, Role};
use pathchord_sync_client::{
    directory::{Binding, Error, PublicIdentity, Switches},
    source::Source,
};
use pathchord_sync_protocol::{
    approval::{Policy, Verifier, sign_checkpoint, sign_commit},
    jcs::canonicalize,
    merkle::commit_statement,
    recovery::{Denial, DirectoryHead, Invitation, TrustStore},
    ssh::{KeyType, Protection, Signer},
    trust::{Fingerprint, Roots, Scope},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;
const NS: &str = "00000000-0000-4000-8000-000000000001";
const EPOCH: &str = "00000000-0000-4000-8000-000000000002";
fn source(host: &str) -> Source {
    Source::new(
        serde_json::from_value(json!({"namespaceId":NS,"origin":host,"direction":"pull"})).unwrap(),
    )
    .unwrap()
}
fn hash(v: &Value) -> String {
    Sha256::digest(canonicalize(v).unwrap())
        .iter()
        .fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}
fn grant(role: Role, action: Action) -> Value {
    let claim = PublicIdentity {
        role,
        action,
        peer: "peer".into(),
        target: "device".into(),
        display_name: "label".into(),
        fingerprint: [7; 32],
        expires_at_ms: None,
    };
    let content = json!(claim);
    json!({"kind":"DeviceGrant","metadata":{"namespace":"default","name":"peer"},"resourceId":"00000000-0000-4000-8000-000000000003",
    "operation":"create","groupId":"00000000-0000-4000-8000-000000000004","base":null,"nonce":"00".repeat(16),"digest":hash(&content),"content":content})
}

#[test]
fn manual_confirmation_cannot_transfer_to_another_target_key_or_operation() {
    let src = source("https://sync.invalid");
    for role in [Role::Ingress, Role::Egress] {
        let binding = Binding {
            source: &src,
            target: "device",
            role,
        };
        let mut item = json!({"revision":1,"change":grant(role,Action::Add)});
        let (_, candidate) = binding.inspect(&item, EPOCH).unwrap();
        let consent = candidate.preview().unwrap();
        assert_eq!(candidate.confirm(consent).unwrap().role(), role);
        item["change"]["content"]["fingerprint"] = json!(vec![0u8; 32]);
        let (_, changed) = binding.inspect(&item, EPOCH).unwrap();
        assert!(changed.confirm(consent).is_err());
        item["change"]["content"]["target"] = json!("other");
        assert!(binding.inspect(&item, EPOCH).is_err());
    }
}

#[test]
fn only_verified_current_device_approvals_under_exact_local_policy_allow_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let owner = Signer::generate(
        dir.path().join("owner"),
        KeyType::default(),
        Protection::Unencrypted,
    )
    .unwrap();
    let keys = [owner.public_key().clone()];
    let roots = Roots {
        owner: keys[0].fingerprint(),
        recovery: None,
    };
    let policy = Policy::default();
    let src = source("https://sync.invalid");
    let other = source("https://moved.invalid");
    for (index, (role, action)) in [
        (Role::Ingress, Action::Add),
        (Role::Egress, Action::Add),
        (Role::Egress, Action::Replace { prior: [8; 32] }),
    ]
    .into_iter()
    .enumerate()
    {
        let db = Connection::open_in_memory().unwrap();
        let binding = Binding {
            source: &src,
            target: "device",
            role,
        };
        let mut trust = TrustStore::enroll(
            &dir.path().join(format!("trust-{index}")),
            "source",
            NS,
            EPOCH,
            Invitation::Unverified,
        )
        .unwrap();
        let authority = json!({"owner":keys[0].as_str(),"recoveryKey":null});
        let mut genesis = authority.clone();
        genesis["previous"] = Value::Null;
        let mut parent = Value::Null;
        for revision in 1..=2 {
            let commit_id = format!("00000000-0000-4000-8000-{revision:012}");
            let mut commit = json!({"namespaceId":NS,"epoch":EPOCH,"commitId":commit_id,"changes":[],"signatures":[]});
            if revision == 1 {
                commit["genesis"] = genesis.clone()
            } else {
                commit["changes"] = json!([grant(role, action)])
            }
            let statement = commit_statement(&commit).unwrap();
            commit["signatures"] = json!([sign_commit(&owner, &commit, &policy).unwrap()]);
            let candidate = json!({"namespaceId":NS,"epoch":EPOCH,"revision":revision});
            let mut cp = json!({"namespaceId":NS,"epoch":EPOCH,"revision":revision,"commitId":commit_id,"parentDigest":parent,
        "root":statement["root"],"authorityDigest":hash(&authority),"stateDigest":"00".repeat(32),"revocationVersion":0,"revocationDigest":hash(&json!([]))});
            if revision == 1 {
                cp["genesis"] = genesis.clone()
            }
            parent = json!(hash(&cp));
            cp["signatures"] = json!([sign_checkpoint(&owner, &cp, &policy).unwrap()]);
            let body = json!({"operation":if revision==1{"genesis"}else{"publish"},"candidate":candidate,"commit":commit,"checkpoint":cp});
            let prior = trust.trust().clone();
            trust
                .receive(&body, &keys, &policy, [0; 32], Some(roots), |_| {
                    Some(Scope::Device)
                })
                .unwrap();
            if revision == 1 {
                continue;
            }
            let verifier = Verifier {
                trust: &prior,
                keys: &keys,
                policy: &policy,
            };
            let mut item = json!({"change":commit["changes"][0],"commitId":commit_id,"revision":revision,"truncated":false,"root":statement["root"],
        "proof":{"index":0,"count":1,"siblings":[]},"signatures":commit["signatures"]});
            assert!(matches!(
                binding.automatic(&db, &trust, &verifier, &item, &cp, None),
                Err(Error::Review)
            ));
            let mut switches = Switches {
                ingress: role == Role::Ingress,
                egress: role == Role::Egress,
                ..Default::default()
            };
            binding.save_local(&db, switches).unwrap();
            if matches!(action, Action::Replace { .. }) {
                assert!(matches!(
                    binding.automatic(&db, &trust, &verifier, &item, &cp, None),
                    Err(Error::Review)
                ));
                switches.replacement = true;
                binding.save_local(&db, switches).unwrap();
            }
            let approved = binding
                .automatic(&db, &trust, &verifier, &item, &cp, None)
                .unwrap();
            assert_eq!(approved.action(), action);
            assert_eq!(approved.fingerprint(), [7; 32]);
            assert_eq!(
                Binding {
                    source: &other,
                    ..binding
                }
                .local(&db)
                .unwrap(),
                Switches::default()
            );
            trust
                .record_revocation(
                    NS,
                    DirectoryHead::default(),
                    DirectoryHead {
                        version: 1,
                        digest: [1; 32],
                    },
                    Denial::Namespace(Fingerprint([7; 32])),
                )
                .unwrap();
            assert!(matches!(
                binding.automatic(&db, &trust, &verifier, &item, &cp, None),
                Err(Error::Revoked)
            ));
            item["change"]["content"]["displayName"] = json!("substituted");
            assert!(matches!(
                binding.automatic(&db, &trust, &verifier, &item, &cp, None),
                Err(Error::History)
            ));
        }
    }
}
