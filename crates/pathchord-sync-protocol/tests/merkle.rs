use pathchord_sync_protocol::{
    jcs::{canonicalize, parse_strict},
    merkle::{CommitStatement, Proof, commit_statement, verify_inclusion},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap()
}

#[test]
fn rebuilds_author_statements_and_checkpoint_ancestry() {
    let fixtures = vectors();
    let mut parent = Value::Null;
    for item in [
        &fixtures["empty"],
        &fixtures["legacy"],
        &fixtures["populated"],
    ]
    .into_iter()
    .chain(fixtures["history"].as_array().unwrap())
    {
        let body = &item["body"];
        let statement = commit_statement(&body["commit"]).unwrap();
        assert_eq!(statement, item["statement"]);
        let mut checkpoint = body["checkpoint"].clone();
        if checkpoint.is_null() {
            continue;
        }
        let genesis = body["operation"] == "genesis";
        assert_eq!(checkpoint["root"], statement["root"]);
        assert_eq!(checkpoint["epoch"], statement["epoch"]);
        assert_eq!(checkpoint["revision"], body["candidate"]["revision"]);
        if genesis {
            assert!(checkpoint["parentDigest"].is_null());
            assert_eq!(checkpoint["genesis"], statement["genesis"]);
            assert_eq!(checkpoint["genesis"]["owner"], fixtures["owner"]);
        } else {
            assert_eq!(checkpoint["parentDigest"], parent);
        }
        checkpoint.as_object_mut().unwrap().remove("signatures");
        let bytes = Sha256::digest(canonicalize(&checkpoint).unwrap());
        let mut hex = String::new();
        for b in bytes {
            use std::fmt::Write;
            write!(hex, "{b:02x}").unwrap();
        }
        parent = json!(hex);
        assert_eq!(item["head"]["checkpoint"], parent);
    }
}

#[test]
fn verifies_visible_leaves_without_a_full_manifest() {
    let fixtures = vectors();
    let batch = &fixtures["history"][0];
    let statement: CommitStatement = serde_json::from_value(batch["statement"].clone()).unwrap();
    for (index, proof) in fixtures["proofs"].as_array().unwrap().iter().enumerate() {
        let mut path: Proof = serde_json::from_value(proof.clone()).unwrap();
        let mut change = batch["body"]["commit"]["changes"][index].clone();
        assert!(verify_inclusion(&change, &path, &statement));
        let mut wrong = proof.clone();
        wrong["labels"] = json!({"hidden":"not authorized"});
        assert!(serde_json::from_value::<Proof>(wrong).is_err());
        path.siblings.push("00".repeat(32));
        assert!(!verify_inclusion(&change, &path, &statement));
        path.siblings.pop();
        change["metadata"]["name"] = json!("substituted");
        assert!(!verify_inclusion(&change, &path, &statement));
    }
    let mut wrong = batch["statement"].clone();
    wrong["manifest"] = json!([]);
    assert!(serde_json::from_value::<CommitStatement>(wrong).is_err());
}

#[test]
fn rebuilds_separate_revocation_and_repair_statements() {
    let vectors = parse_strict(include_str!(
        "../../../sync/fixtures/evidence-statements.json"
    ))
    .unwrap();
    for item in vectors.as_array().unwrap() {
        let mut commit = item["commit"].clone();
        assert_eq!(commit_statement(&commit).unwrap(), item["statement"]);
        commit["genesis"] = json!({});
        assert!(commit_statement(&commit).is_none());
        commit["changes"] = json!([{}]);
        assert!(commit_statement(&commit).is_none());
    }
}
