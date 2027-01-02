//! Selective disclosure for v1 commits. Callers must authenticate the statement
//! and validate resource semantics independently of this membership check.
use crate::jcs::canonicalize;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const MAX_CHANGES: usize = 1024;
pub const COMMIT_PURPOSE: &str = "pathchord-sync-commit-v1";
pub const CHECKPOINT_PURPOSE: &str = "pathchord-sync-checkpoint-v1";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub index: usize,
    pub count: usize,
    pub siblings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommitStatement {
    pub namespace_id: String,
    pub epoch: String,
    pub commit_id: String,
    pub version: u8,
    pub hash: String,
    pub count: usize,
    pub root: String,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn decode(value: &str) -> Option<[u8; 32]> {
    if !lower_hex(value, 64) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

fn leaf(change: &Value) -> Option<[u8; 32]> {
    let nonce = change.get("nonce")?.as_str()?;
    let expected = decode(change.get("digest")?.as_str()?)?;
    let actual: [u8; 32] = Sha256::digest(canonicalize(change.get("content")?).ok()?).into();
    if expected != actual || !lower_hex(nonce, 32) {
        return None;
    }
    Some(
        Sha256::new()
            .chain_update([0])
            .chain_update(canonicalize(change).ok()?)
            .finalize()
            .into(),
    )
}

fn pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

pub fn verify_inclusion(change: &Value, proof: &Proof, statement: &CommitStatement) -> bool {
    if statement.version != 1
        || statement.hash != "sha256"
        || statement.count != proof.count
        || !(1..=MAX_CHANGES).contains(&proof.count)
        || proof.index >= proof.count
        || proof.siblings.len() > 10
    {
        return false;
    }
    let Some(mut node) = leaf(change) else {
        return false;
    };
    let (mut index, mut width) = (proof.index, proof.count);
    let mut siblings = proof.siblings.iter();
    while width > 1 {
        // An odd unpaired node moves up without an extra proof element.
        if (index ^ 1) < width {
            let Some(sibling) = siblings.next().and_then(|s| decode(s)) else {
                return false;
            };
            node = if index & 1 == 0 {
                pair(node, sibling)
            } else {
                pair(sibling, node)
            };
        }
        index >>= 1;
        width = width.div_ceil(2);
    }
    siblings.next().is_none() && decode(&statement.root) == Some(node)
}

/// Rebuild exactly the statement whose canonical bytes are signed. All
/// identifiers are supplied by the offline author, never the storage host.
pub fn commit_statement(commit: &Value) -> Option<Value> {
    let changes = commit.get("changes")?.as_array()?;
    let mut statement = json!({
        "version":1, "hash":"sha256", "namespaceId":commit.get("namespaceId")?.as_str()?,
        "epoch":commit.get("epoch")?.as_str()?, "commitId":commit.get("commitId")?.as_str()?,
        "count":changes.len()
    });
    let transition = commit.get("transition");
    if let Some(t) = transition {
        if !t.is_object() {
            return None;
        }
        statement["transition"] = t.clone();
    }
    let mut evidence = ["genesis", "revocation", "repair", "authority"]
        .into_iter()
        .filter_map(|key| commit.get(key).map(|value| (key, value)));
    if let Some(manifest) = commit.get("manifest") {
        if !changes.is_empty() || evidence.next().is_some() {
            return None;
        }
        statement["root"] = json!(crate::segments::commitment(manifest, transition?)?);
        statement["manifest"] = manifest.clone();
        statement["count"] = manifest["count"].clone();
        return Some(statement);
    }
    let root = if let Some((key, value)) = evidence.next() {
        if transition.is_some()
            || !changes.is_empty()
            || !value.is_object()
            || evidence.next().is_some()
        {
            return None;
        }
        statement[key] = value.clone();
        Sha256::digest(canonicalize(&json!({(key):value})).ok()?).into()
    } else if changes.is_empty() && transition.is_some() {
        Sha256::digest(canonicalize(&json!({"transition":transition})).ok()?).into()
    } else {
        if !(1..=MAX_CHANGES).contains(&changes.len()) {
            return None;
        }
        let mut nodes = changes.iter().map(leaf).collect::<Option<Vec<_>>>()?;
        while nodes.len() > 1 {
            nodes = nodes
                .chunks(2)
                .map(|chunk| match chunk {
                    [a, b] => pair(*a, *b),
                    _ => chunk[0],
                })
                .collect();
        }
        nodes[0]
    };
    let mut hex = String::with_capacity(64);
    for byte in root {
        use std::fmt::Write;
        write!(hex, "{byte:02x}").ok()?;
    }
    statement["root"] = Value::String(hex);
    Some(statement)
}
