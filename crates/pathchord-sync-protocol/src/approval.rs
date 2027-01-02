//! Management signatures over reviewed statements. Cryptographic validation
//! is separate from the previous local authority and resource policy.
//! Parse with jcs::parse_strict and check the wire schema before calling.
use crate::{
    jcs::canonicalize,
    merkle::{CommitStatement, Proof, commit_statement, verify_inclusion},
    offline::Version,
    ssh::{self, KeyType, PublicKey, Purpose, Signer},
    trust::{Digest, Evidence, Fingerprint, Head, LocalTrust, Operation, Scope},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const ALGORITHMS: [&str; 6] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-256",
    "rsa-sha2-512",
];

/// Removing a generation algorithm need not invalidate established evidence.
/// The OpenSSH adapter enforces the hard algorithm floor for both sets.
#[derive(Clone, Debug)]
pub struct Policy {
    pub generate: BTreeSet<String>,
    pub historical: BTreeSet<String>,
}
impl Default for Policy {
    fn default() -> Self {
        let supported = BTreeSet::from(ALGORITHMS.map(String::from));
        Self {
            generate: supported.clone(),
            historical: supported,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Problem {
    Invalid,
    Unsupported,
    UnknownKey,
    WrongPurpose,
    Unauthorized,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Diagnostic {
    pub index: usize,
    pub problem: Problem,
}

/// A report is not a trust decision. In particular an empty list of signers
/// never establishes approval, even when the report has no diagnostics.
#[derive(Debug, Default)]
pub struct Report {
    pub signers: Vec<Fingerprint>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("malformed management statement")]
    Statement,
    #[error("algorithm disabled for new signatures")]
    Algorithm,
    #[error("invalid inclusion proof")]
    Proof,
    #[error("unexpected namespace, epoch, candidate or root")]
    Binding,
    #[error("missing authorized approval for Commit or Checkpoint")]
    Unauthorized(Box<Pair>),
    #[error(transparent)]
    OpenSsh(#[from] ssh::Error),
}

pub fn verify(
    purpose: Purpose,
    statement: &Value,
    signatures: &Value,
    keys: &[PublicKey],
    policy: &Policy,
) -> Result<Report, Error> {
    let items = signatures
        .as_array()
        .filter(|v| v.len() <= 32)
        .ok_or(Error::Statement)?;
    let mut report = Report::default();
    for (index, envelope) in items.iter().enumerate() {
        let problem = if envelope["purpose"] != purpose.name() {
            Problem::WrongPurpose
        } else if envelope["format"] != "sshsig"
            || envelope["version"] != 1
            || envelope["hash"] != "sha256"
            || !envelope["algorithm"]
                .as_str()
                .is_some_and(|alg| ALGORITHMS.contains(&alg) && policy.historical.contains(alg))
        {
            Problem::Unsupported
        } else if let Some(key) = keys.iter().find(|key| envelope["keyId"] == key.key_id()) {
            match key.verify(purpose, statement, envelope) {
                Ok(()) => {
                    if !report.signers.contains(&key.fingerprint()) {
                        report.signers.push(key.fingerprint());
                    }
                    continue;
                }
                Err(ssh::Error::Signature) => Problem::Invalid,
                Err(err) => return Err(err.into()),
            }
        } else {
            Problem::UnknownKey
        };
        report.diagnostics.push(Diagnostic { index, problem });
    }
    Ok(report)
}

fn sign(
    signer: &Signer,
    purpose: Purpose,
    statement: &Value,
    policy: &Policy,
) -> Result<Value, Error> {
    // OpenSSH generates RSA SHA-512 for SSHSIG. Do not prompt the selected
    // provider when the generation policy excludes the expected algorithm.
    let algorithm = match signer.public_key().key_type() {
        KeyType::Ed25519 => "ssh-ed25519",
        KeyType::Ecdsa256 => "ecdsa-sha2-nistp256",
        KeyType::Ecdsa384 => "ecdsa-sha2-nistp384",
        KeyType::Ecdsa521 => "ecdsa-sha2-nistp521",
        KeyType::Rsa(_) => "rsa-sha2-512",
    };
    if !policy.generate.contains(algorithm) {
        return Err(Error::Algorithm);
    }
    let envelope = signer.sign(purpose, statement)?;
    if !envelope["algorithm"]
        .as_str()
        .is_some_and(|alg| policy.generate.contains(alg))
    {
        return Err(Error::Algorithm);
    }
    Ok(envelope)
}

/// Authorize the whole batch in one provider operation, after local review.
/// The returned detached signature does not mutate or publish the Commit.
pub fn sign_commit(signer: &Signer, commit: &Value, policy: &Policy) -> Result<Value, Error> {
    let statement = commit_statement(commit).ok_or(Error::Statement)?;
    sign(signer, Purpose::Commit, &statement, policy)
}

fn checkpoint_statement(checkpoint: &Value) -> Result<Value, Error> {
    let mut statement = checkpoint.clone();
    statement
        .as_object_mut()
        .ok_or(Error::Statement)?
        .remove("signatures");
    Ok(statement)
}

pub fn sign_checkpoint(
    signer: &Signer,
    checkpoint: &Value,
    policy: &Policy,
) -> Result<Value, Error> {
    sign(
        signer,
        Purpose::Checkpoint,
        &checkpoint_statement(checkpoint)?,
        policy,
    )
}

#[derive(Debug)]
pub struct Pair {
    pub commit: Report,
    pub checkpoint: Report,
}

/// Two authenticated statements. Authority and resource semantics are
/// evaluated at the predecessor. The receiving client still reconciles state
/// and revocation commitments, then checks continuity through LocalTrust.
#[derive(Debug)]
pub struct VerifiedLink {
    pub reports: Pair,
    version: Version,
    operation: Operation,
    checkpoint: Digest,
    parent_digest: Option<Digest>,
    unsigned_base: Option<Head>,
}

impl VerifiedLink {
    pub fn evidence(&self) -> Evidence<'_> {
        Evidence {
            version: &self.version,
            operation: self.operation,
            checkpoint: self.checkpoint,
            parent_digest: self.parent_digest,
            unsigned_base: self.unsigned_base,
            commit_signers: &self.reports.commit.signers,
            checkpoint_signers: &self.reports.checkpoint.signers,
        }
    }
}

fn digest(statement: &Value) -> Result<Digest, Error> {
    Ok(Sha256::digest(canonicalize(statement).map_err(|_| Error::Statement)?).into())
}

fn decode(input: &Value) -> Result<Digest, Error> {
    let raw = input
        .as_str()
        .filter(|x| {
            x.len() == 64
                && x.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or(Error::Statement)?;
    let mut bytes = [0; 32];
    for (i, v) in bytes.iter_mut().enumerate() {
        *v = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).map_err(|_| Error::Statement)?;
    }
    Ok(bytes)
}

pub struct Verifier<'a> {
    /// Local authority at the transition, never populated by the supplied signatures.
    pub trust: &'a LocalTrust,
    pub keys: &'a [PublicKey],
    pub policy: &'a Policy,
}

impl Verifier<'_> {
    /// Verify a single disclosed member using the /changes response and
    /// the independently fetched Checkpoint. Scope comes from local resource
    /// classification. No hidden change list is required.
    pub fn scoped(
        &self,
        item: &Value,
        checkpoint: &Value,
        scope: Scope,
    ) -> Result<VerifiedLink, Error> {
        let proof: Proof =
            serde_json::from_value(item["proof"].clone()).map_err(|_| Error::Proof)?;
        let statement = CommitStatement {
            namespace_id: self.trust.namespace_id().into(),
            epoch: self.trust.epoch().into(),
            commit_id: item["commitId"].as_str().ok_or(Error::Binding)?.into(),
            version: 1,
            hash: "sha256".into(),
            count: proof.count,
            root: item["root"].as_str().ok_or(Error::Binding)?.into(),
        };
        if !verify_inclusion(&item["change"], &proof, &statement) {
            return Err(Error::Proof);
        }
        if item["revision"] != checkpoint["revision"] {
            return Err(Error::Binding);
        }
        let mut signed = json!(statement);
        let operation = if let Some(transition) = item.get("transition") {
            if transition["revision"] != item["revision"] || transition["incomplete"] != true {
                return Err(Error::Binding);
            }
            signed["transition"] = transition.clone();
            if let Some(segment) = item.get("segment") {
                let descriptor: crate::segments::Descriptor =
                    serde_json::from_value(segment["descriptor"].clone())
                        .map_err(|_| Error::Proof)?;
                let siblings: Vec<String> = serde_json::from_value(segment["siblings"].clone())
                    .map_err(|_| Error::Proof)?;
                let index = &segment["manifest"];
                if descriptor.root != statement.root
                    || descriptor.count != proof.count
                    || !crate::segments::verify_descriptor(&descriptor, &siblings, index)
                {
                    return Err(Error::Proof);
                }
                signed["manifest"] = index.clone();
                signed["count"] = index["count"].clone();
                signed["root"] =
                    json!(crate::segments::commitment(index, transition).ok_or(Error::Proof)?);
            }
            Operation::Approve(Scope::Both)
        } else {
            if item.get("segment").is_some() {
                return Err(Error::Proof);
            }
            Operation::Approve(scope)
        };
        self.link(&signed, &item["signatures"], checkpoint, operation)
    }

    /// Verify a complete publication. Classify every ordinary change locally,
    /// returning None to reject an unknown or unsupported kind. Dedicated
    /// management operations derive their authority from the signed payload.
    pub fn publication(
        &self,
        body: &Value,
        classify: impl Fn(&Value) -> Option<Scope>,
    ) -> Result<VerifiedLink, Error> {
        let commit = &body["commit"];
        let checkpoint = &body["checkpoint"];
        for key in ["namespaceId", "epoch", "revision"] {
            if body["candidate"][key] != checkpoint[key] {
                return Err(Error::Binding);
            }
        }
        let statement = commit_statement(commit).ok_or(Error::Statement)?;
        let (kind, operation) = if let Some(repair) = commit.get("repair") {
            let parent = repair["parentRevision"].as_u64().ok_or(Error::Statement)?;
            let revision = checkpoint["revision"].as_u64().ok_or(Error::Statement)?;
            if repair["parentDigest"] != checkpoint["parentDigest"]
                || parent == 0
                || parent >= revision.saturating_sub(1)
            {
                return Err(Error::Binding);
            }
            decode(&repair["observedDigest"])?;
            // A repair of an unknown set of affected resources must cover
            // both classes. Its observed tip is checked by recovery policy.
            ("recover", Operation::Approve(Scope::Both))
        } else if statement["count"] == 0 {
            let operation = crate::evidence::operation(commit).ok_or(Error::Statement)?;
            (
                if matches!(operation, Operation::Genesis(_)) {
                    "genesis"
                } else {
                    "publish"
                },
                operation,
            )
        } else {
            let mut required = None;
            for change in commit["changes"].as_array().ok_or(Error::Statement)? {
                let scope = classify(change).ok_or(Error::Statement)?;
                required = Some(match required {
                    Some(prev) if prev != scope => Scope::Both,
                    _ => scope,
                });
            }
            (
                "publish",
                Operation::Approve(required.ok_or(Error::Statement)?),
            )
        };
        if body["operation"] != kind {
            return Err(Error::Binding);
        }
        self.link(&statement, &commit["signatures"], checkpoint, operation)
    }

    fn authorize(&self, report: &mut Report, envelopes: &Value, operation: Operation) -> bool {
        let actions: &[Operation] = match operation {
            Operation::Approve(Scope::Both) => &[
                Operation::Approve(Scope::Configuration),
                Operation::Approve(Scope::Device),
            ],
            _ => std::slice::from_ref(&operation),
        };
        let permits = |key: Fingerprint, action: Operation| match action {
            Operation::Genesis(roots) => key == roots.owner && !self.trust.compromised(key),
            _ => self.trust.permits(key, action),
        };
        report.signers.retain(|&key| {
            if actions.iter().any(|&action| permits(key, action)) {
                return true;
            }
            if let Some(public) = self.keys.iter().find(|k| k.fingerprint() == key)
                && let Some(items) = envelopes.as_array()
            {
                for (index, item) in items.iter().enumerate() {
                    if item["keyId"] == public.key_id()
                        && !report.diagnostics.iter().any(|d| d.index == index)
                    {
                        report.diagnostics.push(Diagnostic {
                            index,
                            problem: Problem::Unauthorized,
                        });
                    }
                }
            }
            false
        });
        actions
            .iter()
            .all(|&action| report.signers.iter().any(|&key| permits(key, action)))
    }

    fn link(
        &self,
        statement: &Value,
        signatures: &Value,
        checkpoint: &Value,
        operation: Operation,
    ) -> Result<VerifiedLink, Error> {
        self.link_in_epoch(
            statement,
            signatures,
            checkpoint,
            operation,
            self.trust.epoch(),
        )
    }

    /// Only recovery can authenticate signatures for a different Epoch.
    pub(crate) fn epoch(&self, body: &Value, target: &Version) -> Result<VerifiedLink, Error> {
        let commit = &body["commit"];
        let cp = &body["checkpoint"];
        if body["operation"] != "epoch"
            || commit["transition"]["previousEpoch"] != self.trust.epoch()
            || cp.get("genesis").is_some()
            || cp["revision"] != target.revision
            || body["candidate"] != json!(target)
        {
            return Err(Error::Binding);
        }
        let statement = commit_statement(commit).ok_or(Error::Statement)?;
        self.link_in_epoch(
            &statement,
            &commit["signatures"],
            cp,
            Operation::Approve(Scope::Both),
            &target.epoch,
        )
    }

    fn link_in_epoch(
        &self,
        statement: &Value,
        signatures: &Value,
        checkpoint: &Value,
        operation: Operation,
        epoch: &str,
    ) -> Result<VerifiedLink, Error> {
        if statement["namespaceId"] != self.trust.namespace_id()
            || statement["epoch"] != epoch
            || ["namespaceId", "epoch", "commitId", "root", "genesis"]
                .iter()
                .any(|key| statement.get(*key) != checkpoint.get(*key))
        {
            return Err(Error::Binding);
        }
        let version: Version =
            serde_json::from_value(checkpoint.clone()).map_err(|_| Error::Statement)?;
        if !(1..1_u64 << 53).contains(&version.revision) {
            return Err(Error::Statement);
        }
        for key in ["authorityDigest", "stateDigest", "revocationDigest"] {
            decode(&checkpoint[key])?;
        }
        checkpoint["revocationVersion"]
            .as_u64()
            .filter(|n| *n < 1 << 53)
            .ok_or(Error::Statement)?;
        let (parent_digest, unsigned_base) = if matches!(operation, Operation::Genesis(_)) {
            if checkpoint.get("parentDigest") != Some(&Value::Null) {
                return Err(Error::Binding);
            }
            let previous = &statement["genesis"]["previous"];
            let base = if previous.is_null() {
                None
            } else {
                Some(Head {
                    revision: previous["revision"].as_u64().ok_or(Error::Statement)?,
                    digest: decode(&previous["digest"])?,
                })
            };
            let genesis = &statement["genesis"];
            let authority = json!({"owner":genesis["owner"],"recoveryKey":genesis["recoveryKey"]});
            if base.map_or(0, |b| b.revision).checked_add(1) != Some(version.revision)
                || decode(&checkpoint["authorityDigest"])? != digest(&authority)?
            {
                return Err(Error::Binding);
            }
            (None, base)
        } else {
            (Some(decode(&checkpoint["parentDigest"])?), None)
        };
        let checkpoint_message = checkpoint_statement(checkpoint)?;
        let mut pair = Pair {
            commit: verify(
                Purpose::Commit,
                statement,
                signatures,
                self.keys,
                self.policy,
            )?,
            checkpoint: verify(
                Purpose::Checkpoint,
                &checkpoint_message,
                &checkpoint["signatures"],
                self.keys,
                self.policy,
            )?,
        };
        let commit_ok = self.authorize(&mut pair.commit, signatures, operation);
        let checkpoint_ok =
            self.authorize(&mut pair.checkpoint, &checkpoint["signatures"], operation);
        if !commit_ok || !checkpoint_ok {
            return Err(Error::Unauthorized(Box::new(pair)));
        }
        Ok(VerifiedLink {
            reports: pair,
            version,
            operation,
            checkpoint: digest(&checkpoint_message)?,
            parent_digest,
            unsigned_base,
        })
    }
}
