//! Device-local review and authority transitions for a single source.
//!
//! Input is the output of a trusted local verifier, never a server claim. The
//! verifier checks wire shape, signature purposes, content and proof bindings,
//! including the resulting authority digest. The policy below checks who was
//! allowed to authorize those operations against the *previous* local state.
//! Publication acceptance never grants a traffic peer, activates a configuration
//! or bypasses the device's independent review and revocation policy.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::offline::Version;

pub type Digest = [u8; 32];

/// A fingerprint derived locally from a validated management public key.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, Ord, PartialOrd, PartialEq)]
pub struct Fingerprint(pub [u8; 32]);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Roots {
    pub owner: Fingerprint,
    pub recovery: Option<Fingerprint>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Configuration,
    Device,
    Both,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Genesis(Roots),
    Approve(Scope),
    GrantAdmin {
        key: Fingerprint,
        scope: Scope,
    },
    RemoveAdmin(Fingerprint),
    RotateOwner(Fingerprint),
    RecoverOwner {
        owner: Fingerprint,
        clear_admins: bool,
    },
    SetRecovery(Option<Fingerprint>),
}

/// A digest of the checkpoint statement, or the exact publication body for
/// an unsigned predecessor. The revision is scoped by the containing source.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub revision: u64,
    pub digest: Digest,
}

/// Valid signers for *this exact pair* of linked statements. A verifier
/// reports invalid extras separately and never inserts those keys here.
/// These inputs intentionally have no wire deserializer.
pub struct Evidence<'a> {
    pub version: &'a Version,
    pub checkpoint: Digest,
    pub parent_digest: Option<Digest>,
    pub unsigned_base: Option<Head>,
    pub operation: Operation,
    pub commit_signers: &'a [Fingerprint],
    pub checkpoint_signers: &'a [Fingerprint],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Acceptance {
    /// Only a local working edit. No advancement of a formal floor.
    Draft,
    UnsignedPublication,
    /// No earlier content becomes trusted by establishing the initial roots.
    Genesis,
    SignedPublication,
    AlreadyAccepted,
}

#[derive(Debug, Clone, Copy, Error, Eq, PartialEq)]
pub enum Error {
    #[error("different Namespace or Epoch")]
    WrongScope,
    #[error("invalid formal revision")]
    Revision,
    #[error("explicit local review required")]
    Review,
    #[error("missing continuity evidence")]
    MissingHistory,
    #[error("history would roll back")]
    Rollback,
    #[error("conflicting history")]
    Fork,
    #[error("signed mode cannot be reset or downgraded")]
    Downgrade,
    #[error("no valid authorized approval for a required statement")]
    Unauthorized,
    #[error("invalid authority transition")]
    InvalidRole,
    #[error("automatic trust suspended pending recovery")]
    Suspended,
}

#[derive(Clone)]
struct Authority {
    roots: Roots,
    admins: BTreeMap<Fingerprint, Scope>,
}

impl Authority {
    fn permits(&self, signer: Fingerprint, action: Operation) -> bool {
        let owner = signer == self.roots.owner;
        let recovery = Some(signer) == self.roots.recovery;
        match action {
            Operation::Genesis(_) => false,
            Operation::Approve(scope) => {
                owner
                    || self
                        .admins
                        .get(&signer)
                        .is_some_and(|grant| *grant == Scope::Both || *grant == scope)
            }
            Operation::GrantAdmin { .. }
            | Operation::RemoveAdmin(_)
            | Operation::RotateOwner(_) => owner,
            Operation::RecoverOwner { .. } => recovery,
            Operation::SetRecovery(_) => recovery || (owner && self.roots.recovery.is_none()),
        }
    }

    fn apply(&mut self, action: Operation) -> Result<(), Error> {
        match action {
            Operation::Genesis(_) => return Err(Error::Downgrade),
            Operation::Approve(_) => (),
            Operation::GrantAdmin { key, scope } => {
                if key == self.roots.owner || Some(key) == self.roots.recovery {
                    return Err(Error::InvalidRole);
                }
                self.admins.insert(key, scope);
            }
            Operation::RemoveAdmin(key) => {
                self.admins.remove(&key).ok_or(Error::InvalidRole)?;
            }
            Operation::RotateOwner(owner) | Operation::RecoverOwner { owner, .. } => {
                if self.roots.owner == owner || Some(owner) == self.roots.recovery {
                    return Err(Error::InvalidRole);
                }
                self.admins.remove(&owner);
                if matches!(
                    action,
                    Operation::RecoverOwner {
                        clear_admins: true,
                        ..
                    }
                ) {
                    self.admins.clear();
                }
                self.roots.owner = owner;
            }
            Operation::SetRecovery(key) => {
                if key == self.roots.recovery
                    || key.is_some_and(|k| k == self.roots.owner || self.admins.contains_key(&k))
                {
                    return Err(Error::InvalidRole);
                }
                self.roots.recovery = key;
            }
        }
        Ok(())
    }
}

/// One device's local trust. Never initialize an existing device from a fresh
/// instance on missing local evidence. Persistence and recovery are separate.
#[derive(Clone)]
pub struct LocalTrust {
    namespace_id: String,
    epoch: String,
    head: Option<Head>,
    authority: Option<Authority>,
    pending_genesis: Option<Head>,
    suspended: bool,
    compromised: BTreeSet<Fingerprint>,
}

impl LocalTrust {
    pub fn new(namespace_id: String, epoch: String) -> Self {
        Self {
            namespace_id,
            epoch,
            head: None,
            authority: None,
            pending_genesis: None,
            suspended: false,
            compromised: BTreeSet::new(),
        }
    }

    pub fn namespace_id(&self) -> &str {
        &self.namespace_id
    }
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Mark a signer permanently ineligible without changing any historical
    /// receipt, removing active grants or transferring their authority.
    pub fn compromise(&mut self, key: Fingerprint) {
        self.compromised.insert(key);
    }
    pub fn compromised(&self, key: Fingerprint) -> bool {
        self.compromised.contains(&key)
    }

    /// Return the rights in the current predecessor. Initial Owner confirmation
    /// is checked separately by accept and cannot derive from these rights.
    pub fn permits(&self, signer: Fingerprint, action: Operation) -> bool {
        !self.compromised(signer)
            && self
                .authority
                .as_ref()
                .is_some_and(|a| a.permits(signer, action))
    }

    pub fn head(&self) -> Option<Head> {
        self.head
    }

    pub fn roots(&self) -> Option<Roots> {
        self.authority.as_ref().map(|authority| authority.roots)
    }

    pub(crate) fn suspend_invalid(&mut self) {
        self.suspended = true;
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    pub(crate) fn admins(&self) -> impl Iterator<Item = (&Fingerprint, &Scope)> {
        self.authority.iter().flat_map(|a| a.admins.iter())
    }

    pub fn admin_scope(&self, key: Fingerprint) -> Option<Scope> {
        self.authority.as_ref()?.admins.get(&key).copied()
    }

    fn check_scope(&self, namespace_id: &str, epoch: &str) -> Result<(), Error> {
        if self.namespace_id.is_empty()
            || self.epoch.is_empty()
            || self.namespace_id != namespace_id
            || self.epoch != epoch
        {
            return Err(Error::WrongScope);
        }
        Ok(())
    }

    fn check_head(&mut self, candidate: Head) -> Result<bool, Error> {
        if !(1..(1_u64 << 53)).contains(&candidate.revision) {
            return Err(Error::Revision);
        }
        if let Some(head) = self.head {
            if candidate.revision < head.revision {
                self.suspended = true;
                return Err(Error::Rollback);
            }
            if candidate.revision == head.revision && candidate.digest != head.digest {
                self.suspended = true;
                return Err(Error::Fork);
            }
            return Ok(candidate == head);
        }
        Ok(false)
    }

    /// Review only genuinely unsigned proposals. A failed signed statement
    /// cannot be passed here as a fallback. The acknowledgement must refer to
    /// the exact local preview digest, covering the target and Commit ID.
    pub fn review_draft(
        &self,
        namespace_id: &str,
        epoch: &str,
        digest: Digest,
        approved: Option<Digest>,
    ) -> Result<Acceptance, Error> {
        self.check_scope(namespace_id, epoch)?;
        if self.suspended {
            return Err(Error::Suspended);
        }
        if approved != Some(digest) {
            return Err(Error::Review);
        }
        Ok(Acceptance::Draft)
    }

    /// A successful publication receipt is not a recipient review.
    pub fn review_unsigned(
        &mut self,
        version: &Version,
        digest: Digest,
        approved: Option<Digest>,
    ) -> Result<Acceptance, Error> {
        self.check_scope(&version.namespace_id, &version.epoch)?;
        if self.suspended {
            return Err(Error::Suspended);
        }
        if self.authority.is_some() || self.pending_genesis.is_some() {
            return Err(Error::Downgrade);
        }
        let candidate = Head {
            revision: version.revision,
            digest,
        };
        if self.check_head(candidate)? {
            return Ok(Acceptance::AlreadyAccepted);
        }
        if approved != Some(digest) {
            return Err(Error::Review);
        }
        self.head = Some(candidate);
        Ok(Acceptance::UnsignedPublication)
    }

    /// Apply one verified link. A missing link or deferred local review is
    /// distinct from evidence that failed verification. An invalid statement
    /// pauses this device only. It never freezes the remote Namespace.
    pub fn accept(
        &mut self,
        evidence: &Evidence<'_>,
        local_roots: Option<Roots>,
    ) -> Result<Acceptance, Error> {
        self.check_scope(&evidence.version.namespace_id, &evidence.version.epoch)?;
        if self.suspended {
            return Err(Error::Suspended);
        }
        let result = self.advance(evidence, local_roots);
        if matches!(
            result,
            Err(Error::Unauthorized
                | Error::Fork
                | Error::Rollback
                | Error::InvalidRole
                | Error::Downgrade)
        ) {
            self.suspended = true;
        }
        result
    }

    /// Transition from the locally verified selected history. The caller
    /// verifies branch coverage, original Genesis identity and device consent.
    pub(crate) fn recovered(
        &self,
        selected: &Self,
        target: &Version,
        digest: Digest,
        evidence: Option<&Evidence<'_>>,
    ) -> Result<Self, Error> {
        if selected.namespace_id != self.namespace_id
            || target.namespace_id != self.namespace_id
            || target.epoch.is_empty()
        {
            return Err(Error::WrongScope);
        }
        if self.pending_genesis.is_some() || selected.pending_genesis.is_some() {
            return Err(Error::MissingHistory);
        }
        let mut next = selected.clone();
        next.compromised.extend(self.compromised.iter().copied());
        next.epoch = target.epoch.clone();
        match (&self.authority, &selected.authority, evidence) {
            (Some(_), Some(_), Some(e)) if e.version == target => {
                next = next.repair(e)?;
            }
            (None, None, None) => {
                next.suspended = false;
                next.review_unsigned(target, digest, Some(digest))?;
            }
            _ => return Err(Error::Downgrade),
        }
        Ok(next)
    }

    /// Called only after the durable recovery coordinator has checked the
    /// observed failure and selected parent. A failed review changes nothing.
    pub(crate) fn repair(&self, evidence: &Evidence<'_>) -> Result<Self, Error> {
        if self.authority.is_none() || !matches!(evidence.operation, Operation::Approve(_)) {
            return Err(Error::Unauthorized);
        }
        let mut candidate = self.clone();
        candidate.suspended = false;
        if candidate.accept(evidence, None)? != Acceptance::SignedPublication {
            return Err(Error::Revision);
        }
        Ok(candidate)
    }

    fn advance(&mut self, e: &Evidence<'_>, confirmed: Option<Roots>) -> Result<Acceptance, Error> {
        let candidate = Head {
            revision: e.version.revision,
            digest: e.checkpoint,
        };
        if self.check_head(candidate)? {
            return if self.authority.is_some() {
                Ok(Acceptance::AlreadyAccepted)
            } else {
                Err(Error::Fork)
            };
        }
        match e.operation {
            Operation::Genesis(roots)
                if self.compromised(roots.owner)
                    || roots.recovery.is_some_and(|k| self.compromised(k)) =>
            {
                return Err(Error::Unauthorized);
            }
            Operation::GrantAdmin { key, .. }
            | Operation::RotateOwner(key)
            | Operation::RecoverOwner { owner: key, .. }
            | Operation::SetRecovery(Some(key))
                if self.compromised(key) =>
            {
                return Err(Error::InvalidRole);
            }
            _ => (),
        }
        let both = [e.commit_signers, e.checkpoint_signers];
        let accepted = if let Operation::Genesis(roots) = e.operation {
            if self.authority.is_some() {
                return Err(Error::Downgrade);
            }
            if e.parent_digest.is_some()
                || self.pending_genesis.is_some_and(|known| known != candidate)
            {
                return Err(Error::Fork);
            }
            if roots.recovery == Some(roots.owner) {
                return Err(Error::InvalidRole);
            }
            // New devices verify the Genesis binding without reviewing every
            // historical resource. A device with an accepted baseline must
            // reconcile any gap before trusting a different predecessor.
            if let Some(base) = e.unsigned_base
                && (base.revision == 0 || base.revision >= candidate.revision)
            {
                return Err(Error::Revision);
            }
            if let Some(current) = self.head
                && e.unsigned_base != Some(current)
            {
                return Err(match e.unsigned_base {
                    Some(base) if base.revision == current.revision => Error::Fork,
                    Some(base) if base.revision > current.revision => Error::MissingHistory,
                    _ => Error::Rollback,
                });
            }
            if !both
                .into_iter()
                .all(|signers| signers.contains(&roots.owner))
            {
                return Err(Error::Unauthorized);
            }
            self.pending_genesis = Some(candidate);
            if confirmed != Some(roots) {
                return Err(Error::Review);
            }
            self.authority = Some(Authority {
                roots,
                admins: BTreeMap::new(),
            });
            self.pending_genesis = None;
            Acceptance::Genesis
        } else {
            let authority = self.authority.as_mut().ok_or(Error::MissingHistory)?;
            let parent = self.head.ok_or(Error::MissingHistory)?;
            if e.unsigned_base.is_some() || e.parent_digest.is_none() {
                return Err(Error::Fork);
            }
            if e.parent_digest != Some(parent.digest) {
                return Err(if candidate.revision > parent.revision + 1 {
                    Error::MissingHistory
                } else {
                    Error::Fork
                });
            }
            let operations = match e.operation {
                Operation::Approve(Scope::Both) => &[
                    Operation::Approve(Scope::Configuration),
                    Operation::Approve(Scope::Device),
                ][..],
                _ => std::slice::from_ref(&e.operation),
            };
            if !both.into_iter().all(|signers| {
                operations.iter().all(|action| {
                    signers.iter().any(|signer| {
                        !self.compromised.contains(signer) && authority.permits(*signer, *action)
                    })
                })
            }) {
                return Err(Error::Unauthorized);
            }
            authority.apply(e.operation)?;
            Acceptance::SignedPublication
        };
        self.head = Some(candidate);
        Ok(accepted)
    }
}

// This codec is deliberately private. A wire payload cannot be deserialized
// directly as a trusted LocalTrust. SQLite stores verified local decisions.
pub(crate) mod snapshot {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Saved {
        namespace_id: String,
        epoch: String,
        head: Option<Head>,
        authority: Option<(Roots, Vec<(Fingerprint, Scope)>)>,
        pending_genesis: Option<Head>,
        suspended: bool,
        #[serde(default)]
        compromised: BTreeSet<Fingerprint>,
    }

    pub(crate) fn serialize<S: serde::Serializer>(
        trust: &LocalTrust,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Saved {
            namespace_id: trust.namespace_id.clone(),
            epoch: trust.epoch.clone(),
            head: trust.head,
            authority: trust.authority.as_ref().map(|a| {
                (
                    a.roots,
                    a.admins.iter().map(|(&key, &scope)| (key, scope)).collect(),
                )
            }),
            pending_genesis: trust.pending_genesis,
            suspended: trust.suspended,
            compromised: trust.compromised.clone(),
        }
        .serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<LocalTrust, D::Error> {
        let saved = Saved::deserialize(deserializer)?;
        Ok(LocalTrust {
            namespace_id: saved.namespace_id,
            epoch: saved.epoch,
            head: saved.head,
            authority: saved.authority.map(|(roots, admins)| Authority {
                roots,
                admins: admins.into_iter().collect(),
            }),
            pending_genesis: saved.pending_genesis,
            suspended: saved.suspended,
            compromised: saved.compromised,
        })
    }
}

impl LocalTrust {
    /// For temporary verification of public succession across a filtered gap
    /// only. This creates no approvals for the hidden Commit.
    pub(crate) fn link_opaque(
        &mut self,
        version: &Version,
        digest: Digest,
        parent: Option<Digest>,
        signers: &[Fingerprint],
    ) -> Result<(), Error> {
        self.check_scope(&version.namespace_id, &version.epoch)?;
        let head = self.head.ok_or(Error::MissingHistory)?;
        if version.revision != head.revision + 1
            || version.revision >= 1 << 53
            || parent != Some(head.digest)
        {
            return Err(Error::MissingHistory);
        }
        if !signers.iter().any(|s| {
            [Scope::Configuration, Scope::Device]
                .iter()
                .any(|scope| self.permits(*s, Operation::Approve(*scope)))
        }) {
            return Err(Error::Unauthorized);
        }
        self.head = Some(Head {
            revision: version.revision,
            digest,
        });
        Ok(())
    }
}
