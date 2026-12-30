//! Approval boundary between a public directory entry and an exact local
//! grant. An API credential, remote label or server signature flag cannot
//! construct an Approved. Recheck the role store generation before mutation.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Ingress,
    Egress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Action {
    Add,
    Rotate { prior: [u8; 32] },
    Replace { prior: [u8; 32] },
    Remove,
    Compromise { global: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub source: String,
    pub epoch: String,
    pub revision: u64,
    pub peer: String,
    pub target: String,
    pub role: Role,
    pub fingerprint: [u8; 32],
    pub action: Action,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved(Entry);
impl Approved {
    pub fn source(&self) -> &str {
        &self.0.source
    }
    pub fn epoch(&self) -> &str {
        &self.0.epoch
    }
    pub fn revision(&self) -> u64 {
        self.0.revision
    }
    pub fn peer(&self) -> &str {
        &self.0.peer
    }
    pub fn target(&self) -> &str {
        &self.0.target
    }
    pub fn role(&self) -> Role {
        self.0.role
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.0.fingerprint
    }
    pub fn action(&self) -> Action {
        self.0.action
    }
    pub fn expires_at_ms(&self) -> Option<u64> {
        self.0.expires_at_ms
    }
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid directory record")]
    Invalid,
    #[error("local review required")]
    Review,
    #[error("stale local preview")]
    Stale,
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}
impl Entry {
    pub fn preview(&self) -> Result<[u8; 32], Error> {
        if !uuid(&self.source)
            || !uuid(&self.epoch)
            || !(1..1_u64 << 53).contains(&self.revision)
            || [&self.peer, &self.target].iter().any(|id| {
                id.is_empty()
                    || id.len() > 256
                    || id.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            })
            || self.expires_at_ms.is_some_and(|v| {
                v >= 1 << 53
                    || !matches!(
                        self.action,
                        Action::Add | Action::Rotate { .. } | Action::Replace { .. }
                    )
            })
            || matches!(self.action,Action::Rotate{prior}|Action::Replace{prior} if prior==self.fingerprint)
        {
            return Err(Error::Invalid);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        Ok(Sha256::new()
            .chain_update(b"pathchord-peer-review-v1\0")
            .chain_update(bytes)
            .finalize()
            .into())
    }
    /// The selected item and approval digest are independent local inputs.
    /// A rotation additionally needs a verified proof of continuity.
    pub fn confirm(&self, reviewed: [u8; 32]) -> Result<Approved, Error> {
        if self.preview()? != reviewed {
            return Err(Error::Stale);
        }
        if matches!(self.action, Action::Rotate { .. }) {
            return Err(Error::Review);
        }
        Ok(Approved(self.clone()))
    }
}

/// Produced locally by the Path credential verifier. Never deserialize a
/// boolean from the directory as evidence of the old private key.
pub struct VerifiedContinuity([u8; 32]);
impl VerifiedContinuity {
    pub fn verify(
        entry: &Entry,
        check: impl FnOnce([u8; 32], &[u8]) -> bool,
    ) -> Result<Self, Error> {
        let Action::Rotate { prior } = entry.action else {
            return Err(Error::Invalid);
        };
        let payload = entry.rotation_message()?;
        if !check(prior, &payload) {
            return Err(Error::Review);
        }
        Ok(Self(entry.preview()?))
    }
}
impl Entry {
    pub fn rotation_message(&self) -> Result<Vec<u8>, Error> {
        if !matches!(self.action, Action::Rotate { .. }) {
            return Err(Error::Invalid);
        }
        let mut payload = b"pathchord-peer-rotation-v1\0".to_vec();
        // This proof belongs to a specific candidate. Refreshing its
        // Revision requires renewed proof, avoiding replay after removal.
        payload.extend_from_slice(&self.preview()?);
        Ok(payload)
    }
    pub fn confirm_rotation(
        &self,
        reviewed: [u8; 32],
        proof: VerifiedContinuity,
    ) -> Result<Approved, Error> {
        if self.preview()? != reviewed || proof.0 != reviewed {
            return Err(Error::Stale);
        }
        Ok(Approved(self.clone()))
    }
}
