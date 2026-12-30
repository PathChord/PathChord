//! Directory entries are public claims. This is the local bridge to the
//! role-specific grant transactions. No wire flag is an approval.
use pathchord_peer_trust::{Action, Approved, Entry, Role, VerifiedContinuity};
use pathchord_sync_protocol::{
    approval::Verifier,
    recovery::{Denial, TrustStore},
    trust::{Fingerprint, Head, Scope},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("local review required")]
    Review,
    #[error("directory item is invalid or unrelated")]
    Invalid,
    #[error("access policy unavailable")]
    Store(#[from] rusqlite::Error),
    #[error("unverified history or revocation coverage")]
    History,
    #[error("fingerprint permanently denied")]
    Revoked,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    pub ingress: bool,
    pub egress: bool,
    pub replacement: bool,
    pub global_revocation: bool,
}
/// Local policy keys include the confirmed server origin. A new server cannot
/// enable automation by advertising an existing Namespace UUID.
pub struct Binding<'a> {
    pub source: &'a crate::source::Source,
    pub target: &'a str,
    pub role: Role,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublicIdentity {
    pub role: Role,
    pub peer: String,
    pub target: String,
    pub display_name: String,
    pub fingerprint: [u8; 32],
    pub action: Action,
    pub expires_at_ms: Option<u64>,
}

impl Binding<'_> {
    fn init(&self, db: &Connection) -> Result<(), Error> {
        db.execute_batch("CREATE TABLE IF NOT EXISTS peer_policy(
            ns TEXT NOT NULL,origin TEXT NOT NULL,ingress INTEGER NOT NULL,egress INTEGER NOT NULL,replacement INTEGER NOT NULL,
            global_revocation INTEGER NOT NULL,PRIMARY KEY(ns,origin))")?;
        Ok(())
    }
    pub fn save_local(&self, db: &Connection, settings: Switches) -> Result<(), Error> {
        self.init(db)?;
        let s = self.source.settings();
        db.execute(
            "INSERT OR REPLACE INTO peer_policy VALUES(?,?,?,?,?,?)",
            params![
                s.namespace_id,
                s.origin,
                settings.ingress,
                settings.egress,
                settings.replacement,
                settings.global_revocation
            ],
        )?;
        Ok(())
    }
    pub fn local(&self, db: &Connection) -> Result<Switches, Error> {
        self.init(db)?;
        let s = self.source.settings();
        Ok(db.query_row("SELECT ingress,egress,replacement,global_revocation FROM peer_policy WHERE ns=? AND origin=?",params![s.namespace_id,s.origin],
            |r|Ok(Switches{ingress:r.get(0)?,egress:r.get(1)?,replacement:r.get(2)?,global_revocation:r.get(3)?})).optional()?.unwrap_or_default())
    }
    pub fn inspect(&self, item: &Value, epoch: &str) -> Result<(String, Entry), Error> {
        let change = &item["change"];
        if change["kind"] != "DeviceGrant"
            || !matches!(
                change["operation"].as_str(),
                Some("create" | "update" | "restore")
            )
        {
            return Err(Error::Invalid);
        }
        let id: PublicIdentity =
            serde_json::from_value(change["content"].clone()).map_err(|_| Error::Invalid)?;
        if id.target != self.target
            || id.role != self.role
            || id.display_name.len() > 256
            || id.display_name.chars().any(char::is_control)
            || matches!(id.action, Action::Compromise { .. })
        {
            return Err(Error::Invalid);
        }
        let entry = Entry {
            source: self.source.settings().namespace_id.clone(),
            epoch: epoch.into(),
            revision: item["revision"].as_u64().ok_or(Error::Invalid)?,
            role: id.role,
            peer: id.peer,
            target: id.target,
            fingerprint: id.fingerprint,
            action: id.action,
            expires_at_ms: id.expires_at_ms,
        };
        entry.preview().map_err(|_| Error::Invalid)?;
        Ok((id.display_name, entry))
    }
    /// Signature policy is evaluated against the predecessor. Acceptance
    /// must independently have reached this exact link with directory coverage.
    pub fn automatic(
        &self,
        db: &Connection,
        trust: &TrustStore,
        predecessor: &Verifier<'_>,
        item: &Value,
        checkpoint: &Value,
        proof: Option<VerifiedContinuity>,
    ) -> Result<Approved, Error> {
        let current = trust.trust();
        if current.namespace_id() != self.source.settings().namespace_id
            || !trust.automatic().map_err(|_| Error::History)?
            || item["truncated"] != false
        {
            return Err(Error::History);
        }
        let link = predecessor
            .scoped(item, checkpoint, Scope::Device)
            .map_err(|_| Error::History)?;
        let evidence = link.evidence();
        if evidence.version.namespace_id != current.namespace_id()
            || evidence.version.epoch != current.epoch()
            || current.head()
                != Some(Head {
                    revision: evidence.version.revision,
                    digest: evidence.checkpoint,
                })
            || ![evidence.commit_signers, evidence.checkpoint_signers]
                .into_iter()
                .all(|signers| signers.iter().any(|s| !current.compromised(*s)))
        {
            return Err(Error::History);
        }
        let (_, entry) = self.inspect(item, current.epoch())?;
        if !matches!(entry.action, Action::Remove) {
            for key in [
                Some(entry.fingerprint),
                match entry.action {
                    Action::Rotate { prior } => Some(prior),
                    _ => None,
                },
            ]
            .into_iter()
            .flatten()
            {
                if [
                    Denial::Global(Fingerprint(key)),
                    Denial::Namespace(Fingerprint(key)),
                ]
                .iter()
                .any(|d| trust.denials().contains(d))
                {
                    return Err(Error::Revoked);
                }
            }
        }
        let policy = self.local(db)?;
        if !(match self.role {
            Role::Ingress => policy.ingress,
            Role::Egress => policy.egress,
        }) || matches!(entry.action, Action::Replace { .. }) && !policy.replacement
        {
            return Err(Error::Review);
        }
        let preview = entry.preview().map_err(|_| Error::Invalid)?;
        match entry.action {
            Action::Rotate { .. } => entry.confirm_rotation(preview, proof.ok_or(Error::Review)?),
            _ => entry.confirm(preview),
        }
        .map_err(|_| Error::Review)
    }
}

impl Binding<'_> {
    /// Only use directory evidence verified against the device's own roots
    /// and history. Persist the denial before reporting it to the role store.
    /// A global request defaults to its source scope pending local approval.
    pub fn record_compromise(
        &self,
        db: &Connection,
        trust: &mut TrustStore,
        peer: &str,
        link: &pathchord_sync_protocol::evidence::VerifiedDenial,
    ) -> Result<Approved, Error> {
        let version = link.version();
        if link.baseline().is_none()
            || link.baseline() != trust.trust().head()
            || trust.trust().roots().is_none()
            || version.namespace_id != self.source.settings().namespace_id
            || version.namespace_id != trust.trust().namespace_id()
            || version.epoch != trust.trust().epoch()
        {
            return Err(Error::History);
        }
        let global = link.global_requested() && self.local(db)?.global_revocation;
        let entry = Entry {
            source: version.namespace_id.clone(),
            epoch: version.epoch.clone(),
            revision: version.revision,
            role: self.role,
            peer: peer.into(),
            target: self.target.into(),
            fingerprint: link.fingerprint().0,
            action: Action::Compromise { global },
            expires_at_ms: None,
        };
        let approved = entry
            .confirm(entry.preview().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        let denial = if global {
            Denial::Global(link.fingerprint())
        } else {
            Denial::Namespace(link.fingerprint())
        };
        if trust.covers(link.current()).map_err(|_| Error::History)? {
            if !trust.denials().contains(&denial) {
                return Err(Error::Review);
            }
        } else {
            trust
                .record_revocation(
                    &version.namespace_id,
                    link.previous(),
                    link.current(),
                    denial,
                )
                .map_err(|_| Error::History)?;
        }
        Ok(approved)
    }
}
