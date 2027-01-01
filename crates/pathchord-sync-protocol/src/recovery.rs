//! Durable, device-local authority for one source. The SQLite file lives
//! outside the disposable sync cache. Enrollment is explicit and exclusive.
//! Callers supply independently verified evidence, never server assertions.
//! Losing the file requires recovery from an independent backup.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    path::Path,
};

use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    offline::Version,
    trust::{
        Acceptance, Digest, Error as TrustError, Evidence, Fingerprint, Head, LocalTrust, Roots,
    },
};

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    Signature(#[from] crate::approval::Error),
    #[error("missing or inconsistent local trust evidence")]
    Inconsistent,
    #[error("storage changed since review")]
    Stale,
    #[error("automatic signing and application paused")]
    Paused,
    #[error("trust file unavailable")]
    File(#[from] std::io::Error),
    #[error("local trust transaction failed")]
    Store(#[from] rusqlite::Error),
}

type Result<T> = std::result::Result<T, Error>;

/// A verified invitation floor is a constraint on bootstrap, never an Owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invitation {
    Unverified,
    Verified(Head),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum Pause {
    Invalid,
    Rollback,
    Fork,
    Gap,
    Reconciliation,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct Incident {
    pub reason: Pause,
    /// Digest of the complete observed publication, distinct from the
    /// digest of a checkpoint statement in the local trust floor.
    pub observed: Head,
}

/// Commitment carried by the verified checkpoint. Version zero commits to [].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct DirectoryHead {
    pub version: u64,
    pub digest: Digest,
}

impl Default for DirectoryHead {
    fn default() -> Self {
        Self {
            version: 0,
            digest: Sha256::digest(b"[]").into(),
        }
    }
}

/// A locally enforced denial. A global report is only promoted to global
/// enforcement after satisfying the separate device-local policy.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum Denial {
    Namespace(Fingerprint),
    Global(Fingerprint),
}

/// The verifier has checked both signatures over this exact repair and
/// determined the affected operation scope from the reviewed evidence.
pub struct Repair<'a> {
    pub parent: Head,
    pub observed: Head,
    pub evidence: &'a Evidence<'a>,
    pub publication: Digest,
    pub directory: DirectoryHead,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    binding: String,
    #[serde(with = "crate::trust::snapshot")]
    trust: LocalTrust,
    baseline: Option<Head>,
    incident: Option<Incident>,
    storage: Option<Digest>,
    directory: Vec<Digest>,
    required: u64,
    denials: BTreeSet<Denial>,
    genesis: Option<BranchId>,
    retired_epochs: BTreeSet<String>,
    local: LocalContinuity,
    reports: BTreeSet<Denial>,
}

/// An offline signature may survive a race. A checkpoint must be signed
/// against the latest verified parent and conditional storage observation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SigningBasis {
    pub candidate: Version,
    pub parent: Digest,
    pub storage: Digest,
    generation: i64,
}

pub struct TrustStore {
    db: Connection,
    state: State,
    generation: i64,
}

fn decode(value: &serde_json::Value) -> Result<Digest> {
    let text = value
        .as_str()
        .filter(|s| s.len() == 64 && s.is_ascii())
        .ok_or(Error::Inconsistent)?;
    let mut result = [0; 32];
    for (i, b) in result.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| Error::Inconsistent)?;
    }
    Ok(result)
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
    Ok(db)
}

fn encode(state: &State, generation: i64) -> Result<(Vec<u8>, Digest)> {
    let bytes = serde_json::to_vec(state).map_err(|_| Error::Inconsistent)?;
    let digest = Sha256::new()
        .chain_update(generation.to_be_bytes())
        .chain_update(&bytes)
        .finalize()
        .into();
    Ok((bytes, digest))
}

impl TrustStore {
    /// The caller must first establish that this is a new source binding.
    pub fn enroll(
        path: &Path,
        binding: &str,
        namespace: &str,
        epoch: &str,
        invitation: Invitation,
    ) -> Result<Self> {
        let baseline = match invitation {
            Invitation::Unverified => None,
            Invitation::Verified(head) if (1..(1_u64 << 53)).contains(&head.revision) => Some(head),
            _ => return Err(TrustError::Revision.into()),
        };
        if binding.is_empty() || namespace.is_empty() || epoch.is_empty() {
            return Err(TrustError::WrongScope.into());
        }
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.write(true).create_new(true).open(path)?;
        let mut db = connect(path)?;
        let state = State {
            binding: binding.to_owned(),
            trust: LocalTrust::new(namespace.to_owned(), epoch.to_owned()),
            baseline,
            incident: None,
            storage: None,
            directory: vec![DirectoryHead::default().digest],
            required: 0,
            denials: BTreeSet::new(),
            genesis: None,
            retired_epochs: BTreeSet::new(),
            local: LocalContinuity::default(),
            reports: BTreeSet::new(),
        };
        let (bytes, digest) = encode(&state, 0)?;
        let tx = db.transaction()?;
        tx.execute_batch("CREATE TABLE anchor(id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL, state BLOB NOT NULL, checksum BLOB NOT NULL);
            CREATE TABLE history(generation INTEGER PRIMARY KEY, event TEXT NOT NULL, epoch TEXT NOT NULL, revision INTEGER, checkpoint BLOB, evidence BLOB);
            PRAGMA user_version=1;")?;
        tx.execute(
            "INSERT INTO anchor VALUES(1,0,?,?)",
            params![bytes, digest.as_slice()],
        )?;
        tx.commit()?;
        Ok(Self {
            db,
            state,
            generation: 0,
        })
    }

    pub fn open(path: &Path, binding: &str, namespace: &str) -> Result<Self> {
        let db = connect(path)?;
        if db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 1 {
            return Err(Error::Inconsistent);
        }
        let (generation,bytes,checksum,latest):(i64,Vec<u8>,Vec<u8>,i64)=db.query_row(
            "SELECT generation,state,checksum,COALESCE((SELECT MAX(generation) FROM history),0) FROM anchor WHERE id=1",
            [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        let state: State = serde_json::from_slice(&bytes).map_err(|_| Error::Inconsistent)?;
        if state.directory.get(state.required as usize).is_none()
            || latest != generation
            || encode(&state, generation)?.1.as_slice() != checksum
            || state.binding != binding
            || state.trust.namespace_id() != namespace
        {
            return Err(Error::Inconsistent);
        }
        Ok(Self {
            db,
            state,
            generation,
        })
    }

    // Publish decisions to memory only after the floor and audit commit
    // together. Competing handles must reopen and revalidate on a lost CAS.
    fn save(&mut self, state: State, event: &str, evidence: Option<Digest>) -> Result<()> {
        let next = self.generation.checked_add(1).ok_or(Error::Inconsistent)?;
        let (bytes, digest) = encode(&state, next)?;
        let (old_state, old_checksum) = encode(&self.state, self.generation)?;
        let tx = self.db.transaction()?;
        if tx.execute(
            "UPDATE anchor SET generation=?,state=?,checksum=? WHERE id=1 AND generation=? AND state=? AND checksum=?",
            params![next, bytes, digest.as_slice(), self.generation,old_state,old_checksum.as_slice()],
        )? != 1
        {
            return Err(Error::Stale);
        }
        let head = state.trust.head();
        tx.execute(
            "INSERT INTO history VALUES(?,?,?,?,?,?)",
            params![
                next,
                event,
                state.trust.epoch(),
                head.map(|h| h.revision as i64),
                head.map(|h| h.digest.to_vec()),
                evidence.as_ref().map(|d| d.as_slice())
            ],
        )?;
        tx.commit()?;
        self.state = state;
        self.generation = next;
        Ok(())
    }

    pub fn trust(&self) -> &LocalTrust {
        &self.state.trust
    }
    pub fn incident(&self) -> Option<Incident> {
        self.state.incident
    }
    pub fn pending_baseline(&self) -> Option<Head> {
        self.state.baseline
    }

    /// Compare the complete private recovery state, including local denials
    /// and pending decisions that do not advance the formal Revision.
    pub fn matches_backup(&self, copy: &Self) -> Result<bool> {
        self.fresh()?;
        copy.fresh()?;
        Ok(self.generation == copy.generation
            && encode(&self.state, self.generation)? == encode(&copy.state, copy.generation)?)
    }

    pub fn automatic(&self) -> Result<bool> {
        self.fresh()?;
        Ok(self.state.incident.is_none()
            && self.state.baseline.is_none()
            && self.trust().roots().is_some()
            && !self.trust().suspended())
    }

    fn fresh(&self) -> Result<()> {
        let (bytes, checksum) = encode(&self.state, self.generation)?;
        let matches=self.db.query_row(
         "SELECT EXISTS(SELECT 1 FROM anchor WHERE id=1 AND generation=? AND state=? AND checksum=?)",
         params![self.generation,bytes,checksum.as_slice()], |r|r.get::<_,bool>(0))?;
        if !matches {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn compromise(&mut self, key: Fingerprint) -> Result<()> {
        let mut next = self.state.clone();
        next.trust.compromise(key);
        self.save(next, "compromise", Some(key.0))
    }

    pub fn review_unsigned(
        &mut self,
        version: &Version,
        digest: Digest,
        approved: Option<Digest>,
    ) -> Result<Acceptance> {
        if self.state.baseline.is_some() || self.state.incident.is_some() {
            return Err(Error::Paused);
        }
        let mut next = self.state.clone();
        let decision = next.trust.review_unsigned(version, digest, approved);
        self.record(
            next,
            decision,
            Head {
                revision: version.revision,
                digest,
            },
        )
    }

    /// A stale invitation cannot lower an accepted floor. Use a verified
    /// invitation only after checking its Namespace and Epoch locally.
    pub fn observe_baseline(&mut self, version: &Version, digest: Digest) -> Result<()> {
        self.fresh()?;
        if self.trust().namespace_id() != version.namespace_id
            || self.trust().epoch() != version.epoch
        {
            return Err(TrustError::WrongScope.into());
        }
        if !(1..(1_u64 << 53)).contains(&version.revision) {
            return Err(TrustError::Revision.into());
        }
        let head = Head {
            revision: version.revision,
            digest,
        };
        for previous in [self.trust().head(), self.state.baseline]
            .into_iter()
            .flatten()
        {
            if previous.revision > head.revision {
                return Err(TrustError::Rollback.into());
            }
            if previous.revision == head.revision {
                if previous != head {
                    let mut next = self.state.clone();
                    next.incident = Some(Incident {
                        reason: Pause::Fork,
                        observed: head,
                    });
                    self.save(next, "invitation-conflict", Some(digest))?;
                    return Err(TrustError::Fork.into());
                }
                return Ok(());
            }
        }
        if self.state.baseline.is_some() {
            return Err(TrustError::MissingHistory.into());
        }
        let mut next = self.state.clone();
        next.baseline = Some(head);
        self.save(next, "invitation", Some(digest))
    }

    /// Process a committed full publication after transport/schema validation.
    /// expected_state is computed from the independently reconciled graph.
    /// Only a durable invalid observation may authorize review of a repair.
    pub fn receive(
        &mut self,
        body: &serde_json::Value,
        keys: &[crate::ssh::PublicKey],
        policy: &crate::approval::Policy,
        expected_state: Digest,
        roots: Option<Roots>,
        classify: impl Fn(&serde_json::Value) -> Option<crate::trust::Scope>,
    ) -> Result<(Acceptance, crate::approval::Pair)> {
        use crate::approval::{Error as SignatureError, Verifier};
        self.fresh()?;
        let v: Version =
            serde_json::from_value(body["candidate"].clone()).map_err(|_| Error::Inconsistent)?;
        if v.namespace_id != self.trust().namespace_id() || v.epoch != self.trust().epoch() {
            return Err(TrustError::WrongScope.into());
        }
        if !(1..1_u64 << 53).contains(&v.revision) {
            return Err(TrustError::Revision.into());
        }
        let publication: Digest =
            Sha256::digest(crate::jcs::canonicalize(body).map_err(|_| Error::Inconsistent)?).into();
        let verified = Verifier {
            trust: self.trust(),
            keys,
            policy,
        }
        .publication(body, classify);
        let link = match verified {
            Ok(link) => link,
            Err(error) => {
                if self.incident().is_none() && matches!(error, SignatureError::Unauthorized(_)) {
                    let mut next = self.state.clone();
                    next.trust.suspend_invalid();
                    next.incident = Some(Incident {
                        reason: Pause::Invalid,
                        observed: Head {
                            revision: v.revision,
                            digest: publication,
                        },
                    });
                    self.save(next, "invalid-signatures", Some(publication))?;
                }
                return Err(error.into());
            }
        };
        let evidence = link.evidence();
        let cp = &body["checkpoint"];
        let directory = DirectoryHead {
            version: cp["revocationVersion"]
                .as_u64()
                .ok_or(Error::Inconsistent)?,
            digest: decode(&cp["revocationDigest"])?,
        };
        let mut preview = self.trust().clone();
        let repair = body["commit"].get("repair");
        if repair.is_none() && preview.accept(&evidence, roots).is_err() {
            return self
                .accept(&evidence, roots, publication, directory)
                .map(|a| (a, link.reports));
        }
        let expected_authority =
            crate::evidence::commitment(&preview, keys).map_err(|_| TrustError::MissingHistory)?;
        if decode(&cp["stateDigest"])? != expected_state
            || decode(&cp["authorityDigest"])? != expected_authority
        {
            if self.incident().is_none() {
                let mut next = self.state.clone();
                next.trust.suspend_invalid();
                next.incident = Some(Incident {
                    reason: Pause::Invalid,
                    observed: Head {
                        revision: v.revision,
                        digest: publication,
                    },
                });
                self.save(next, "invalid-commitment", Some(publication))?;
            }
            return Err(Error::Inconsistent);
        }
        let outcome = if let Some(fields) = repair {
            self.accept_repair(&Repair {
                parent: Head {
                    revision: fields["parentRevision"]
                        .as_u64()
                        .ok_or(Error::Inconsistent)?,
                    digest: decode(&fields["parentDigest"])?,
                },
                observed: Head {
                    revision: v.revision - 1,
                    digest: decode(&fields["observedDigest"])?,
                },
                evidence: &evidence,
                publication,
                directory,
            })?;
            Acceptance::SignedPublication
        } else {
            self.accept(&evidence, roots, publication, directory)?
        };
        Ok((outcome, link.reports))
    }

    /// Lower-level transition for an independently verified statement pair.
    /// All digests and the directory commitment must belong to that pair.
    pub fn accept(
        &mut self,
        evidence: &Evidence<'_>,
        roots: Option<Roots>,
        publication: Digest,
        directory: DirectoryHead,
    ) -> Result<Acceptance> {
        self.fresh()?;
        if self.incident().is_some_and(|i| i.reason != Pause::Gap) {
            return Err(Error::Paused);
        }
        let mut next = self.state.clone();
        let decision = if self.trust().roots().is_some()
            && self
                .trust()
                .head()
                .is_some_and(|h| evidence.version.revision > h.revision + 1)
            && evidence.version.namespace_id == self.trust().namespace_id()
            && evidence.version.epoch == self.trust().epoch()
        {
            Err(TrustError::MissingHistory)
        } else {
            next.trust.accept(evidence, roots)
        };
        let observed = Head {
            revision: evidence.version.revision,
            digest: publication,
        };
        if decision.is_ok() {
            if let Err(reason) = self.coverage(directory) {
                return self.record(self.state.clone(), Err(reason), observed);
            }
            next.required = directory.version;
        }
        if decision.is_ok()
            && let Some(floor) = next.baseline
        {
            if observed.revision > floor.revision
                || (observed.revision == floor.revision && evidence.checkpoint != floor.digest)
            {
                return self.record(self.state.clone(), Err(TrustError::Fork), observed);
            }
            if observed.revision == floor.revision {
                next.baseline = None;
            }
        }
        self.record(next, decision, observed)
    }

    fn record(
        &mut self,
        mut next: State,
        decision: std::result::Result<Acceptance, TrustError>,
        observed: Head,
    ) -> Result<Acceptance> {
        let event = match decision {
            Ok(Acceptance::AlreadyAccepted) => {
                self.fresh()?;
                return Ok(Acceptance::AlreadyAccepted);
            }
            Ok(_) => {
                if matches!(decision, Ok(Acceptance::Genesis)) {
                    next.genesis = Some(BranchId::from_trust(&next.trust)?);
                }
                next.storage = Some(observed.digest);
                if next
                    .incident
                    .is_some_and(|i| observed.revision >= i.observed.revision)
                {
                    next.incident = None;
                }
                "accepted"
            }
            Err(TrustError::Review) => "review",
            Err(TrustError::WrongScope) => return Err(TrustError::WrongScope.into()),
            Err(reason) => {
                let reason = match reason {
                    TrustError::Rollback => Pause::Rollback,
                    TrustError::Fork => Pause::Fork,
                    TrustError::MissingHistory => Pause::Gap,
                    _ => Pause::Invalid,
                };
                next.incident = Some(Incident { reason, observed });
                "paused"
            }
        };
        self.save(next, event, Some(observed.digest))?;
        decision.map_err(Error::Trust)
    }

    /// Verify the exact commitment even if a later page is already local.
    fn coverage(&self, required: DirectoryHead) -> std::result::Result<(), TrustError> {
        if required.version < self.state.required {
            return Err(TrustError::Rollback);
        }
        let pos = usize::try_from(required.version).map_err(|_| TrustError::Revision)?;
        match self.state.directory.get(pos) {
            None => Err(TrustError::MissingHistory),
            Some(d) if *d != required.digest => Err(TrustError::Fork),
            _ => Ok(()),
        }
    }

    /// Idempotent delivery of an older verified denial is safe only when
    /// its exact digest is in this device's retained prefix.
    pub fn covers(&self, link: DirectoryHead) -> Result<bool> {
        self.fresh()?;
        let position = usize::try_from(link.version).map_err(|_| Error::Inconsistent)?;
        Ok(self.state.directory.get(position) == Some(&link.digest))
    }

    pub fn directory(&self) -> DirectoryHead {
        DirectoryHead {
            version: (self.state.directory.len() - 1) as u64,
            digest: *self.state.directory.last().expect("validated at open"),
        }
    }

    /// Extend one verified directory link, independently of manifest, cache
    /// state, suspension and synchronization filters. The verifier supplies
    /// the authenticated predecessor, resulting digest and local scope.
    pub fn record_revocation(
        &mut self,
        namespace: &str,
        previous: DirectoryHead,
        current: DirectoryHead,
        denial: Denial,
    ) -> Result<()> {
        self.fresh()?;
        if namespace != self.trust().namespace_id() {
            return Err(TrustError::WrongScope.into());
        }
        if previous != self.directory()
            || current.version != previous.version + 1
            || current.digest == previous.digest
        {
            return Err(Error::Stale);
        }
        let mut next = self.state.clone();
        next.denials.insert(denial);
        next.directory.push(current.digest);
        self.save(next, "revocation", Some(current.digest))
    }

    pub fn denials(&self) -> &BTreeSet<Denial> {
        &self.state.denials
    }

    /// Only a signed invalid successor with a known parent can use ordinary
    /// repair. Forks require separate branch reconciliation. Never advance to
    /// the unverified tip itself or allow repair to rotate authority.
    pub fn accept_repair(&mut self, repair: &Repair<'_>) -> Result<()> {
        self.fresh()?;
        let incident = self.incident().ok_or(Error::Stale)?;
        if incident.reason != Pause::Invalid
            || self.state.baseline.is_some()
            || incident.observed != repair.observed
            || Some(repair.parent) != self.trust().head()
            || repair.observed.revision <= repair.parent.revision
            || Some(repair.evidence.version.revision) != repair.observed.revision.checked_add(1)
            || repair.evidence.parent_digest != Some(repair.parent.digest)
        {
            return Err(Error::Stale);
        }
        self.coverage(repair.directory)?;
        let mut next = self.state.clone();
        next.trust = self.trust().repair(repair.evidence)?;
        next.required = repair.directory.version;
        next.storage = Some(repair.publication);
        next.incident = None;
        self.save(next, "repair", Some(repair.publication))
    }

    pub fn signing_basis(&self, observed: &Version, storage: Digest) -> Result<SigningBasis> {
        if !self.automatic()? {
            return Err(Error::Paused);
        }
        let head = self.trust().head().ok_or(Error::Inconsistent)?;
        if observed.namespace_id != self.trust().namespace_id()
            || observed.epoch != self.trust().epoch()
            || Some(storage) != self.state.storage
            || observed.revision != head.revision
            || head.revision + 1 >= 1_u64 << 53
        {
            return Err(Error::Stale);
        }
        Ok(SigningBasis {
            candidate: Version {
                revision: head.revision + 1,
                ..observed.clone()
            },
            parent: head.digest,
            storage,
            generation: self.generation,
        })
    }
    pub fn recheck(&self, basis: &SigningBasis, observed: &Version, storage: Digest) -> Result<()> {
        if &self.signing_basis(observed, storage)? == basis {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
}

/// Durable ownership and pending-delivery references at the recovery barrier.
/// Actual payloads and credential bindings remain in private workspace storage.
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalContinuity {
    pub mappings: BTreeMap<String, String>,
    pub unlinked: BTreeSet<String>,
    pub pending: BTreeMap<String, DeliveryHold>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryHold {
    Review,
    ReceiptOnly,
}

/// An authenticated API classification. Root and a selector covering every
/// existing record are both insufficient to initiate Namespace recovery.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Access {
    Root,
    FullAdmin,
    RestrictedAdmin,
    Write,
    Read,
}

/// The source high-water mark must be independently established before
/// continuing an Epoch. An arbitrary archive is never proof of completeness.
pub enum History {
    Complete,
    Incomplete { new_epoch: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BranchId {
    pub epoch: String,
    pub head: Head,
}
impl BranchId {
    fn from_trust(trust: &LocalTrust) -> Result<Self> {
        Ok(Self {
            epoch: trust.epoch().to_owned(),
            head: trust.head().ok_or(TrustError::MissingHistory)?,
        })
    }
}

/// Only a locally verified or manually accepted branch can seed a decision.
/// Do not serialize local authority as part of the portable recovery record.
pub struct Branch {
    storage: Digest,
    id: BranchId,
    trust: LocalTrust,
    genesis: Option<BranchId>,
    retired: BTreeSet<String>,
    denials: BTreeSet<Denial>,
    directory: Vec<Digest>,
}

/// The digest of the locally reconciled resource graph and the digest of the
/// difference report must be included in both review and signature inputs.
#[derive(Clone, Debug, Serialize)]
pub struct Resolution {
    pub state: Digest,
    pub differences: Digest,
}

#[derive(Debug, Serialize)]
struct Statement {
    candidate: Version,
    genesis: Option<BranchId>,
    selected: BranchId,
    covered: Vec<BranchId>,
    denials: BTreeSet<Denial>,
    directory: DirectoryHead,
    resolution: Resolution,
}

pub struct RecoveryPlan {
    statement: Statement,
    selected: Branch,
    digest: Digest,
}

impl RecoveryPlan {
    pub fn initiate(
        access: Access,
        history: History,
        selected: Branch,
        others: &[Branch],
        resolution: Resolution,
    ) -> Result<Self> {
        if access != Access::FullAdmin {
            return Err(TrustError::Unauthorized.into());
        }
        let mut covered = vec![selected.id.clone()];
        let mut denials = selected.denials.clone();
        let mut highest = selected.id.head.revision;
        // Only heads from the same affected Epoch can be numerically ordered.
        for branch in others {
            if branch.trust.namespace_id() != selected.trust.namespace_id()
                || branch.id.epoch != selected.id.epoch
            {
                return Err(TrustError::WrongScope.into());
            }
            if branch.genesis != selected.genesis {
                return Err(TrustError::Fork.into());
            }
            if !covered.contains(&branch.id) {
                covered.push(branch.id.clone());
            }
            highest = highest.max(branch.id.head.revision);
            denials.extend(&branch.denials);
        }
        let epoch = match history {
            History::Complete => selected.id.epoch.clone(),
            History::Incomplete { new_epoch } => {
                if new_epoch.is_empty()
                    || new_epoch == selected.id.epoch
                    || selected.retired.contains(&new_epoch)
                    || others.iter().any(|b| b.retired.contains(&new_epoch))
                {
                    return Err(TrustError::WrongScope.into());
                }
                new_epoch
            }
        };
        if highest + 1 >= 1_u64 << 53 {
            return Err(TrustError::Revision.into());
        }
        let statement = Statement {
            candidate: Version {
                namespace_id: selected.trust.namespace_id().to_owned(),
                epoch,
                revision: highest + 1,
            },
            genesis: selected.genesis.clone(),
            selected: selected.id.clone(),
            covered,
            denials,
            directory: DirectoryHead {
                version: (selected.directory.len() - 1) as u64,
                digest: *selected.directory.last().ok_or(Error::Inconsistent)?,
            },
            resolution,
        };
        let data = serde_json::to_value(&statement).map_err(|_| Error::Inconsistent)?;
        let digest =
            Sha256::digest(crate::jcs::canonicalize(&data).map_err(|_| Error::Inconsistent)?)
                .into();
        Ok(Self {
            selected,
            statement,
            digest,
        })
    }

    /// Public commitment carried in the Epoch Commit. Keep raw branch
    /// material, private mappings and local decisions off the wire.
    pub fn epoch_transition(&self) -> Result<serde_json::Value> {
        use serde_json::json;
        use std::fmt::Write;
        let hex = |bytes: Digest| {
            bytes
                .into_iter()
                .fold(String::with_capacity(64), |mut s, b| {
                    write!(s, "{b:02x}").unwrap();
                    s
                })
        };
        let observed_publication = self.selected.storage;
        let selected = self.selected();
        let signed = self.selected.trust.roots().is_some();
        if self.candidate().epoch == selected.epoch
            || self.covered().len() > 1024
            || (!signed && observed_publication != selected.head.digest)
        {
            return Err(Error::Inconsistent);
        }
        let covered: Vec<_> = self
            .covered()
            .iter()
            .map(|branch| json!({"revision":branch.head.revision,"digest":hex(branch.head.digest)}))
            .collect();
        Ok(
            json!({"incomplete":true,"previousEpoch":selected.epoch,"previousRevision":selected.head.revision,
            "previousDigest":hex(observed_publication),"previousCheckpoint":signed.then(||hex(selected.head.digest)),
            "revision":self.candidate().revision,"decisionDigest":hex(self.digest()),"covered":covered}),
        )
    }

    pub fn candidate(&self) -> &Version {
        &self.statement.candidate
    }
    pub fn selected(&self) -> &BranchId {
        &self.statement.selected
    }
    pub fn covered(&self) -> &[BranchId] {
        &self.statement.covered
    }
    pub fn denials(&self) -> &BTreeSet<Denial> {
        &self.statement.denials
    }
    pub fn resolution(&self) -> &Resolution {
        &self.statement.resolution
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }
}

/// Only construct after the verified Commit and its matching Checkpoint
/// bind the decision digest. The unsigned lane always requires local review.
pub struct Decision<'a> {
    pub digest: Digest,
    pub publication: Digest,
    pub evidence: Option<&'a Evidence<'a>>,
}

impl TrustStore {
    pub fn branch(&self) -> Result<Branch> {
        self.fresh()?;
        if self.state.baseline.is_some()
            || (self.trust().roots().is_none()
                && self.incident().is_some_and(|i| i.reason == Pause::Invalid))
            || self.trust().roots().is_some() != self.state.genesis.is_some()
        {
            return Err(TrustError::MissingHistory.into());
        }
        Ok(Branch {
            storage: self.state.storage.ok_or(Error::Inconsistent)?,
            id: BranchId::from_trust(self.trust())?,
            trust: self.trust().clone(),
            genesis: self.state.genesis.clone(),
            retired: self.state.retired_epochs.clone(),
            denials: self.denials().clone(),
            directory: self.state.directory.clone(),
        })
    }

    pub fn local(&self) -> &LocalContinuity {
        &self.state.local
    }

    /// Called at a common recovery boundary with the private workspace and
    /// outbox. A stale snapshot cannot erase an unlink or uncertain receipt.
    pub fn preserve(&mut self, local: LocalContinuity) -> Result<()> {
        let prior = self.local();
        if !prior.unlinked.is_subset(&local.unlinked)
            || local
                .unlinked
                .iter()
                .any(|key| local.mappings.contains_key(key))
            || prior.pending.iter().any(|(id, status)| {
                !local.pending.contains_key(id)
                    || (*status == DeliveryHold::ReceiptOnly
                        && local.pending.get(id) != Some(status))
            })
        {
            return Err(Error::Stale);
        }
        let mut next = self.state.clone();
        next.local = local;
        self.save(next, "preserve", None)
    }

    /// A planned transfer preserves the authenticated source head and Epoch.
    /// The caller verifies archive completeness and freezes the old writer.
    pub fn migration_baseline(&self, history: History, final_head: &BranchId) -> Result<Version> {
        self.fresh()?;
        if !matches!(history, History::Complete)
            || self.incident().is_some()
            || self.state.baseline.is_some()
            || &BranchId::from_trust(self.trust())? != final_head
        {
            return Err(Error::Stale);
        }
        Ok(Version {
            namespace_id: self.trust().namespace_id().into(),
            epoch: final_head.epoch.clone(),
            revision: final_head.head.revision,
        })
    }

    /// Reports are distinct from confirmed denials. Explicit scope approval
    /// belongs to the recipient, even after a manual unsigned recovery.
    pub fn reports(&self) -> &BTreeSet<Denial> {
        &self.state.reports
    }
    pub fn confirm_report(&mut self, denial: Denial) -> Result<()> {
        let mut next = self.state.clone();
        if !next.reports.remove(&denial) {
            return Err(Error::Stale);
        }
        next.denials.insert(denial);
        self.save(next, "confirm-report", None)
    }

    /// After schema validation and local graph reconciliation, bind the
    /// received wire statements to the exact reviewed recovery plan. No
    /// signer, authority or consent is accepted from the storage host.
    pub fn accept_epoch(
        &mut self,
        plan: &RecoveryPlan,
        publication: &serde_json::Value,
        keys: &[crate::ssh::PublicKey],
        policy: &crate::approval::Policy,
        confirmation: Option<Digest>,
    ) -> Result<()> {
        use serde_json::json;
        let commit = &publication["commit"];
        let target = plan.candidate();
        if publication["operation"] != "epoch"
            || publication["candidate"] != json!(target)
            || commit["transition"] != plan.epoch_transition()?
            || commit["epoch"] != target.epoch
            || commit["namespaceId"] != target.namespace_id
            || crate::merkle::commit_statement(commit).is_none()
        {
            return Err(Error::Inconsistent);
        }
        let cp = &publication["checkpoint"];
        let link = if plan.selected.trust.roots().is_some() {
            let verifier = crate::approval::Verifier {
                trust: &plan.selected.trust,
                keys,
                policy,
            };
            let link = verifier.epoch(publication, target)?;
            if decode(&cp["stateDigest"])? != plan.resolution().state
                || decode(&cp["authorityDigest"])?
                    != crate::evidence::commitment(&plan.selected.trust, keys)
                        .map_err(|_| TrustError::MissingHistory)?
                || cp["revocationVersion"] != plan.statement.directory.version
                || decode(&cp["revocationDigest"])? != plan.statement.directory.digest
            {
                return Err(Error::Inconsistent);
            }
            Some(link)
        } else {
            if publication.get("checkpoint") != Some(&serde_json::Value::Null)
                || commit["signatures"] != json!([])
            {
                return Err(TrustError::Downgrade.into());
            }
            None
        };
        let evidence = link.as_ref().map(|link| link.evidence());
        let decision = Decision {
            digest: plan.digest(),
            publication: Sha256::digest(
                crate::jcs::canonicalize(publication).map_err(|_| Error::Inconsistent)?,
            )
            .into(),
            evidence: evidence.as_ref(),
        };
        self.reconcile(plan, &decision, confirmation)
    }

    /// The review digest covers the selected and divergent heads, resulting
    /// content, differences, Epoch transition and permanent denials together.
    pub fn reconcile(
        &mut self,
        plan: &RecoveryPlan,
        decision: &Decision<'_>,
        confirmation: Option<Digest>,
    ) -> Result<()> {
        self.fresh()?;
        let statement = &plan.statement;
        let target = &statement.candidate;
        let current = BranchId::from_trust(self.trust())?;
        if target.namespace_id != self.trust().namespace_id()
            || current.epoch != statement.selected.epoch
            || self.state.retired_epochs.contains(&target.epoch)
        {
            return Err(TrustError::WrongScope.into());
        }
        if self.state.baseline.is_some()
            || (self.trust().roots().is_none()
                && self.incident().is_some_and(|i| i.reason == Pause::Invalid))
            || self.trust().roots().is_some() != decision.evidence.is_some()
            || self.state.genesis != statement.genesis
        {
            return Err(TrustError::Downgrade.into());
        }
        if decision.digest != plan.digest {
            return Err(Error::Stale);
        }
        let switched = target.epoch != current.epoch;
        let review = switched || current != statement.selected || decision.evidence.is_none();
        let mut next = self.state.clone();
        if !statement.covered.contains(&current) || (review && confirmation != Some(plan.digest)) {
            next.incident = Some(Incident {
                reason: Pause::Reconciliation,
                observed: Head {
                    revision: target.revision,
                    digest: decision.publication,
                },
            });
            self.save(next, "recovery-held", Some(plan.digest))?;
            return Err(if statement.covered.contains(&current) {
                TrustError::Review
            } else {
                TrustError::Fork
            }
            .into());
        }
        if let Some(e) = decision.evidence {
            if e.operation != crate::trust::Operation::Approve(crate::trust::Scope::Both)
                || !self.denials().is_subset(&statement.denials)
            {
                return Err(TrustError::Unauthorized.into());
            }
            // A foreign global report cannot widen this device's policy.
            for &denial in &statement.denials {
                if let Denial::Global(_) = denial
                    && !next.denials.contains(&denial)
                {
                    next.reports.insert(denial);
                } else {
                    next.denials.insert(denial);
                }
            }
        } else {
            next.reports
                .extend(statement.denials.difference(self.denials()));
        }
        next.trust = self.trust().recovered(
            &plan.selected.trust,
            target,
            decision.publication,
            decision.evidence,
        )?;
        if switched {
            next.retired_epochs.insert(current.epoch);
        }
        next.directory = plan.selected.directory.clone();
        next.required = statement.directory.version;
        next.storage = Some(decision.publication);
        next.incident = None;
        self.save(next, "reconciled", Some(plan.digest))
    }
}
