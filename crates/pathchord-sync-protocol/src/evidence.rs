//! Public evidence carried separately from scoped resources. An untrusted
//! host can transport keys but cannot confer authority by returning a key.
use crate::{
    jcs::canonicalize,
    merkle::commit_statement,
    offline::Version,
    ssh::{PublicKey, Purpose},
    trust::{Acceptance, Digest, Evidence, Fingerprint, Head, LocalTrust, Operation, Roots, Scope},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

fn key(v: &Value) -> Option<PublicKey> {
    let raw = v.as_str()?;
    let key = PublicKey::parse(raw).ok()?;
    (key.as_str() == raw).then_some(key)
}
fn optional_key(v: &Value) -> Option<Option<Fingerprint>> {
    if v.is_null() {
        Some(None)
    } else {
        Some(Some(key(v)?.fingerprint()))
    }
}
fn shape(v: &Value, fields: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k)))
}

/// Decode dedicated actions only. Unknown or mixed operations must never
/// inherit the caller's ordinary configuration signing policy.
pub fn operation(commit: &Value) -> Option<Operation> {
    if !commit.get("changes")?.as_array()?.is_empty()
        || ["authority", "genesis", "revocation", "repair"]
            .iter()
            .filter(|k| commit.get(**k).is_some())
            .count()
            != 1
    {
        return None;
    }
    if let Some(g) = commit.get("genesis") {
        if !shape(g, &["owner", "recoveryKey", "previous"]) {
            return None;
        }
        let roots = Roots {
            owner: key(&g["owner"])?.fingerprint(),
            recovery: optional_key(&g["recoveryKey"])?,
        };
        return (roots.recovery != Some(roots.owner)).then_some(Operation::Genesis(roots));
    }
    if let Some(r) = commit.get("revocation") {
        return (shape(r, &["type", "fingerprint", "scope"])
            && r["type"] == "compromise"
            && matches!(r["scope"].as_str(), Some("namespace" | "global"))
            && URL_SAFE_NO_PAD
                .decode(r["fingerprint"].as_str()?)
                .ok()?
                .len()
                == 32)
            .then_some(Operation::Approve(Scope::Device));
    }
    let a = commit.get("authority")?;
    let simple = shape(a, &["type", "key"]);
    let signer = || key(&a["key"]).map(|k| k.fingerprint());
    Some(match a["type"].as_str()? {
        "grant" if shape(a, &["type", "key", "scope"]) => Operation::GrantAdmin {
            key: signer()?,
            scope: match a["scope"].as_str()? {
                "configuration" => Scope::Configuration,
                "device" => Scope::Device,
                "both" => Scope::Both,
                _ => return None,
            },
        },
        "withdraw" if simple => Operation::RemoveAdmin(signer()?),
        "rotate" if simple => Operation::RotateOwner(signer()?),
        "recoverOwner" if shape(a, &["type", "key", "clearAdmins"]) => Operation::RecoverOwner {
            owner: signer()?,
            clear_admins: a["clearAdmins"].as_bool()?,
        },
        "setRecovery" if simple => Operation::SetRecovery(optional_key(&a["key"])?),
        _ => return None,
    })
}

use crate::approval::{Diagnostic, Policy, verify};
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("verification material incomplete")]
    Missing,
    #[error("evidence does not match its signed statement")]
    Invalid,
    #[error("source access lost")]
    Access,
    #[error("local fingerprint confirmation required")]
    Deferred,
    #[error("initial publication did not commit")]
    NotCommitted,
    #[error("trusted original differs")]
    Replacement,
    #[error("explicit recovery review required")]
    Recovery,
}
type Result<T> = std::result::Result<T, Error>;

fn hash(value: &Value) -> Result<Digest> {
    Ok(Sha256::digest(canonicalize(value).map_err(|_| Error::Invalid)?).into())
}
fn hex(bytes: Digest) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}
fn decode(v: &Value) -> Result<Digest> {
    let s = v
        .as_str()
        .filter(|s| s.len() == 64 && s.is_ascii())
        .ok_or(Error::Invalid)?;
    let mut result = [0; 32];
    for (i, b) in result.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
    }
    if hex(result) != s {
        return Err(Error::Invalid);
    }
    Ok(result)
}
fn baseline(previous: &Value) -> Result<Option<Head>> {
    if previous.is_null() {
        return Ok(None);
    }
    if !shape(previous, &["revision", "digest"]) {
        return Err(Error::Invalid);
    }
    Ok(Some(Head {
        revision: previous["revision"].as_u64().ok_or(Error::Invalid)?,
        digest: decode(&previous["digest"])?,
    }))
}
fn unsigned_checkpoint(cp: &Value) -> Result<Value> {
    let mut statement = cp.clone();
    statement
        .as_object_mut()
        .and_then(|v| v.remove("signatures"))
        .ok_or(Error::Missing)?;
    Ok(statement)
}
fn version(v: &Value) -> Result<Version> {
    serde_json::from_value(v.clone()).map_err(|_| Error::Invalid)
}

/// A retained digest of the *entire* accepted publication, including its
/// original signatures, prevents substituting a regenerated initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Original {
    pub version: Version,
    pub digest: Digest,
    pub roots: Roots,
}
impl Original {
    pub fn verify_copy(&self, body: &Value, policy: &Policy) -> Result<()> {
        if hash(body)? != self.digest {
            return Err(Error::Replacement);
        }
        let mut local = LocalTrust::new(
            self.version.namespace_id.clone(),
            self.version.epoch.clone(),
        );
        let checked = initialize(&mut local, Some(body), true, Some(self.roots), policy)?;
        if checked != *self {
            return Err(Error::Replacement);
        }
        Ok(())
    }
}

fn check_initialization(
    trust: &mut LocalTrust,
    body: Option<&Value>,
    committed: bool,
    confirmed: Option<Roots>,
    policy: &Policy,
) -> Result<Original> {
    if !committed {
        return Err(Error::NotCommitted);
    }
    let body = body.ok_or(Error::Missing)?;
    let v = version(&body["candidate"])?;
    let c = &body["commit"];
    let cp = &body["checkpoint"];
    if cp.is_null() || c.is_null() {
        return Err(Error::Missing);
    }
    let Some(Operation::Genesis(roots)) = operation(c) else {
        return Err(Error::Invalid);
    };
    let previous = baseline(&c["genesis"]["previous"])?;
    let statement = commit_statement(c).ok_or(Error::Invalid)?;
    let owner = key(&c["genesis"]["owner"]).ok_or(Error::Invalid)?;
    let authority =
        json!({"owner":c["genesis"]["owner"],"recoveryKey":c["genesis"]["recoveryKey"]});
    if body["operation"] != "genesis"
        || v.namespace_id != trust.namespace_id()
        || v.epoch != trust.epoch()
        || c["namespaceId"] != v.namespace_id
        || c["epoch"] != v.epoch
        || c["commitId"] != cp["commitId"]
        || version(cp)? != v
        || cp["genesis"] != c["genesis"]
        || cp["root"] != statement["root"]
        || cp.get("parentDigest") != Some(&Value::Null)
        || decode(&cp["authorityDigest"])? != hash(&authority)?
        || previous.is_none() != (v.revision == 1)
        || previous.is_some_and(|p| p.revision.checked_add(1) != Some(v.revision))
    {
        return Err(Error::Invalid);
    }
    let checkpoint = unsigned_checkpoint(cp)?;
    let a = verify(
        Purpose::Commit,
        &statement,
        &c["signatures"],
        std::slice::from_ref(&owner),
        policy,
    )
    .map_err(|_| Error::Invalid)?;
    let b = verify(
        Purpose::Checkpoint,
        &checkpoint,
        &cp["signatures"],
        &[owner],
        policy,
    )
    .map_err(|_| Error::Invalid)?;
    if !a.signers.contains(&roots.owner) || !b.signers.contains(&roots.owner) {
        trust.suspend_invalid();
        return Err(Error::Invalid);
    }
    let digest = hash(body)?;
    let evidence = Evidence {
        version: &v,
        checkpoint: hash(&checkpoint)?,
        parent_digest: None,
        unsigned_base: previous,
        operation: Operation::Genesis(roots),
        commit_signers: &a.signers,
        checkpoint_signers: &b.signers,
    };
    match trust.accept(&evidence, confirmed) {
        Ok(Acceptance::Genesis | Acceptance::AlreadyAccepted) if trust.roots() == Some(roots) => {
            Ok(Original {
                version: v,
                digest,
                roots,
            })
        }
        Err(crate::trust::Error::Review) => Err(Error::Deferred),
        Err(crate::trust::Error::MissingHistory) => Err(Error::Missing),
        _ => Err(Error::Invalid),
    }
}

pub fn initialize(
    trust: &mut LocalTrust,
    body: Option<&Value>,
    committed: bool,
    confirmed: Option<Roots>,
    policy: &Policy,
) -> Result<Original> {
    let result = check_initialization(trust, body, committed, confirmed, policy);
    if matches!(result, Err(Error::Invalid)) {
        trust.suspend_invalid();
    }
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Checkpoints,
    Authority,
    Revocations,
}
impl View {
    pub fn path(self) -> &'static str {
        match self {
            Self::Checkpoints => "checkpoints",
            Self::Authority => "trust-evidence",
            Self::Revocations => "revocations",
        }
    }
}

/// An all-or-nothing fetch for a late reader. No result is returned on
/// interruption. Cursors are private to each endpoint and source.
pub struct Pages {
    checkpoints: Vec<Value>,
    actions: BTreeMap<u64, Value>,
    denials: Vec<Value>,
    directory: (u64, Digest),
}
impl Pages {
    pub fn fetch(
        namespace: &str,
        epoch: &str,
        mut get: impl FnMut(View, Option<&str>) -> Result<Value>,
    ) -> Result<Self> {
        let mut checkpoints = vec![];
        let mut actions = BTreeMap::new();
        let mut denials = vec![];
        let mut directory = None;
        for view in [View::Revocations, View::Authority, View::Checkpoints] {
            let mut cursor = None;
            let mut seen = BTreeSet::new();
            loop {
                let mut page = get(view, cursor.as_deref())?;
                if page["namespaceId"] != namespace || page["epoch"] != epoch {
                    return Err(Error::Invalid);
                }
                if view == View::Revocations {
                    let d = (
                        page["directoryVersion"].as_u64().ok_or(Error::Missing)?,
                        decode(&page["directoryDigest"])?,
                    );
                    if directory.replace(d).is_some_and(|prev| prev != d) {
                        return Err(Error::Missing);
                    }
                }
                let items = page["items"]
                    .as_array_mut()
                    .filter(|a| a.len() <= 100)
                    .ok_or(Error::Missing)?;
                let empty = items.is_empty();
                for item in items.drain(..) {
                    match view {
                        View::Checkpoints => checkpoints.push(item),
                        View::Authority => {
                            let rev = version(&item["version"])?.revision;
                            if actions.insert(rev, item).is_some() {
                                return Err(Error::Invalid);
                            }
                        }
                        View::Revocations => denials.push(item),
                    }
                }
                match page.get("nextCursor") {
                    Some(Value::Null) => break,
                    Some(Value::String(s))
                        if !empty && !s.is_empty() && s.len() <= 2048 && seen.insert(s.clone()) =>
                    {
                        cursor = Some(s.clone())
                    }
                    _ => return Err(Error::Missing),
                }
            }
        }
        Ok(Self {
            checkpoints,
            actions,
            denials,
            directory: directory.ok_or(Error::Missing)?,
        })
    }
}

/// Validated public succession only. Hidden ordinary checkpoints establish
/// continuity but confer no approval on any resource.
pub struct Chain {
    verified_denials: Vec<VerifiedDenial>,
    pub head: Head,
    pub roots: Roots,
    pub keys: Vec<PublicKey>,
    pub denials: BTreeSet<(Digest, String)>,
    pub diagnostics: Vec<(u64, Purpose, Diagnostic)>,
}
fn check_signers(
    purpose: Purpose,
    value: &Value,
    sigs: &Value,
    keys: &[PublicKey],
    policy: &Policy,
    chain: &mut Chain,
    revision: u64,
) -> Result<Vec<Fingerprint>> {
    let report = verify(purpose, value, sigs, keys, policy).map_err(|_| Error::Invalid)?;
    chain.diagnostics.extend(
        report
            .diagnostics
            .into_iter()
            .map(|d| (revision, purpose, d)),
    );
    if report.signers.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(report.signers)
}
pub fn commitment(trust: &LocalTrust, keys: &[PublicKey]) -> Result<Digest> {
    let roots = trust.roots().ok_or(Error::Missing)?;
    let raw = |fp| {
        keys.iter()
            .find(|k| k.fingerprint() == fp)
            .map(|k| k.as_str())
            .ok_or(Error::Missing)
    };
    let mut value =
        json!({"owner":raw(roots.owner)?,"recoveryKey":roots.recovery.map(raw).transpose()?});
    let mut admins = BTreeMap::new();
    for (fingerprint, scope) in trust.admins() {
        admins.insert(
            raw(*fingerprint)?,
            match scope {
                Scope::Configuration => "configuration",
                Scope::Device => "device",
                Scope::Both => "both",
            },
        );
    }
    if !admins.is_empty() {
        value["admins"] = json!(admins);
    }
    hash(&value)
}

/// A directory link checked against its own Commit, Checkpoint and preceding
/// authority. There is no public constructor or wire deserializer.
pub struct VerifiedDenial {
    baseline: Option<Head>,
    version: Version,
    fingerprint: Fingerprint,
    global: bool,
    previous: crate::recovery::DirectoryHead,
    current: crate::recovery::DirectoryHead,
}
impl Chain {
    pub fn verified_denials(&self) -> &[VerifiedDenial] {
        &self.verified_denials
    }
}
impl VerifiedDenial {
    pub fn baseline(&self) -> Option<Head> {
        self.baseline
    }
    pub fn version(&self) -> &Version {
        &self.version
    }
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }
    pub fn global_requested(&self) -> bool {
        self.global
    }
    pub fn previous(&self) -> crate::recovery::DirectoryHead {
        self.previous
    }
    pub fn current(&self) -> crate::recovery::DirectoryHead {
        self.current
    }
}

impl Pages {
    /// Verify from independently confirmed roots, honoring any existing floor.
    /// Do not replace an established local state with this temporary bootstrap.
    pub fn verify(
        mut self,
        namespace: &str,
        epoch: &str,
        confirmed: Roots,
        floor: Option<Head>,
        policy: &Policy,
    ) -> Result<Chain> {
        let mut trust = LocalTrust::new(namespace.into(), epoch.into());
        let mut keys = vec![];
        let mut chain = Chain {
            verified_denials: Vec::new(),
            head: Head {
                revision: 0,
                digest: [0; 32],
            },
            roots: confirmed,
            keys: vec![],
            denials: BTreeSet::new(),
            diagnostics: vec![],
        };
        let mut directory = (0, hash(&json!([]))?);
        let mut seen_floor = floor.is_none();
        let mut denials = self.denials.into_iter().peekable();
        for cp in self.checkpoints {
            let v = version(&cp)?;
            let rev = v.revision;
            if v.namespace_id != namespace
                || v.epoch != epoch
                || rev == 0
                || (chain.head.revision != 0 && chain.head.revision + 1 != rev)
            {
                return Err(Error::Missing);
            }
            let mut action = self.actions.remove(&rev);
            let mut denial = None;
            let mut previous = directory;
            while let Some(item) = denials.peek() {
                let at = version(&item["version"])?;
                if at.namespace_id != namespace || at.epoch != epoch {
                    return Err(Error::Recovery);
                }
                if at.revision > rev {
                    break;
                }
                let item = denials.next().ok_or(Error::Missing)?;
                if at.revision < rev && chain.head.revision != 0 {
                    return Err(Error::Missing);
                }
                let r = json!({"type":item["type"],"fingerprint":item["fingerprint"],"scope":item["scope"]});
                previous = directory;
                directory = (
                    directory.0 + 1,
                    hash(
                        &json!({"previous":hex(directory.1),"version":at,"commitId":item["commitId"],"revocation":r}),
                    )?,
                );
                // Earlier unsigned reports contribute to the baseline digest only.
                if at.revision == rev {
                    if action.is_some() {
                        return Err(Error::Invalid);
                    }
                    let fp: Digest = URL_SAFE_NO_PAD
                        .decode(r["fingerprint"].as_str().ok_or(Error::Invalid)?)
                        .map_err(|_| Error::Invalid)?
                        .try_into()
                        .map_err(|_| Error::Invalid)?;
                    denial = Some((fp, r["scope"].as_str().ok_or(Error::Invalid)?.to_owned()));
                    action = Some(
                        json!({"version":at,"commitId":item["commitId"],"revocation":r,"signatures":item["signatures"]}),
                    );
                }
            }
            if cp["revocationVersion"] != directory.0
                || decode(&cp["revocationDigest"])? != directory.1
            {
                return Err(Error::Missing);
            }
            let checkpoint = unsigned_checkpoint(&cp)?;
            let parent = if cp["parentDigest"].is_null() {
                None
            } else {
                Some(decode(&cp["parentDigest"])?)
            };
            let mut base = None;
            let mut introduced = vec![];
            let mut operation_and_signers = None;
            if let Some(item) = action {
                if version(&item["version"])? != v || item["commitId"] != cp["commitId"] {
                    return Err(Error::Invalid);
                }
                if item.get("repair").is_some() {
                    return Err(Error::Recovery);
                }
                let mut commit = json!({"namespaceId":namespace,"epoch":epoch,"commitId":item["commitId"],"changes":[],"signatures":item["signatures"]});
                for field in ["genesis", "authority", "revocation"] {
                    if let Some(value) = item.get(field) {
                        commit[field] = value.clone();
                    }
                }
                let op = operation(&commit).ok_or(Error::Invalid)?;
                let statement = commit_statement(&commit).ok_or(Error::Invalid)?;
                if statement["root"] != cp["root"]
                    || (denial.is_none() && decode(&item["digest"])? != hash(&statement)?)
                {
                    return Err(Error::Invalid);
                }
                if let Operation::Genesis(roots) = op {
                    if roots != confirmed {
                        return Err(Error::Deferred);
                    }
                    if !keys.is_empty() || cp["genesis"] != item["genesis"] {
                        return Err(Error::Invalid);
                    }
                    base = baseline(&item["genesis"]["previous"])?;
                    if base.map_or(0, |h| h.revision).checked_add(1) != Some(rev) {
                        return Err(Error::Invalid);
                    }
                    keys.push(key(&item["genesis"]["owner"]).ok_or(Error::Invalid)?);
                    if let Some(k) = key(&item["genesis"]["recoveryKey"]) {
                        keys.push(k);
                    }
                } else if let Some(k) = key(&item["authority"]["key"]) {
                    introduced.push(k);
                }
                let signers = check_signers(
                    Purpose::Commit,
                    &statement,
                    &item["signatures"],
                    &keys,
                    policy,
                    &mut chain,
                    rev,
                )?;
                operation_and_signers = Some((op, signers));
            }
            if keys.is_empty() {
                return Err(Error::Missing);
            }
            if chain.head.revision != 0 && cp.get("genesis").is_some() {
                return Err(Error::Invalid);
            }
            let checkpoint_signers = check_signers(
                Purpose::Checkpoint,
                &checkpoint,
                &cp["signatures"],
                &keys,
                policy,
                &mut chain,
                rev,
            )?;
            let digest = hash(&checkpoint)?;
            if let Some((op, signers)) = operation_and_signers {
                let evidence = Evidence {
                    version: &v,
                    checkpoint: digest,
                    parent_digest: parent,
                    unsigned_base: base,
                    operation: op,
                    commit_signers: &signers,
                    checkpoint_signers: &checkpoint_signers,
                };
                trust
                    .accept(&evidence, Some(confirmed))
                    .map_err(|_| Error::Invalid)?;
                for k in introduced {
                    if !keys.contains(&k) {
                        keys.push(k)
                    }
                }
                if let Some(entry) = denial {
                    let head =
                        |(version, digest)| crate::recovery::DirectoryHead { version, digest };
                    chain.verified_denials.push(VerifiedDenial {
                        baseline: floor,
                        version: v.clone(),
                        fingerprint: Fingerprint(entry.0),
                        global: entry.1 == "global",
                        previous: head(previous),
                        current: head(directory),
                    });
                    chain.denials.insert(entry);
                }
            } else {
                // No hidden leaf, scope or batch count is inferred. This only
                // links a parent for the next public action.
                trust
                    .link_opaque(&v, digest, parent, &checkpoint_signers)
                    .map_err(|_| Error::Invalid)?;
            }
            if commitment(&trust, &keys)? != decode(&cp["authorityDigest"])? {
                return Err(Error::Invalid);
            }
            chain.head = trust.head().ok_or(Error::Missing)?;
            seen_floor |= floor == Some(chain.head);
        }
        if !seen_floor
            || directory != self.directory
            || denials.next().is_some()
            || !self.actions.is_empty()
        {
            return Err(Error::Missing);
        }
        chain.roots = trust.roots().ok_or(Error::Missing)?;
        chain.keys = keys;
        Ok(chain)
    }
}
