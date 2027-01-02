//! Verification of complete v1 archives and *separate* reconstruction of
//! surviving evidence. A reconstructed history can never be uploaded as a
//! complete migration. No authority or credential is imported by this module.
use super::{Error, Result, commitment, hash, uuid};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pathchord_sync_protocol::{
    jcs::{canonicalize, parse_strict},
    merkle::commit_statement,
    offline::Version,
    recovery::{Access, BranchId, DirectoryHead, History, TrustStore},
    segments::{Descriptor, manifest},
    trust::Head,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(Value::as_str).ok_or(Error::Archive)
}
fn number(v: &Value, key: &str) -> Result<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n < 1 << 53)
        .ok_or(Error::Archive)
}
fn parse(v: &Value, key: &str) -> Result<Value> {
    parse_strict(string(v, key)?).map_err(|_| Error::Archive)
}
fn fields(v: &Value, names: &[&str]) -> Result<()> {
    if !v
        .as_object()
        .is_some_and(|o| o.len() == names.len() && names.iter().all(|n| o.contains_key(*n)))
    {
        return Err(Error::Archive);
    }
    Ok(())
}
fn hex(digest: [u8; 32]) -> String {
    digest.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

type Identity = (String, String, u64);
/// Each identity may retain several conflicting canonical records. Equal
/// payloads in separate Epochs, or differing receipts at the same Revision,
/// never collapse into one history entry.
#[derive(Default)]
pub struct Reconstruction {
    publications: BTreeMap<Identity, BTreeMap<[u8; 32], Value>>,
    resources: BTreeMap<(Identity, String), BTreeSet<[u8; 32]>>,
    pending: BTreeMap<(String, String, String), BTreeMap<[u8; 32], Value>>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addition {
    New,
    Duplicate,
    Conflict,
}
fn insert(bucket: &mut BTreeMap<[u8; 32], Value>, value: Value) -> Result<Addition> {
    let d = commitment(&value)?;
    if bucket.contains_key(&d) {
        return Ok(Addition::Duplicate);
    }
    bucket.insert(d, value);
    Ok(if bucket.len() == 1 {
        Addition::New
    } else {
        Addition::Conflict
    })
}
fn identity(v: &Value) -> Result<Identity> {
    let ns = string(v, "namespaceId")?;
    let epoch = string(v, "epoch")?;
    let revision = number(v, "revision")?;
    if !uuid(ns) || !uuid(epoch) || revision == 0 {
        return Err(Error::Archive);
    }
    Ok((ns.to_owned(), epoch.to_owned(), revision))
}
impl Reconstruction {
    /// Retain an entire received evidence package, including its receipt,
    /// checkpoint, signatures and attachments. Acceptance is a later review.
    pub fn observe(&mut self, record: &Value) -> Result<Addition> {
        let body = &record["body"];
        let id = identity(&body["candidate"])?;
        let commit = &body["commit"];
        if commit["namespaceId"] != id.0
            || commit["epoch"] != id.1
            || !uuid(string(commit, "commitId")?)
        {
            return Err(Error::Archive);
        }
        let mut members = BTreeSet::new();
        for change in commit["changes"].as_array().ok_or(Error::Archive)? {
            let resource = string(change, "resourceId")?;
            if !uuid(resource) || !members.insert(resource.to_owned()) {
                return Err(Error::Archive);
            }
        }
        let d = commitment(record)?;
        let result = insert(
            self.publications.entry(id.clone()).or_default(),
            record.clone(),
        )?;
        for resource in members {
            self.resources
                .entry((id.clone(), resource))
                .or_default()
                .insert(d);
        }
        Ok(result)
    }
    pub fn draft(&mut self, commit: &Value) -> Result<Addition> {
        if commit.get("revision").is_some() {
            return Err(Error::Archive);
        }
        let (ns, epoch, id) = (
            string(commit, "namespaceId")?,
            string(commit, "epoch")?,
            string(commit, "commitId")?,
        );
        if ![ns, epoch, id].iter().all(|s| uuid(s)) {
            return Err(Error::Archive);
        }
        insert(
            self.pending
                .entry((ns.into(), epoch.into(), id.into()))
                .or_default(),
            commit.clone(),
        )
    }
    pub fn alternatives(&self, version: &Version, resource: &str) -> Vec<&Value> {
        let id = (
            version.namespace_id.clone(),
            version.epoch.clone(),
            version.revision,
        );
        let Some(bucket) = self.publications.get(&id) else {
            return Vec::new();
        };
        self.resources
            .get(&(id, resource.into()))
            .into_iter()
            .flatten()
            .filter_map(|d| bucket.get(d))
            .collect()
    }
    pub fn drafts(&self, ns: &str, epoch: &str, id: &str) -> Vec<&Value> {
        self.pending
            .get(&(ns.into(), epoch.into(), id.into()))
            .into_iter()
            .flat_map(|bucket| bucket.values())
            .collect()
    }
    pub fn conflicts(&self) -> usize {
        self.publications
            .values()
            .chain(self.pending.values())
            .filter(|variants| variants.len() > 1)
            .count()
    }
}

/// The authenticating client checks whether the retained records match this
/// independently established terminal head. An archive alone is insufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalHead {
    pub version: Version,
    pub publication: Option<[u8; 32]>,
    pub checkpoint: Option<[u8; 32]>,
    pub denials: u64,
}

/// No Debug or Serialize implementation. Chunks can contain old passwords.
pub struct Complete {
    terminal: FinalHead,
    directory: DirectoryHead,
    manifest: Value,
    bytes: Vec<Vec<u8>>,
    pub pruned: usize,
}
impl Complete {
    /// Decode the Web console's JSON wrapper. Chunks are hashed as bytes
    /// before decoding, because a boundary may split a Unicode code point.
    /// verify receives every intact publication in Epoch order. It must
    /// independently approve signature authority, roots and state digests.
    pub fn verify(
        wrapper: &Value,
        expected: &FinalHead,
        mut verify: impl FnMut(&Value) -> bool,
    ) -> Result<Self> {
        fields(wrapper, &["archive", "chunks"])?;
        let manifest = &wrapper["archive"];
        fields(
            manifest,
            &["namespaceId", "epoch", "complete", "digest", "chunks"],
        )?;
        let head = &expected.version;
        if manifest["complete"] != true
            || manifest["namespaceId"] != head.namespace_id
            || manifest["epoch"] != head.epoch
            || !uuid(&head.namespace_id)
            || !uuid(&head.epoch)
        {
            return Err(Error::Archive);
        }
        let mut unsigned = manifest.clone();
        unsigned
            .as_object_mut()
            .ok_or(Error::Archive)?
            .remove("digest");
        if hex(commitment(&unsigned)?) != manifest["digest"] {
            return Err(Error::Archive);
        }
        let chunks = wrapper["chunks"].as_array().ok_or(Error::Archive)?;
        let hashes = manifest["chunks"].as_array().ok_or(Error::Archive)?;
        if chunks.is_empty() || chunks.len() != hashes.len() {
            return Err(Error::Archive);
        }
        let mut data = Vec::new();
        let mut partial = Vec::new();
        let mut check = Inventory::default();
        for (chunk, hash_value) in chunks.iter().zip(hashes) {
            let encoded = chunk
                .as_str()
                .filter(|s| s.len() <= 1_398_104)
                .ok_or(Error::Archive)?;
            let raw = STANDARD.decode(encoded).map_err(|_| Error::Archive)?;
            if raw.is_empty() || raw.len() > 1024 * 1024 || hex(hash(&raw)) != *hash_value {
                return Err(Error::Archive);
            }
            for line in raw.split_inclusive(|b| *b == b'\n') {
                partial.extend_from_slice(line);
                if partial.len() > 14 * 1024 * 1024 {
                    return Err(Error::Archive);
                }
                if partial.last() != Some(&b'\n') {
                    continue;
                }
                partial.pop();
                let row = parse_strict(std::str::from_utf8(&partial).map_err(|_| Error::Archive)?)
                    .map_err(|_| Error::Archive)?;
                if canonicalize(&row).map_err(|_| Error::Archive)? != partial {
                    return Err(Error::Archive);
                }
                check.row(row, expected, &mut verify)?;
                partial.clear();
            }
            data.push(raw);
        }
        if !partial.is_empty() {
            return Err(Error::Archive);
        }
        check.finish(expected)?;
        Ok(Self {
            terminal: expected.clone(),
            directory: DirectoryHead {
                version: check.position,
                digest: check.directory.unwrap_or(DirectoryHead::default().digest),
            },
            manifest: manifest.clone(),
            bytes: data,
            pruned: check.pruned,
        })
    }

    /// Compare the complete, independently verified destination inventory
    /// against the final export from the quiesced writer. Equal revision
    /// numbers alone do not cover proposals, receipts or permanent denials.
    /// The caller holds the device recovery boundary and supplies a fresh
    /// observation of the old writer. Queued payloads retain their own holds.
    pub fn reconcile_destination(
        &self,
        db: &rusqlite::Connection,
        settings: &crate::source::Settings,
        token: &str,
        trust: &TrustStore,
        old_writer: &FinalHead,
        destination: &Complete,
    ) -> Result<()> {
        let version = &self.terminal.version;
        if old_writer != &self.terminal
            || destination.terminal != self.terminal
            || destination.directory != self.directory
            || self
                .bytes
                .iter()
                .flatten()
                .ne(destination.bytes.iter().flatten())
            || trust.directory() != self.directory
            || trust.trust().roots().is_some() != self.terminal.checkpoint.is_some()
        {
            return Err(Error::History);
        }
        let branch = BranchId {
            epoch: version.epoch.clone(),
            head: Head {
                revision: version.revision,
                digest: self
                    .terminal
                    .checkpoint
                    .or(self.terminal.publication)
                    .ok_or(Error::History)?,
            },
        };
        let accepted = trust
            .migration_baseline(History::Complete, &branch)
            .map_err(|_| Error::History)?;
        if &accepted != version || settings.namespace_id != version.namespace_id {
            return Err(Error::History);
        }
        super::reconcile(db, settings, &version.epoch, token, version, true)
    }

    /// Confirmation of export on the source is never proof of consent to
    /// transfer bytes to this destination. Recheck immediately before I/O.
    pub fn transfer(
        &self,
        origin: &str,
        access: Access,
        approve: impl FnOnce(&str, &str) -> bool,
        mut send: impl FnMut(&Value, usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let host = url::Url::parse(origin).map_err(|_| Error::Destination)?;
        if access != Access::FullAdmin
            || host.scheme() != "https"
            || host.origin().ascii_serialization() != origin
        {
            return Err(Error::Destination);
        }
        if !approve(
            origin,
            "The full archive may contain subscriptions, credentials, historical and pending data.",
        ) {
            return Err(Error::Review);
        }
        for (index, chunk) in self.bytes.iter().enumerate() {
            send(&self.manifest, index, chunk)?;
        }
        Ok(())
    }
}

type ResourceEvidence = (u64, String, [u8; 32]);

#[derive(Default)]
struct Inventory {
    declared: bool,
    revision: u64,
    tip: Option<[u8; 32]>,
    checkpoint: Option<[u8; 32]>,
    epoch: Option<String>,
    epochs: BTreeSet<String>,
    segments: BTreeMap<String, (Vec<Descriptor>, Vec<Value>)>,
    archived: BTreeMap<(String, String), ResourceEvidence>,
    carried: BTreeMap<String, [u8; 32]>,
    commits: BTreeSet<(String, String)>,
    receipts: BTreeSet<String>,
    resources: BTreeMap<String, ResourceEvidence>,
    denials: BTreeMap<u64, (String, u64, String)>,
    directory: Option<[u8; 32]>,
    position: u64,
    pruned: usize,
    section: usize,
}
const SECTIONS: &[(&str, &[&str])] = &[
    ("namespace", &["id", "name", "epoch", "head"]),
    ("epoch_parts", &["epoch", "part", "descriptor", "body"]),
    (
        "publications",
        &["epoch", "revision", "commit_id", "body", "receipt"],
    ),
    (
        "resources",
        &["epoch", "id", "revision", "commit_id", "change"],
    ),
    ("proposals", &["epoch", "id", "body", "digest", "decision"]),
    (
        "receipts",
        &[
            "epoch",
            "actor",
            "operation",
            "request",
            "fingerprint",
            "result",
        ],
    ),
    (
        "genesis_repairs",
        &["epoch", "revision", "actor", "request", "observed", "body"],
    ),
    ("pins", &["epoch", "revision"]),
    ("policies", &["retention"]),
    ("retired", &["epoch", "id"]),
    ("denials", &["epoch", "revision", "position", "digest"]),
    (
        "audit",
        &["seq", "actor", "operation", "target", "recorded"],
    ),
];

impl Inventory {
    fn row(
        &mut self,
        row: Value,
        expected: &FinalHead,
        verify: &mut impl FnMut(&Value) -> bool,
    ) -> Result<()> {
        fields(&row, &["section", "record"])?;
        let section = string(&row, "section")?;
        let index = SECTIONS
            .iter()
            .position(|(s, _)| *s == section)
            .ok_or(Error::Archive)?;
        if index < self.section || (!self.declared && index != 0) {
            return Err(Error::Archive);
        }
        self.section = index;
        let r = &row["record"];
        fields(r, SECTIONS[index].1)?;
        let h = &expected.version;
        if section != "epoch_parts"
            && section != "publications"
            && r.get("epoch").is_some_and(|e| {
                *e != h.epoch && !e.as_str().is_some_and(|v| self.epochs.contains(v))
            })
        {
            return Err(Error::History);
        }
        match section {
            "namespace" => {
                let head = parse(r, "head")?;
                if self.declared
                    || r["epoch"] != h.epoch
                    || r["id"] != h.namespace_id
                    || head["namespaceId"] != h.namespace_id
                    || head["epoch"] != h.epoch
                    || head["revision"] != h.revision
                    || head["frozen"] != false
                    || head["digest"] != json!(expected.publication.map(hex))
                    || head["checkpoint"] != json!(expected.checkpoint.map(hex))
                {
                    return Err(Error::History);
                }
                self.declared = true;
            }
            "epoch_parts" => {
                let epoch = string(r, "epoch")?;
                let (ds, changes) = self.segments.entry(epoch.into()).or_default();
                let d: Descriptor =
                    serde_json::from_value(parse(r, "descriptor")?).map_err(|_| Error::Archive)?;
                let v = parse(r, "body")?;
                let members = v.as_array().ok_or(Error::Archive)?;
                let statement=commit_statement(&json!({"changes":members,"namespaceId":h.namespace_id,"epoch":epoch,"commitId":epoch})).ok_or(Error::History)?;
                if ds.len() >= 1024
                    || d.index != ds.len()
                    || number(r, "part")? != d.index as u64
                    || d.count != members.len()
                    || d.root != statement["root"]
                    || d.bytes != canonicalize(&v).map_err(|_| Error::Archive)?.len()
                    || d.digest != hex(commitment(&v)?)
                {
                    return Err(Error::History);
                }
                ds.push(d);
                changes.extend(members.iter().cloned());
            }
            "publications" => self.publication(r, h, verify)?,
            "resources" => {
                let got = (
                    number(r, "revision")?,
                    string(r, "commit_id")?.to_owned(),
                    commitment(&parse(r, "change")?)?,
                );
                let id = string(r, "id")?;
                let expected = if r["epoch"] == h.epoch {
                    self.resources.remove(id)
                } else {
                    self.archived
                        .remove(&(string(r, "epoch")?.to_owned(), id.to_owned()))
                };
                if expected != Some(got) {
                    return Err(Error::History);
                }
            }
            "proposals" => {
                let draft = parse(r, "body")?;
                if draft["namespaceId"] != h.namespace_id
                    || draft["epoch"] != r["epoch"]
                    || draft["commitId"] != r["id"]
                {
                    return Err(Error::History);
                }
                if draft["pruned"] == true {
                    if !self
                        .commits
                        .contains(&(string(r, "epoch")?.to_owned(), string(r, "id")?.to_owned()))
                    {
                        return Err(Error::History);
                    }
                } else if hex(commitment(
                    &commit_statement(&draft).ok_or(Error::History)?,
                )?) != r["digest"]
                {
                    return Err(Error::History);
                }
                if !r["decision"].is_null() {
                    let decision = parse(r, "decision")?;
                    if decision["commitId"] != r["id"]
                        || decision["digest"] != r["digest"]
                        || decision["epoch"] != r["epoch"]
                        || decision["namespaceId"] != h.namespace_id
                    {
                        return Err(Error::History);
                    }
                }
            }
            "receipts" => {
                let result = parse(r, "result")?;
                match string(r, "operation")? {
                    "publish" | "genesis" | "recover" | "epoch" => {
                        if result["epoch"] != r["epoch"]
                            || r["fingerprint"] != result["digest"]
                            || !self.receipts.remove(&hex(commitment(&result)?))
                        {
                            return Err(Error::History);
                        }
                    }
                    "proposal" | "review" | "restore-genesis" => (),
                    _ => return Err(Error::Archive),
                }
            }
            "pins" | "genesis_repairs"
                if !(1..=self.revision).contains(&number(r, "revision")?) =>
            {
                return Err(Error::History);
            }
            "denials" => {
                let position = number(r, "position")?;
                if self.denials.remove(&position)
                    != Some((
                        string(r, "epoch")?.to_owned(),
                        number(r, "revision")?,
                        string(r, "digest")?.to_owned(),
                    ))
                {
                    return Err(Error::History);
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn transition(&mut self, commit: &Value, epoch: &str, rev: u64) -> Result<()> {
        let t = &commit["transition"];
        fields(
            t,
            &[
                "incomplete",
                "previousEpoch",
                "previousRevision",
                "previousDigest",
                "previousCheckpoint",
                "covered",
                "decisionDigest",
                "revision",
            ],
        )?;
        let old = self.epoch.as_ref().ok_or(Error::History)?;
        let prior = self.tip.ok_or(Error::History)?;
        let covered = t["covered"].as_array().ok_or(Error::History)?;
        let valid_digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        };
        if !self.epochs.insert(epoch.to_owned())
            || t["incomplete"] != true
            || t["previousEpoch"] != *old
            || t["previousRevision"] != self.revision
            || t["previousDigest"] != hex(prior)
            || t["previousCheckpoint"] != json!(self.checkpoint.map(hex))
            || !valid_digest(string(t, "decisionDigest")?)
            || t["revision"] != rev
            || !(1..=1024).contains(&covered.len())
            || !covered.contains(
                &json!({"revision":self.revision,"digest":hex(self.checkpoint.unwrap_or(prior))}),
            )
            || commit["changes"]
                .as_array()
                .is_none_or(|v| v.len() != self.resources.len())
        {
            return Err(Error::History);
        }
        let mut highest = 0;
        let mut seen = BTreeSet::new();
        for item in covered {
            fields(item, &["revision", "digest"])?;
            let revision = number(item, "revision")?;
            let digest = string(item, "digest")?;
            if revision == 0 || !valid_digest(digest) || !seen.insert((revision, digest)) {
                return Err(Error::History);
            }
            highest = highest.max(revision);
        }
        if highest + 1 != rev {
            return Err(Error::History);
        }
        for (id, record) in &self.resources {
            self.archived
                .insert((old.clone(), id.clone()), record.clone());
        }
        Ok(())
    }

    fn publication(
        &mut self,
        r: &Value,
        h: &Version,
        verify: &mut impl FnMut(&Value) -> bool,
    ) -> Result<()> {
        let body = parse(r, "body")?;
        let receipt = parse(r, "receipt")?;
        let v = &body["candidate"];
        let (ns, epoch, rev) = identity(v)?;
        let c = &body["commit"];
        let id = string(c, "commitId")?;
        let transition = body["operation"] == "epoch";
        let mut expanded = c.clone();
        if let Some(index) = c.get("manifest") {
            let (ds, changes) = self.segments.remove(&epoch).ok_or(Error::History)?;
            if !transition || manifest(&ds).as_ref() != Some(index) || c["changes"] != json!([]) {
                return Err(Error::History);
            }
            expanded["changes"] = Value::Array(changes);
        }
        if transition {
            self.transition(&expanded, &epoch, rev)?;
        } else if c.get("transition").is_some()
            || self.epoch.as_ref().is_some_and(|s| s != &epoch)
            || rev != self.revision + 1
        {
            return Err(Error::History);
        }
        self.epochs.insert(epoch.clone());
        self.epoch = Some(epoch.clone());
        if ns != h.namespace_id
            || r["epoch"] != epoch
            || rev != number(r, "revision")?
            || identity(&receipt)? != (ns, epoch.clone(), rev)
            || c["epoch"] != epoch
            || c["namespaceId"] != h.namespace_id
            || r["commit_id"] != id
            || receipt["commitId"] != id
            || !uuid(id)
            || !self.commits.insert((epoch.clone(), id.into()))
        {
            return Err(Error::History);
        }
        let pruned = body["pruned"] == true;
        let cp = &body["checkpoint"];
        let signature = c["signatures"].as_array().ok_or(Error::History)?;
        let mut tip = [0u8; 32];
        let digest = string(&receipt, "digest")?;
        if digest.len() != 64 || !digest.is_ascii() {
            return Err(Error::History);
        }
        for (i, b) in tip.iter_mut().enumerate() {
            *b = u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).map_err(|_| Error::History)?
        }
        if pruned {
            if body["operation"] != "publish"
                || !signature.is_empty()
                || !cp.is_null()
                || self.checkpoint.is_some()
            {
                return Err(Error::History);
            }
            self.pruned += 1;
        } else {
            if commitment(&body)? != tip || !verify(&body) {
                return Err(Error::History);
            }
            let statement = commit_statement(c).ok_or(Error::History)?;
            if let Some(revocation) = c.get("revocation") {
                let previous = self.directory.unwrap_or(commitment(&json!([]))?);
                self.directory = Some(commitment(
                    &json!({"previous":hex(previous),"version":v,"commitId":id,"revocation":revocation}),
                )?);
                self.position += 1;
                self.denials.insert(
                    self.position,
                    (
                        epoch.clone(),
                        rev,
                        hex(self.directory.ok_or(Error::History)?),
                    ),
                );
            }
            if cp.is_object() {
                let genesis = body["operation"] == "genesis";
                if genesis != self.checkpoint.is_none()
                    || cp["root"] != statement["root"]
                    || cp["commitId"] != id
                    || cp["epoch"] != epoch
                    || cp["namespaceId"] != h.namespace_id
                    || cp["revision"] != rev
                    || cp["revocationVersion"] != self.position
                    || cp["revocationDigest"]
                        != hex(self.directory.unwrap_or(commitment(&json!([]))?))
                    || cp["parentDigest"] != json!(self.checkpoint.map(hex))
                {
                    return Err(Error::History);
                }
                let mut message = cp.clone();
                message
                    .as_object_mut()
                    .ok_or(Error::History)?
                    .remove("signatures");
                self.checkpoint = Some(commitment(&message)?);
            } else if !cp.is_null()
                || self.checkpoint.is_some()
                || (!transition && body["operation"] != "publish")
            {
                return Err(Error::History);
            }
        }
        if transition
            && (signature.is_empty() != cp.is_null()
                || c.get("genesis").is_some()
                || c.get("repair").is_some())
        {
            return Err(Error::History);
        }
        let mut members = BTreeSet::new();
        for ch in expanded["changes"].as_array().ok_or(Error::History)? {
            let rid = string(ch, "resourceId")?;
            if !uuid(rid) || !members.insert(rid) {
                return Err(Error::History);
            }
            let mut carried = ch.clone();
            let obj = carried.as_object_mut().ok_or(Error::History)?;
            obj.remove("nonce");
            obj.remove("base");
            if obj.get("operation") != Some(&json!("delete")) {
                if transition && ch["operation"] != "update" {
                    return Err(Error::History);
                }
                obj.insert("operation".into(), json!("update"));
            }
            let proof = commitment(&carried)?;
            if transition && self.carried.get(rid) != Some(&proof) {
                return Err(Error::History);
            }
            self.carried.insert(rid.into(), proof);
            let base = &ch["base"];
            if transition
                && !self
                    .resources
                    .get(rid)
                    .is_some_and(|(_, parent, _)| base == &json!({"commitId":parent}))
            {
                return Err(Error::History);
            }
            match self.resources.get(rid) {
                Some((old, commit, _))
                    if base["revision"] == *old || base["commitId"] == *commit => {}
                None if base.is_null() => (),
                _ => return Err(Error::History),
            }
            self.resources
                .insert(rid.to_owned(), (rev, id.into(), commitment(ch)?));
        }
        self.receipts.insert(hex(commitment(&receipt)?));
        self.revision = rev;
        self.tip = Some(tip);
        Ok(())
    }
    fn finish(&self, expected: &FinalHead) -> Result<()> {
        if !self.declared
            || self
                .epoch
                .as_ref()
                .is_some_and(|s| s != &expected.version.epoch)
            || !self.segments.is_empty()
            || !self.archived.is_empty()
            || self.revision != expected.version.revision
            || self.tip != expected.publication
            || self.checkpoint != expected.checkpoint
            || !self.resources.is_empty()
            || !self.denials.is_empty()
            || self.position != expected.denials
            || !self.receipts.is_empty()
        {
            return Err(Error::History);
        }
        Ok(())
    }
}
