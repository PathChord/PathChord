//! Select complete, authorized atomic groups within one confirmed source.
//! The caller stages pages and verifies each change before requesting a plan.
//! A plan borrows its input so a refresh cannot substitute another member.
use pathchord_config::{Role, sync_fields::MinimumVersion};
use pathchord_sync_protocol::offline::Version;
use semver::{Version as Release, VersionReq};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Ids = BTreeSet<String>;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Dependencies {
    #[default]
    Prompt,
    Strict,
    Include,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    DifferentHistory,
    Incomplete,
    Unauthorized,
    BelowFloor,
    Revoked,
    Deleted,
    Incompatible,
    InvalidRange,
    Prompt(Ids),
    Missing(String),
    InvalidGraph,
    Ambiguous,
}

/// A consumer must satisfy both bounds. A user-specified lower minimum can
/// never weaken the inventory. Unknown fields have no automatic projection.
pub fn requirement(minimum: MinimumVersion, narrow: Option<&str>) -> Result<String, Hold> {
    let [major, minor, patch] = minimum;
    let mut combined = format!(">={major}.{minor}.{patch}");
    if let Some(raw) = narrow {
        let extra = VersionReq::parse(raw).map_err(|_| Hold::Incompatible)?;
        if extra != VersionReq::STAR {
            combined.push_str(", ");
            combined.push_str(&extra.to_string());
        }
    }
    if combined.len() > 256 || VersionReq::parse(&combined).is_err() {
        return Err(Hold::Incompatible);
    }
    Ok(combined)
}

#[derive(Clone, Debug)]
pub struct Member {
    pub id: String,
    /// Dependencies resolved to this source's resource identities. A hidden
    /// reference may also use a local-only lookup key supplied by the client.
    pub dependencies: Ids,
    pub compatibility: Option<Value>,
    pub reviewed: bool,
    pub deletion: bool,
}
#[derive(Clone, Debug)]
pub struct Group {
    pub version: Version,
    pub group_id: String,
    pub members: Vec<Member>,
    pub complete: bool,
    pub truncated: bool,
}
#[derive(Debug, Default)]
pub struct Barriers {
    pub applied: BTreeMap<String, u64>,
    pub deleted: BTreeMap<String, u64>,
    pub revoked: Ids,
    pub excluded: Ids,
}
pub struct Selector<'a> {
    pub namespace: &'a str,
    pub epoch: &'a str,
    pub release: &'a Release,
    pub role: Role,
    pub barriers: &'a Barriers,
    /// Only already validated, locally usable dependencies.
    pub local: &'a Ids,
    pub policy: Dependencies,
}

pub struct Plan<'a> {
    /// One activation unit per successfully resolved request. Overlapping
    /// dependencies share a unit, never partially apply one.
    pub units: Vec<Vec<&'a Group>>,
    pub held: BTreeMap<String, Hold>,
}
type History<'a> = BTreeMap<&'a str, Vec<&'a Group>>;

impl Selector<'_> {
    fn gate(&self, g: &Group) -> Result<(), Hold> {
        if !g.complete
            || g.truncated
            || g.group_id.is_empty()
            || g.members.is_empty()
            || !(1..(1 << 53)).contains(&g.version.revision)
        {
            return Err(Hold::Incomplete);
        }
        let mut seen = BTreeSet::new();
        for m in &g.members {
            if m.id.is_empty() || !seen.insert(&m.id) {
                return Err(Hold::Ambiguous);
            }
            if !m.reviewed || self.barriers.excluded.contains(&m.id) {
                return Err(Hold::Unauthorized);
            }
            if self.barriers.revoked.contains(&m.id) {
                return Err(Hold::Revoked);
            }
            if self
                .barriers
                .applied
                .get(&m.id)
                .is_some_and(|&floor| g.version.revision < floor)
            {
                return Err(Hold::BelowFloor);
            }
            if self.barriers.deleted.get(&m.id).is_some_and(|&floor| {
                g.version.revision < floor || (g.version.revision == floor && !m.deletion)
            }) {
                return Err(Hold::Deleted);
            }
        }
        let mut compatible = true;
        for member in &g.members {
            if let Some(metadata) = &member.compatibility {
                let bounds = metadata
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(Hold::InvalidRange)?;
                for (role, range) in bounds {
                    if !matches!(role.as_str(), "ingress" | "egress") {
                        return Err(Hold::InvalidRange);
                    }
                    let req = range
                        .as_str()
                        .filter(|s| s.len() <= 256)
                        .and_then(|s| VersionReq::parse(s).ok())
                        .ok_or(Hold::InvalidRange)?;
                    if role == self.role.name() {
                        compatible &= req.matches(self.release)
                    }
                }
            }
        }
        if !compatible {
            return Err(Hold::Incompatible);
        }
        Ok(())
    }

    fn choose<'a>(&self, id: &str, index: &History<'a>) -> Result<&'a Group, Hold> {
        let versions = index.get(id).ok_or_else(|| Hold::Missing(id.to_owned()))?;
        let ids = |g: &Group| g.members.iter().map(|m| m.id.clone()).collect::<Ids>();
        let latest = ids(versions[0]);
        for g in versions {
            if ids(g) != latest {
                return Err(Hold::Ambiguous);
            }
            for m in &g.members {
                let candidates = &index[m.id.as_str()];
                if ids(candidates[0]) != latest
                    || candidates
                        .iter()
                        .filter(|e| e.version.revision == g.version.revision)
                        .count()
                        != 1
                {
                    return Err(Hold::Ambiguous);
                }
            }
            match self.gate(g) {
                Ok(()) => return Ok(g),
                Err(Hold::Incompatible) if !g.members.iter().any(|m| m.deletion) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Hold::Incompatible)
    }

    fn resolve<'a>(
        &self,
        root: &str,
        index: &History<'a>,
        requested: &Ids,
    ) -> Result<Vec<&'a Group>, Hold> {
        let mut resolved = BTreeMap::new();
        let mut work = vec![root.to_owned()];
        let mut prompt = Ids::new();
        let mut batch = vec![];
        while let Some(id) = work.pop() {
            if resolved.contains_key(&id) {
                continue;
            }
            let group = self.choose(&id, index)?;
            for member in &group.members {
                resolved.insert(member.id.clone(), member.deletion);
            }
            for member in &group.members {
                for dep in &member.dependencies {
                    if resolved.get(dep) == Some(&true) || self.barriers.revoked.contains(dep) {
                        return Err(Hold::Missing(dep.clone()));
                    }
                    if resolved.contains_key(dep) || self.local.contains(dep) {
                        continue;
                    }
                    if self.barriers.excluded.contains(dep) {
                        return Err(Hold::Unauthorized);
                    }
                    if !requested.contains(dep) {
                        match self.policy {
                            Dependencies::Strict => return Err(Hold::Missing(dep.clone())),
                            Dependencies::Prompt => {
                                prompt.insert(dep.clone());
                            }
                            Dependencies::Include => (),
                        }
                    }
                    work.push(dep.clone());
                }
            }
            batch.push(group);
        }
        for group in &batch {
            for dep in group.members.iter().flat_map(|m| &m.dependencies) {
                if resolved.get(dep) == Some(&true) {
                    return Err(Hold::Missing(dep.clone()));
                }
            }
        }
        if !prompt.is_empty() {
            return Err(Hold::Prompt(prompt));
        }
        Ok(batch)
    }

    /// Run the role's full graph validation before accepting a unit. The
    /// callback also sees earlier accepted units so constraints compose.
    pub fn select<'a>(
        &self,
        groups: &'a [Group],
        requested: &Ids,
        mut validate: impl FnMut(&[&Group]) -> bool,
    ) -> Result<Plan<'a>, Hold> {
        let mut index = History::new();
        for group in groups {
            if group.version.namespace_id != self.namespace || group.version.epoch != self.epoch {
                return Err(Hold::DifferentHistory);
            }
            for m in &group.members {
                index.entry(&m.id).or_default().push(group);
            }
        }
        for items in index.values_mut() {
            items.sort_by_key(|g| std::cmp::Reverse(g.version.revision))
        }
        let mut plan = Plan {
            units: vec![],
            held: BTreeMap::new(),
        };
        let mut accepted = vec![];
        for id in requested {
            let mut batch = match self.resolve(id, &index, requested) {
                Ok(b) => b,
                Err(e) => {
                    plan.held.insert(id.clone(), e);
                    continue;
                }
            };
            let same = |a: &&Group, b: &&Group| std::ptr::eq(*a, *b);
            let mut candidate = accepted.clone();
            for group in &batch {
                if !candidate.iter().any(|g| same(g, group)) {
                    candidate.push(group);
                }
            }
            if !validate(&candidate) {
                plan.held.insert(id.clone(), Hold::InvalidGraph);
                continue;
            }
            accepted = candidate;
            plan.units.retain(|unit| {
                if unit.iter().any(|a| batch.iter().any(|b| same(a, b))) {
                    for g in unit {
                        if !batch.iter().any(|b| same(g, b)) {
                            batch.push(g);
                        }
                    }
                    false
                } else {
                    true
                }
            });
            plan.units.push(batch);
        }
        Ok(plan)
    }
}

/// Decode a complete sequence of v1 change pages after proof verification.
/// The callback returns references from the local role schema and an approval
/// decision for each exact item. Page boundaries may bisect a group.
pub fn stage(
    namespace: &str,
    epoch: &str,
    pages: &[Value],
    mut inspect: impl FnMut(&Value) -> (bool, Ids),
) -> Result<Vec<Group>, Hold> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut pending: Option<Group> = None;
    let mut prior = 0;
    let mut commit = None;
    if pages.is_empty() {
        return Err(Hold::Incomplete);
    }
    for (i, page) in pages.iter().enumerate() {
        if page["namespaceId"] != namespace || page["epoch"] != epoch {
            return Err(Hold::DifferentHistory);
        }
        let more = i + 1 < pages.len();
        if !matches!((page.get("nextCursor"), more), (Some(Value::Null), false))
            && !(more && page["nextCursor"].as_str().is_some_and(|s| !s.is_empty()))
        {
            return Err(Hold::Incomplete);
        }
        let items = page["items"].as_array().ok_or(Hold::Incomplete)?;
        if items.len() > 100 || (items.is_empty() && more) {
            return Err(Hold::Incomplete);
        }
        for item in items {
            let change = &item["change"];
            let revision = item["revision"]
                .as_u64()
                .filter(|r| *r > 0 && *r < 1 << 53)
                .ok_or(Hold::Incomplete)?;
            let id = item["commitId"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Hold::Incomplete)?;
            let group_id = change["groupId"].as_str().ok_or(Hold::Incomplete)?;
            if prior > revision || (prior == revision && commit != Some(id)) {
                return Err(Hold::Ambiguous);
            }
            prior = revision;
            commit = Some(id);
            let truncated = item["truncated"].as_bool().ok_or(Hold::Incomplete)?;
            let current = pending.get_or_insert_with(|| Group {
                version: Version {
                    namespace_id: namespace.into(),
                    epoch: epoch.into(),
                    revision,
                },
                group_id: group_id.into(),
                members: vec![],
                truncated,
                complete: false,
            });
            if current.version.revision != revision
                || current.group_id != group_id
                || current.truncated != truncated
                || current.members.len() >= 1024
            {
                return Err(Hold::Incomplete);
            }
            let (reviewed, dependencies) = inspect(item);
            current.members.push(Member {
                id: change["resourceId"]
                    .as_str()
                    .ok_or(Hold::Incomplete)?
                    .into(),
                dependencies,
                compatibility: change["metadata"].get("compatibility").cloned(),
                reviewed,
                deletion: match change["operation"].as_str() {
                    Some("delete") => true,
                    Some("create" | "update" | "restore") => false,
                    _ => return Err(Hold::Incomplete),
                },
            });
            if item["groupEnd"].as_bool().ok_or(Hold::Incomplete)? {
                if !seen.insert((revision, group_id)) {
                    return Err(Hold::Ambiguous);
                }
                current.complete = true;
                result.push(pending.take().ok_or(Hold::Incomplete)?);
            }
        }
    }
    if pending.is_some() {
        return Err(Hold::Incomplete);
    }
    Ok(result)
}
