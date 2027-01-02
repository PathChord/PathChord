//! Canonical, ordered descriptor tree for bounded recovery segments.
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt::Write;
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub index: usize,
    pub bytes: usize,
    pub count: usize,
    pub digest: String,
    pub root: String,
}
fn hash(value: serde_json::Value) -> Option<String> {
    let raw = crate::jcs::canonicalize(&value).ok()?;
    Some(Sha256::digest(raw).iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    }))
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn leaf(d: &Descriptor) -> Option<String> {
    if !(1..=1048576).contains(&d.bytes)
        || !(1..=1024).contains(&d.count)
        || !hex(&d.digest)
        || !hex(&d.root)
    {
        return None;
    }
    hash(json!(["epoch-segment-v1", d]))
}
fn pair(a: &str, b: &str) -> Option<String> {
    hash(json!(["epoch-pair-v1", a, b]))
}
pub fn manifest(ds: &[Descriptor]) -> Option<serde_json::Value> {
    if !(1..=1024).contains(&ds.len()) {
        return None;
    }
    let mut nodes = Vec::new();
    for (i, d) in ds.iter().enumerate() {
        if d.index != i {
            return None;
        }
        nodes.push(leaf(d)?);
    }
    while nodes.len() > 1 {
        nodes = nodes
            .chunks(2)
            .map(|c| {
                if c.len() == 1 {
                    Some(c[0].clone())
                } else {
                    pair(&c[0], &c[1])
                }
            })
            .collect::<Option<Vec<_>>>()?;
    }
    Some(
        json!({"format":"epoch-segments-v1","root":nodes[0],"segments":ds.len(),"bytes":ds.iter().map(|d|d.bytes).sum::<usize>(),"count":ds.iter().map(|d|d.count).sum::<usize>()}),
    )
}
pub fn verify_descriptor(
    d: &Descriptor,
    siblings: &[String],
    manifest: &serde_json::Value,
) -> bool {
    fn verify(d: &Descriptor, siblings: &[String], m: &serde_json::Value) -> Option<bool> {
        let mut width = usize::try_from(m["segments"].as_u64()?).ok()?;
        let mut at = d.index;
        if m["format"] != "epoch-segments-v1" || at >= width || width > 1024 || siblings.len() > 10
        {
            return None;
        }
        let mut node = leaf(d)?;
        let mut path = siblings.iter();
        while width > 1 {
            if (at ^ 1) < width {
                let sibling = path.next()?;
                if !hex(sibling) {
                    return None;
                }
                node = if at.is_multiple_of(2) {
                    pair(&node, sibling)?
                } else {
                    pair(sibling, &node)?
                };
            }
            at >>= 1;
            width = width.div_ceil(2);
        }
        Some(path.next().is_none() && m["root"] == node)
    }
    verify(d, siblings, manifest) == Some(true)
}
pub fn commitment(m: &serde_json::Value, t: &serde_json::Value) -> Option<String> {
    if m.as_object()?.len() != 5
        || m["format"] != "epoch-segments-v1"
        || !(1..=1024).contains(&m["segments"].as_u64()?)
        || !(1..=1048576).contains(&m["count"].as_u64()?)
        || !(1..=1073741824).contains(&m["bytes"].as_u64()?)
        || !hex(m["root"].as_str()?)
    {
        return None;
    }
    hash(json!(["epoch-continuation-v1", m, t]))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn descriptor_vectors() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../../sync/fixtures/segments.json")).unwrap();
        for v in vectors {
            let ds: Vec<_> = (0..v["segments"].as_u64().unwrap() as usize)
                .map(|index| Descriptor {
                    index,
                    count: 1,
                    bytes: 101 + index,
                    digest: "01".repeat(32),
                    root: "02".repeat(32),
                })
                .collect();
            assert_eq!(manifest(&ds).unwrap_or_default()["root"], v["root"]);
        }
    }
}
