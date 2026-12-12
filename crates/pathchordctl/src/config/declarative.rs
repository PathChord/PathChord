//! Compare authored objects before redaction and stage only named replacements.
use super::{ConfigurationDocuments, Path, Result, Value, json, redact, resources};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn identity(resource: &Value) -> Result<(&str, &str, &str)> {
    let kind = resource["kind"]
        .as_str()
        .ok_or("resource kind is required")?;
    let metadata = &resource["metadata"];
    let ns = match metadata.get("namespace") {
        Some(value) => value
            .as_str()
            .ok_or("metadata.namespace must be a string")?,
        None => "default",
    };
    let name = metadata["name"]
        .as_str()
        .ok_or("metadata.name is required")?;
    Ok((kind, ns, name))
}

fn key(resource: &Value) -> Result<(String, String, String)> {
    let (kind, ns, name) = identity(resource)?;
    Ok((kind.into(), ns.into(), name.into()))
}

pub(super) fn plan(
    before: &ConfigurationDocuments,
    managed_path: &Path,
    managed: &mut Vec<Value>,
    desired: Vec<Value>,
) -> Result<Vec<Value>> {
    if desired.is_empty() {
        return Err("manifest has no resources".into());
    }
    let mut authors = BTreeMap::new();
    for (file, text) in before.files.iter().zip(&before.documents) {
        if file != managed_path {
            for item in resources(text)? {
                authors.insert(key(&item)?, file);
            }
        }
    }
    let mut indexes = BTreeMap::new();
    for (i, item) in managed.iter().enumerate() {
        if indexes.insert(key(item)?, i).is_some() {
            return Err(
                "duplicate managed resource identity. Resolve duplicates before applying".into(),
            );
        }
    }
    let mut selected = BTreeSet::new();
    let mut changes = Vec::new();
    for resource in desired {
        let id = key(&resource)?;
        let (kind, namespace, name) = &id;
        if !selected.insert(id.clone()) {
            return Err(format!("duplicate input {kind:?}/{name:?} in namespace {namespace:?}. Supply each resource once").into());
        }
        if let Some(file) = authors.get(&id) {
            return Err(format!("{kind:?}/{name:?} in namespace {namespace:?} is owned by {file:?}. Run config adopt before apply").into());
        }
        let index = indexes.get(&id).copied();
        let previous = index.map(|i| &managed[i]);
        if previous == Some(&resource) {
            continue;
        }
        let mut fields = Vec::new();
        describe_changes("", previous, Some(&resource), &mut fields);
        changes.push(json!({
            "kind":kind, "namespace":namespace, "name":name,
            "action":if index.is_some() {"replace"} else {"create"}, "fields":fields,
        }));
        if let Some(i) = index {
            managed[i] = resource;
        } else {
            managed.push(resource);
        }
    }
    Ok(changes)
}

// Compare keys before rendering, including a changed URL or header even when
// both values have the same redacted representation.
fn describe_changes(path: &str, old: Option<&Value>, new: Option<&Value>, fields: &mut Vec<Value>) {
    if old == new {
        return;
    }
    let field = path.rsplit('.').next().unwrap_or_default();
    let sensitive = super::sensitive_field(field)
        || matches!(
            field,
            "annotations" | "labels" | "headerValues" | "userAgent"
        );
    if !sensitive && (old.is_some_and(Value::is_object) || new.is_some_and(Value::is_object)) {
        let keys = [old, new]
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(|m| m.keys())
            .collect::<BTreeSet<_>>();
        if !keys.is_empty() {
            for key in keys {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                describe_changes(
                    &child,
                    old.and_then(|v| v.get(key)),
                    new.and_then(|v| v.get(key)),
                    fields,
                );
            }
            return;
        }
    }
    let mut change = json!({"field":path});
    for (label, value) in [("before", old), ("after", new)] {
        if let Some(value) = value {
            let mut display = if sensitive {
                json!("[redacted]")
            } else {
                value.clone()
            };
            redact(&mut display);
            change[label] = display;
        }
    }
    fields.push(change);
}
