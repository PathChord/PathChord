//! Derive offline discovery from the actual resource deserializers.
use super::{Result, Role};
use pathchord_policy::KubeResource;
use schemars::generate::SchemaSettings;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::LazyLock;

static SCHEMAS: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    let schema = SchemaSettings::draft2020_12()
        .with(|settings| settings.inline_subschemas = true)
        .into_generator()
        .into_root_schema_for::<KubeResource>();
    let root = Value::from(schema);
    // Each externally tagged KubeResource variant wraps the actual resource
    // envelope. The CLI takes only the envelope, keyed by canonical kind.
    root["oneOf"]
        .as_array()
        .expect("resource enum variants")
        .iter()
        .flat_map(|variant| variant["properties"].as_object().expect("tagged resource"))
        .map(|(kind, resource)| (kind.clone(), resource.clone()))
        .collect()
});

pub(super) fn kinds(role: Role) -> Vec<String> {
    SCHEMAS
        .keys()
        .filter(|kind| (*kind == "EgressService") == (role == Role::Egress))
        .cloned()
        .collect()
}

pub(super) fn resolve_kind(kind: &str, role: Role) -> Result<String> {
    let choices = kinds(role);
    choices
        .iter()
        .find(|item| {
            item.eq_ignore_ascii_case(kind) || super::plural(item).eq_ignore_ascii_case(kind)
        })
        .cloned()
        .ok_or_else(|| {
            format!(
                "unknown {} resource kind {kind:?}. Choose from {}",
                role.name(),
                choices.join(", ")
            )
            .into()
        })
}

fn object(schema: &Value) -> Option<&Value> {
    if schema.get("properties").is_some() {
        return Some(schema);
    }
    for key in ["items", "additionalProperties"] {
        if let Some(obj) = schema.get(key).and_then(object) {
            return Some(obj);
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(obj) = schema[key]
            .as_array()
            .and_then(|a| a.iter().find_map(object))
        {
            return Some(obj);
        }
    }
    None
}

fn field_type(schema: &Value) -> String {
    for key in ["anyOf", "oneOf"] {
        if let Some(alternatives) = schema[key].as_array() {
            return alternatives
                .iter()
                .map(field_type)
                .filter(|t| t != "null")
                .collect::<Vec<_>>()
                .join(" | ");
        }
    }
    let ty = schema["type"].as_str().or_else(|| {
        schema["type"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
    });
    match ty {
        Some("array") => format!("array<{}>", field_type(&schema["items"])),
        Some("object") if schema["additionalProperties"].is_object() => {
            format!("map<{}>", field_type(&schema["additionalProperties"]))
        }
        Some(value) => value.to_string(),
        None => "value".into(),
    }
}

fn describe(schema: &Value, required: bool, field: &str) -> Value {
    let mut result = json!({"type": field_type(schema),"required":required});
    if let Some(default) = schema.get("default").filter(|d| !d.is_null()) {
        result["default"] = default.clone();
    }
    for key in ["description", "enum"] {
        if let Some(value) = schema.get(key) {
            result[key] = value.clone();
        }
    }
    // Defaults and constraints applied after deserialization.
    match field {
        "Subscription.spec.source.userAgent" => result["default"] = json!("clash.meta"),
        "Listener.spec.authentication" => result["default"] = json!("disabled"),
        "Egress.spec" => {
            result["constraint"] = json!("Use either host and port together, or endpoints.")
        }
        "EgressService.spec" => {
            result["constraint"] =
                json!("Use at most one of bind or binds. Omitting both selects 0.0.0.0:7443.")
        }
        "EgressService.spec.egressId" => result["default"] = json!("metadata.name"),
        "EgressService.spec.identity"
        | "EgressService.spec.controlSocket"
        | "EgressService.spec.authorizationDb" => result["default"] = json!("Egress role layout"),
        "EgressService.spec.maxWireBandwidthBps" => result["default"] = json!(1_000_000_000),
        "EgressService.spec.maxInboundTargetConnections" => result["default"] = json!(4096),
        "EgressService.spec.trafficMultiplierBasisPoints" => result["default"] = json!(10_000),
        "EgressService.spec.remoteDnsOnly" | "EgressService.spec.web.protectedTransport" => {
            result["default"] = json!(false)
        }
        "Egress.spec.pathPool.targetUsablePaths" => result["default"] = json!("minUsablePaths + 1"),
        _ => {}
    }
    result
}

fn required(parent: &Value, name: &str) -> bool {
    parent["required"]
        .as_array()
        .is_some_and(|fields| fields.iter().any(|v| v == name))
}

pub(super) fn explain(path: &str, role: Role) -> Result<Value> {
    let mut parts = path.split('.');
    let mut field = resolve_kind(parts.next().unwrap_or_default(), role)?;
    let mut schema = &SCHEMAS[&field];
    let mut mandatory = true;
    for part in parts {
        let parent = object(schema).ok_or_else(|| format!("{field} has no child fields"))?;
        let fields = parent["properties"].as_object().expect("object fields");
        schema = fields.get(part).ok_or_else(|| {
            format!(
                "unknown field {part:?} under {field}. Choose from {}",
                fields.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })?;
        mandatory = required(parent, part);
        field.push('.');
        field.push_str(part);
    }
    let mut result = describe(schema, mandatory, &field);
    if let Some(parent) = object(schema) {
        let mut fields = serde_json::Map::new();
        for (key, child) in parent["properties"].as_object().expect("object fields") {
            fields.insert(
                key.clone(),
                describe(child, required(parent, key), &format!("{field}.{key}")),
            );
        }
        result["fields"] = Value::Object(fields);
    }
    result["field"] = Value::String(field);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_current_resource_envelopes_and_excludes_retired_fields() {
        let kinds = kinds(Role::Ingress);
        assert_eq!(kinds.len(), 13);
        for kind in kinds {
            let resource = explain(&kind, Role::Ingress).unwrap();
            assert_eq!(resource["fields"]["spec"]["required"], true);
            assert_eq!(
                explain(&format!("{kind}.metadata.namespace"), Role::Ingress).unwrap()["default"],
                "default"
            );
        }
        assert!(explain("TransitRule", Role::Ingress).is_err());
        assert!(explain("trafficpolicy.spec.classes", Role::Ingress).is_err());
        assert!(explain("EgressService", Role::Ingress).is_err());
        assert!(explain("egressservices.spec.web.bind", Role::Egress).is_ok());
        let egress = explain("egressservice.spec", Role::Egress).unwrap();
        assert_eq!(egress["fields"]["egressId"]["default"], "metadata.name");
        assert_eq!(egress["fields"]["remoteDnsOnly"]["default"], false);
        assert_eq!(
            explain("listener.spec.authentication", Role::Ingress).unwrap()["default"],
            "disabled"
        );
        assert!(explain("dnspolicies.spec.defaultRoute", Role::Ingress).is_ok());
    }

    #[test]
    fn explains_nested_fields_arrays_and_defaults() {
        let ingress = Role::Ingress;
        assert_eq!(
            explain("egress.spec", ingress).unwrap()["fields"]["trafficPolicyRef"]["required"],
            true
        );
        assert_eq!(
            explain("egresses.spec.endpoints.host", ingress).unwrap()["type"],
            "string"
        );
        assert_eq!(
            explain("Egress.spec.pathPool.minUsablePaths", ingress).unwrap()["default"],
            1
        );
        assert_eq!(
            explain("subscriptions.spec.refresh.intervalSeconds", ingress).unwrap()["default"],
            3600
        );
        assert!(
            explain("listener.spec.missing", ingress)
                .unwrap_err()
                .to_string()
                .contains("bind")
        );
    }
}

#[cfg(test)]
mod sync_inventory;
