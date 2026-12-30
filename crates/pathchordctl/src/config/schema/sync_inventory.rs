//! Compare the reviewed allowlist to the exact schemas used for config explain.
//! No schema generator dependency or build script is needed in either daemon.
use super::{SCHEMAS, Value};
use pathchord_config::{
    Role,
    sync_fields::{self, FIELDS},
};
use pathchord_policy::{
    DnsPolicySpec, ListenerSpec, SubscriptionSourceType, TransitOptions, TransitProxySpec,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Debug, PartialEq)]
struct Signature {
    shape: String,
    features: BTreeSet<String>,
}

type Inventory = BTreeMap<String, Signature>;

fn shape(
    node: &Value,
    path: &str,
    inventory: &mut Inventory,
    features: &mut BTreeSet<String>,
) -> String {
    // A new JSON Schema construct needs an explicit coverage decision. In
    // particular never skip a reference or a new union / dynamic key shape.
    for key in node.as_object().unwrap().keys() {
        assert!(
            matches!(
                key.as_str(),
                "properties"
                    | "items"
                    | "additionalProperties"
                    | "type"
                    | "enum"
                    | "anyOf"
                    | "default"
                    | "required"
                    | "uniqueItems"
                    | "minimum"
                    | "maximum"
                    | "description"
                    | "format"
            ),
            "unhandled schema keyword {key} at {path}"
        );
    }
    if let Some(variants) = node["enum"].as_array() {
        features.extend(variants.iter().map(|v| v.as_str().unwrap().to_owned()));
    }
    if let Some(variants) = node["anyOf"].as_array() {
        return variants
            .iter()
            .map(|v| shape(v, path, inventory, features))
            .collect::<Vec<_>>()
            .join("|");
    }
    if let Some(children) = node["properties"].as_object() {
        for (name, child) in children {
            let child_path = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            let mut signature = Signature::default();
            signature.shape = shape(child, &child_path, inventory, &mut signature.features);
            if let Some(default) = child.get("default") {
                signature.shape.push('=');
                signature.shape.push_str(&default.to_string());
            }
            assert!(
                inventory.insert(child_path.clone(), signature).is_none(),
                "review overlapping variants at {child_path}"
            );
        }
    }
    node["type"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&node["type"]))
        .iter()
        .map(|ty| match ty.as_str().unwrap() {
            "array" => format!("[{}]", shape(&node["items"], path, inventory, features)),
            "object" if node["additionalProperties"].is_object() => format!(
                "{{{}}}",
                shape(&node["additionalProperties"], path, inventory, features)
            ),
            "object" if node["additionalProperties"] != false => "open-object".to_owned(),
            scalar => scalar.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn schema_inventory(kind: &str, schema: &Value) -> Inventory {
    let mut result = Inventory::new();
    shape(schema, "", &mut result, &mut BTreeSet::new());
    // These fields are checked by the parser after Serde deserialization.
    let mut register = |path: &str, values: &[&str]| {
        result
            .get_mut(path)
            .unwrap()
            .features
            .extend(values.iter().map(|v| (*v).to_owned()));
    };
    match kind {
        "TransitProxy" => {
            register("spec.protocol", TransitProxySpec::PROTOCOLS);
            register("spec.options.transport.type", TransitOptions::TRANSPORTS);
            register(
                "spec.options.packetEncoding",
                TransitOptions::PACKET_ENCODINGS,
            );
            register(
                "spec.options.multiplex.protocol",
                TransitOptions::MULTIPLEX_PROTOCOLS,
            );
            result
                .get_mut("spec.options.udpOverTcpVersion")
                .unwrap()
                .features
                .extend(
                    TransitOptions::UDP_OVER_TCP_VERSIONS
                        .iter()
                        .map(u8::to_string),
                );
        }
        "DNSPolicy" => {
            register("spec.defaultRoute", DnsPolicySpec::ROUTES);
            register("spec.blockedResponse", DnsPolicySpec::BLOCKED_RESPONSES);
        }
        "Listener" => register("spec.platform", ListenerSpec::PLATFORMS),
        "ProxyRule" => {
            register("spec.select", &["any"]);
            register("spec.proxy", &["direct"]);
        }
        "EgressRule" => register("spec.mode", &["none"]),
        "TrafficPolicy" => register("spec.scheduler", &["effectiveCapacityWeighted"]),
        _ => {}
    }
    if matches!(kind, "Subscription" | "TransitProxy") {
        result.get_mut("spec.source.type").unwrap().features.extend(
            SubscriptionSourceType::NAMES
                .iter()
                .map(|&(name, _)| name.to_string()),
        );
    }
    result
}

fn check(kind: &str, schema: &Value) -> Result<(), String> {
    let role = if kind == "EgressService" {
        Role::Egress
    } else {
        Role::Ingress
    };
    let mut actual = schema_inventory(kind, schema);
    for field in FIELDS.iter().filter(|field| field.kind == kind) {
        assert_eq!(field.role, role);
        let expected = Signature {
            shape: field.shape.to_owned(),
            features: field
                .features
                .iter()
                .map(|&(name, _)| name.to_owned())
                .collect(),
        };
        assert_eq!(expected.features.len(), field.features.len());
        if actual.remove(field.path).as_ref() != Some(&expected) {
            return Err(format!(
                "review synchronization metadata for {kind}.{}",
                field.path
            ));
        }
    }
    if let Some((path, _)) = actual.first_key_value() {
        return Err(format!("unclassified synchronization field {kind}.{path}"));
    }
    Ok(())
}

#[test]
fn covers_both_role_schemas_and_feature_registries() {
    for (kind, schema) in SCHEMAS.iter() {
        check(kind, schema).unwrap();
    }
    for field in FIELDS {
        assert!(SCHEMAS.contains_key(field.kind));
        assert!(std::ptr::eq(
            sync_fields::lookup(field.role, field.kind, field.path).unwrap(),
            field
        ));
        assert!(field.minimum >= [0, 2, 0]);
        for &(name, version) in field.features {
            assert_eq!(field.feature_minimum(name), Some(version));
        }
    }
}

#[test]
fn catches_unreviewed_fields_variants_maps_and_features() {
    use serde_json::json;
    for (kind, pointer, replacement) in [
        (
            "Egress",
            "/properties/spec/properties/endpoints/items/properties",
            json!({"host":{"type":"string"},"port":{"type":"integer"},"extra":{"type":"string"}}),
        ),
        (
            "Listener",
            "/properties/spec/properties/type/enum",
            json!(["future"]),
        ),
        (
            "DNSPolicy",
            "/properties/metadata/properties/labels/additionalProperties",
            json!({"type":"boolean"}),
        ),
        (
            "TrafficPolicy",
            "/properties/spec/properties/scheduler/default",
            json!("other"),
        ),
        (
            "ProxyRule",
            "/properties/spec/properties/select/anyOf/0/anyOf/0/type",
            json!("boolean"),
        ),
    ] {
        let mut candidate = SCHEMAS[kind].clone();
        *candidate.pointer_mut(pointer).unwrap() = replacement;
        assert!(check(kind, &candidate).is_err(), "{kind} {pointer}");
    }
    assert!(sync_fields::lookup(Role::Egress, "Egress", "spec.host").is_none());
}
