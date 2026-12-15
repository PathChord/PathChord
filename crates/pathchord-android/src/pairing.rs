//! Pairing never mutates an existing profile. Android stores the reviewed candidate.
#![allow(deprecated)] // jni 0.22 emits deprecated atomic calls in bindings.
use jni::{
    Env, NativeMethod,
    errors::Result,
    native_method,
    objects::{JByteArray, JObject, JString},
};
use pathchord_ingress_service::AndroidProfile;
use pathchord_policy::{KubeConfig, pairing::Document};
use zeroize::Zeroizing;

const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn pairing_document(input:jbyte[]) -> JString,
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn pairing_profile(card:jbyte[], ingress_id:JString) -> jbyte[],
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn accepts_card(yaml:jbyte[], card:jbyte[]) -> jboolean,
};

fn pairing_document<'a>(env: &mut Env<'a>, _: JObject, input: JByteArray) -> Result<JString<'a>> {
    let bytes = env.convert_byte_array(input)?;
    let normalized = Document::decode(&bytes)
        .and_then(|d| d.encode())
        .or_else(|_| pathchord_policy::pairing::Invitation::decode(&bytes).and_then(|i| i.encode()))
        .unwrap_or_default();
    JString::from_str(env, std::str::from_utf8(&normalized).unwrap_or_default())
}

fn accepts_card(env: &mut Env, _: JObject, yaml: JByteArray, card: JByteArray) -> Result<bool> {
    let yaml = Zeroizing::new(env.convert_byte_array(yaml)?);
    let card = env.convert_byte_array(card)?;
    Ok(compatible(&yaml, &card))
}

fn compatible(yaml: &[u8], card: &[u8]) -> bool {
    let Ok(document @ Document::Connection { .. }) = Document::decode(card) else {
        return false;
    };
    let Ok(source) = std::str::from_utf8(yaml) else {
        return false;
    };
    KubeConfig::from_documents([source])
        .and_then(KubeConfig::into_policy_config)
        .is_ok_and(|graph| {
            graph
                .egresses
                .iter()
                .all(|p| document.accepts_pin(p.id.as_str(), &p.public_key))
        })
}

fn pairing_profile<'a>(
    env: &mut Env<'a>,
    _: JObject,
    card: JByteArray,
    ingress_id: JString,
) -> Result<JByteArray<'a>> {
    let card = env.convert_byte_array(card)?;
    let id = ingress_id.try_to_string(env)?;
    env.byte_array_from_slice(&candidate(&card, &id).unwrap_or_default())
}

fn candidate(card: &[u8], id: &str) -> Option<Vec<u8>> {
    let Document::Connection {
        egress_id,
        public_key,
        endpoints,
        ..
    } = Document::decode(card).ok()?
    else {
        return None;
    };
    let suffix = id.strip_prefix("android-")?;
    if suffix.len() != 32 || !suffix.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let endpoints = serde_json::to_string(&endpoints).ok()?;
    let tun = include_str!("../../../examples/ingress-tun.yaml");
    let yaml = format!(
        r#"{tun}
---
apiVersion: pathchord.io/v1
kind: IngressService
metadata: {{name: device}}
spec: {{ingressId: "{id}"}}
---
apiVersion: pathchord.io/v1
kind: Egress
metadata: {{name: "{egress_id}"}}
spec:
  endpoints: {endpoints}
  publicKey: "{public_key}"
  capabilities: {{tcp: true, udp: true}}
  pathPool: {{minUsablePaths: 1, targetUsablePaths: 2}}
  transit: {{require: {{capabilities: [tcp]}}}}
  trafficPolicyRef: default
---
apiVersion: pathchord.io/v1
kind: TransitProxy
metadata: {{name: direct-path}}
spec: {{protocol: direct}}
---
apiVersion: pathchord.io/v1
kind: TrafficPolicy
metadata: {{name: default}}
spec: {{scheduler: effectiveCapacityWeighted}}
---
apiVersion: pathchord.io/v1
kind: EgressRule
metadata: {{name: paired}}
spec: {{order: 10, catchAll: true, egressRef: "{egress_id}"}}
"#,
        tun = tun.replace("action: direct", "action: reject")
    );
    AndroidProfile::preflight(yaml.as_bytes())
        .ok()?
        .then(|| yaml.into_bytes())
}

#[test]
fn guided_profile_binds_device_and_preserves_existing_pins() {
    let card=br#"{"v":1,"kind":"connection","egressId":"exit","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","endpoints":[{"host":"example.net","port":443}]}"#;
    let id = "android-1234567890abcdef1234567890abcdef";
    let yaml = candidate(card, id).unwrap();
    let source = std::str::from_utf8(&yaml).unwrap();
    let graph = KubeConfig::from_documents([source])
        .unwrap()
        .into_policy_config()
        .unwrap();
    assert_eq!(
        graph.ingress_service.unwrap().ingress_id.as_deref(),
        Some(id)
    );
    assert!(source.contains("action: reject"));
    assert!(compatible(&yaml, card));
    let other = std::str::from_utf8(card).unwrap().replace("AQEBA", "BQEBA");
    assert!(!compatible(&yaml, other.as_bytes()));
    assert!(candidate(card, "bad\nname").is_none());
}
