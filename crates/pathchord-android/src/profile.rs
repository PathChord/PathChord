//! JNI byte arrays are transient. Only the Kotlin keystore adapter persists them.
#![allow(deprecated)] // jni 0.22 emits AtomicBool::fetch_update for its ABI checks.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jni::{
    Env, NativeMethod,
    errors::Result,
    native_method,
    objects::{JByteArray, JObject, JString},
};
use pathchord_config::IDENTITY_FILE_HEADER;
use pathchord_ingress_service::AndroidProfile;
use pathchord_path::PathTlsCredentials;
use zeroize::Zeroizing;

const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn generate_identity() -> jbyte[],
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn fingerprint(identity:jbyte[]) -> JString,
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn validate_profile(yaml:jbyte[]) -> jboolean,
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn requires_identity(yaml:jbyte[]) -> jboolean,
};

fn new_key() -> std::result::Result<Zeroizing<Vec<u8>>, rcgen::Error> {
    let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?);
    let cert = rcgen::CertificateParams::new(Vec::new())?.self_signed(&*key)?;
    let pem = Zeroizing::new(key.serialize_pem());
    let mut bytes = Zeroizing::new(Vec::with_capacity(32 * 1024));
    bytes.extend_from_slice(IDENTITY_FILE_HEADER);
    bytes.extend_from_slice(cert.pem().as_bytes());
    bytes.extend_from_slice(pem.as_bytes());
    Ok(bytes)
}

pub(super) fn parse_identity(input: &[u8]) -> Option<PathTlsCredentials> {
    if input.len() > 32 * 1024 {
        return None;
    }
    PathTlsCredentials::from_pem(input.strip_prefix(IDENTITY_FILE_HEADER)?).ok()
}

fn generate_identity<'a>(env: &mut Env<'a>, _: JObject<'a>) -> Result<JByteArray<'a>> {
    env.byte_array_from_slice(&new_key().unwrap_or_default())
}

fn fingerprint<'a>(
    env: &mut Env<'a>,
    _: JObject<'a>,
    identity: JByteArray<'a>,
) -> Result<JString<'a>> {
    let input = Zeroizing::new(env.convert_byte_array(identity)?);
    let value = parse_identity(&input)
        .and_then(|key| key.fingerprint().ok())
        .map(|hash| URL_SAFE_NO_PAD.encode(hash))
        .unwrap_or_default();
    JString::from_str(env, &value)
}

fn validate_profile(env: &mut Env, _: JObject, yaml: JByteArray) -> Result<bool> {
    let input = Zeroizing::new(env.convert_byte_array(yaml)?);
    Ok(AndroidProfile::preflight(&input).is_ok())
}

fn requires_identity(env: &mut Env, _: JObject, yaml: JByteArray) -> Result<bool> {
    let input = Zeroizing::new(env.convert_byte_array(yaml)?);
    Ok(AndroidProfile::preflight(&input).unwrap_or(true))
}

#[test]
fn private_identity_round_trips_and_rejects_an_unrelated_key() {
    let first = new_key().unwrap();
    let second = new_key().unwrap();
    let hash = |bytes: &[u8]| parse_identity(bytes).unwrap().fingerprint().unwrap();
    assert_ne!(hash(&first), hash(&second));
    assert!(parse_identity(&first[..first.len() / 2]).is_none());
    let mixed = |key: &[u8]| {
        key.windows(16)
            .position(|w| w == b"-----BEGIN PRIVA")
            .unwrap()
    };
    let mut wrong = Zeroizing::new(first[..mixed(&first)].to_vec());
    wrong.extend_from_slice(&second[mixed(&second)..]);
    assert!(parse_identity(&wrong).is_none());
}

const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn edit_profile(input:jbyte[], structured:jboolean) -> JString,
};

// Both modes use the same literal checks and document expansion as admission.
// Return only locations on errors. Parser messages can include provider URLs.
fn editor_document(input: &[u8], structured: bool) -> Option<serde_json::Value> {
    use serde_json::{Value, json};
    if input.len() > 4 * 1024 * 1024 {
        return None;
    }
    let rows: Vec<Value> = if structured {
        serde_json::from_slice(input).ok()?
    } else {
        match pathchord_policy::resource_objects(std::str::from_utf8(input).ok()?) {
            Ok(objects) => objects
                .into_iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<Vec<_>, _>>()
                .ok()?,
            Err(pathchord_policy::ConfigError::Yaml(error)) => {
                return Some(json!({"line":error.location().map(|l|l.line())}));
            }
            Err(_) => return None,
        }
    };
    if rows.is_empty()
        || rows.iter().any(|r| {
            !r["kind"].is_string() || !r["metadata"]["name"].is_string() || !r["spec"].is_object()
        })
    {
        return None;
    }
    let yaml = rows
        .iter()
        .map(serde_yaml::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?
        .join("\n---\n");
    if yaml.len() > 4 * 1024 * 1024 {
        return None;
    }
    let reparsed = pathchord_policy::resource_objects(&yaml).ok()?;
    if serde_json::to_value(reparsed).ok()? != Value::Array(rows.clone()) {
        return None;
    }
    Some(
        json!({"yaml":yaml,"rows":rows,"valid":AndroidProfile::preflight(yaml.as_bytes()).is_ok()}),
    )
}
fn edit_profile<'a>(
    env: &mut Env<'a>,
    _: JObject,
    input: JByteArray,
    structured: bool,
) -> Result<JString<'a>> {
    let bytes = Zeroizing::new(env.convert_byte_array(input)?);
    env.new_string(
        editor_document(&bytes, structured)
            .unwrap_or_else(|| serde_json::json!({}))
            .to_string(),
    )
}
#[test]
fn editor_round_trip_preserves_tun_and_rejects_invalid_mtu() {
    let input = include_bytes!("../../../examples/ingress-tun.yaml");
    let view = editor_document(input, false).unwrap();
    assert_eq!(view["valid"], true);
    let mut rows = view["rows"].clone();
    assert_eq!(
        editor_document(rows.to_string().as_bytes(), true).unwrap(),
        view
    );
    rows[0]["spec"]["mtu"] = serde_json::json!(100);
    assert_eq!(
        editor_document(rows.to_string().as_bytes(), true).unwrap()["valid"],
        false
    );
    assert!(editor_document(b"kind: [", false).unwrap()["line"].is_number());
}
