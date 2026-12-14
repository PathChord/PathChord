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
