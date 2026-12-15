//! Private, profile-scoped routing data is separate from imported YAML.
#![allow(deprecated)] // jni 0.22 emits AtomicBool::fetch_update in generated bindings.
use jni::{
    Env, NativeMethod,
    errors::Result,
    native_method,
    objects::{JByteArray, JObject, JString},
};
use pathchord_policy::{DeviceRoutes, KubeConfig};
use zeroize::Zeroizing;

const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn validate_routes(rules:jbyte[], geo_ip:jbyte[], geo_site:jbyte[]) -> jboolean,
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn route_inventory(yaml:jbyte[]) -> JString,
};

fn route_inventory<'a>(env: &mut Env<'a>, _: JObject, yaml: JByteArray) -> Result<JString<'a>> {
    let input = Zeroizing::new(env.convert_byte_array(yaml)?);
    let graph = std::str::from_utf8(&input)
        .ok()
        .and_then(|s| KubeConfig::from_documents([s]).ok())
        .and_then(|g| g.into_policy_config().ok());
    let Some(graph) = graph else {
        return env.new_string("{}");
    };
    let egresses: Vec<_> = graph
        .egresses
        .iter()
        .take(256)
        .map(|e| e.id.as_str())
        .collect();
    let nodes: Vec<_> = graph
        .transit_proxies
        .iter()
        .filter(|n| n.protocol != "direct")
        .take(256)
        .map(|n| n.id.as_str())
        .collect();
    env.new_string(serde_json::json!({"egresses":egresses,"nodes":nodes}).to_string())
}

fn validate_routes(
    env: &mut Env,
    _: JObject,
    rules: JByteArray,
    geo_ip: JByteArray,
    geo_site: JByteArray,
) -> Result<bool> {
    Ok(compile(env, rules, geo_ip, geo_site)?.is_some())
}

pub(super) fn compile(
    env: &mut Env,
    rules: JByteArray,
    geo_ip: JByteArray,
    geo_site: JByteArray,
) -> Result<Option<DeviceRoutes>> {
    if rules.len(env)? > 512 * 1024
        || geo_ip.len(env)? > 16 * 1024 * 1024
        || geo_site.len(env)? > 16 * 1024 * 1024
    {
        return Ok(None);
    }
    let bytes = Zeroizing::new(env.convert_byte_array(rules)?);
    let Ok(rules) = serde_json::from_slice(&bytes) else {
        return Ok(None);
    };
    let ip = env.convert_byte_array(geo_ip)?;
    let site = env.convert_byte_array(geo_site)?;
    Ok(DeviceRoutes::compile(
        rules,
        (!ip.is_empty()).then_some(ip.as_slice()),
        (!site.is_empty()).then_some(site.as_slice()),
    )
    .ok())
}
