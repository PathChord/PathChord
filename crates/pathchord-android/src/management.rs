//! Narrow synchronous JNI boundary. Do not hold the service lifecycle lock
//! while waiting for a reply from the bounded control queue.
use jni::{
    Env, NativeMethod,
    errors::Result,
    native_method,
    objects::{JObject, JString},
};

#[allow(deprecated)] // jni 0.22 generates AtomicBool::fetch_update for ABI checks.
const _: NativeMethod = native_method! {
    java_type = "org.pathchord.android.NativeBridge",
    extern fn manage(request:JString) -> JString,
};

fn manage<'local>(
    env: &mut Env<'local>,
    _: JObject<'local>,
    request: JString<'local>,
) -> Result<JString<'local>> {
    let management = super::OWNER
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .as_ref()
        .map(|owner| owner.management.clone());
    let response = match management {
        Some(manager) => manager.request(&request.try_to_string(env)?),
        None => r#"{"ok":false,"error":"UNAVAILABLE"}"#.into(),
    };
    JString::from_str(env, &response)
}
