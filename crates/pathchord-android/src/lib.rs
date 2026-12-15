//! Android foreground VPN bridge. Linux builds exercise the same JNI and descriptor code in CI.
#![cfg(any(target_os = "android", target_os = "linux"))]

mod device;
mod management;
mod network;
mod pairing;
mod profile;
mod routes;

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use jni::{
    Env, NativeMethod,
    errors::Result,
    native_method,
    objects::{JByteArray, JObject, JObjectArray, JString},
    sys::jint,
};
use pathchord_ingress::IngressPlatformFactories;
use pathchord_ingress_service::{
    AndroidProfile, EmbeddedManagement, embedded_management, run_embedded_managed,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[allow(deprecated)] // jni 0.22 generates AtomicBool::fetch_update for ABI checks.
const _: NativeMethod = native_method! {
    java_type = "org.pathchord.android.NativeBridge",
    extern fn version() -> jint,
};
#[allow(deprecated)] // jni 0.22 generates AtomicBool::fetch_update for ABI checks.
const _: NativeMethod = native_method! {
    java_type = "org.pathchord.android.NativeBridge",
    extern fn start(root: JString, fd: jint, service: JObject, roots: jbyte[][], yaml: jbyte[], identity: jbyte[], rules: jbyte[], geo_ip: jbyte[], geo_site: jbyte[]) -> jboolean,
};
#[allow(deprecated)] // jni 0.22 generates AtomicBool::fetch_update for ABI checks.
const _: NativeMethod = native_method! {
    java_type = "org.pathchord.android.NativeBridge",
    extern fn stop(),
};
#[allow(deprecated)] // jni 0.22 generates AtomicBool::fetch_update for ABI checks.
const _: NativeMethod = native_method! {
    java_type = "org.pathchord.android.NativeBridge",
    extern fn running() -> jboolean,
};

fn version(_: &mut Env, _: JObject) -> Result<jint> {
    Ok(1)
}

// The JVM retains ownership of its descriptor. Duplicate atomically, even if
// the caller supplies an invalid integer, without constructing a borrowed FD.
#[allow(unsafe_code)]
fn duplicate(fd: i32) -> std::io::Result<OwnedFd> {
    use nix::libc;
    // SAFETY: F_DUPFD_CLOEXEC takes a scalar minimum FD and no pointers.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: successful fcntl returned a new descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

struct Owner {
    management: EmbeddedManagement,
    stop: oneshot::Sender<()>,
    worker: JoinHandle<()>,
}

impl Owner {
    fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.worker.join();
    }
}

// Service calls run on a serialized Kotlin worker. Also serialize here so even
// racing JNI callers cannot replace a still-running reactor or its protector.
static OWNER: Mutex<Option<Owner>> = Mutex::new(None);

#[allow(clippy::too_many_arguments)]
fn start(
    env: &mut Env,
    _: JObject,
    root: JString,
    fd: jint,
    service: JObject,
    roots: JObjectArray<JByteArray>,
    yaml: JByteArray,
    identity: JByteArray,
    rules: JByteArray,
    geo_ip: JByteArray,
    geo_site: JByteArray,
) -> Result<bool> {
    let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if owner.as_ref().is_some_and(|o| !o.worker.is_finished()) {
        return Ok(false);
    }
    if let Some(previous) = owner.take() {
        previous.shutdown();
    }
    let root = PathBuf::from(root.try_to_string(env)?);
    let Ok(fd) = duplicate(fd) else {
        return Ok(false);
    };
    let yaml = Zeroizing::new(env.convert_byte_array(yaml)?);
    let identity = Zeroizing::new(env.convert_byte_array(identity)?);
    let identity = if identity.is_empty() {
        None
    } else {
        let Some(key) = profile::parse_identity(&identity) else {
            return Ok(false);
        };
        Some(key)
    };
    let profile = AndroidProfile { yaml, identity };
    let (management, control) = embedded_management();
    let network = network::AndroidNetwork::new(env, service)?;
    let Some(rules) = routes::compile(env, rules, geo_ip, geo_site)? else {
        return Ok(false);
    };
    let control = if rules.is_empty() {
        control
    } else {
        let host = Arc::clone(&network);
        control.with_routes(pathchord_ingress::DeviceRouting::new(
            rules,
            move |proto, src, dst| host.flow_packages(proto, src, dst),
        ))
    };
    let plan = network.plan(env)?;
    let mut certificates = Vec::new();
    for index in 0..roots.len(env)? {
        let bytes = roots.get_element(env, index)?;
        certificates.push(env.convert_byte_array(bytes)?);
    }
    let (stop, stopped) = oneshot::channel();
    let (started, status) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("pathchord-vpn".into())
        .spawn(move || {
            let Ok(_network) = pathchord_transit::outbound::install_network(network.clone(), &plan)
            else {
                return;
            };
            // The network host protects and binds the same borrowed descriptor.
            let Ok(_guard) = pathchord_transit::outbound::install_protector(
                move |fd| network.protect(fd),
                certificates,
            ) else {
                return;
            };
            let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            else {
                return;
            };
            let factories = IngressPlatformFactories {
                tun: Arc::new(device::AndroidFactory(Mutex::new(Some(fd)))),
                ..Default::default()
            };
            let (ready, readiness) = oneshot::channel();
            runtime.block_on(async {
                let run = run_embedded_managed(
                    root.join("config/ingress.yaml"),
                    root.join("private"),
                    factories,
                    ready,
                    stopped,
                    control,
                    profile,
                );
                tokio::pin!(run);
                tokio::select! {
                    _ = &mut run => {}
                    result = tokio::time::timeout(Duration::from_secs(20),readiness) => {
                        if matches!(result,Ok(Ok(()))) && started.send(()).is_ok() {
                            let _ = run.await;
                        }
                    }
                }
            });
        });
    let Ok(worker) = worker else { return Ok(false) };
    let current = Owner {
        stop,
        worker,
        management,
    };
    if status.recv().is_err() {
        current.shutdown();
        return Ok(false);
    }
    *owner = Some(current);
    Ok(true)
}

fn stop(_: &mut Env, _: JObject) -> Result<()> {
    let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(current) = owner.take() {
        current.shutdown();
    }
    Ok(())
}

fn running(_: &mut Env, _: JObject) -> Result<bool> {
    Ok(OWNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|o| !o.worker.is_finished()))
}
