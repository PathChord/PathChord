//! The service owns the Android Network objects. Only generation-specific IDs
//! cross JNI. Dials and DNS queries without a valid binding fail closed.
#![allow(deprecated)] // jni 0.22 emits AtomicBool::fetch_update in generated bindings.
use jni::{
    Env, JValue, JavaVM, NativeMethod,
    errors::Result,
    jni_sig, jni_str, native_method,
    objects::{JObject, JString},
    refs::Global,
};
use pathchord_transit::outbound::{self, NetworkHost, NetworkId};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn network_changed(plan:JString) -> jboolean,
};
const _: NativeMethod = native_method! {
    java_type="org.pathchord.android.NativeBridge",
    extern fn network_usage() -> JString,
};

fn network_changed(env: &mut Env, _: JObject, plan: JString) -> Result<bool> {
    Ok(outbound::network_changed(&plan.try_to_string(env)?))
}
fn network_usage<'a>(env: &mut Env<'a>, _: JObject<'a>) -> Result<JString<'a>> {
    env.new_string(outbound::network_usage())
}

pub(super) struct AndroidNetwork {
    vm: JavaVM,
    service: Global<JObject<'static>>,
}

impl AndroidNetwork {
    pub(super) fn new(env: &mut Env, service: JObject) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            vm: env.get_java_vm()?,
            service: env.new_global_ref(service)?,
        }))
    }

    pub(super) fn flow_packages(
        &self,
        protocol: pathchord_policy::FlowProtocol,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Vec<String> {
        let protocol = match protocol {
            pathchord_policy::FlowProtocol::Tcp => 6,
            pathchord_policy::FlowProtocol::Udp => 17,
        };
        self.vm
            .attach_current_thread(|env| -> Result<String> {
                let src = env.new_string(source.ip().to_string())?;
                let dst = env.new_string(target.ip().to_string())?;
                let value = env
                    .call_method(
                        &self.service,
                        jni_str!("flowPackages"),
                        jni_sig!("(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;"),
                        &[
                            JValue::Int(protocol),
                            JValue::Object(&src),
                            JValue::Int(source.port().into()),
                            JValue::Object(&dst),
                            JValue::Int(target.port().into()),
                        ],
                    )?
                    .l()?;
                env.cast_local::<JString>(value)?.try_to_string(env)
            })
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn protect(&self, fd: i32) -> bool {
        self.vm
            .attach_current_thread(|env| -> Result<bool> {
                env.call_method(
                    &self.service,
                    jni_str!("protect"),
                    jni_sig!("(I)Z"),
                    &[JValue::Int(fd)],
                )?
                .z()
            })
            .unwrap_or(false)
    }

    pub(super) fn plan(&self, env: &mut Env) -> Result<String> {
        let value = env
            .call_method(
                &self.service,
                jni_str!("networkPlan"),
                jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        env.cast_local::<JString>(value)?.try_to_string(env)
    }
}

impl NetworkHost for AndroidNetwork {
    fn bind(&self, fd: i32, id: NetworkId) -> bool {
        self.vm
            .attach_current_thread(|env| -> Result<bool> {
                env.call_method(
                    &self.service,
                    jni_str!("bindPhysical"),
                    jni_sig!("(IJ)Z"),
                    &[JValue::Int(fd), JValue::Long(id as i64)],
                )?
                .z()
            })
            .unwrap_or(false)
    }

    fn resolve(&self, host: &str, id: NetworkId) -> io::Result<Vec<IpAddr>> {
        let addresses = self
            .vm
            .attach_current_thread(|env| -> Result<String> {
                let name = env.new_string(host)?;
                let value = env
                    .call_method(
                        &self.service,
                        jni_str!("resolveOnNetwork"),
                        jni_sig!("(Ljava/lang/String;J)Ljava/lang/String;"),
                        &[JValue::Object(&name), JValue::Long(id as i64)],
                    )?
                    .l()?;
                env.cast_local::<JString>(value)?.try_to_string(env)
            })
            .map_err(|_| io::Error::other("network resolver unavailable"))?;
        let ips: Vec<_> = addresses
            .split(',')
            .filter_map(|ip| ip.parse().ok())
            .collect();
        if ips.is_empty() {
            return Err(io::Error::other("network lookup failed"));
        }
        Ok(ips)
    }

    fn persist(&self, epoch: u64, used: u64, settle: bool) -> bool {
        self.vm
            .attach_current_thread(|env| -> Result<bool> {
                let name = if settle {
                    jni_str!("settleMetered")
                } else {
                    jni_str!("persistMetered")
                };
                env.call_method(
                    &self.service,
                    name,
                    jni_sig!("(JJ)Z"),
                    &[JValue::Long(epoch as i64), JValue::Long(used as i64)],
                )?
                .z()
            })
            .unwrap_or(false)
    }
}
