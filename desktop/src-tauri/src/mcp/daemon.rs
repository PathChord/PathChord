//! Optional OS-supervised MCP host. It owns a separate private profile root.
//! No GUI singleton, inherited desktop grants, interactive elevation or tray.
use super::{Host, Result, Shared, recovery, remote::Remote};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

async fn run(
    stop: impl std::future::Future<Output = ()>,
    started: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let args = std::env::args_os().skip(2).collect::<Vec<_>>();
    let [root, address] = args.as_slice() else {
        return Err("invalid");
    };
    let root = PathBuf::from(root);
    let address = address
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or("invalid")?;
    if !root.is_absolute() || !root.is_dir() {
        return Err("invalid");
    }
    let mut host = Host::open(root)?;
    host.management.service = true;
    host.resume_recovery().await?;
    let owner: Shared = Arc::new(Mutex::new(host));
    recovery::supervise(&owner);
    {
        let mut h = owner.lock().await;
        let listener = Remote::start(&owner, &h, address).await?;
        h.remote = Some(listener);
        if h.owned.is_none()
            && !h.prefs.selected.is_empty()
            && h.root.join("start-ingress").is_file()
        {
            if crate::profiles::capture_settings(&h.directory()?)?.0 {
                return Err("denied");
            }
            h.start().await?;
        }
    }
    started()?;
    stop.await;
    owner.lock().await.close_management().await
}

#[cfg(unix)]
pub fn start() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime")?
        .block_on(async {
            let mut term = signal(SignalKind::terminate()).map_err(|_| "signal")?;
            run(
                async {
                    tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
                },
                || Ok(()),
            )
            .await
        })
}

#[cfg(windows)]
const NAME: &str = "PathChordMcp";
#[cfg(windows)]
windows_service::define_windows_service!(entry, service_main);
#[cfg(windows)]
pub fn start() -> Result<()> {
    windows_service::service_dispatcher::start(NAME, entry).map_err(|_| "service")
}
#[cfg(windows)]
fn service_main(_: Vec<std::ffi::OsString>) {
    use windows_service::{
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let Ok(handle) = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.try_send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let report = |state, code| {
        handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: std::time::Duration::default(),
                process_id: None,
            })
            .map_err(|_| "service")
    };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime")
        .and_then(|rt| {
            rt.block_on(run(
                async {
                    rx.recv().await;
                },
                || report(ServiceState::Running, 0),
            ))
        });
    let _ = report(ServiceState::Stopped, u32::from(result.is_err()));
}
