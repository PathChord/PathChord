//! Command-line entry point for the standalone Ingress daemon.

use std::path::PathBuf;

use clap::Args;
use pathchord_config::{Role, RoleLayout, SelectedSource};
use pathchord_control::service_shutdown_signal;
pub use pathchord_ingress_service::ServiceError;
use pathchord_path::diagnostics::{
    DiagnosticLevel, DiagnosticRole, configure_diagnostic_logging, log_service_event,
};

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct IngressArgs {
    /// Resource file or directory; overrides PATHCHORD_CONFIG and the account default.
    #[arg(short = 'c', long, conflicts_with = "config_dir")]
    pub config: Option<PathBuf>,
    /// Configuration directory; overrides PATHCHORD_CONFIG_DIR and the account default.
    #[arg(short = 'C', long, conflicts_with = "config")]
    pub config_dir: Option<PathBuf>,
    /// Temporary local identity override for this invocation.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Stop gracefully when the launching desktop client closes its private pipe.
    #[arg(long)]
    pub exit_on_stdin_close: bool,
}

pub async fn run_ingress_service(
    socket: Option<PathBuf>,
    args: IngressArgs,
) -> Result<(), ServiceError> {
    configure_diagnostic_logging(DiagnosticRole::Ingress)
        .map_err(ServiceError::DiagnosticLogging)?;
    let layout = RoleLayout::current(Role::Ingress)?;
    let selected =
        SelectedSource::resolve(&layout, args.config.as_deref(), args.config_dir.as_deref())?;
    let source = selected.bind().await?;
    pathchord_ingress_service::run_daemon(
        source,
        layout,
        socket,
        args.identity,
        || {
            log_service_event(
                DiagnosticRole::Ingress,
                DiagnosticLevel::Info,
                "service_ready",
                None,
            )
        },
        shutdown(args.exit_on_stdin_close),
    )
    .await
}

async fn shutdown(watch_parent: bool) -> std::io::Result<()> {
    if !watch_parent {
        return service_shutdown_signal().await;
    }
    // A detached thread avoids blocking the Tokio runtime on a still-open
    // stdin when an OS shutdown signal wins the race.
    let (notify, closed) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("desktop-owner".into())
        .spawn(move || {
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            let _ = notify.send(());
        })?;
    tokio::select! {
        result = service_shutdown_signal() => result,
        _ = closed => Ok(()),
    }
}
