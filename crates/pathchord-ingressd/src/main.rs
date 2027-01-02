use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use pathchord_ingressd::{IngressArgs, run_ingress_service};
use pathchord_path::diagnostics::{DiagnosticLevel, DiagnosticRole, log_service_event};

#[derive(Debug, Parser)]
#[command(
    name = "pathchord-ingressd",
    version = option_env!("PATHCHORD_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
    about = "PathChord Ingress service"
)]
struct Cli {
    /// Local Unix socket or platform control endpoint.
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long, hide = true, requires = "config_dir")]
    desktop_subscription_cache: Option<String>,
    #[arg(long, hide = true, requires = "desktop_subscription_cache")]
    desktop_refresh: Option<String>,
    #[command(flatten)]
    args: IngressArgs,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--desktop-tun-helper")) {
        let Some(token) = std::env::args_os()
            .nth(2)
            .and_then(|s| s.into_string().ok())
        else {
            return ExitCode::FAILURE;
        };
        return if pathchord_ingress_service::desktop_tun_helper(&token)
            .await
            .is_ok()
        {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let Cli {
        socket,
        args,
        desktop_subscription_cache,
        desktop_refresh,
    } = Cli::parse();
    if let Some(revision) = desktop_subscription_cache {
        let Some(directory) = args.config_dir else {
            return ExitCode::FAILURE;
        };
        return match pathchord_ingress_service::desktop_subscription_cache(
            directory,
            &revision,
            desktop_refresh.as_deref(),
        )
        .await
        {
            Ok(view) => {
                println!("{view}");
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::FAILURE,
        };
    }
    let result = run_ingress_service(socket, args).await;
    match result {
        Ok(()) => {
            log_service_event(
                DiagnosticRole::Ingress,
                DiagnosticLevel::Info,
                "service_stopped",
                None,
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            log_service_event(
                DiagnosticRole::Ingress,
                DiagnosticLevel::Fatal,
                "service_failed",
                Some(error.service_failure_reason()),
            );
            ExitCode::FAILURE
        }
    }
}
