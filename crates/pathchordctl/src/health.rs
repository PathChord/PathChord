//! Scriptable health queries derived from the same local snapshot as status.
use super::{Cli, CliError, Command, Output, Role, get_status, print_response, reads::Target};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};
use std::{io::Write, process::ExitCode, time::Duration};
use tokio::time::{Instant, sleep, timeout_at};

#[derive(Debug, Args)]
pub(super) struct CheckArgs {
    /// Suppress normal output. Exit 0 for true, 1 for false, 2 for usage or 3 for query errors.
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Debug, Args)]
pub(super) struct ShowArgs {
    /// Select a single status property (default: all applicable properties).
    #[arg(short, long, value_enum)]
    property: Option<Property>,
    /// Print only the selected value in human output.
    #[arg(long, requires = "property")]
    value: bool,
}

#[derive(Debug, Args)]
pub(super) struct WaitArgs {
    /// Poll the selected service once a second for this condition.
    #[arg(long = "for", value_enum)]
    condition: Condition,
    /// Positive integer duration including discovery and queries (ms, s, m or h).
    #[arg(long, value_parser = duration, default_value = "30s")]
    timeout: Duration,
}

fn duration(input: &str) -> Result<Duration, &'static str> {
    let error = "expected a positive duration such as 500ms, 30s, 2m or 1h";
    let split = input.find(|c: char| !c.is_ascii_digit()).ok_or(error)?;
    let (amount, unit) = input.split_at(split);
    let multiplier = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return Err(error),
    };
    let millis = amount
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|n| *n > 0)
        .ok_or(error)?;
    let duration = Duration::from_millis(millis);
    Instant::now().checked_add(duration).ok_or(error)?;
    Ok(duration)
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Condition {
    Active,
    Ready,
    Connected,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
#[value(rename_all = "PascalCase")]
enum Property {
    Role,
    Active,
    Ready,
    Connected,
    Sessions,
    ReadyPaths,
    ActivePaths,
}

impl Condition {
    fn property(self) -> Property {
        match self {
            Self::Active => Property::Active,
            Self::Ready => Property::Ready,
            Self::Connected => Property::Connected,
        }
    }
}

#[derive(Debug)]
struct Health {
    role: Role,
    active: Option<bool>,
    ready: Option<bool>,
    sessions: Option<u64>,
    paths: Option<u64>,
}

impl Health {
    fn read(status: &Value) -> Result<Self, CliError> {
        let fresh = |pointer| status.pointer(pointer).and_then(Value::as_str) == Some("fresh");
        let count = |pointer| status.pointer(pointer).and_then(Value::as_u64);
        if status.get("egress_id").is_some() {
            let current = fresh("/runtime/freshness");
            Ok(Self {
                role: Role::Egress,
                active: status.pointer("/runtime/running").and_then(Value::as_bool),
                ready: current
                    .then(|| status.pointer("/runtime/listeners_ready")?.as_bool())
                    .flatten(),
                sessions: current.then(|| count("/runtime/active_sessions")).flatten(),
                paths: current.then(|| count("/runtime/active_paths")).flatten(),
            })
        } else if status.get("ingress").is_some() {
            let current = fresh("/runtime_snapshot/data_plane");
            let ready = fresh("/runtime_snapshot/listeners")
                .then(|| {
                    let listeners = status
                        .pointer("/runtime_snapshot/listeners_ready")?
                        .as_bool()?;
                    let control = status.pointer("/control_plane/state")?.as_str()?;
                    match control {
                        "running" => Some(listeners),
                        "degraded" | "stopped" => Some(false),
                        _ => None,
                    }
                })
                .flatten();
            Ok(Self {
                role: Role::Ingress,
                active: match status.pointer("/ingress/state").and_then(Value::as_str) {
                    Some("running") => Some(true),
                    Some("stopped") => Some(false),
                    _ => None,
                },
                ready,
                sessions: current.then(|| count("/sessions")).flatten(),
                paths: current.then(|| count("/ready_paths")).flatten(),
            })
        } else {
            Err(CliError::InvalidResponse)
        }
    }

    fn condition(&self, condition: Condition) -> Option<bool> {
        if !self.active? {
            return Some(false);
        }
        match condition {
            Condition::Active => Some(true),
            Condition::Ready => self.ready,
            Condition::Connected => Some(self.sessions? > 0 && self.paths? > 0),
        }
    }

    fn check(&self, condition: Condition) -> Result<bool, CliError> {
        self.condition(condition)
            .ok_or_else(|| self.unavailable(condition.property()))
    }

    fn unavailable(&self, property: Property) -> CliError {
        CliError::Config(format!(
            "{property:?} is unavailable or stale for {}. Inspect describe status and check daemon support",
            self.role.name()
        ))
    }

    fn properties(&self, selected: Option<Property>) -> Result<Value, CliError> {
        let mut values = json!({
            "Role": self.role.name(),
            "Active": self.active,
            "Ready": self.condition(Condition::Ready),
            "Connected": self.condition(Condition::Connected),
            "Sessions": self.sessions,
            (match self.role {Role::Ingress => "ReadyPaths", Role::Egress => "ActivePaths"}): self.paths,
        });
        if let Some(property) = selected {
            let name = format!("{property:?}");
            let value = values[&name].take();
            if value.is_null() {
                return Err(self.unavailable(property));
            }
            return Ok(json!({ (name): value }));
        }
        Ok(values)
    }
}

fn emit(output: Output, values: Value, bare: bool) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    let write =
        |result: std::io::Result<()>| result.map_err(|e| CliError::Config(format!("stdout: {e}")));
    match output {
        Output::Json => write(writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&values)?
        )),
        Output::Yaml => write(write!(stdout, "{}", serde_yaml::to_string(&values)?)),
        Output::Human => {
            for (key, value) in values.as_object().ok_or(CliError::InvalidResponse)? {
                if !bare {
                    write(write!(stdout, "{key}="))?;
                }
                match value {
                    Value::Null => write(writeln!(stdout, "unknown"))?,
                    Value::String(text) => write(writeln!(stdout, "{text}"))?,
                    _ => write(writeln!(stdout, "{value}"))?,
                }
            }
            Ok(())
        }
        _ => Err(CliError::Config(
            "health output must be human, json or yaml".into(),
        )),
    }
}

// The caller owns the probe future. Dropping the wait cancels discovery,
// in-flight reads and sleeps without leaving a background task.
async fn wait_for(
    duration: Duration,
    mut probe: impl AsyncFnMut() -> Result<bool, CliError>,
) -> Result<bool, CliError> {
    let deadline = Instant::now() + duration;
    timeout_at(deadline, async {
        while Instant::now() < deadline {
            if probe().await? {
                return Ok(Instant::now() < deadline);
            }
            sleep(Duration::from_secs(1)).await;
        }
        Ok(false)
    })
    .await
    .unwrap_or(Ok(false))
}

pub(super) async fn run(cli: Cli) -> Result<ExitCode, CliError> {
    let mut target = Target {
        socket: cli.socket,
        actor: cli.actor,
        selected: cli.role.map(Role::from),
        config: cli.config,
        config_dir: cli.config_dir,
    };
    let mut probe = async || {
        let (socket, status) = target.resolve(None).await?;
        let response = get_status(&socket, &target.actor, status).await?;
        if !response.ok {
            print_response(&response, cli.output, false)?;
            return Err(CliError::InvalidResponse);
        }
        let health = Health::read(response.result.as_ref().ok_or(CliError::InvalidResponse)?)?;
        // Subsequent polls must observe the original endpoint and role.
        target.socket = Some(socket);
        target.selected = Some(health.role);
        Ok(health)
    };
    let (condition, quiet, matched) = match cli.command {
        Command::Show(args) => {
            if args.value && !matches!(cli.output, Output::Human) {
                eprintln!("pathchordctl: --value requires human output");
                return Ok(ExitCode::from(2));
            }
            emit(
                cli.output,
                probe().await?.properties(args.property)?,
                args.value,
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Wait(args) => {
            let matched =
                wait_for(args.timeout, async || probe().await?.check(args.condition)).await?;
            if !matched {
                eprintln!("pathchordctl: timed out waiting for {:?}", args.condition);
            }
            (args.condition, false, matched)
        }
        Command::IsActive(args) => (
            Condition::Active,
            args.quiet,
            probe().await?.check(Condition::Active)?,
        ),
        Command::IsReady(args) => (
            Condition::Ready,
            args.quiet,
            probe().await?.check(Condition::Ready)?,
        ),
        Command::IsConnected(args) => (
            Condition::Connected,
            args.quiet,
            probe().await?.check(Condition::Connected)?,
        ),
        _ => unreachable!("only health commands are routed here"),
    };
    if !quiet {
        emit(
            cli.output,
            json!({(format!("{condition:?}")): matched}),
            false,
        )?;
    }
    Ok(if matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_use_independent_evidence_and_never_invent_counts() {
        let mut ingress = json!({
            "ingress":{"state":"running"}, "runtime_snapshot":{
                "listeners":"fresh","listeners_ready":true,"data_plane":"fresh"
            },
            "control_plane":{"state":"degraded"},"sessions":1,"ready_paths":2
        });
        let health = Health::read(&ingress).unwrap();
        assert_eq!(health.condition(Condition::Ready), Some(false));
        assert_eq!(health.condition(Condition::Connected), Some(true));
        ingress["runtime_snapshot"]["listeners"] = json!("stale");
        let health = Health::read(&ingress).unwrap();
        assert!(health.check(Condition::Ready).is_err());
        assert_eq!(health.condition(Condition::Connected), Some(true));
        ingress["runtime_snapshot"]["data_plane"] = json!("stale");
        let health = Health::read(&ingress).unwrap();
        assert!(health.check(Condition::Connected).is_err());
        assert!(health.properties(Some(Property::ReadyPaths)).is_err());

        let mut egress = json!({"egress_id":"eg","runtime":{"running":true,"active_paths":1,"active_sessions":1}});
        let legacy = Health::read(&egress).unwrap();
        assert!(legacy.check(Condition::Active).unwrap());
        assert!(legacy.check(Condition::Ready).is_err());
        assert!(legacy.check(Condition::Connected).is_err());
        egress["runtime"]["running"] = json!(false);
        let stopped = Health::read(&egress).unwrap();
        for check in [Condition::Active, Condition::Ready, Condition::Connected] {
            assert_eq!(stopped.condition(check), Some(false));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn polls_immediately_then_serially_and_stops_on_success_or_error() {
        let start = Instant::now();
        let mut probes = Vec::new();
        let matched = wait_for(Duration::from_secs(10), async || {
            probes.push(start.elapsed());
            Ok(probes.len() == 2)
        })
        .await
        .unwrap();
        assert!(matched);
        assert_eq!(probes, [Duration::ZERO, Duration::from_secs(1)]);
        assert!(
            wait_for(Duration::from_secs(10), async || Err(
                CliError::InvalidResponse
            ))
            .await
            .is_err()
        );
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_covers_the_first_and_subsequent_reads() {
        for delayed_probe in [1, 2] {
            let start = Instant::now();
            let mut probes = 0;
            let matched = wait_for(Duration::from_millis(1500), async || {
                probes += 1;
                if probes == delayed_probe {
                    std::future::pending::<()>().await;
                }
                Ok(false)
            })
            .await
            .unwrap();
            assert!(!matched);
            assert_eq!(start.elapsed(), Duration::from_millis(1500));
            assert_eq!(probes, delayed_probe);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_drops_the_poll_loop() {
        let mut probes = 0;
        tokio::select! {
            _ = wait_for(Duration::from_secs(30),async || {
                probes += 1;
                Ok(false)
            }) => panic!("unexpected completion"),
            () = sleep(Duration::from_millis(10)) => {}
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(probes, 1);
    }
}
