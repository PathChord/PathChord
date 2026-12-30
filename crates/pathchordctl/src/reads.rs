use super::*;
use pathchord_control::RUNTIME_RESOURCES;
use serde_json::json;
use std::ffi::OsString;

pub(super) fn parse(args: impl IntoIterator<Item = OsString>) -> (Cli, bool) {
    let mut args: Vec<_> = args.into_iter().collect();
    // Only command-local --output historically denoted a destination.
    let mut legacy = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].to_str() {
            Some(
                "--role" | "--actor" | "--socket" | "--retry-request" | "--config" | "-c" | "-C"
                | "--config-dir" | "-o" | "--output",
            ) => i += 2,
            Some(s) if s.starts_with('-') => i += 1,
            Some("export-diagnostics") => {
                let tail = &mut args[i + 1..];
                if !tail
                    .iter()
                    .any(|x| x == "--file" || x.as_encoded_bytes().starts_with(b"--file="))
                {
                    for arg in tail {
                        if arg == "--output" {
                            *arg = "--file".into();
                            legacy = true
                        } else if let Some(file) =
                            arg.to_str().and_then(|a| a.strip_prefix("--output="))
                        {
                            *arg = format!("--file={file}").into();
                            legacy = true
                        }
                    }
                }
                break;
            }
            _ => break,
        }
    }
    let mut cmd = Cli::command();
    // Clap permits the same global option on each side of a subcommand.
    // Never silently replace the selected role, endpoint or output format.
    for (long, short) in [
        ("--role", None),
        ("--socket", None),
        ("--output", Some("-o")),
    ] {
        if args
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(i, _)| args[i - 1] != "--public-key")
            .map_while(|(_, arg)| (arg != "--").then_some(arg))
            .filter_map(|arg| arg.to_str())
            .filter(|arg| {
                *arg == long
                    || arg.strip_prefix(long).is_some_and(|v| v.starts_with('='))
                    || short.is_some_and(|s| arg.starts_with(s))
            })
            .count()
            > 1
        {
            cmd.error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("specify {long} only once"),
            )
            .exit();
        }
    }
    let mut help = String::from("{about}\n\n{usage-heading} {usage}\n");
    for (title, names) in [
        (
            "Runtime",
            "status get describe diagnostics export-diagnostics",
        ),
        ("Automation", "is-active is-ready is-connected show wait"),
        (
            "Configuration and administration",
            "config explain api-resources sync enroll identity keygen system-proxy",
        ),
        ("Client", "completion version"),
    ] {
        help.push_str(&format!("\n{title}:\n"));
        for name in names.split_whitespace() {
            let about = cmd.find_subcommand(name).unwrap().get_about().unwrap();
            help.push_str(&format!("  {name:20}{about}\n"));
        }
    }
    help.push_str("\nOptions:\n{options}\n\nExamples:\n  pathchordctl status\n  pathchordctl get enrollments\n  pathchordctl config validate\n  pathchordctl status --role egress -o yaml\n  pathchordctl help get\n");
    cmd = cmd.help_template(help);
    let cli =
        Cli::from_arg_matches_mut(&mut cmd.get_matches_from(args)).unwrap_or_else(|e| e.exit());
    if legacy {
        eprintln!("Deprecated export destination --output FILE, use --file FILE");
    }
    (cli, legacy)
}

pub(super) fn split_selector(
    resource: &str,
    name: Option<&str>,
) -> Result<(String, Option<String>), CliError> {
    let (kind, name) = match resource.split_once('/') {
        Some((kind, id)) if name.is_none() => (kind, Some(id)),
        None => (resource, name),
        _ => return Err(CliError::Config("choose TYPE NAME or TYPE/NAME".into())),
    };
    if kind.is_empty()
        || name.is_some_and(|s| {
            s.split('/').any(|p| p.trim().is_empty()) || s.chars().any(char::is_control)
        })
    {
        return Err(CliError::Config("expected TYPE NAME or TYPE/NAME".into()));
    }
    Ok((kind.into(), name.map(str::to_owned)))
}

pub(super) struct Target {
    pub socket: Option<PathBuf>,
    pub actor: String,
    pub selected: Option<Role>,
    pub config: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
}
impl Target {
    pub async fn resolve(
        &self,
        required: Option<Role>,
    ) -> Result<(PathBuf, Option<ResponseEnvelope>), CliError> {
        if let (Some(role), Some(selected)) = (required, self.selected)
            && role != selected
        {
            return Err(CliError::Config(format!(
                "operation requires --role {}",
                role.name()
            )));
        }
        let role = required.or(self.selected).unwrap_or(Role::Ingress);
        if let Some(socket) = &self.socket {
            if required.is_none() && self.selected.is_none() {
                return Ok((socket.clone(), None));
            }
            let status = call_endpoint(socket, status_request(&self.actor), Some(role)).await?;
            if status.ok && (field(&status, "egress_id").is_some() != (role == Role::Egress)) {
                return Err(CliError::Config(format!(
                    "{} is not a {} endpoint, check --socket",
                    socket.display(),
                    role.name()
                )));
            }
            return Ok((socket.clone(), Some(status)));
        }
        let (path, status) = discover(
            role,
            &self.actor,
            self.config.as_deref(),
            self.config_dir.as_deref(),
        )
        .await?;
        Ok((path, Some(status)))
    }
}

pub(super) fn document(value: &Value, output: Output) -> Result<(), CliError> {
    if matches!(output, Output::Yaml) {
        print!("{}", serde_yaml::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

pub(super) fn catalog(selected: Option<Role>, output: Output) -> Result<(), CliError> {
    let mut rows = Vec::new();
    for role in [Role::Ingress, Role::Egress] {
        if selected.is_some_and(|r| r != role) {
            continue;
        }
        let mut add = |name: &str, alias: &str, scope: &str, verbs: &str| {
            rows.push(
                json!({"name":name,"alias":alias,"role":role.name(),"scope":scope,"verbs":verbs}),
            );
        };
        add("status", "", "runtime", "get,describe");
        add("diagnostics", "", "runtime", "get");
        if role == Role::Ingress {
            for r in RUNTIME_RESOURCES {
                add(
                    r.kind,
                    r.kind.trim_end_matches('s'),
                    "runtime",
                    "get,describe",
                );
            }
        } else {
            add(
                "enrollments",
                "enrollment",
                "runtime",
                "get,describe,enroll",
            );
        }
        for kind in config::kinds(role) {
            add(
                &kind,
                &config::plural(&kind),
                "config",
                "get,create,patch,delete,adopt,diff,apply",
            );
        }
    }
    if !matches!(output, Output::Human) {
        return document(&json!(rows), output);
    }
    let mut stdout = std::io::stdout().lock();
    let write = |r: std::io::Result<()>| r.map_err(|e| CliError::Config(e.to_string()));
    write(writeln!(
        stdout,
        "{:25} {:25} {:10} {:10} VERBS",
        "NAME", "ALIAS", "ROLE", "SCOPE"
    ))?;
    for r in rows {
        let [name, alias, role, scope, verbs] =
            ["name", "alias", "role", "scope", "verbs"].map(|k| r[k].as_str().unwrap());
        write(writeln!(
            stdout,
            "{name:25} {alias:25} {role:10} {scope:10} {verbs}"
        ))?;
    }
    Ok(())
}

pub(super) async fn run(
    target: Target,
    args: ReadArgs,
    detailed: bool,
    output: Output,
    no_headers: bool,
) -> Result<(), CliError> {
    let (kind, name) = split_selector(&args.selector.resource, args.selector.name.as_deref())?;
    let kind = ["status", "diagnostics", "enrollments"]
        .into_iter()
        .chain(RUNTIME_RESOURCES.map(|r| r.kind))
        .find(|k| {
            kind.eq_ignore_ascii_case(k)
                || (*k != "status" && kind.eq_ignore_ascii_case(k.trim_end_matches('s')))
        })
        .ok_or_else(|| {
            CliError::Config("unknown resource, try pathchordctl api-resources".into())
        })?;
    let singleton = matches!(kind, "status" | "diagnostics");
    let list = !singleton && name.is_none();
    let paging = args.page_size.is_some() || args.page_token.is_some();
    if (singleton && name.is_some())
        || (detailed && (list || kind == "diagnostics" || args.watch))
        || (!list && (output.list_only() || no_headers))
        || (no_headers && !matches!(output, Output::Human | Output::Wide))
        || (args.watch && !matches!(output, Output::Human | Output::Wide))
        || (paging && !list)
    {
        return Err(CliError::Config(
            "incompatible selector or output options, see pathchordctl help get and help describe"
                .into(),
        ));
    }
    let actor = target.actor.clone();
    let (required, mut req) = match kind {
        "status" => (None, status_request(actor)),
        "diagnostics" => (
            None,
            request("diagnostics.get", actor, json!({}), vec!["metrics:read"]),
        ),
        "enrollments" if list => {
            let mut query = run_enrollment_request(actor, EnrollmentCommand::List)?;
            runtime::paginate(&mut query.body, args.page_size, args.page_token)?;
            (Some(Role::Egress), query)
        }
        "enrollments" => (
            Some(Role::Egress),
            run_enrollment_request(
                actor,
                match name {
                    Some(ingress_id) => EnrollmentCommand::Get(EnrollmentGetArgs { ingress_id }),
                    None => EnrollmentCommand::List,
                },
            )?,
        ),
        _ => (
            Some(Role::Ingress),
            runtime::query(
                kind,
                name.as_deref(),
                actor,
                args.page_size,
                args.page_token,
            )?,
        ),
    };
    let (socket, mut probe) = target.resolve(required).await?;
    if let Some(status) = &probe
        && !status.ok
    {
        return print_response(status, output, false);
    }
    let mut generation = None;
    loop {
        let response = match probe.take() {
            Some(s) if kind == "status" => s,
            _ => call_endpoint(&socket, req.clone(), required.or(target.selected)).await?,
        };
        if !response.ok
            && args.watch
            && req.body.get("page_token").is_some()
            && response
                .error
                .as_ref()
                .is_some_and(|e| e.code == ErrorCode::ValidationFailed)
        {
            eprintln!("Page invalidated, refreshing the first page");
            req.request_id = request_id()?;
            req.body.as_object_mut().unwrap().remove("page_token");
            continue;
        }
        if !response.ok || matches!(output, Output::Json | Output::Yaml) {
            return print_response(&response, output, detailed);
        }
        let current = response.observed_generation.value;
        if args.watch
            && generation
                .replace(current)
                .is_some_and(|prev| prev > current)
        {
            eprintln!("Service generation reset, refreshing the first page");
            if req
                .body
                .as_object_mut()
                .and_then(|body| body.remove("page_token"))
                .is_some()
            {
                req.request_id = request_id()?;
                continue;
            }
        }
        let value = response.result.as_ref().ok_or(CliError::InvalidResponse)?;
        let mut text = if list {
            let items = value["items"].as_array().ok_or(CliError::InvalidResponse)?;
            view::table(kind, items, output, no_headers)
        } else {
            view::human(value, detailed)
        };
        if let Some(token) = value["next_page_token"].as_str() {
            eprintln!("Next page: --page-token {}", view::safe(token, 512));
        }
        if args.watch {
            text.insert_str(0, &format!("--- {kind} generation {current} ---\n"));
        }
        if let Err(e) = std::io::stdout().lock().write_all(text.as_bytes()) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(CliError::Config(e.to_string()));
        }
        if !args.watch {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        req.request_id = request_id()?;
    }
}
