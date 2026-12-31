use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use pathchord_config::{
    ConfigurationDocuments, ConfigurationError, ConfigurationSource, ResourceChange, Role,
    RoleLayout, SelectedSource, SourceTransaction,
};
use pathchord_policy::{CompiledPolicy, Generation, KubeConfig, PolicyConfig};
use serde_json::{Value, json};

use super::{Output, write_identity};

mod declarative;
mod schema;
mod workspace;

pub(super) fn plural(kind: &str) -> String {
    let value = kind.to_ascii_lowercase();
    if let Some(stem) = value.strip_suffix('y') {
        format!("{stem}ies")
    } else if value.ends_with('s') {
        format!("{value}es")
    } else {
        format!("{value}s")
    }
}

pub(super) fn kinds(role: Role) -> Vec<String> {
    schema::kinds(role)
}

pub(super) fn explain(field: &str, role: Role, output: Output) -> Result<()> {
    print(output, &schema::explain(field, role)?)
}

const MANAGED: &str = "managed.yaml";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum TargetRole {
    Ingress,
    Egress,
}

impl From<TargetRole> for Role {
    fn from(role: TargetRole) -> Self {
        match role {
            TargetRole::Ingress => Self::Ingress,
            TargetRole::Egress => Self::Egress,
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct ConfigArgs {
    #[arg(skip)]
    pub(super) role: Option<TargetRole>,
    #[command(subcommand)]
    command: ConfigCommand,
}

impl ConfigArgs {
    pub(super) fn is_diff(&self) -> bool {
        matches!(self.command, ConfigCommand::Diff { .. })
    }
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Create a minimal role configuration and private directories.
    Init {
        /// Initialize both roles in their separate default directories.
        #[arg(long)]
        both: bool,
        /// Explicitly generate missing identities without prompting.
        #[arg(long)]
        generate_identity: bool,
    },
    /// Validate the complete resource source.
    Validate,
    /// Report effective paths and their provenance.
    Paths,
    /// Show effective settings and authored resources.
    View {
        /// Include sensitive fields only in an interactive terminal.
        #[arg(long)]
        reveal_secrets: bool,
    },
    /// List authored resources or show one by KIND NAME or KIND/NAME.
    Get(Query),
    /// Compare complete resources with managed.yaml (0 unchanged, 1 changed, 2 error).
    Diff {
        /// YAML manifest path, or - for standard input.
        #[arg(short = 'f', long)]
        file: PathBuf,
    },
    /// Create or replace named managed resources without pruning unrelated ones.
    Apply {
        /// YAML manifest path, or - for standard input.
        #[arg(short = 'f', long)]
        file: PathBuf,
        /// Validate and preview without writing files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Create a resource from a YAML manifest.
    Create {
        /// YAML manifest path, or - for standard input.
        #[arg(short = 'f', long)]
        file: PathBuf,
        /// Validate and preview without writing files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Merge a YAML mapping into a managed resource.
    Patch {
        #[command(flatten)]
        selector: Selector,
        /// YAML manifest path, or - for standard input.
        #[arg(short = 'f', long)]
        file: PathBuf,
        /// Validate and preview without writing files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete a managed resource.
    Delete {
        #[command(flatten)]
        selector: Selector,
        /// Validate and preview without writing files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Move resources from a hand-authored YAML file into managed.yaml.
    Adopt {
        /// Resource in KIND/NAME form.
        #[arg(required_unless_present = "all_from", conflicts_with = "all_from")]
        resource: Option<String>,
        /// Namespace of the selected resource.
        #[arg(long, default_value = "default")]
        namespace: String,
        /// Adopt all resources from this file.
        #[arg(long)]
        all_from: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct Query {
    /// Resource kind or KIND/NAME.
    resource: String,
    /// Exact resource name, when using KIND NAME.
    name: Option<String>,
    /// Namespace to inspect (defaults to default).
    #[arg(short = 'n', long)]
    namespace: Option<String>,
    /// List every namespace. Use -o json for scripts or select one namespace for -o name.
    #[arg(short = 'A', long, conflicts_with_all = ["namespace", "name"])]
    all_namespaces: bool,
}

#[derive(Debug, Args)]
struct Selector {
    /// Resource in KIND/NAME form.
    resource: String,
    /// Namespace of the selected resource.
    #[arg(short = 'n', long, default_value = "default")]
    namespace: String,
}

impl Selector {
    fn matches(&self, resource: &Value) -> bool {
        let Some((kind, name)) = self.resource.split_once('/') else {
            return false;
        };
        resource["kind"]
            .as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(kind))
            && resource["metadata"]["name"].as_str() == Some(name)
            && resource["metadata"]["namespace"]
                .as_str()
                .unwrap_or("default")
                == self.namespace
    }
}

pub(super) async fn run(
    args: ConfigArgs,
    output: Output,
    file: Option<&Path>,
    directory: Option<&Path>,
    socket: Option<&Path>,
    no_headers: bool,
) -> Result<bool> {
    let list_format = no_headers || matches!(output, Output::Name | Output::Wide);
    if list_format && !matches!(args.command, ConfigCommand::Get(_)) {
        return Err("table options and name output require a config get list".into());
    }
    if let ConfigCommand::Init {
        both,
        generate_identity,
    } = args.command
    {
        let roles =
            match (both, args.role) {
                (true, None) if file.is_none() && directory.is_none() => {
                    vec![Role::Ingress, Role::Egress]
                }
                (false, Some(role)) => vec![role.into()],
                _ => return Err(
                    "select exactly one of --role or --both, and use separate sources with --both"
                        .into(),
                ),
            };
        if both
            && ["PATHCHORD_CONFIG", "PATHCHORD_CONFIG_DIR"]
                .iter()
                .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
        {
            return Err("--both requires distinct default sources; unset the configuration source environment variables".into());
        }
        let mut initialized = Vec::new();
        for role in roles {
            let layout = RoleLayout::current(role)?;
            let selection = SelectedSource::resolve(&layout, file, directory)?;
            initialized.push(init(role, &layout, &selection, generate_identity).await?);
        }
        print(
            output,
            &json!({"development": both, "initialized": initialized}),
        )?;
        return Ok(false);
    }
    let role = args.role.map_or(Role::Ingress, Role::from);
    if let ConfigCommand::Get(query) = &args.command
        && query.all_namespaces
        && matches!(output, Output::Name)
    {
        return Err(
            "-o name omits namespaces. Select one with -n NAMESPACE or use -A -o json".into(),
        );
    }
    let layout = RoleLayout::current(role)?;
    let selection = SelectedSource::resolve(&layout, file, directory)?;
    if let ConfigCommand::Get(query) = &args.command {
        let (kind, name) = super::split_selector(&query.resource, query.name.as_deref())?;
        let kind = schema::resolve_kind(&kind, role)?;
        if name.as_deref().is_some_and(|value| value.contains('/')) {
            return Err("expected KIND NAME or KIND/NAME".into());
        }
        if name.is_some() && (query.all_namespaces || list_format) {
            return Err("a named resource cannot use list options".into());
        }
        if no_headers && !matches!(output, Output::Human | Output::Wide) {
            return Err("--no-headers requires table output".into());
        }
        let source = selection.bind().await?;
        let (loaded, _) = workspace::inspect(role, &source).await?;
        validate(role, &source, &loaded.documents)?;
        get(
            &loaded,
            &source,
            &kind,
            name.as_deref(),
            query,
            output,
            no_headers,
        )?;
        return Ok(false);
    }
    let source = selection.bind().await?;
    match args.command {
        ConfigCommand::Validate => {
            let (loaded, _) = workspace::inspect(role, &source).await?;
            if let Err(error) = validate(role, &source, &loaded.documents) {
                let (code, message) = validation_diagnostic(error.as_ref());
                if !matches!(output, Output::Human) {
                    print(
                        output,
                        &json!({
                            "valid": false, "role": role.name(), "source": source.path(),
                            "error": {"code": code, "message": message},
                        }),
                    )?;
                }
                return Err(format!("{code} in {}: {message}", source.path().display()).into());
            }
            print(
                output,
                &json!({"valid": true, "role": role.name(), "source": source.path()}),
            )
        }
        ConfigCommand::View { reveal_secrets } => {
            if reveal_secrets
                && (!matches!(output, Output::Human)
                    || !std::io::stdout().is_terminal()
                    || !std::io::stdin().is_terminal())
            {
                return Err(
                    "--reveal-secrets requires an interactive terminal and human output".into(),
                );
            }
            let (loaded, status) = workspace::inspect(role, &source).await?;
            let mut resources = loaded
                .documents
                .iter()
                .map(|text| resources(text))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            if !reveal_secrets {
                for resource in &mut resources {
                    redact(resource);
                }
            }
            let paths = paths(role, &layout, &selection, &source, &loaded, socket)?;
            let mut report = json!({"effective_paths":paths,"resources":resources});
            if let Some(status) = status {
                report["sync"] = status;
            }
            print(output, &report)
        }
        ConfigCommand::Paths => {
            let (loaded, _) = workspace::inspect(role, &source).await?;
            print(
                output,
                &paths(role, &layout, &selection, &source, &loaded, socket)?,
            )
        }
        command => return edit(role, &source, command, output, confirm).await,
    }?;
    Ok(false)
}

fn get(
    loaded: &ConfigurationDocuments,
    source: &ConfigurationSource,
    kind: &str,
    name: Option<&str>,
    query: &Query,
    output: Output,
    no_headers: bool,
) -> Result<()> {
    let namespace = query.namespace.as_deref().unwrap_or("default");
    let mut items = Vec::new();
    for (file, text) in loaded.files.iter().zip(&loaded.documents) {
        for mut resource in resources(text)? {
            let (resource_kind, ns, resource_name) = declarative::identity(&resource)?;
            if resource_kind != kind
                || (!query.all_namespaces && ns != namespace)
                || name.is_some_and(|name| name != resource_name)
            {
                continue;
            }
            if name.is_some() {
                redact(&mut resource);
                return print(output, &json!({"resource": resource, "source": file}));
            }
            items.push((ns.to_owned(), resource_name.to_owned(), file));
        }
    }
    if let Some(name) = name {
        return Err(format!("{kind}/{name} not found in namespace {namespace:?}. Try pathchordctl config get {kind} -A").into());
    }
    items.sort();
    if matches!(output, Output::Json | Output::Yaml) {
        let items = items
            .iter()
            .map(|(ns, name, file)| json!({"kind":kind,"namespace":ns,"name":name,"source":file}))
            .collect::<Vec<_>>();
        return print(output, &json!({"items":items}));
    }
    if matches!(output, Output::Name) {
        for (_, name, _) in items {
            println!("{kind}/{name}");
        }
        return Ok(());
    }
    if items.is_empty() && !no_headers {
        println!("No {} found.", plural(kind));
        return Ok(());
    }
    let wide = matches!(output, Output::Wide);
    let mut lines = Vec::new();
    if !no_headers {
        let mut header = vec![
            "NAMESPACE".into(),
            "KIND".into(),
            "NAME".into(),
            "SOURCE".into(),
        ];
        if wide {
            header.push("OWNERSHIP".into());
        }
        lines.push(header);
    }
    for (ns, name, file) in items {
        let mut row = vec![
            super::display_value(Some(&json!(ns))),
            kind.into(),
            name,
            super::display_value(Some(&json!(file))),
        ];
        if wide {
            row.push(
                if *file == Path::new("local database") {
                    "database"
                } else if source.is_directory() && *file == source.path().join(MANAGED) {
                    "managed"
                } else {
                    "authored"
                }
                .into(),
            );
        }
        lines.push(row);
    }
    print!("{}", super::view::format_table(lines, no_headers));
    Ok(())
}

fn validation_diagnostic(error: &(dyn std::error::Error + 'static)) -> (&'static str, String) {
    use pathchord_policy::ConfigError;
    if let Some(error) = error.downcast_ref::<pathchord_policy::CompileError>() {
        return (error.diagnostic_code(), error.to_string());
    }
    let config_error = error.downcast_ref::<ConfigError>().or_else(|| {
        match error.downcast_ref::<pathchord_config::EgressConfigurationError>() {
            Some(pathchord_config::EgressConfigurationError::Parse(error)) => Some(error),
            _ => None,
        }
    });
    match config_error {
        Some(ConfigError::Yaml(error)) => (
            "CONFIG_PARSE_ERROR",
            error.location().map_or_else(
                || "invalid resource YAML".to_owned(),
                |location| {
                    format!(
                        "invalid resource YAML at line {}, column {}",
                        location.line(),
                        location.column()
                    )
                },
            ),
        ),
        Some(ConfigError::DuplicateResource { .. }) => {
            ("CONFIG_DUPLICATE_RESOURCE", error.to_string())
        }
        Some(ConfigError::RetiredField { .. }) => ("CONFIG_RETIRED_FIELD", error.to_string()),
        Some(ConfigError::InvalidField { .. } | ConfigError::InvalidSpec { .. }) => {
            ("CONFIG_INVALID_FIELD", error.to_string())
        }
        _ => ("CONFIG_VALIDATION_FAILED", error.to_string()),
    }
}

fn validate(
    role: Role,
    source: &ConfigurationSource,
    documents: &[String],
) -> Result<Option<PolicyConfig>> {
    let inputs = documents.iter().map(String::as_str);
    let base = source.base_directory();
    match role {
        Role::Ingress => {
            let policy =
                KubeConfig::from_documents(inputs)?.into_validated_snapshot(Generation::new(1))?;
            if let Some(settings) = &policy.config().ingress_service {
                validate_private_paths(
                    source,
                    [
                        ("identity", settings.identity.as_deref()),
                        ("dataDir", settings.data_dir.as_deref()),
                        ("credentialsDir", settings.credentials_dir.as_deref()),
                        (
                            "web.tokenFile",
                            settings
                                .web
                                .as_ref()
                                .and_then(|web| web.token_file.as_deref()),
                        ),
                    ],
                )?;
            }
            let layout = RoleLayout::current(role)?;
            let (data_dir, _) =
                layout.ingress_storage_paths(base, policy.config().ingress_service.as_ref());
            let cache_root = data_dir.join("subscriptions");
            let mut owners = std::collections::BTreeSet::new();
            for subscription in &policy.config().subscriptions {
                if let Some(cache) = &subscription.cache
                    && !owners.insert(pathchord_config::resolved_subscription_cache_key(
                        &cache_root,
                        &cache.path,
                    ))
                {
                    return Err(pathchord_policy::ConfigError::from(
                        pathchord_policy::ValidationError::InvalidSubscription {
                            subscription_id: subscription.id.as_str().to_owned(),
                            reason: "cache path already belongs to another subscription",
                        },
                    )
                    .into());
                }
            }
            CompiledPolicy::compile_with_source(&policy, Some(base))?;
            Ok(Some(policy.config().clone()))
        }
        Role::Egress => {
            let spec = pathchord_config::parse_egress_service_documents(inputs)?.spec;
            validate_private_paths(
                source,
                [
                    ("identity", spec.identity.as_deref()),
                    ("authorizationDb", spec.authorization_db.as_deref()),
                    (
                        "web.tokenFile",
                        spec.web.as_ref().and_then(|web| web.token_file.as_deref()),
                    ),
                ],
            )?;
            Ok(None)
        }
    }
}

fn validate_private_paths<const N: usize>(
    source: &ConfigurationSource,
    paths: [(&'static str, Option<&Path>); N],
) -> Result<()> {
    for (field, path) in paths {
        if let Some(path) = path {
            source.validate_private_path(field, &source.base_directory().join(path))?;
        }
    }
    Ok(())
}

fn paths(
    role: Role,
    layout: &RoleLayout,
    selection: &SelectedSource,
    source: &ConfigurationSource,
    loaded: &ConfigurationDocuments,
    socket_override: Option<&Path>,
) -> Result<Value> {
    let base = source.base_directory();
    let report = |configured: Option<&Path>, default: &Path| {
        let path = RoleLayout::resolve_path(base, configured, default);
        let permissions = std::fs::symlink_metadata(&path).ok().map(|metadata| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                format!("{:04o}", metadata.permissions().mode() & 0o7777)
            }
            #[cfg(not(unix))]
            {
                if metadata.permissions().readonly() {
                    "read-only"
                } else {
                    "writable"
                }
                .to_owned()
            }
        });
        json!({"path": path, "origin": if configured.is_some() {"resource"} else {"role default"}, "permissions": permissions})
    };
    let mut result = json!({
        "role": role.name(), "source": source.path(), "source_origin": format!("{:?}", selection.origin), "base": base,
    });
    let configured_socket = match role {
        Role::Ingress => {
            let policy = validate(role, source, &loaded.documents)?.expect("Ingress policy");
            let settings = policy.ingress_service.unwrap_or_default();
            result["identity"] = report(settings.identity.as_deref(), &layout.identity);
            let (data, credentials) = layout.ingress_storage_defaults(base);
            result["state"] = report(settings.data_dir.as_deref(), data);
            result["credentials"] = report(settings.credentials_dir.as_deref(), credentials);
            if data != layout.state {
                for key in ["state", "credentials"] {
                    if result[key]["origin"] == "role default" {
                        result[key]["origin"] = json!("package default");
                    }
                }
            }
            if let Some(token) = settings.web.and_then(|web| web.token_file) {
                result["web_token"] = report(Some(&token), Path::new(""));
            }
            settings.control_socket
        }
        Role::Egress => {
            let service = pathchord_config::parse_egress_service_documents(
                loaded.documents.iter().map(String::as_str),
            )?;
            result["identity"] = report(service.spec.identity.as_deref(), &layout.identity);
            result["authorization_db"] = report(
                service.spec.authorization_db.as_deref(),
                &layout.authorization_db,
            );
            result["state"] = report(None, &layout.state);
            result["egress_id"] = json!(service.spec.egress_id.unwrap_or(service.name));
            if let Some(token) = service.spec.web.and_then(|web| web.token_file) {
                result["web_token"] = report(Some(&token), Path::new(""));
            }
            service.spec.control_socket
        }
    };
    result["control_socket"] = if let Some(socket) = socket_override {
        let mut value = report(None, socket);
        value["origin"] = json!("command line");
        value
    } else {
        report(configured_socket.as_deref(), &layout.socket)
    };
    Ok(result)
}

async fn init(
    role: Role,
    layout: &RoleLayout,
    selection: &SelectedSource,
    generate: bool,
) -> Result<Value> {
    if !selection.directory_required && !selection.path.is_dir() {
        return Err("config init requires a directory source; use --config-dir".into());
    }
    let template = match role {
        Role::Ingress => include_str!("../../../examples/ingress-direct.yaml"),
        Role::Egress => {
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: egress}\nspec: {bind: '0.0.0.0:7443'}\n"
        }
    };
    if let Some(parent) = layout.socket.parent().filter(|_| !cfg!(windows)) {
        create_directory(parent)?;
    }
    create_directory(&layout.state)?;
    if role == Role::Ingress {
        create_directory(&layout.credentials)?;
    }
    create_directory(&selection.path)?;
    let source = selection.bind().await?;
    let transaction = SourceTransaction::begin(source.path().to_owned()).await?;
    if load_for_edit(&source).await?.files.is_empty() {
        validate(role, &source, &[template.to_owned()])?;
        transaction.commit(&[ResourceChange {
            path: MANAGED.into(),
            before: None,
            after: template.to_owned(),
        }])?;
    }
    drop(transaction);
    let mut result =
        json!({"role": role.name(), "source": selection.path, "identity": layout.identity});
    if !layout.identity.try_exists()?
        && (generate || confirm("Generate the default local identity?")?)
    {
        result["public_key"] = Value::String(write_identity(&layout.identity)?);
    }
    result["identity_present"] = Value::Bool(layout.identity.try_exists()?);
    Ok(result)
}

fn create_directory(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

async fn edit(
    role: Role,
    source: &ConfigurationSource,
    command: ConfigCommand,
    output: Output,
    confirm: fn(&str) -> Result<bool>,
) -> Result<bool> {
    let mut before = match source.load().await {
        Ok(loaded) => loaded,
        Err(ConfigurationError::EmptyDirectory) => empty_documents(),
        Err(error) => return Err(error.into()),
    };
    let mut workspace = workspace::Existing::find(role, source, &mut before).await?;
    let mut localized = None;
    if let Some(existing) = &mut workspace
        && let Some(report) = existing.edit(role, source, &command, confirm).await?
    {
        print(output, &report)?;
        return Ok(false);
    }
    if !source.is_directory() {
        return Err("resource edits require a configuration directory; migrate the single-file source to a directory first".into());
    }
    let managed_path = source.path().join(MANAGED);
    let managed_before = before
        .files
        .iter()
        .position(|file| *file == managed_path)
        .map(|index| before.documents[index].clone());
    let mut managed = resources(managed_before.as_deref().unwrap_or_default())?;
    let mut extra = None;
    let diff = matches!(command, ConfigCommand::Diff { .. });
    let dry_apply = matches!(command, ConfigCommand::Apply { dry_run: true, .. });
    let mut preview = None;
    let dry_run = match command {
        ConfigCommand::Diff { file } | ConfigCommand::Apply { file, .. } => {
            let desired = resources(&read_manifest(&file)?)?;
            preview = Some(declarative::plan(
                &before,
                &managed_path,
                &mut managed,
                desired,
            )?);
            diff || dry_apply
        }
        ConfigCommand::Create { file, dry_run } => {
            let created = resources(&read_manifest(&file)?)?;
            if let Some(existing) = &workspace {
                for resource in &created {
                    existing.check_create(resource)?;
                }
            }
            managed.extend(created);
            dry_run
        }
        ConfigCommand::Patch {
            selector,
            file,
            dry_run,
        } => {
            let resource = managed
                .iter_mut()
                .find(|resource| selector.matches(resource))
                .ok_or("managed resource not found; adopt a hand-authored resource first")?;
            patch_resource(&selector, resource, &file)?;
            dry_run
        }
        ConfigCommand::Delete { selector, dry_run } => {
            let index = managed
                .iter()
                .position(|resource| selector.matches(resource))
                .ok_or("managed resource not found; adopt a hand-authored resource first")?;
            managed.remove(index);
            dry_run
        }
        ConfigCommand::Adopt {
            resource,
            namespace,
            all_from,
        } => {
            let selector = resource.map(|resource| Selector {
                resource,
                namespace,
            });
            let selected_file = if let Some(file) = all_from {
                let file = if file.is_absolute() {
                    file
                } else {
                    source.path().join(file)
                };
                Some(file.canonicalize()?)
            } else {
                None
            };
            for (file, text) in before.files.iter().zip(&before.documents) {
                if *file == managed_path || selected_file.as_ref().is_some_and(|path| path != file)
                {
                    continue;
                }
                if !file
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| {
                        extension.eq_ignore_ascii_case("yaml")
                            || extension.eq_ignore_ascii_case("yml")
                    })
                {
                    continue;
                }
                let (adopted, remaining) = adopt(text, selector.as_ref())?;
                if adopted.is_empty() {
                    continue;
                }
                if extra.is_some() {
                    return Err("resource identity occurs in more than one source file".into());
                }
                for resource in &adopted {
                    if let Some(key) =
                        workspace::check_adoption(workspace.as_ref(), source, file, resource)?
                    {
                        if adopted.len() != 1 {
                            return Err("localized resource must be the sole declaration".into());
                        }
                        localized = Some(key);
                    }
                    eprintln!(
                        "Move {:?}/{:?} from {} to {MANAGED}",
                        resource["kind"],
                        resource["metadata"]["name"],
                        file.display()
                    );
                }
                managed.extend(adopted);
                extra = Some(ResourceChange {
                    path: file.strip_prefix(source.path())?.to_owned(),
                    before: Some(text.clone()),
                    after: remaining,
                });
            }
            if extra.is_none() {
                return Err("no hand-authored YAML resources matched the adoption request".into());
            }
            false
        }
        _ => unreachable!("mutating configuration command"),
    };
    let changed = preview.as_ref().is_none_or(|changes| !changes.is_empty());
    let mut changes = vec![ResourceChange {
        path: MANAGED.into(),
        before: managed_before,
        after: serialize(&managed)?,
    }];
    if let Some(change) = extra {
        changes.push(change);
    }
    let mut candidate = before.documents.clone();
    if let Some(existing) = &workspace {
        candidate.extend_from_slice(existing.documents());
    }
    let original = validate(role, source, &candidate).ok().flatten();
    for change in &changes {
        let path = source.path().join(&change.path);
        if let Some(index) = before.files.iter().position(|file| *file == path) {
            candidate[index] = change.after.clone();
        } else {
            candidate.push(change.after.clone());
        }
    }
    let total = candidate.iter().map(String::len).sum::<usize>();
    if candidate.len() > pathchord_config::MAX_CONFIGURATION_FILES
        || total as u64 > pathchord_config::MAX_CONFIGURATION_BYTES
    {
        return Err("candidate exceeds configuration source limits".into());
    }
    let next = validate(role, source, &candidate).map_err(|error| {
        let (code, message) = validation_diagnostic(error.as_ref());
        format!("{code} in {}: {message}", source.path().display())
    })?;
    if changes.len() > 1
        && (!confirm("Candidate validated. Proceed with adoption?")?
            || !confirm("Remove the previewed resources from the source YAML?")?)
    {
        return Err("adoption cancelled".into());
    }
    if !dry_run && changed {
        if let Some(key) = localized {
            workspace
                .as_mut()
                .ok_or("missing workspace")?
                .adopt(role, source, &key, &before, &changes[0])
                .await?;
        } else {
            publish(role, source, &before, &candidate, &changes).await?;
        }
    }
    let activation = match (original, next) {
        _ if !changed => "configuration unchanged",
        (Some(original), Some(next)) if original == next => "configuration unchanged",
        (Some(original), Some(next)) if !original.requires_restart(&next) => "eligible for reload",
        _ => "restart required",
    };
    let mut report =
        json!({"written": !dry_run && changed, "path": managed_path, "activation": activation});
    if let Some(preview) = preview {
        report["changed"] = json!(changed);
        report["changes"] = Value::Array(preview);
    }
    print(output, &report)?;
    Ok(diff && changed)
}

async fn publish(
    role: Role,
    source: &ConfigurationSource,
    before: &ConfigurationDocuments,
    candidate: &[String],
    changes: &[ResourceChange],
) -> Result<()> {
    let transaction = SourceTransaction::begin(source.path().to_owned()).await?;
    let current = load_for_edit(source).await?;
    if current.files != before.files || current.documents != before.documents {
        return Err("configuration changed during editing; run the command again".into());
    }
    validate(role, source, candidate)?;
    transaction.commit(changes)?;
    Ok(())
}

async fn load_for_edit(source: &ConfigurationSource) -> Result<ConfigurationDocuments> {
    match source.load_unlocked().await {
        Ok(loaded) => Ok(loaded),
        Err(ConfigurationError::EmptyDirectory) => Ok(empty_documents()),
        Err(error) => Err(error.into()),
    }
}

fn empty_documents() -> ConfigurationDocuments {
    ConfigurationDocuments {
        documents: Vec::new(),
        directories: Default::default(),
        files: Vec::new(),
    }
}

fn read_manifest(path: &Path) -> Result<String> {
    let input: Box<dyn Read> = if path == Path::new("-") {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(path)?)
    };
    let mut text = String::new();
    input
        .take(pathchord_config::MAX_CONFIGURATION_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > pathchord_config::MAX_CONFIGURATION_BYTES {
        return Err("manifest exceeds size bound".into());
    }
    Ok(text)
}

fn resources(text: &str) -> Result<Vec<Value>> {
    pathchord_policy::resource_objects(text)?
        .into_iter()
        .map(|value| serde_json::to_value(value).map_err(Into::into))
        .collect()
}

fn serialize(resources: &[Value]) -> Result<String> {
    Ok(serde_yaml::to_string(
        &json!({"apiVersion": "pathchord.io/v1", "kind": "List", "metadata": {"name": "managed"}, "items": resources}),
    )?)
}

fn adopt(text: &str, selector: Option<&Selector>) -> Result<(Vec<Value>, String)> {
    let mut adopted = Vec::new();
    let mut remaining = String::new();
    for mut document in noyalib::cst::parse_stream(text)? {
        let values = resources(document.source())?;
        let matches = values
            .iter()
            .enumerate()
            .filter(|(_, value)| selector.is_none_or(|selector| selector.matches(value)))
            .collect::<Vec<_>>();
        if matches.is_empty() {
            remaining.push_str(document.source());
            continue;
        }
        for (_, value) in &matches {
            adopted.push((*value).clone());
        }
        if matches.len() == values.len() {
            for line in document.source().split_inclusive('\n') {
                if line.trim_start().starts_with('#') {
                    remaining.push_str(line);
                }
            }
            continue;
        }
        for (index, _) in matches.into_iter().rev() {
            document.remove(&format!("items[{index}]"))?;
        }
        remaining.push_str(document.source());
    }
    Ok((adopted, remaining))
}

fn patch_resource(selector: &Selector, resource: &mut Value, file: &Path) -> Result<()> {
    let [patch]: [_; 1] = pathchord_policy::decode_resource_yaml(&read_manifest(file)?)?
        .try_into()
        .map_err(|_| "expected a single patch document")?;
    let patch = serde_json::to_value(patch)?;
    if !patch.is_object() {
        return Err("the patch must be a YAML mapping".into());
    }
    merge_patch(resource, patch);
    if !selector.matches(resource) {
        return Err("a patch must preserve resource identity".into());
    }
    Ok(())
}

fn merge_patch(resource: &mut Value, patch: Value) {
    if let Value::Object(patch) = patch {
        if !resource.is_object() {
            *resource = json!({});
        }
        let fields = resource.as_object_mut().expect("mapping");
        for (key, value) in patch {
            if value.is_null() {
                fields.remove(&key);
            } else {
                merge_patch(fields.entry(key).or_insert(Value::Null), value);
            }
        }
    } else {
        *resource = patch;
    }
}

fn confirm(prompt: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    eprint!("{prompt} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn sensitive_field(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "password",
        "secret",
        "token",
        "privatekey",
        "authorization",
        "cookie",
    ]
    .iter()
    .any(|secret| key.contains(secret))
        || matches!(key.as_str(), "url" | "headers" | "headervalues")
}

fn redact(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                if sensitive_field(key) {
                    *value = json!("[redacted]");
                } else {
                    redact(value);
                }
            }
        }
        Value::Array(values) => values.iter_mut().for_each(redact),
        _ => {}
    }
}

fn print(output: Output, value: &Value) -> Result<()> {
    match output {
        Output::Json => println!("{}", serde_json::to_string_pretty(value)?),
        Output::Yaml => print!("{}", serde_yaml::to_string(value)?),
        Output::Human => print_fields(value, 0),
        Output::Name | Output::Wide => return Err("name and wide require a resource list".into()),
    }
    Ok(())
}

fn print_fields(value: &Value, indent: usize) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                if value.is_object() || value.is_array() {
                    println!("{:indent$}{}:", "", super::display_value(Some(&json!(key))));
                    print_fields(value, indent + 2);
                } else {
                    println!(
                        "{:indent$}{}: {}",
                        "",
                        super::display_value(Some(&json!(key))),
                        super::display_value(Some(value))
                    );
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                if value.is_object() || value.is_array() {
                    println!("{:indent$}-", "");
                    print_fields(value, indent + 2);
                } else {
                    println!("{:indent$}- {}", "", super::display_value(Some(value)));
                }
            }
        }
        _ => println!("{:indent$}{}", "", super::display_value(Some(value))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publication_rechecks_all_files_and_leaves_no_partial_writes_on_failure() {
        let root = std::env::temp_dir().join(format!(
            "pc-publish-{}",
            super::super::request_id().unwrap()
        ));
        std::fs::create_dir(&root).unwrap();
        let source = ConfigurationSource::bind(root.clone()).await.unwrap();
        let original =
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {}\n";
        let candidate = original.replace("exit", "new");
        let changes = [ResourceChange {
            path: MANAGED.into(),
            before: Some(original.to_owned()),
            after: candidate.clone(),
        }];
        std::fs::write(root.join(MANAGED), original).unwrap();
        let before = source.load().await.unwrap();
        let files = [candidate];
        std::fs::write(root.join("concurrent.yaml"), "# added by another writer").unwrap();
        let error = publish(Role::Egress, &source, &before, &files, &changes)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("configuration changed"));
        std::fs::remove_file(root.join("concurrent.yaml")).unwrap();
        // Fail acquisition of the publication lock even when running as root.
        let lock = root.join(".pathchord-lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert!(
            publish(Role::Egress, &source, &before, &files, &changes)
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(root.join(MANAGED)).unwrap(),
            original
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn initialization_preserves_the_identity_and_manifest_on_reentry() {
        let root =
            std::env::temp_dir().join(format!("pc-init-{}", super::super::request_id().unwrap()));
        let state = root.join("state");
        let configuration = root.join("config");
        let layout = RoleLayout {
            configuration: configuration.clone(),
            state: state.clone(),
            socket: root.join("runtime/egress.sock"),
            identity: state.join("identity.key"),
            credentials: state.join("credentials"),
            authorization_db: state.join("auth.db"),
            socket_candidates: Vec::new(),
        };
        let selected = SelectedSource {
            path: configuration.clone(),
            directory_required: true,
            origin: pathchord_config::SourceOrigin::CommandLine,
        };
        let created = init(Role::Egress, &layout, &selected, true).await.unwrap();
        assert_eq!(created["public_key"].as_str().unwrap().len(), 43);
        assert_eq!(created["identity_present"], true);
        let key = std::fs::read(&layout.identity).unwrap();
        assert!(key.starts_with(pathchord_config::IDENTITY_FILE_HEADER));
        let manifest = configuration.join(MANAGED);
        let authored = std::fs::read_to_string(&manifest).unwrap() + "# operator change\n";
        std::fs::write(&manifest, &authored).unwrap();
        let existing = init(Role::Egress, &layout, &selected, true).await.unwrap();
        assert_eq!(existing["identity_present"], true);
        assert!(existing.get("public_key").is_none());
        assert_eq!(std::fs::read(layout.identity).unwrap(), key);
        assert_eq!(std::fs::read_to_string(manifest).unwrap(), authored);
        assert!(!layout.authorization_db.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adopts_one_list_item_and_preserves_unrelated_comments() {
        let source = "# bundle\napiVersion: pathchord.io/v1\nkind: List\nmetadata: {name: test}\nitems:\n  - apiVersion: pathchord.io/v1\n    kind: EgressService\n    metadata: {name: moved}\n    spec: {}\n  # Keep this comment.\n  - apiVersion: pathchord.io/v1\n    kind: EgressService\n    metadata: {name: retained}\n    spec: {}\n";
        let selector = Selector {
            resource: "egressservice/moved".into(),
            namespace: "default".into(),
        };
        let (adopted, remaining) = adopt(source, Some(&selector)).unwrap();
        assert_eq!(adopted.len(), 1);
        assert_eq!(
            resources(&remaining).unwrap()[0]["metadata"]["name"],
            "retained"
        );
        assert!(remaining.contains("# Keep this comment."));
        assert!(remaining.contains("# bundle"));
    }

    #[test]
    fn adopts_one_document_and_leaves_comment_only_source() {
        let source = "# Service configuration\napiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge}\nspec: {}\n";
        let (adopted, remaining) = adopt(source, None).unwrap();
        assert_eq!(adopted.len(), 1);
        assert_eq!(remaining, "# Service configuration\n");
    }
}
