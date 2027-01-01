#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod dialog;
mod directory;
mod geo_download;
mod invitation;
mod mcp;
mod profiles;
mod qr;
mod service;
mod startup;
mod sync;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use tauri::{AppHandle, Emitter, Manager, menu::MenuBuilder, tray::TrayIconBuilder};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Serialize, Deserialize)]
struct Preferences {
    device: String,
    language: String,
    theme: String,
    login: bool,
    #[serde(default)]
    mcp: bool,
    #[serde(default)]
    links: Option<Links>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Links {
    mode: String,
    primary: String,
    secondary: String,
}
fn interfaces() -> Vec<String> {
    getifaddrs::getifaddrs()
        .into_iter()
        .flatten()
        .filter(|i| {
            i.flags.contains(getifaddrs::InterfaceFlags::UP)
                && i.address
                    .ip_addr()
                    .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .map(|i| {
            #[cfg(windows)]
            {
                i.description
            }
            #[cfg(not(windows))]
            {
                i.name
            }
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

struct Host {
    root: PathBuf,
    prefs: Preferences,
    owned: Option<service::Owned>,
    management: mcp::operations::Management,
    _owner_lock: std::fs::File,
    mcp: Option<mcp::Server>,
    remote: Option<mcp::remote::Remote>,
    offered: Option<PathBuf>,
    attached: Option<PathBuf>,
    pending: Option<profiles::Pending>,
    sync_pending: Option<sync::Pending>,
    selection: Option<directory::Selection>,
}

impl Host {
    fn open(root: PathBuf) -> Result<Self> {
        profiles::private_dir(&root)?;
        let owner_lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("desktop.lock"))
            .map_err(|_| "storage")?;
        owner_lock.try_lock().map_err(|_| "existing")?;
        let file = root.join("preferences.json");
        let existing = file.try_exists().map_err(|_| "storage")?;
        let prefs = if existing {
            serde_json::from_str(&profiles::read(&file)?).map_err(|_| "storage")?
        } else {
            Preferences {
                device: format!(
                    "desktop-{:032x}",
                    crate::random_id().map_err(|_| "storage")?
                ),
                language: "auto".into(),
                theme: "auto".into(),
                login: false,
                mcp: false,
                links: None,
            }
        };
        let mut h = Self {
            root,
            prefs,
            owned: None,
            management: Default::default(),
            _owner_lock: owner_lock,
            mcp: None,
            remote: None,
            attached: None,
            offered: None,
            pending: None,
            sync_pending: None,
            selection: None,
        };
        if !existing {
            h.store(h.prefs.clone())?;
        }
        Ok(h)
    }

    fn store(&mut self, prefs: Preferences) -> Result<()> {
        let mut file = atomic_write_file::AtomicWriteFile::open(self.root.join("preferences.json"))
            .map_err(|_| "storage")?;
        let bytes = serde_json::to_vec(&prefs).map_err(|_| "storage")?;
        file.write_all(&bytes)
            .and_then(|_| file.commit())
            .map_err(|_| "storage")?;
        self.prefs = prefs;
        Ok(())
    }
}

struct Desktop {
    geo_download: tokio::sync::Mutex<()>,
    host: tokio::sync::RwLock<mcp::Shared>,
    selection_file: PathBuf,
    tray: AtomicBool,
    exiting: AtomicBool,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    Sync {
        command: pathchord_control::native_sync::NativeSync,
    },
    SyncImport {
        image: bool,
    },
    ClearSyncInvitation,
    Status,
    DirectoryStats,
    PickDirectory {
        default: bool,
    },
    SwitchDirectory {
        token: String,
    },
    Attach,
    Detach,
    Start,
    StartCapture {
        revision: String,
        interface: String,
    },
    Stop,
    Quit,
    Hide,
    Import,
    CardFile,
    Qr,
    SubmitInvitation {
        token: String,
    },
    CheckInvitation {
        token: String,
    },
    Discard {
        token: String,
    },
    PublicRequest,
    Identity,
    Card {
        text: String,
    },
    Save {
        token: String,
    },
    Payload,
    Probe {
        generation: u64,
    },
    Prefer {
        generation: u64,
        id: String,
    },
    DownloadGeo {
        site: bool,
        revision: String,
        url: String,
    },
    PickGeo {
        site: bool,
        revision: String,
    },
    PickProcess,
    SetLinks {
        links: Option<Links>,
    },
    OpenProfile,
    ParseProfile {
        draft: Value,
    },
    CheckProfile {
        revision: String,
        draft: Value,
    },
    ApplyProfile {
        revision: String,
        yaml: String,
        running: bool,
    },
    Rules,
    SaveRules {
        revision: String,
        yaml: String,
    },
    SubscriptionCache {
        revision: String,
        refresh: Option<String>,
    },
    Inventory {
        kind: String,
    },
    Refresh {
        id: String,
        revision: u64,
        generation: u64,
    },
    RemoteMcp {
        address: Option<std::net::SocketAddr>,
    },
    ReviewMcp {
        id: String,
        accept: bool,
    },
    LocalGrant {
        access: mcp::catalog::Access,
    },
    RecoverMcp,
    McpEvents,
    IssueMcp {
        access: Option<mcp::catalog::Access>,
        write: bool,
        rotate: Option<String>,
    },
    RevokeMcp {
        id: String,
    },
    SetMcp {
        enabled: bool,
    },
    GenerateMcpCertificate {
        address: std::net::SocketAddr,
    },
    ExportMcpCertificate,
    McpCertificate,
    ReviewProxy,
    Proxy {
        enabled: bool,
        id: String,
        generation: u64,
    },
    Preferences {
        language: String,
        theme: String,
        login: bool,
    },
}

fn check_window(window: &tauri::WebviewWindow) -> Result<()> {
    let url = window.url().map_err(|_| "denied")?;
    if window.label() != "main"
        || !matches!(
            (url.scheme(), url.host_str()),
            ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
        )
    {
        return Err("denied");
    }
    Ok(())
}

// Only return the same review as a file import. Decoded invitation secrets
// never make a round trip back to the renderer.
#[tauri::command]
async fn scan_qr(
    window: tauri::WebviewWindow,
    request: tauri::ipc::Request<'_>,
    state: tauri::State<'_, Desktop>,
) -> Result<Value> {
    check_window(&window)?;
    let tauri::ipc::InvokeBody::Raw(data) = request.body() else {
        return Err("qrImage");
    };
    if data.len() > qr::MAX_FILE as usize {
        return Err("qrImage");
    }
    let shared = state.host.read().await;
    let bytes = zeroize::Zeroizing::new(data.clone());
    let text = tauri::async_runtime::spawn_blocking(move || {
        qr::decode(&bytes).map(zeroize::Zeroizing::new)
    })
    .await
    .map_err(|_| "qrImage")??;
    shared.lock().await.pairing_preview(&text)
}

#[tauri::command]
async fn desktop(
    window: tauri::WebviewWindow,
    action: Action,
    state: tauri::State<'_, Desktop>,
) -> Result<Value> {
    check_window(&window)?;
    if let Action::SwitchDirectory { token } = &action {
        let mut shared = state.host.write().await;
        directory::switch(&mut shared, token, &state.selection_file).await?;
        return Ok(Value::Null);
    }
    let shared = state.host.read().await;
    if matches!(action, Action::ExportMcpCertificate) {
        let pem = mcp::remote::public_certificate(&*shared.lock().await)?;
        let path = dialog::pick(window.app_handle(), |dialog| {
            dialog.set_file_name("pathchord-mcp.pem").save_file()
        })
        .await?;
        return tauri::async_runtime::spawn_blocking(move || {
            let mut file = std::fs::File::create_new(path).map_err(|_| "export")?;
            file.write_all(pem.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|_| "storage")?;
            Ok(Value::Null)
        })
        .await
        .map_err(|_| "file")?;
    }
    if let Action::PickDirectory { default } = &action {
        let path = if *default {
            app_default(window.app_handle())?
        } else {
            dialog::pick(window.app_handle(), |dialog| dialog.pick_folder()).await?
        };
        return shared.lock().await.review_directory(path);
    }
    if let Action::DownloadGeo {
        site,
        revision,
        url,
    } = action
    {
        let _download = state.geo_download.try_lock().map_err(|_| "geoDownload")?;
        shared.lock().await.check_geo_revision(&revision)?;
        let bytes = geo_download::fetch(&url).await?;
        let bytes =
            tauri::async_runtime::spawn_blocking(move || profiles::validate_geo(bytes, site))
                .await
                .map_err(|_| "geoInvalid")??;
        return shared.lock().await.store_geo(&bytes, &revision);
    }
    // The native picker is the only file-input capability. No renderer path strings.
    if matches!(action, Action::PickGeo { .. } | Action::PickProcess) {
        let path = dialog::pick(window.app_handle(), |dialog| dialog.pick_file()).await?;
        if let Action::PickGeo { site, revision } = action {
            return shared.lock().await.import_geo(&path, site, &revision);
        }
        if !path.is_file() {
            return Err("file");
        }
        // netsock reports the Windows image filename, Linux reports /proc/PID/exe.
        #[cfg(windows)]
        let executable = path.file_name().ok_or("file")?;
        #[cfg(not(windows))]
        let executable = std::fs::canonicalize(path).map_err(|_| "file")?;
        return Ok(json!(executable.to_str().ok_or("file")?));
    }
    if let Action::SyncImport { image } = &action {
        let image = *image;
        let extensions: &[&str] = if image {
            &["png", "jpg", "jpeg"]
        } else {
            &["json"]
        };
        let path = dialog::pick(window.app_handle(), move |dialog| {
            dialog.add_filter("PathChord Sync", extensions).pick_file()
        })
        .await?;
        let text = tauri::async_runtime::spawn_blocking(move || {
            if image {
                qr::read(&path)
            } else {
                profiles::read(&path)
            }
            .map(zeroize::Zeroizing::new)
        })
        .await
        .map_err(|_| "file")??;
        let mut host = shared.lock().await;
        if host.guarded() {
            return Err("conflict");
        }
        return host.sync_invitation(text);
    }
    let card_file = matches!(action, Action::CardFile);
    let qr_image = matches!(action, Action::Qr);
    let imported = if matches!(action, Action::Import | Action::CardFile | Action::Qr) {
        let extensions: &[&str] = if qr_image {
            &["png", "jpg", "jpeg"]
        } else if card_file {
            &["json"]
        } else {
            &["yaml", "yml", "json"]
        };
        let path = dialog::pick(window.app_handle(), move |dialog| {
            dialog.add_filter("PathChord", extensions).pick_file()
        })
        .await?;
        Some(
            tauri::async_runtime::spawn_blocking(move || {
                Ok::<_, &'static str>((
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Ingress")
                        .to_owned(),
                    if qr_image {
                        qr::read(&path)?
                    } else {
                        profiles::read(&path)?
                    },
                ))
            })
            .await
            .map_err(|_| "file")??,
        )
    } else {
        None
    };
    if let Action::SubmitInvitation { token } | Action::CheckInvitation { token } = &action {
        let submit = matches!(action, Action::SubmitInvitation { .. });
        let exchange = shared.lock().await.prepare_exchange(token, submit)?;
        // Let quit, cancellation and local control proceed while HTTPS is pending.
        let result = exchange.send().await;
        return shared.lock().await.finish_exchange(token, result);
    }
    let mut host = shared.lock().await;
    if host.guarded()
        && !matches!(
            &action,
            Action::Status
                | Action::Quit
                | Action::Hide
                | Action::McpEvents
                | Action::RecoverMcp
                | Action::RemoteMcp { address: None }
                | Action::RevokeMcp { .. }
                | Action::SetMcp { enabled: false }
        )
    {
        return Err("conflict");
    }
    match action {
        Action::Sync { command } => return host.sync_action(command).await,
        Action::SyncImport { .. } => unreachable!(),
        Action::ClearSyncInvitation => {
            host.sync_pending = None;
            return Ok(Value::Null);
        }
        Action::SetLinks { links } => {
            if host.owned.is_some() || host.attached.is_some() {
                return Err("stopFirst");
            }
            if let Some(ref pair) = links {
                let names = interfaces();
                if pair.primary == pair.secondary
                    || !names.contains(&pair.primary)
                    || !names.contains(&pair.secondary)
                    || !matches!(pair.mode.as_str(), "hot" | "cold" | "aggregate")
                {
                    return Err("invalid");
                }
            }
            let mut prefs = host.prefs.clone();
            prefs.links = links;
            host.store(prefs)?;
        }
        Action::GenerateMcpCertificate { address } => {
            if host.remote.is_some() || host.root.join("mcp-cert.pem").exists() {
                return Err("conflict");
            }
            mcp::remote::ensure_certificate(&host, address)?;
        }
        Action::RemoteMcp { address } => {
            if address.is_some() && host.remote.is_some() {
                return Err("denied");
            }
            host.remote = match address {
                Some(address) => Some(mcp::remote::Remote::start(&shared, &host, address).await?),
                None => None,
            };
        }
        Action::LocalGrant { access } => {
            if host.mcp.is_none() {
                return Err("denied");
            }
            host.management.forget("00000000000000000000000000000000");
            access.check()?;
            host.management.local = Some(access);
        }
        Action::ReviewMcp { id, accept } => host.management.review(&id, accept)?,
        Action::McpEvents => return host.recent_events(),
        Action::RecoverMcp => {
            host.recover().await?;
        }
        Action::IssueMcp {
            write,
            rotate,
            access,
        } => {
            return host.remote.as_mut().ok_or("denied")?.issue(
                access.unwrap_or_else(|| mcp::catalog::Access::limited(write)),
                rotate,
            );
        }
        Action::RevokeMcp { id } => {
            host.remote.as_mut().ok_or("denied")?.revoke(&id)?;
            host.management.forget(&id);
        }
        Action::SetMcp { enabled } => {
            let server = if enabled && host.mcp.is_none() {
                Some(mcp::start(&shared, &host)?)
            } else {
                None
            };
            let mut prefs = host.prefs.clone();
            prefs.mcp = enabled;
            host.store(prefs)?;
            if !enabled {
                host.management.forget("00000000000000000000000000000000");
                host.management.local = None;
            }
            if !enabled || server.is_some() {
                host.mcp = server;
            }
        }
        Action::McpCertificate => return mcp::remote::public_certificate(&host).map(Value::String),
        Action::ExportMcpCertificate => unreachable!(),
        Action::DirectoryStats => return host.counts(),
        Action::PickDirectory { .. } | Action::SwitchDirectory { .. } => unreachable!(),
        Action::Status => {
            let mut value = host.state().await?;
            value["management"] = host.management.view();
            if host.owned.is_some()
                && let Ok(names) = host.display_names()
            {
                value["displayNames"] = names;
            }
            value["customDirectory"] = json!(app_default(window.app_handle())? != host.root);
            value["directory"] = json!(host.root);
            value["mcpCertificateAvailable"] = json!(host.root.join("mcp-cert.pem").is_file());
            value["remoteMcp"] = json!(host.remote.as_ref().map(|r| r.view()));
            if host.mcp.is_some() {
                value["mcpConfig"] = mcp::config(&host).unwrap_or(Value::Null);
            }
            value["interfaces"] = json!(interfaces());
            value["platform"] = json!(std::env::consts::OS);
            if host.attached.is_none()
                && host.owned.is_none()
                && let Ok(dir) = host.directory()
                && let Ok((admin, tun, revision)) = profiles::capture_settings(&dir)
            {
                value["networkAdmin"] = json!(admin);
                value["hasTun"] = json!(tun);
                value["captureRevision"] = json!(revision);
            }
            value["tray"] = json!(state.tray.load(Ordering::Acquire));
            return Ok(value);
        }
        Action::Attach => host.attach().await?,
        Action::Detach => host.attached = None,
        Action::Start => host.start().await?,
        Action::StartCapture {
            revision,
            interface,
        } => {
            let (_, tun, current) = profiles::capture_settings(&host.directory()?)?;
            if !tun || current != revision {
                return Err("conflict");
            }
            if !interfaces().contains(&interface) || interface.eq_ignore_ascii_case("PathChord") {
                return Err("captureLink");
            }
            host.start_with_capture(Some(interface)).await?;
        }
        Action::Stop => host.stop().await?,
        Action::Quit => {
            host.close_management().await?;
            state.exiting.store(true, Ordering::Release);
            window.app_handle().exit(0);
        }
        Action::Hide => {
            if !state.tray.load(Ordering::Acquire) {
                return Err("tray");
            }
            window.hide().map_err(|_| "tray")?;
        }
        Action::PublicRequest => return host.public_request().map(Value::String),
        Action::Identity => return host.identity(),
        Action::Import | Action::CardFile | Action::Qr => {
            let (name, source) = imported.ok_or("file")?;
            if qr_image
                || matches!(action, Action::CardFile)
                || serde_json::from_str::<Value>(&source)
                    .is_ok_and(|v| matches!(v["kind"].as_str(), Some("invitation" | "connection")))
            {
                return host.pairing_preview(&source);
            }
            return host.preview(name, source);
        }
        Action::Card { text } => return host.pairing_preview(&text),
        Action::Discard { token } => {
            if host.pending.as_ref().is_some_and(|p| p.token == token) {
                host.pending = None;
            }
        }
        Action::SubmitInvitation { .. } | Action::CheckInvitation { .. } => unreachable!(),
        Action::Save { token } => host.save(token).await?,
        Action::DownloadGeo { .. } | Action::PickGeo { .. } | Action::PickProcess => unreachable!(),
        Action::Payload => return host.payload().await,
        Action::Probe { generation } => host
            .mutate("probe", "", 0, generation)
            .await
            .map_err(|e| if e == "control" { "probePolicy" } else { e })?,
        Action::Prefer { generation, id } => host.mutate("prefer", &id, 0, generation).await?,
        Action::OpenProfile => return host.open_profile(),
        Action::ParseProfile { draft } => return host.parse_profile(draft),
        Action::CheckProfile { revision, draft } => return host.check_profile(&revision, draft),
        Action::ApplyProfile {
            revision,
            yaml,
            running,
        } => {
            host.apply_profile(&revision, yaml, running).await?;
            return Ok(json!(host.edit_source()?.1));
        }
        Action::Rules => return host.rules(),
        Action::SaveRules { revision, yaml } => host.save_rules(revision, yaml).await?,
        Action::SubscriptionCache { revision, refresh } => {
            let directory = host.directory()?;
            let mut command = host.subscription_cache_command(&revision, refresh.as_deref())?;
            drop(host);
            let result =
                tokio::task::spawn_blocking(move || service::read_subscription_cache(&mut command))
                    .await
                    .map_err(|_| "subscriptionCache")??;
            let host = shared.lock().await;
            if host.directory()? != directory
                || host.owned.is_some()
                || host.attached.is_some()
                || host.guarded()
                || host.edit_source()?.1 != revision
            {
                return Err("conflict");
            }
            return Ok(result);
        }
        Action::Inventory { kind } => return host.inventory(&kind).await,
        Action::Refresh {
            id,
            revision,
            generation,
        } => host.mutate("refresh", &id, revision, generation).await?,
        Action::ReviewProxy => return host.review_proxy().await,
        Action::Proxy {
            enabled,
            id,
            generation,
        } => {
            host.mutate(
                if enabled { "enable" } else { "disable" },
                &id,
                0,
                generation,
            )
            .await?
        }
        Action::Preferences {
            language,
            theme,
            login,
        } => {
            if !matches!(language.as_str(), "en" | "zh" | "auto")
                || !matches!(theme.as_str(), "dark" | "light" | "auto")
            {
                return Err("invalid");
            }
            let previous = host.prefs.clone();
            if login != previous.login {
                if host.root != app_default(window.app_handle())? {
                    return Err("login");
                }
                startup::set(login)?
            }
            if let Err(e) = host.store(Preferences {
                language,
                theme,
                login,
                ..previous.clone()
            }) {
                if login != previous.login {
                    let _ = startup::set(previous.login);
                }
                return Err(e);
            }
        }
    }
    Ok(Value::Null)
}

fn app_default(app: &AppHandle) -> Result<PathBuf> {
    Ok(app
        .path()
        .app_local_data_dir()
        .map_err(|_| "storage")?
        .join("client"))
}

fn open(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn install_tray(app: &AppHandle) -> tauri::Result<()> {
    let menu = MenuBuilder::new(app)
        .text("open", "PathChord")
        .text("toggle", "Start / Stop local Ingress")
        .text("copy", "Copy listener")
        .separator()
        .text("quit", "Quit")
        .build()?;
    let mut builder = TrayIconBuilder::with_id("pathchord")
        .tooltip("PathChord")
        .menu(&menu);
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder
        .on_menu_event(|app, event| {
            open(app);
            let _ = app.emit_to("main", "tray", event.id().as_ref());
        })
        .build(app)?;
    Ok(())
}

fn hide_on_close(tray_installed: bool, tray_available: bool) -> bool {
    tray_installed && tray_available
}

fn desktop_directory(args: &[std::ffi::OsString]) -> Result<Option<PathBuf>> {
    let path = match args {
        [] => return Ok(None),
        [flag, value] if flag == "--config-dir" || flag == "-C" => PathBuf::from(value),
        [arg] => PathBuf::from(
            arg.to_str()
                .and_then(|s| s.strip_prefix("--config-dir="))
                .ok_or("invalid")?,
        ),
        _ => return Err("invalid"),
    };
    if path.as_os_str().is_empty() {
        return Err("invalid");
    }
    std::path::absolute(path).map(Some).map_err(|_| "storage")
}

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--mcp-service")) {
        if mcp::daemon::start().is_err() {
            std::process::exit(1)
        }
        return;
    }
    let directory = desktop_directory(&std::env::args_os().skip(1).collect::<Vec<_>>())
        .unwrap_or_else(|_| {
            eprintln!("Usage: pathchord-desktop [--config-dir DIRECTORY]");
            std::process::exit(2);
        });
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            open(app);
            if args.len() > 1 {
                let _ = app.emit("directory-in-use", ());
            }
        }))
        .setup(move |app| {
            let data = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&data)?;
            let selection_file = data.join("current-directory.json");
            let root = match directory {
                Some(path) => {
                    directory::prepare_root(&path).map_err(std::io::Error::other)?;
                    path
                }
                None => directory::remembered(&selection_file, data.join("client"))
                    .map_err(std::io::Error::other)?,
            };
            let host = Host::open(root).map_err(std::io::Error::other)?;
            let host = std::sync::Arc::new(tokio::sync::Mutex::new(host));
            tauri::async_runtime::block_on(async {
                let mut h = host.lock().await;
                h.initialize().await.map_err(std::io::Error::other)?;
                h.resume_recovery().await.map_err(std::io::Error::other)?;
                mcp::recovery::supervise(&host);
                if h.prefs.mcp {
                    h.mcp = mcp::start(&host, &h).ok();
                }
                Ok::<_, std::io::Error>(())
            })?;
            app.manage(Desktop {
                geo_download: tokio::sync::Mutex::new(()),
                host: tokio::sync::RwLock::new(host),
                selection_file,
                tray: AtomicBool::new(false),
                exiting: AtomicBool::new(false),
            });
            if startup::tray_available() && install_tray(app.handle()).is_ok() {
                app.state::<Desktop>().tray.store(true, Ordering::Release);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![desktop, scan_qr])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<Desktop>();
                if !state.exiting.load(Ordering::Acquire) {
                    api.prevent_close();
                    if hide_on_close(
                        state.tray.load(Ordering::Acquire),
                        startup::tray_available(),
                    ) {
                        let _ = window.hide();
                    } else {
                        let _ = window.emit("tray", "quit");
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("desktop initialization failed")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event
                && !app.state::<Desktop>().exiting.load(Ordering::Acquire)
            {
                api.prevent_exit();
                open(app);
                let _ = app.emit_to("main", "tray", "quit");
            }
        });
}

fn random_id() -> std::result::Result<u128, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)?;
    Ok(u128::from_ne_bytes(bytes))
}

#[cfg(test)]
mod integration {
    use super::*;
    #[test]
    fn directory_selection_is_explicit() {
        assert_eq!(desktop_directory(&[]), Ok(None));
        for flag in ["--config-dir", "-C"] {
            assert_eq!(
                desktop_directory(&[flag.into(), "test folder".into()])
                    .unwrap()
                    .unwrap(),
                std::path::absolute("test folder").unwrap()
            );
            assert!(desktop_directory(&[flag.into()]).is_err());
        }
        assert!(desktop_directory(&["--config-dir=".into()]).is_err());
        assert!(
            desktop_directory(&["--config-dir".into(), "a".into(), "-C".into(), "b".into()])
                .is_err()
        );
    }

    #[test]
    #[ignore = "requires packaged sidecars and an isolated account"]
    fn profile_conflicts_and_owned_shutdown() {
        // The integration harness places the bundled executables beside the test binary.
        let root = std::env::temp_dir().join(format!("pc-desktop-{:032x}", random_id().unwrap()));
        let mut host = Host::open(root.clone()).unwrap();
        assert!(
            host.preview("invalid".into(), "not a profile".into())
                .is_err()
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let preview = host
                .preview(
                    "Direct".into(),
                    profiles::DEFAULT.replace(":7890", &format!(":{port}")),
                )
                .unwrap();
            host.save(preview["token"].as_str().unwrap().to_owned())
                .await
                .unwrap();
            let profile = host.open_profile().unwrap();
            let key = profile["revision"].as_str().unwrap();
            let mut rows = profile["rows"].clone();
            rows[0]["metadata"]["name"] = json!("edited-listener");
            rows.as_array_mut().unwrap().push(json!({"apiVersion":"pathchord.io/v1","kind":"ProxyRule","desktopDisabled":true,"metadata":{"name":"paused"},"spec":{"order":10,"catchAll":true,"select":"any"}}));
            rows.as_array_mut().unwrap().push(json!({"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"manual"},"spec":{"protocol":"socks5","host":"127.0.0.1","port":1080}}));
            let review = host.check_profile(key, rows).unwrap();
            host.apply_profile(key, review["yaml"].as_str().unwrap().into(), false).await.unwrap();
            assert!(host.owned.is_none());
            assert_eq!(host.open_profile().unwrap()["rows"][0]["metadata"]["name"], "edited-listener");
            let rules = host.rules().unwrap();
            let draft = rules["yaml"].as_str().unwrap().replace("direct", "reject");
            assert_eq!(
                host.save_rules("stale".into(), draft.clone()).await,
                Err("conflict")
            );
            host.save_rules(rules["revision"].as_str().unwrap().into(), draft)
                .await
                .unwrap();
            assert!(
                host.rules().unwrap()["yaml"]
                    .as_str()
                    .unwrap()
                    .contains("reject")
            );
            #[cfg(unix)]
            {
                use std::os::unix::{fs::PermissionsExt,net::UnixListener};
                let endpoint=pathchord_config::RoleLayout::current(pathchord_config::Role::Ingress).unwrap().socket;
                assert!(endpoint.starts_with(std::env::var_os("XDG_RUNTIME_DIR").unwrap()));
                std::fs::create_dir_all(endpoint.parent().unwrap()).unwrap();
                let listener=UnixListener::bind(&endpoint).unwrap();
                std::fs::set_permissions(&endpoint,std::fs::Permissions::from_mode(0o000)).unwrap();
                assert_eq!(host.start().await,Err("denied"));
                assert!(host.owned.is_none());
                drop(listener);
                std::fs::remove_file(endpoint).unwrap();
            }
            host.start().await.unwrap();
            let view = host.state().await.unwrap();
            assert_eq!(view["owner"], "desktop");
            assert_eq!(host.open_profile().unwrap()["rows"].as_array().unwrap().last().unwrap()["desktopDisabled"],true);
            assert_eq!(view["payload"]["up"],0);
            assert!(host.payload().await.unwrap()["items"].is_array());
            let generation = view["generation"].as_u64().unwrap();
            assert_eq!(host.mutate("probe","",0,generation).await,Err("control"));
            assert_eq!(host.mutate("prefer","manual",0,generation+1).await,Err("conflict"));
            host.mutate("prefer","manual",0,generation).await.unwrap();
            assert_eq!(host.inventory("nodes").await.unwrap()["items"][0]["preferred"],true);
            host.mutate("prefer","",0,generation).await.unwrap();
            assert_eq!(
                view["listeners"]["items"][0]["bind"],
                format!("127.0.0.1:{port}")
            );
            assert!(host.start().await.is_err());
            let edit = host.open_profile().unwrap();
            let key = edit["revision"].as_str().unwrap();
            let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let target = occupied.local_addr().unwrap().to_string();
            let updated = edit["yaml"].as_str().unwrap()
                .replace(&format!("127.0.0.1:{port}"), &target);
            let updated = format!("{updated}\n---\napiVersion: pathchord.io/v1\nkind: NodeProbePolicy\nmetadata: {{name: probe}}\nspec: {{target: {{host: 127.0.0.1, port: 9}}, intervalSeconds: 3600}}");
            let checked = host.check_profile(key, json!(updated)).unwrap();
            let yaml = checked["yaml"].as_str().unwrap().to_owned();
            assert_eq!(host.apply_profile(key, yaml.clone(), true).await, Err("restored"));
            assert_eq!(host.open_profile().unwrap(), edit);
            assert_eq!(host.state().await.unwrap()["owner"], "desktop");
            drop(occupied);
            host.apply_profile(key, yaml, true).await.unwrap();
            assert_ne!(host.open_profile().unwrap()["revision"], edit["revision"]);
            assert_eq!(host.state().await.unwrap()["listeners"]["items"][0]["bind"], target);
            let generation=host.state().await.unwrap()["generation"].as_u64().unwrap();
            host.mutate("probe","",0,generation).await.unwrap();
            let selected = host.edit_source().unwrap();
            let invalid = format!("{}\n---\napiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {{name: conflict}}\nspec: {{controlSocket: /tmp/other}}",profiles::DEFAULT);
            assert_eq!(host.preview("foreign".into(),invalid),Err("external"));
            assert_eq!(host.edit_source().unwrap(),selected);
            assert_eq!(host.state().await.unwrap()["owner"],"desktop");
            assert!(host.preview("subscriptions".into(),include_str!("../../../examples/ingress-subscriptions.yaml").to_string()).unwrap()["subscriptions"]==1);
            let request=host.identity().unwrap();
            let doc=pathchord_policy::pairing::Document::decode(request["request"].as_str().unwrap().as_bytes()).unwrap();
            assert!(matches!(doc,pathchord_policy::pairing::Document::Request{ingress_id,..} if ingress_id==host.prefs.device));
            let mut viewer=Host::open(root.join("viewer")).unwrap();
            viewer.attached=Some(host.socket());
            assert_eq!(viewer.state().await.unwrap()["owner"],"external");
            assert_eq!(viewer.stop().await,Err("independent"));
            assert_eq!(viewer.mutate("refresh","test",1,1).await,Err("independent"));
            drop(viewer);
            assert_eq!(host.state().await.unwrap()["owner"],"desktop");
            host.stop().await.unwrap();
            assert!(host.owned.is_none());
        });
        std::fs::remove_dir_all(root).unwrap();
    }
}
