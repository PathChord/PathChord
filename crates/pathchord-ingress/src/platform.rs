//! Platform integration adapters for system proxy and packet interception.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

#[cfg(windows)]
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::ListenerId;

/// Atomically replaced protected destinations that platform adapters must not
/// feed back into transparent interception.
#[derive(Debug, Clone, Default)]
pub struct ProtectedEndpointSet {
    #[cfg(target_os = "linux")]
    gateway: Arc<Mutex<std::sync::Weak<Mutex<crate::linux_nft::Gateway>>>>,
    state: Arc<RwLock<ProtectedEndpointState>>,
}

#[derive(Debug, Default)]
struct ProtectedEndpointState {
    endpoints: BTreeSet<SocketAddr>,
    resolution_pending: bool,
    ipv4_wildcard_port: Option<u16>,
}

impl ProtectedEndpointSet {
    #[cfg(target_os = "linux")]
    pub(crate) fn kernel_counters(&self) -> std::collections::BTreeMap<ListenerId, [u64; 2]> {
        self.gateway
            .lock()
            .unwrap()
            .upgrade()
            .and_then(|gateway| gateway.lock().unwrap().counters().ok())
            .unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn attach_gateway(&self, gateway: &crate::linux_nft::SharedGateway) {
        *self.gateway.lock().unwrap() = Arc::downgrade(gateway);
    }
    pub fn replace(&self, endpoints: impl IntoIterator<Item = SocketAddr>) {
        self.publish(endpoints.into_iter().collect(), false, None);
    }

    /// Publish one capture decision for all transparent adapters. Until every
    /// required endpoint can be excluded, reject intercepted destinations.
    pub fn publish(
        &self,
        endpoints: BTreeSet<SocketAddr>,
        resolution_pending: bool,
        ipv4_wildcard_port: Option<u16>,
    ) {
        #[cfg(target_os = "linux")]
        let resolution_pending = if let Some(gateway) = self.gateway.lock().unwrap().upgrade() {
            let mut gateway = gateway.lock().unwrap();
            match gateway.protect(&endpoints, resolution_pending) {
                Ok(()) => resolution_pending,
                Err(error) => {
                    // Removing capture here would forward even rejected flows.
                    // Retain the last owned table and block new userspace flows.
                    eprintln!("kernelRouting endpoint publication failed: {error}");
                    true
                }
            }
        } else {
            resolution_pending
        };
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ProtectedEndpointState {
            endpoints,
            resolution_pending,
            ipv4_wildcard_port,
        };
    }

    #[must_use]
    pub fn resolution_pending(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolution_pending
    }

    #[must_use]
    pub fn contains(&self, endpoint: &SocketAddr) -> bool {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.resolution_pending
            || state.endpoints.contains(endpoint)
            || (state.ipv4_wildcard_port == Some(endpoint.port())
                && matches!(endpoint.ip().to_canonical(), std::net::IpAddr::V4(ip) if ip.is_loopback() || ip.is_unspecified()))
    }

    #[must_use]
    pub fn snapshot(&self) -> BTreeSet<SocketAddr> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .endpoints
            .clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformProxyKind {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformProxyRequest {
    pub listener_id: ListenerId,
    pub kind: PlatformProxyKind,
    pub endpoint: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformProxyEffect {
    pub environment_applied: bool,
    pub operating_system_applied: bool,
    pub restored: bool,
}

impl PlatformProxyEffect {
    pub const fn applied() -> Self {
        Self {
            environment_applied: true,
            operating_system_applied: true,
            restored: false,
        }
    }

    pub const fn restored() -> Self {
        Self {
            environment_applied: false,
            operating_system_applied: false,
            restored: true,
        }
    }

    pub const fn not_required() -> Self {
        Self {
            environment_applied: false,
            operating_system_applied: false,
            restored: false,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformProxyError {
    #[error("system proxy is unsupported on this platform")]
    Unsupported,
    #[error("unverified proxy owner")]
    OwnerMismatch,
    #[error("effective proxy settings differ from the requested listener")]
    EffectMismatch,
    #[error("system proxy endpoint must use a loopback address")]
    NonLoopbackEndpoint,
    #[error("system proxy journal is unavailable: {0}")]
    Journal(String),
    #[error("Windows registry operation failed: {0}")]
    Registry(String),
    #[error("Windows proxy refresh failed: {0}")]
    Refresh(String),
    #[error("injected platform proxy failure: {0}")]
    Injected(String),
}

/// Relationship to the authenticated caller. Never contains an account name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyOwnerScope {
    InteractiveUser,
    Service,
    Mismatch,
    Unknown,
    Unsupported,
}

/// Applies and exactly restores one platform proxy transaction.
pub trait PlatformProxyAdapter: std::fmt::Debug + Send + Sync {
    fn owner_scope(&self) -> ProxyOwnerScope {
        ProxyOwnerScope::Unknown
    }
    fn verifies(&self, _request: &PlatformProxyRequest) -> bool {
        false
    }
    fn recover(&self) -> Result<PlatformProxyEffect, PlatformProxyError>;

    fn apply(
        &self,
        request: &PlatformProxyRequest,
    ) -> Result<PlatformProxyEffect, PlatformProxyError>;

    fn restore(&self) -> Result<PlatformProxyEffect, PlatformProxyError>;
}

#[derive(Debug, Default)]
struct FakePlatformProxyState {
    applied: Option<PlatformProxyRequest>,
    owner: Option<ProxyOwnerScope>,
    fail_next: Option<String>,
}

/// Deterministic adapter used by platform-independent control tests.
#[derive(Debug, Default)]
pub struct FakePlatformProxyAdapter {
    state: Mutex<FakePlatformProxyState>,
}

impl FakePlatformProxyAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_owner_scope(&self, scope: ProxyOwnerScope) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .owner = Some(scope);
    }
    pub fn fail_next(&self, message: impl Into<String>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fail_next = Some(message.into());
    }

    #[must_use]
    pub fn applied(&self) -> Option<PlatformProxyRequest> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .applied
            .clone()
    }

    fn failure(state: &mut FakePlatformProxyState) -> Result<(), PlatformProxyError> {
        match state.fail_next.take() {
            Some(message) => Err(PlatformProxyError::Injected(message)),
            None => Ok(()),
        }
    }
}

impl PlatformProxyAdapter for FakePlatformProxyAdapter {
    fn owner_scope(&self) -> ProxyOwnerScope {
        self.state.lock().map_or(ProxyOwnerScope::Unknown, |state| {
            state.owner.unwrap_or(ProxyOwnerScope::InteractiveUser)
        })
    }
    fn verifies(&self, request: &PlatformProxyRequest) -> bool {
        self.applied().as_ref() == Some(request)
    }

    fn recover(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PlatformProxyError::Injected("fake adapter lock poisoned".to_owned()))?;
        Self::failure(&mut state)?;
        if state.applied.take().is_some() {
            Ok(PlatformProxyEffect::restored())
        } else {
            Ok(PlatformProxyEffect::not_required())
        }
    }

    fn apply(
        &self,
        request: &PlatformProxyRequest,
    ) -> Result<PlatformProxyEffect, PlatformProxyError> {
        if !request.endpoint.ip().is_loopback() {
            return Err(PlatformProxyError::NonLoopbackEndpoint);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| PlatformProxyError::Injected("fake adapter lock poisoned".to_owned()))?;
        Self::failure(&mut state)?;
        state.applied = Some(request.clone());
        Ok(PlatformProxyEffect::applied())
    }

    fn restore(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        self.recover()
    }
}

#[derive(Debug, Default)]
pub struct UnsupportedPlatformProxyAdapter;

impl PlatformProxyAdapter for UnsupportedPlatformProxyAdapter {
    fn recover(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        Ok(PlatformProxyEffect::not_required())
    }

    fn apply(
        &self,
        _request: &PlatformProxyRequest,
    ) -> Result<PlatformProxyEffect, PlatformProxyError> {
        Err(PlatformProxyError::Unsupported)
    }

    fn restore(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        Err(PlatformProxyError::Unsupported)
    }
}

#[cfg(windows)]
const ENVIRONMENT_KEY: &str = "Environment";
#[cfg(windows)]
const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
#[cfg(windows)]
const ENVIRONMENT_VALUES: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
#[cfg(windows)]
const INTERNET_VALUES: [&str; 3] = ["ProxyEnable", "ProxyServer", "ProxyOverride"];

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SavedRegistryValue {
    registry_type: u32,
    bytes: Vec<u8>,
}

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RegistryJournal {
    owner_sid: String,
    environment: Vec<(String, Option<SavedRegistryValue>)>,
    internet_settings: Vec<(String, Option<SavedRegistryValue>)>,
}

/// Safe Windows registry implementation with an atomic crash-recovery journal.
#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsSystemProxyAdapter {
    journal_path: PathBuf,
    // A missing journal is only harmless before the first successful apply.
    recovery_pending: Mutex<bool>,
    owner: Option<WindowsOwner>,
}

#[cfg(windows)]
impl WindowsSystemProxyAdapter {
    #[must_use]
    pub fn new(journal_path: impl Into<PathBuf>) -> Self {
        Self {
            journal_path: journal_path.into(),
            recovery_pending: Mutex::new(false),
            owner: WindowsOwner::current(),
        }
    }

    #[must_use]
    pub fn default_journal_path() -> PathBuf {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("PathChord")
            .join("system-proxy-journal.json")
    }

    fn capture(&self) -> Result<RegistryJournal, PlatformProxyError> {
        let environment = windows_registry::CURRENT_USER
            .create(ENVIRONMENT_KEY)
            .map_err(registry_error)?;
        let internet = windows_registry::CURRENT_USER
            .create(INTERNET_SETTINGS_KEY)
            .map_err(registry_error)?;
        Ok(RegistryJournal {
            owner_sid: self
                .owner
                .as_ref()
                .ok_or(PlatformProxyError::OwnerMismatch)?
                .sid
                .clone(),
            environment: ENVIRONMENT_VALUES
                .into_iter()
                .map(|name| Ok((name.to_owned(), read_registry_value(&environment, name)?)))
                .collect::<Result<_, PlatformProxyError>>()?,
            internet_settings: INTERNET_VALUES
                .into_iter()
                .map(|name| Ok((name.to_owned(), read_registry_value(&internet, name)?)))
                .collect::<Result<_, PlatformProxyError>>()?,
        })
    }

    fn apply_registry(&self, request: &PlatformProxyRequest) -> Result<(), PlatformProxyError> {
        let environment = windows_registry::CURRENT_USER
            .create(ENVIRONMENT_KEY)
            .map_err(registry_error)?;
        let internet = windows_registry::CURRENT_USER
            .create(INTERNET_SETTINGS_KEY)
            .map_err(registry_error)?;
        let (proxy_url, proxy_server) = registry_settings(request);
        for name in ENVIRONMENT_VALUES {
            environment
                .set_string(name, &proxy_url)
                .map_err(registry_error)?;
        }
        internet.set_u32("ProxyEnable", 1).map_err(registry_error)?;
        internet
            .set_string("ProxyServer", &proxy_server)
            .map_err(registry_error)?;
        internet
            .set_string("ProxyOverride", "<local>")
            .map_err(registry_error)?;
        refresh_windows_proxy()?;
        if !self.effective(request)? {
            return Err(PlatformProxyError::EffectMismatch);
        }
        Ok(())
    }

    fn effective(&self, request: &PlatformProxyRequest) -> Result<bool, PlatformProxyError> {
        let environment = windows_registry::CURRENT_USER
            .open(ENVIRONMENT_KEY)
            .map_err(registry_error)?;
        let internet = windows_registry::CURRENT_USER
            .open(INTERNET_SETTINGS_KEY)
            .map_err(registry_error)?;
        let (url, server) = registry_settings(request);
        for name in ENVIRONMENT_VALUES {
            if environment.get_string(name).map_err(registry_error)? != url {
                return Ok(false);
            }
        }
        Ok(
            internet.get_u32("ProxyEnable").map_err(registry_error)? == 1
                && internet.get_string("ProxyServer").map_err(registry_error)? == server
                && internet
                    .get_string("ProxyOverride")
                    .map_err(registry_error)?
                    == "<local>",
        )
    }

    fn read_journal(&self) -> Result<Option<RegistryJournal>, PlatformProxyError> {
        if !self
            .journal_path
            .try_exists()
            .map_err(|e| PlatformProxyError::Journal(e.to_string()))?
        {
            return Ok(None);
        }
        let encoded = std::fs::read(&self.journal_path)
            .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
        let journal: RegistryJournal = serde_json::from_slice(&encoded)
            .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
        if self
            .owner
            .as_ref()
            .is_none_or(|owner| owner.sid != journal.owner_sid)
        {
            return Err(PlatformProxyError::OwnerMismatch);
        }
        if !journal
            .environment
            .iter()
            .map(|(k, _)| k.as_str())
            .eq(ENVIRONMENT_VALUES)
            || !journal
                .internet_settings
                .iter()
                .map(|(k, _)| k.as_str())
                .eq(INTERNET_VALUES)
        {
            return Err(PlatformProxyError::Journal(
                "invalid registry inventory".into(),
            ));
        }
        Ok(Some(journal))
    }

    fn restore_journal(
        &self,
        pending: &mut bool,
    ) -> Result<PlatformProxyEffect, PlatformProxyError> {
        let Some(journal) = self.read_journal()? else {
            return if *pending {
                Err(PlatformProxyError::Journal(
                    "pending journal is missing".into(),
                ))
            } else {
                Ok(PlatformProxyEffect::not_required())
            };
        };
        *pending = true;
        let environment = windows_registry::CURRENT_USER
            .create(ENVIRONMENT_KEY)
            .map_err(registry_error)?;
        let internet = windows_registry::CURRENT_USER
            .create(INTERNET_SETTINGS_KEY)
            .map_err(registry_error)?;
        // WinINet may normalize registry value types while processing the
        // settings-change notification. Restore once before notifying so the
        // API sees the saved values, then restore a second time after the
        // notification so the journal's exact type and bytes win over any
        // normalization (for example REG_EXPAND_SZ -> REG_SZ).
        restore_values(&environment, &journal.environment)?;
        restore_values(&internet, &journal.internet_settings)?;
        refresh_windows_proxy()?;
        restore_values(&environment, &journal.environment)?;
        restore_values(&internet, &journal.internet_settings)?;
        if self.capture()? != journal {
            return Err(PlatformProxyError::EffectMismatch);
        }
        std::fs::remove_file(&self.journal_path)
            .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
        *pending = false;
        Ok(PlatformProxyEffect::restored())
    }
}

#[cfg(windows)]
impl Default for WindowsSystemProxyAdapter {
    fn default() -> Self {
        Self::new(Self::default_journal_path())
    }
}

#[cfg(windows)]
impl Drop for WindowsSystemProxyAdapter {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.recovery_pending.lock() {
            let _ = self.restore_journal(&mut pending);
        }
    }
}

#[cfg(windows)]
impl PlatformProxyAdapter for WindowsSystemProxyAdapter {
    fn owner_scope(&self) -> ProxyOwnerScope {
        match &self.owner {
            None => ProxyOwnerScope::Unknown,
            Some(owner) if !owner.interactive => ProxyOwnerScope::Service,
            Some(owner) => owner.pipe_scope(),
        }
    }
    fn verifies(&self, request: &PlatformProxyRequest) -> bool {
        let Ok(_guard) = self.recovery_pending.lock() else {
            return false;
        };
        matches!(self.read_journal(), Ok(Some(_))) && self.effective(request).unwrap_or(false)
    }

    fn recover(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        let mut pending = self
            .recovery_pending
            .lock()
            .map_err(|_| PlatformProxyError::Journal("operation lock poisoned".to_owned()))?;
        self.restore_journal(&mut pending)
    }

    fn apply(
        &self,
        request: &PlatformProxyRequest,
    ) -> Result<PlatformProxyEffect, PlatformProxyError> {
        if !request.endpoint.ip().is_loopback() {
            return Err(PlatformProxyError::NonLoopbackEndpoint);
        }
        let mut pending = self
            .recovery_pending
            .lock()
            .map_err(|_| PlatformProxyError::Journal("operation lock poisoned".to_owned()))?;
        if self.owner.as_ref().is_none_or(|owner| !owner.interactive) {
            return Err(PlatformProxyError::OwnerMismatch);
        }
        self.restore_journal(&mut pending)?;
        let journal = self.capture()?;
        atomic_write_json(&self.journal_path, &journal)?;
        *pending = true;
        if let Err(error) = self.apply_registry(request) {
            let _ = self.restore_journal(&mut pending);
            return Err(error);
        }
        Ok(PlatformProxyEffect::applied())
    }

    fn restore(&self) -> Result<PlatformProxyEffect, PlatformProxyError> {
        self.recover()
    }
}

#[cfg(windows)]
fn read_registry_value(
    key: &windows_registry::Key,
    name: &str,
) -> Result<Option<SavedRegistryValue>, PlatformProxyError> {
    const FILE_NOT_FOUND_HRESULT: i32 = 0x8007_0002_u32 as i32;
    match key.get_value(name) {
        Ok(value) => Ok(Some(SavedRegistryValue {
            registry_type: value.ty().into(),
            bytes: value.as_ref().to_vec(),
        })),
        Err(error) if error.code().0 == FILE_NOT_FOUND_HRESULT => Ok(None),
        Err(error) => Err(registry_error(error)),
    }
}

#[cfg(windows)]
fn restore_values(
    key: &windows_registry::Key,
    values: &[(String, Option<SavedRegistryValue>)],
) -> Result<(), PlatformProxyError> {
    const FILE_NOT_FOUND_HRESULT: i32 = 0x8007_0002_u32 as i32;
    for (name, value) in values {
        match value {
            Some(value) => key
                .set_bytes(
                    name,
                    windows_registry::Type::from(value.registry_type),
                    &value.bytes,
                )
                .map_err(registry_error)?,
            None => match key.remove_value(name) {
                Ok(()) => {}
                Err(error) if error.code().0 == FILE_NOT_FOUND_HRESULT => {}
                Err(error) => return Err(registry_error(error)),
            },
        }
    }
    Ok(())
}

#[cfg(windows)]
fn registry_error(error: impl std::fmt::Display) -> PlatformProxyError {
    PlatformProxyError::Registry(error.to_string())
}

#[cfg(windows)]
fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), PlatformProxyError> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .ok_or_else(|| PlatformProxyError::Journal("journal has no parent directory".to_owned()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
    let mut file = atomic_write_file::OpenOptions::new()
        .open(path)
        .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
    let encoded = serde_json::to_vec(value)
        .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
    file.write_all(&encoded)
        .map_err(|error| PlatformProxyError::Journal(error.to_string()))?;
    file.commit()
        .map_err(|error| PlatformProxyError::Journal(error.to_string()))
}

#[cfg(windows)]
fn socket_authority(endpoint: SocketAddr) -> String {
    match endpoint {
        SocketAddr::V4(_) => endpoint.to_string(),
        SocketAddr::V6(address) => format!("[{}]:{}", address.ip(), address.port()),
    }
}

#[cfg(windows)]
fn powershell() -> Option<std::process::Command> {
    use std::os::windows::process::CommandExt;
    let root = windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .ok()?
        .get_string("SystemRoot")
        .ok()?;
    let mut command = std::process::Command::new(
        PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    );
    command.creation_flags(0x08000000);
    Some(command)
}

#[cfg(windows)]
struct WindowsOwner {
    sid: String,
    interactive: bool,
    session: u32,
}

#[cfg(windows)]
impl std::fmt::Debug for WindowsOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsOwner")
            .field("interactive", &self.interactive)
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl WindowsOwner {
    fn query(script: &str) -> Option<String> {
        let output = powershell()?
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
    }
    fn current() -> Option<Self> {
        let value = Self::query(
            r#"
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$s=[Diagnostics.Process]::GetCurrentProcess().SessionId
$desktop=($s -gt 0 -and $me.Groups.Value -contains 'S-1-5-4' -and [Environment]::UserInteractive)
Write-Output "$($me.User.Value) $s $desktop"
"#,
        )?;
        let mut fields = value.split_whitespace();
        let sid = fields.next()?.to_owned();
        if !sid.starts_with("S-1-") {
            return None;
        }
        Some(Self {
            sid,
            session: fields.next()?.parse().ok()?,
            interactive: fields.next()? == "True",
        })
    }
    fn pipe_scope(&self) -> ProxyOwnerScope {
        let Some(peer) = pathchord_control::local_pipe_peer() else {
            return ProxyOwnerScope::Unknown;
        };
        if peer.session_id != self.session {
            return ProxyOwnerScope::Mismatch;
        }
        let Ok(elapsed) = peer.accepted.duration_since(std::time::UNIX_EPOCH) else {
            return ProxyOwnerScope::Unknown;
        };
        // Only kernel-provided numbers enter the script. Reject PID reuse since accept.
        let script = format!(
            r#"
$ErrorActionPreference='Stop'
$p=Get-CimInstance Win32_Process -Filter 'ProcessId={}' -OperationTimeoutSec 3
if ($p.SessionId -ne {} -or ([DateTimeOffset]$p.CreationDate).ToUnixTimeMilliseconds() -gt {}) {{exit 1}}
$owner=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -OperationTimeoutSec 3
if ($owner.ReturnValue -ne 0) {{exit 1}}
Write-Output $owner.Sid
"#,
            peer.process_id,
            peer.session_id,
            elapsed.as_millis()
        );
        match Self::query(&script) {
            Some(sid) if sid == self.sid => ProxyOwnerScope::InteractiveUser,
            Some(_) => ProxyOwnerScope::Mismatch,
            None => ProxyOwnerScope::Unknown,
        }
    }
}

#[cfg(windows)]
fn registry_settings(request: &PlatformProxyRequest) -> (String, String) {
    let authority = socket_authority(request.endpoint);
    let proxy_url = match request.kind {
        PlatformProxyKind::Http => format!("http://{authority}"),
        PlatformProxyKind::Socks5 => format!("socks5://{authority}"),
    };
    let proxy_server = match request.kind {
        PlatformProxyKind::Http => format!("http={authority};https={authority}"),
        PlatformProxyKind::Socks5 => format!("socks={authority}"),
    };
    (proxy_url, proxy_server)
}

#[cfg(windows)]
fn refresh_windows_proxy() -> Result<(), PlatformProxyError> {
    const SCRIPT: &str = r#"
Add-Type -Namespace PathChord -Name WinInet -MemberDefinition '
[System.Runtime.InteropServices.DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(System.IntPtr handle, int option, System.IntPtr buffer, int length);
';
$changed = [PathChord.WinInet]::InternetSetOption([System.IntPtr]::Zero, 39, [System.IntPtr]::Zero, 0);
$refresh = [PathChord.WinInet]::InternetSetOption([System.IntPtr]::Zero, 37, [System.IntPtr]::Zero, 0);
if (-not ($changed -and $refresh)) { exit 1 }
"#;
    let output = powershell()
        .ok_or(PlatformProxyError::OwnerMismatch)?
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .output()
        .map_err(|error| PlatformProxyError::Refresh(error.to_string()))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(PlatformProxyError::Refresh(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PlatformProxyRequest {
        PlatformProxyRequest {
            listener_id: ListenerId::new("local-http"),
            kind: PlatformProxyKind::Http,
            endpoint: "127.0.0.1:8080".parse().unwrap(),
        }
    }

    #[test]
    fn fake_adapter_applies_and_restores_exact_request() {
        let adapter = FakePlatformProxyAdapter::new();
        assert_eq!(
            adapter.recover().unwrap(),
            PlatformProxyEffect::not_required()
        );
        assert_eq!(
            adapter.apply(&request()).unwrap(),
            PlatformProxyEffect::applied()
        );
        assert_eq!(adapter.applied(), Some(request()));
        assert_eq!(adapter.restore().unwrap(), PlatformProxyEffect::restored());
        assert_eq!(adapter.applied(), None);
    }

    #[test]
    fn fake_adapter_fails_closed_and_requires_loopback() {
        let adapter = FakePlatformProxyAdapter::new();
        let mut non_loopback = request();
        non_loopback.endpoint = "192.0.2.1:8080".parse().unwrap();
        assert_eq!(
            adapter.apply(&non_loopback),
            Err(PlatformProxyError::NonLoopbackEndpoint)
        );
        adapter.fail_next("registry denied");
        assert_eq!(
            adapter.apply(&request()),
            Err(PlatformProxyError::Injected("registry denied".to_owned()))
        );
        assert_eq!(adapter.applied(), None);
    }

    #[test]
    fn protected_endpoints_replace_as_one_snapshot() {
        let protected = ProtectedEndpointSet::default();
        let first = "192.0.2.1:443".parse().unwrap();
        let second = "[2001:db8::1]:53".parse().unwrap();
        protected.replace([first, second]);
        assert!(protected.contains(&first));
        assert!(protected.contains(&second));
        protected.replace([second]);
        assert!(!protected.contains(&first));
        assert_eq!(protected.snapshot(), BTreeSet::from([second]));

        protected.publish(BTreeSet::from([first]), true, None);
        assert!(protected.resolution_pending());
        assert!(protected.contains(&second));
        protected.replace([first]);
        assert!(!protected.resolution_pending());
        assert!(!protected.contains(&second));
    }
}
