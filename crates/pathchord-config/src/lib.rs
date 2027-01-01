//! Shared configuration source and role-aware loading primitives.

mod layout;
mod private_file;
pub mod sync_fields;
mod transaction;
pub use private_file::{
    IDENTITY_FILE_HEADER, PrivateFileError, read_path_identity, read_web_token,
};
pub use transaction::{ResourceChange, SourceTransaction, WorkspaceChange};

pub use layout::{Role, RoleLayout, SelectedSource, SourceOrigin};

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use tokio::io::AsyncReadExt;

use pathchord_policy::{EgressServiceSpec, KubeConfig};

pub const MAX_CONFIGURATION_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONFIGURATION_FILES: usize = 1024;
pub const MAX_CONFIGURATION_DEPTH: usize = 16;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ConfigurationError {
    #[error("the current account's home directory could not be determined")]
    MissingHome,
    #[error("configuration transaction failed: {0}")]
    Transaction(&'static str),
    #[error("set only one of PATHCHORD_CONFIG and PATHCHORD_CONFIG_DIR")]
    ConflictingEnvironment,
    #[error("a configuration directory was required")]
    ExpectedDirectory,
    #[error("private path for {0} must be outside the scanned resource tree")]
    PrivatePath(&'static str),
    #[error("configuration source I/O failed")]
    Io,
    #[error("configuration exceeds the size bound")]
    TooLarge,
    #[error("configuration directory contains too many files")]
    TooManyFiles,
    #[error("configuration directory exceeds the recursion depth bound")]
    TooDeep,
    #[error("configuration directory contains no supported files")]
    EmptyDirectory,
    #[error("configuration source must contain regular files and directories")]
    UnsupportedSource,
    #[error("configuration directory entries must not be symbolic links")]
    Symlink,
}

/// Compare cache declarations using the same root as the subscription manager.
/// This is a comparison key only. Publication still uses the configured path.
pub fn resolved_subscription_cache_key(root: &Path, configured: &str) -> PathBuf {
    let path = root.join(pathchord_policy::subscription_cache_key(configured));
    // Atomic publication can create a missing subtree. Resolve existing
    // directory aliases first, then normalize the missing suffix without
    // creating or rewriting anything in the cache.
    for ancestor in path.ancestors() {
        if let Ok(mut resolved) = std::fs::canonicalize(ancestor) {
            for component in path
                .strip_prefix(ancestor)
                .expect("path ancestor")
                .components()
            {
                match component {
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    Component::CurDir => {}
                    other => resolved.push(other),
                }
            }
            return resolved;
        }
    }
    path
}

pub async fn load_configuration_documents(
    path: impl Into<PathBuf>,
) -> Result<Vec<String>, ConfigurationError> {
    let source = ConfigurationSource::bind(path.into()).await?;
    Ok(source.load().await?.documents)
}

#[derive(Debug, Error)]
pub enum EgressConfigurationError {
    #[error("Egress configuration source failed: {0}")]
    Source(#[from] ConfigurationError),
    #[error("Egress resource parsing failed: {0}")]
    Parse(#[from] pathchord_policy::ConfigError),
    #[error("Egress configuration must contain exactly one EgressService; found {0}")]
    ServiceCount(usize),
    #[error("resource kind {kind} is not valid in Egress configuration")]
    UnsupportedKind { kind: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressServiceResource {
    pub name: String,
    pub namespace: String,
    pub spec: EgressServiceSpec,
}

pub fn parse_egress_service_documents<'a>(
    inputs: impl IntoIterator<Item = &'a str>,
) -> Result<EgressServiceResource, EgressConfigurationError> {
    let kube = KubeConfig::from_service_documents(inputs).map_err(|error| match error {
        pathchord_policy::ConfigError::UnsupportedKind(kind) => {
            EgressConfigurationError::UnsupportedKind { kind }
        }
        other => EgressConfigurationError::Parse(other),
    })?;
    let [resource] = kube.resources.as_slice() else {
        return Err(EgressConfigurationError::ServiceCount(kube.resources.len()));
    };
    let (metadata, spec) = resource
        .egress_service()
        .expect("Egress parser enforces the role");
    Ok(EgressServiceResource {
        name: metadata.name.clone(),
        namespace: metadata.namespace.clone(),
        spec: spec.clone(),
    })
}

pub async fn load_egress_service(
    path: impl Into<PathBuf>,
) -> Result<(ConfigurationSource, EgressServiceResource), EgressConfigurationError> {
    let source = ConfigurationSource::bind(path.into()).await?;
    let loaded = source.load().await?;
    let service = parse_egress_service_documents(loaded.documents.iter().map(String::as_str))?;
    Ok((source, service))
}

pub struct ConfigurationSource {
    path: PathBuf,
    directory: bool,
    embedded: Option<std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>>,
}

impl std::fmt::Debug for ConfigurationSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigurationSource")
            .field("path", &self.path)
            .field("directory", &self.directory)
            .finish_non_exhaustive()
    }
}

pub struct ConfigurationDocuments {
    pub documents: Vec<String>,
    pub directories: BTreeSet<PathBuf>,
    pub files: Vec<PathBuf>,
}

impl ConfigurationSource {
    pub async fn bind(path: PathBuf) -> Result<Self, ConfigurationError> {
        // The explicitly selected root may be a symlink. Resolve it once;
        // entries discovered inside a directory are never followed.
        let path = tokio::fs::canonicalize(path)
            .await
            .map_err(|_| ConfigurationError::Io)?;
        let metadata = tokio::fs::metadata(&path)
            .await
            .map_err(|_| ConfigurationError::Io)?;
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(ConfigurationError::UnsupportedSource);
        }
        Ok(Self {
            path,
            directory: metadata.is_dir(),
            embedded: None,
        })
    }

    /// Represent a host-owned decrypted profile as a read-only source. The
    /// logical file must never be read from or written to the filesystem.
    pub fn embedded_profile(
        mut self,
        bytes: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>,
    ) -> Result<Self, ConfigurationError> {
        if !self.directory
            || bytes.len() as u64 > MAX_CONFIGURATION_BYTES
            || std::str::from_utf8(&bytes).is_err()
        {
            return Err(ConfigurationError::UnsupportedSource);
        }
        self.path.push("ingress.yaml");
        self.directory = false;
        self.embedded = Some(bytes);
        Ok(self)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn base_directory(&self) -> &Path {
        if self.directory {
            &self.path
        } else {
            self.path.parent().expect("a canonical file has a parent")
        }
    }

    pub fn is_directory(&self) -> bool {
        self.directory
    }

    pub fn visible_descendant(&self, path: &Path) -> bool {
        path.strip_prefix(&self.path).is_ok_and(|relative| {
            relative.components().all(|component| match component {
                Component::Normal(name) => !ignored_name(name),
                _ => false,
            })
        })
    }

    /// Check a private path even when its leaf has not been created yet.
    pub fn validate_private_path(
        &self,
        field: &'static str,
        path: &Path,
    ) -> Result<(), ConfigurationError> {
        if !self.directory {
            return Ok(());
        }
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|_| ConfigurationError::Io)?
                .join(path)
        };
        let mut normalized = PathBuf::new();
        for component in absolute.components() {
            if component == Component::ParentDir {
                normalized.pop();
                continue;
            }
            normalized.push(component);
            // A Windows drive prefix alone is not a filesystem root. Opening it
            // can fail for verbatim paths or resolve against the drive's CWD.
            // Canonicalize as soon as the root component has been appended.
            if matches!(component, Component::Prefix(_)) {
                continue;
            }
            match std::fs::canonicalize(&normalized) {
                Ok(canonical) => normalized = canonical,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(ConfigurationError::Io),
            }
        }
        if normalized.starts_with(&self.path) {
            return Err(ConfigurationError::PrivatePath(field));
        }
        Ok(())
    }

    pub async fn load(&self) -> Result<ConfigurationDocuments, ConfigurationError> {
        if self.embedded.is_some() {
            return self.load_unlocked().await;
        }
        let root = self.base_directory().to_owned();
        let guard = SourceTransaction::read_guard(root.clone()).await?;
        let loaded = self.load_for_reader(&guard).await;
        if guard.lock_appeared() {
            let guard = SourceTransaction::read_guard(root).await?;
            let mut loaded = self.load_for_reader(&guard).await?;
            guard.restore_view(&mut loaded, self);
            Ok(loaded)
        } else {
            let mut loaded = loaded?;
            guard.restore_view(&mut loaded, self);
            Ok(loaded)
        }
    }

    async fn load_for_reader(
        &self,
        guard: &SourceTransaction,
    ) -> Result<ConfigurationDocuments, ConfigurationError> {
        match self.load_unlocked().await {
            Err(ConfigurationError::EmptyDirectory) if guard.has_pending() => {
                Ok(ConfigurationDocuments {
                    documents: vec![],
                    files: vec![],
                    directories: BTreeSet::from([self.path.clone()]),
                })
            }
            result => result,
        }
    }

    pub async fn load_unlocked(&self) -> Result<ConfigurationDocuments, ConfigurationError> {
        if let Some(bytes) = &self.embedded {
            return Ok(ConfigurationDocuments {
                documents: vec![
                    std::str::from_utf8(bytes)
                        .map_err(|_| ConfigurationError::UnsupportedSource)?
                        .to_owned(),
                ],
                files: vec![self.path.clone()],
                directories: BTreeSet::new(),
            });
        }
        let metadata = tokio::fs::symlink_metadata(&self.path)
            .await
            .map_err(|_| ConfigurationError::Io)?;
        if metadata.file_type().is_symlink() {
            return Err(ConfigurationError::Symlink);
        }
        if metadata.is_dir() != self.directory || (!self.directory && !metadata.is_file()) {
            return Err(ConfigurationError::UnsupportedSource);
        }
        let mut directories = BTreeSet::new();
        let mut files = Vec::new();
        if self.directory {
            let mut pending = vec![(self.path.clone(), 0_usize)];
            while let Some((directory, depth)) = pending.pop() {
                directories.insert(directory.clone());
                let mut entries = tokio::fs::read_dir(&directory)
                    .await
                    .map_err(|_| ConfigurationError::Io)?;
                while let Some(entry) = entries
                    .next_entry()
                    .await
                    .map_err(|_| ConfigurationError::Io)?
                {
                    if ignored_name(&entry.file_name()) {
                        continue;
                    }
                    let path = entry.path();
                    let metadata = tokio::fs::symlink_metadata(&path)
                        .await
                        .map_err(|_| ConfigurationError::Io)?;
                    if metadata.file_type().is_symlink() {
                        return Err(ConfigurationError::Symlink);
                    }
                    if metadata.is_dir() {
                        if depth >= MAX_CONFIGURATION_DEPTH {
                            return Err(ConfigurationError::TooDeep);
                        }
                        pending.push((path, depth + 1));
                    } else if is_configuration_file(&path) {
                        if !metadata.is_file() {
                            return Err(ConfigurationError::UnsupportedSource);
                        }
                        files.push(path);
                        if files.len() > MAX_CONFIGURATION_FILES {
                            return Err(ConfigurationError::TooManyFiles);
                        }
                    }
                }
            }
            if files.is_empty() {
                return Err(ConfigurationError::EmptyDirectory);
            }
            files.sort_by(|a, b| {
                a.strip_prefix(&self.path)
                    .expect("configuration file is under its source")
                    .cmp(
                        b.strip_prefix(&self.path)
                            .expect("configuration file is under its source"),
                    )
            });
        } else {
            files.push(self.path.clone());
        }
        let mut documents = Vec::with_capacity(files.len());
        let mut remaining = MAX_CONFIGURATION_BYTES;
        for path in &files {
            let bytes = read_bounded_file(path, remaining).await?;
            remaining -= bytes.len() as u64;
            documents.push(String::from_utf8(bytes).map_err(|_| ConfigurationError::Io)?);
        }
        Ok(ConfigurationDocuments {
            documents,
            directories,
            files,
        })
    }
}

fn ignored_name(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    name.starts_with('.') || name.starts_with('#') || name.ends_with('~')
}

pub fn is_configuration_file(path: &Path) -> bool {
    path.file_name().is_some_and(|name| !ignored_name(name))
        && path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                ["yaml", "yml", "json"]
                    .iter()
                    .any(|allowed| extension.eq_ignore_ascii_case(allowed))
            })
}

async fn read_bounded_file(path: &Path, maximum: u64) -> Result<Vec<u8>, ConfigurationError> {
    let before = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| ConfigurationError::Io)?;
    if before.file_type().is_symlink() {
        return Err(ConfigurationError::Symlink);
    }
    if !before.is_file() {
        return Err(ConfigurationError::UnsupportedSource);
    }
    if before.len() > maximum {
        return Err(ConfigurationError::TooLarge);
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| ConfigurationError::Io)?;
    let opened = file.metadata().await.map_err(|_| ConfigurationError::Io)?;
    let after = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| ConfigurationError::Io)?;
    if after.file_type().is_symlink() {
        return Err(ConfigurationError::Symlink);
    }
    if !opened.is_file() || !after.is_file() {
        return Err(ConfigurationError::UnsupportedSource);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev()
            || before.ino() != opened.ino()
            || after.dev() != opened.dev()
            || after.ino() != opened.ino()
        {
            return Err(ConfigurationError::Io);
        }
    }
    if opened.len() > maximum {
        return Err(ConfigurationError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| ConfigurationError::Io)?;
    if bytes.len() as u64 > maximum {
        return Err(ConfigurationError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    pub(super) struct Directory(pub(super) PathBuf);

    impl Directory {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "pc-config-source-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn private_paths_resolve_from_a_directory_but_stay_outside_its_tree() {
        let directory = Directory::new();
        let resources = directory.0.join("resources");
        std::fs::create_dir(&resources).unwrap();
        let source = ConfigurationSource::bind(resources).await.unwrap();
        assert!(
            source
                .validate_private_path("identity", &source.path().join("nested/key"))
                .is_err()
        );
        let sibling = source.base_directory().join("../private/key");
        source.validate_private_path("identity", &sibling).unwrap();
        // Real desktop and service profiles also use an existing sibling
        // directory, canonicalized to a verbatim drive path on Windows.
        let state = directory.0.join("data");
        std::fs::create_dir(&state).unwrap();
        source
            .validate_private_path("dataDir", &std::fs::canonicalize(state).unwrap())
            .unwrap();
    }

    #[tokio::test]
    async fn recursively_loads_supported_files_in_relative_path_order() {
        let directory = Directory::new();
        std::fs::create_dir(directory.0.join("nested")).unwrap();
        std::fs::create_dir(directory.0.join(".hidden")).unwrap();
        for (path, body) in [
            ("b.yml", "second"),
            ("a.JSON", "first"),
            ("nested/c.yaml", "third"),
            ("runtime.db", "ignored"),
            (".secret.yml", "ignored"),
            (".hidden/x.yaml", "ignored"),
            ("pending.yaml~", "ignored"),
            ("#draft.yaml", "ignored"),
        ] {
            std::fs::write(directory.0.join(path), body).unwrap();
        }
        let source = ConfigurationSource::bind(directory.0.clone())
            .await
            .unwrap();
        let loaded = source.load().await.unwrap();
        assert_eq!(loaded.documents, ["first", "second", "third"]);
        assert_eq!(loaded.directories.len(), 2);
    }

    #[tokio::test]
    async fn rejects_empty_directories_and_whole_bundle_size_overflow() {
        let directory = Directory::new();
        let source = ConfigurationSource::bind(directory.0.clone())
            .await
            .unwrap();
        assert!(matches!(
            source.load().await,
            Err(ConfigurationError::EmptyDirectory)
        ));
        std::fs::write(
            directory.0.join("one.yml"),
            vec![b' '; MAX_CONFIGURATION_BYTES as usize],
        )
        .unwrap();
        std::fs::write(directory.0.join("two.json"), b"{}").unwrap();
        assert!(matches!(
            source.load().await,
            Err(ConfigurationError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn rejects_excessive_file_count_and_directory_depth() {
        let directory = Directory::new();
        let source = ConfigurationSource::bind(directory.0.clone())
            .await
            .unwrap();
        for index in 0..=MAX_CONFIGURATION_FILES {
            std::fs::write(directory.0.join(format!("{index}.yaml")), b"").unwrap();
        }
        assert!(matches!(
            source.load().await,
            Err(ConfigurationError::TooManyFiles)
        ));
        let deep = Directory::new();
        let mut path = deep.0.clone();
        for _ in 0..=MAX_CONFIGURATION_DEPTH {
            path.push("nested");
            std::fs::create_dir(&path).unwrap();
        }
        assert!(matches!(
            ConfigurationSource::bind(deep.0.clone())
                .await
                .unwrap()
                .load()
                .await,
            Err(ConfigurationError::TooDeep)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_visible_child_symlinks_without_following_them() {
        let directory = Directory::new();
        let external = Directory::new();
        std::fs::write(external.0.join("external.yaml"), "private").unwrap();
        std::os::unix::fs::symlink(&external.0, directory.0.join("linked")).unwrap();
        let source = ConfigurationSource::bind(directory.0.clone())
            .await
            .unwrap();
        assert!(matches!(
            source.load().await,
            Err(ConfigurationError::Symlink)
        ));
    }

    #[test]
    fn parses_one_egress_service_without_ingress_resources() {
        let source = "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge}\nspec: {identity: egress.key.json}\n";
        let service = parse_egress_service_documents([source]).unwrap();
        assert_eq!(service.name, "edge");
        assert_eq!(service.namespace, "default");
        assert_eq!(
            service.spec.identity.as_deref(),
            Some(Path::new("egress.key.json"))
        );
    }

    #[test]
    fn repository_egress_example_is_service_scoped() {
        let service =
            parse_egress_service_documents([include_str!("../../../examples/egress-service.yaml")])
                .unwrap();
        assert_eq!(service.name, "exit");
        assert_eq!(service.spec.egress_id.as_deref(), Some("exit"));
    }

    #[test]
    fn rejects_ingress_only_resource_kinds() {
        let source = "---\napiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge}\nspec: {identity: egress.key.json}\n---\napiVersion: pathchord.io/v1\nkind: NodeProbePolicy\nmetadata: {name: probes}\nspec: {target: {host: probe.example, port: 443}}\n";
        assert!(matches!(
            parse_egress_service_documents([source]),
            Err(EgressConfigurationError::UnsupportedKind { kind }) if kind == "NodeProbePolicy"
        ));
    }

    #[test]
    fn rejects_every_ingress_resource_family_before_role_validation() {
        for kind in [
            "Listener",
            "TransitProxy",
            "Subscription",
            "EgressRule",
            "ProxyRule",
            "TrafficPolicy",
            "DNSPolicy",
            "FallbackPolicy",
            "GeoSiteDatabase",
            "GeoIpDatabase",
            "NodeProbePolicy",
        ] {
            let source = format!(
                "---\napiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {{name: edge}}\nspec: {{identity: egress.key.json}}\n---\napiVersion: pathchord.io/v1\nkind: {kind}\nmetadata: {{name: forbidden}}\nspec: {{}}\n"
            );
            assert!(matches!(
                parse_egress_service_documents([source.as_str()]),
                Err(EgressConfigurationError::UnsupportedKind { kind: actual }) if actual == kind
            ));
        }
    }

    #[test]
    fn validates_list_members_across_documents_before_decoding_egress_specs() {
        let list = "apiVersion: pathchord.io/v1
kind: List
metadata: {name: services}
items:
  - apiVersion: pathchord.io/v1
    kind: EgressService
    metadata: {name: edge}
    spec: {identity: edge.key.json}";
        assert_eq!(
            parse_egress_service_documents(["---", list]).unwrap().name,
            "edge"
        );
        let foreign = list.replace("kind: EgressService", "kind: Listener");
        let invalid = list.replace("identity: edge.key.json", "unknownField: true");
        assert!(
            matches!(parse_egress_service_documents([invalid.as_str(), foreign.as_str()]),
            Err(EgressConfigurationError::UnsupportedKind { kind }) if kind == "Listener")
        );
    }

    #[test]
    fn reports_egress_role_errors_before_later_yaml_or_list_envelope_errors() {
        for inputs in [
            vec!["kind: Listener", "invalid: ["],
            vec!["kind: List\nitems: [{kind: Listener}]"],
            vec!["kind: List\nitems: []", "kind: Listener"],
        ] {
            assert!(matches!(
                parse_egress_service_documents(inputs),
                Err(EgressConfigurationError::UnsupportedKind { kind }) if kind == "Listener"
            ));
        }
    }

    #[test]
    fn requires_exactly_one_egress_service() {
        let none = "";
        assert!(matches!(
            parse_egress_service_documents([none]),
            Err(EgressConfigurationError::ServiceCount(0))
        ));

        let multiple = "---\napiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge-a}\nspec: {identity: a.key.json}\n---\napiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge-b}\nspec: {identity: b.key.json}\n";
        assert!(matches!(
            parse_egress_service_documents([multiple]),
            Err(EgressConfigurationError::ServiceCount(2))
        ));
    }
}
