//! One-shot access to the managed desktop cache. No service, adapter or listener is started.
use super::*;
use pathchord_config::SourceTransaction;
use pathchord_transit::CacheLoadOutcome;
use serde_json::json;
use std::path::Path;

fn unavailable() -> ServiceError {
    ServiceError::Observation("desktop subscription cache unavailable".into())
}

pub(super) fn lock(state: &Path) -> Result<std::fs::File, ServiceError> {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state.join(".desktop-subscriptions.lock"))?;
    file.try_lock().map_err(|_| unavailable())?;
    Ok(file)
}

async fn checked_config(
    source: &ConfigurationSource,
    expected: &str,
) -> Result<String, ServiceError> {
    let files = source.load_unlocked().await?;
    if files.files != [source.path().join("managed.yaml")] {
        return Err(unavailable());
    }
    let text = files.documents.into_iter().next().ok_or_else(unavailable)?;
    let digest = orion::hazardous::hash::sha2::sha256::Sha256::digest(text.as_bytes())
        .map_err(|_| unavailable())?;
    let revision: String = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if revision != expected {
        return Err(unavailable());
    }
    Ok(text)
}

/// The desktop passes only the directory revision and optional canonical provider ID.
pub async fn desktop_subscription_cache(
    directory: PathBuf,
    expected: &str,
    refresh: Option<&str>,
) -> Result<String, ServiceError> {
    let source = ConfigurationSource::bind(directory).await?;
    let base = source.path();
    if !source.is_directory() || !base.ends_with("config") {
        return Err(unavailable());
    }
    let state = base.parent().ok_or_else(unavailable)?.join("state");
    if !state.symlink_metadata()?.is_dir() {
        return Err(unavailable());
    }
    let _owner = lock(&state)?;
    let guard = SourceTransaction::begin(base.to_owned()).await?;
    let text = checked_config(&source, expected).await?;
    let graph = pathchord_policy::KubeConfig::from_yaml(&text)?
        .into_validated_snapshot(Generation::new(1))?;
    let policy = graph.config();
    if policy
        .ingress_service
        .as_ref()
        .and_then(|s| s.data_dir.as_deref())
        != Some(Path::new("../state"))
    {
        return Err(unavailable());
    }
    let root = state.join("subscriptions");
    let store = Arc::new(IngressControlStore::open(state.join("ingress-control.db"))?);
    let mut control = IngressControlService::open_with_cache_root(
        store,
        platform_proxy_adapter(&state),
        root.clone(),
    )?;
    if refresh.is_some() {
        control.reconcile_policy_resources(1, policy)?;
    }
    drop(guard);
    let registry = AdapterRegistry::native(
        Arc::new(FileTransitCredentialProvider::new(
            base.join("../credentials"),
        )?),
        pathchord_ingress::DEFAULT_PATH_CONNECT_TIMEOUT,
    );
    let mut manager = SubscriptionManager::new(
        Arc::new(HttpSubscriptionFetcher::new()?),
        root,
        registry.available_protocols(),
    );
    let snapshot = control.current_snapshot();
    let configs = snapshot
        .subscriptions
        .values()
        .map(|s| s.runtime_config())
        .collect::<Result<Vec<_>, _>>()?;
    manager.reconcile(&configs);
    let mut statuses = BTreeMap::new();
    for config in &policy.subscriptions {
        let key = config.id.as_str();
        if refresh.is_some_and(|id| id != key) {
            continue;
        }
        let id = ControlSubscriptionId::new(key)?;
        let Some(provider) = snapshot.subscriptions.get(&id) else {
            continue;
        };
        let effective = provider.runtime_config()?;
        if !config.enabled
            || !effective.enabled
            || config.source != effective.source
            || config.cache != effective.cache
            || effective.cache.is_none()
            || effective.source.source_type == SubscriptionSourceType::Static
        {
            statuses.insert(key, "unavailable");
            continue;
        }
        set_subscription_node_inventory(&mut manager, snapshot, &id);
        let receipt = provider.cache_commit();
        let loaded = manager.load_cache_with_commit(&effective, receipt).await;
        if refresh.is_some() {
            let generation = snapshot.generation;
            let previous = receipt.map(str::to_owned);
            let candidate = manager
                .prepare_refresh(&effective, generation)
                .await
                .map_err(|_| unavailable())?;
            // Never hold the configuration transaction across provider I/O.
            let _guard = SourceTransaction::begin(base.to_owned()).await?;
            checked_config(&source, expected).await?;
            let outcome = manager
                .commit_prepared_refresh_with(candidate, generation, previous, |token| {
                    control
                        .complete_subscription_refresh_with_cache(&id, true, None, token.as_deref())
                        .map(|_| ())
                        .map_err(|_| pathchord_transit::SubscriptionError::ControlCommit)
                })
                .await;
            return match outcome {
                RefreshOutcome::Published { .. } => Ok("{}".into()),
                _ => Err(unavailable()),
            };
        }
        statuses.insert(
            key,
            match loaded {
                Ok(CacheLoadOutcome::Loaded { .. }) => "loaded",
                Ok(CacheLoadOutcome::Missing) => "missing",
                Ok(CacheLoadOutcome::Expired) => "expired",
                _ => "rejected",
            },
        );
    }
    if refresh.is_some() {
        return Err(unavailable());
    }
    let items = manager
        .snapshot()
        .nodes
        .values()
        .map(|node| {
            let cfg = &node.config;
            json!({
                "id": cfg.id.as_str(),
                "name": cfg.labels.get("source.name").map_or(cfg.id.as_str(), String::as_str),
                "protocol": cfg.protocol,
                "source.subscription": node.source_subscription.as_str(),
                "observed.state": "unknown",
                "observed.diagnostic.code": node.diagnostic.as_ref().map(|d| d.code),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({"items":items, "more":false, "statuses":statuses}).to_string())
}
