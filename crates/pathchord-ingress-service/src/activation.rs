//! A saved workspace is not an active policy. Let the normal reload transaction
//! prepare adapters and publish to the data plane before acknowledging it.
use super::*;
use pathchord_ingress::ReloadOutcome;
use pathchord_sync_client::workspace::{Reload, RuntimeWorkspace};
use tokio::sync::watch;

pub(super) async fn workspace(
    source: &ConfigurationSource,
    host: &Host,
    embedded: bool,
) -> Result<RuntimeWorkspace, ServiceError> {
    let data = match host {
        Host::Embedded { private_dir, .. } => private_dir.join("state"),
        #[cfg(feature = "standalone")]
        Host::Daemon { layout, .. } => {
            // Locate private state from local declarations alone. References in
            // those declarations may depend on the managed graph.
            let mut service = None;
            for text in source.load().await?.documents {
                for doc in pathchord_policy::resource_objects(&text)? {
                    if doc.get("kind").and_then(|v| v.as_str()) == Some("IngressService") {
                        let spec = serde_yaml::from_value(
                            doc.get("spec")
                                .cloned()
                                .ok_or(pathchord_config::ConfigurationError::UnsupportedSource)?,
                        )
                        .map_err(|_| pathchord_config::ConfigurationError::UnsupportedSource)?;
                        if service.replace(spec).is_some() {
                            return Err(
                                pathchord_config::ConfigurationError::UnsupportedSource.into()
                            );
                        }
                    }
                }
            }
            layout
                .ingress_storage_paths(source.base_directory(), service.as_ref())
                .0
        }
    };
    source.validate_private_path("dataDir", &data)?;
    let root = if embedded {
        source.path().join("ingress.yaml")
    } else {
        source.path().to_owned()
    };
    Ok(RuntimeWorkspace::new(
        data.join("sync"),
        root,
        pathchord_config::Role::Ingress,
    ))
}

pub(super) fn managed(
    workspace: &RuntimeWorkspace,
) -> Result<Vec<String>, pathchord_config::ConfigurationError> {
    workspace.managed().map_err(|_| {
        pathchord_config::ConfigurationError::Transaction("sync workspace unavailable")
    })
}

pub(super) async fn monitor(
    workspace: RuntimeWorkspace,
    source: ConfigurationSource,
    embedded: bool,
    handle: ConfigReloadHandle,
    mut changes: watch::Receiver<()>,
) {
    loop {
        tokio::select! {
            _=activate(&workspace,&source,embedded,&handle)=>{},
            result=changes.changed()=>{if result.is_err(){return} continue}
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

async fn activate(
    workspace: &RuntimeWorkspace,
    source: &ConfigurationSource,
    embedded: bool,
    handle: &ConfigReloadHandle,
) {
    let Ok(Some(generation)) = workspace.pending() else {
        return;
    };
    let Ok(mut docs) = source.load().await else {
        return;
    };
    let Ok(extra) = workspace.managed() else {
        return;
    };
    docs.documents.extend(extra);
    if embedded && AndroidProfile::check_documents(&docs.documents).is_err() {
        return;
    }
    if workspace.pending().ok() != Some(Some(generation)) {
        return;
    }
    let result = handle.reload_documents(docs.documents.iter().map(String::as_str));
    let outcome = match result {
        ReloadOutcome::RestartRequired { .. } => Reload::NeedsRestart,
        ReloadOutcome::Rejected { .. } => return,
        ReloadOutcome::Applied { .. } => Reload::Active,
        ReloadOutcome::Pending { generation: target } => {
            while matches!(handle.pending_snapshot(),Ok(Some(ref candidate)) if candidate.generation==target)
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if !handle.snapshot().is_ok_and(|s| s.generation == target) {
                return;
            }
            Reload::Active
        }
    };
    // A newer publication supersedes this acknowledgement.
    let _ = workspace.acknowledge(generation, outcome);
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_config::Role;
    use pathchord_sync_client::workspace::{Mode, Workspace};
    use rusqlite::Connection;
    use serde_json::json;
    use std::fs;

    const BASE: &str = include_str!("../../../examples/ingress-direct.yaml");

    #[tokio::test]
    async fn managed_reload_acknowledges_only_the_exact_active_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("local.yaml");
        fs::write(&file, BASE).unwrap();
        let source = ConfigurationSource::bind(file.clone()).await.unwrap();
        let data = tmp.path().join("sync");
        let runtime = RuntimeWorkspace::new(data.clone(), source.path().to_owned(), Role::Ingress);
        assert!(runtime.managed().unwrap().is_empty());
        assert!(!data.exists());
        fs::create_dir(&data).unwrap();
        let path = data.join("workspace.sqlite");
        let mut db = Connection::open(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Workspace::open(&mut db, &source, Role::Ingress, Some(Mode::Managed)).unwrap();
        let yaml = "apiVersion: pathchord.io/v1\nkind: TransitProxy\nmetadata: {name: sample}\nspec: {protocol: direct}\n";
        let files =
            serde_json::to_vec(&json!({"synced/default/transit-proxy/sample.yaml":yaml})).unwrap();
        db.execute("UPDATE workspace SET files=?, generation=1", [files])
            .unwrap();
        let handle = ConfigReloadHandle::from_yaml(BASE, 1).unwrap();
        handle.enable_runtime_commit().unwrap();
        let reject = async {
            loop {
                if let Some(candidate) = handle.pending_snapshot().unwrap() {
                    assert_eq!(runtime.pending().unwrap(), Some(1));
                    handle
                        .reject_runtime_candidate(candidate.generation, "test rejection")
                        .unwrap();
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(activate(&runtime, &source, false, &handle), reject)
        })
        .await
        .unwrap();
        assert_eq!(runtime.pending().unwrap(), Some(1));
        assert!(handle.snapshot().unwrap().config.transit_proxies.is_empty());

        let restarted = ConfigReloadHandle::from_documents([BASE, yaml], 1).unwrap();
        activate(&runtime, &source, false, &restarted).await;
        assert_eq!(runtime.pending().unwrap(), None);
        assert_eq!(fs::read_to_string(&file).unwrap(), BASE);
        assert_eq!(
            restarted.snapshot().unwrap().config.transit_proxies.len(),
            1
        );

        // A static change holds the complete candidate until restart.
        fs::write(&file, BASE.replace(":7890", ":7891")).unwrap();
        db.execute("UPDATE workspace SET generation=2", []).unwrap();
        activate(&runtime, &source, false, &restarted).await;
        let g = Workspace::open(&mut db, &source, Role::Ingress, None)
            .unwrap()
            .generations()
            .unwrap();
        assert_eq!(g.active, Some(1));
        assert_eq!(g.pending_restart, Some(2));
        assert!(runtime.acknowledge(1, Reload::Active).is_err());
        assert!(
            RuntimeWorkspace::new(data.clone(), source.path().to_owned(), Role::Egress)
                .managed()
                .is_err()
        );
        db.execute("UPDATE workspace SET previous=X'7b7d'", [])
            .unwrap();
        assert!(runtime.managed().is_err());
        assert!(runtime.acknowledge(2, Reload::Active).is_err());
    }

    #[tokio::test]
    async fn managed_egress_is_never_a_user_enrollment() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("local.yaml");
        let bundle = include_str!("../../../examples/ingress-egress.yaml")
            .replace("REPLACE_WITH_EGRESS_PUBLIC_KEY", &"A".repeat(43));
        let (egress, others) = bundle.split_once("---\n").unwrap();
        fs::write(&file, others).unwrap();
        let source = ConfigurationSource::bind(file).await.unwrap();
        let graph = pathchord_policy::KubeConfig::from_yaml(&bundle)
            .unwrap()
            .into_policy_config()
            .unwrap();
        assert_eq!(
            generated_egresses(&source, &graph.egresses, &[egress.to_owned()])
                .await
                .unwrap(),
            BTreeSet::from(["exit".to_owned()])
        );
    }
}
