//! Resolve offline ownership against the same private store as the selected role.
use super::*;
use pathchord_sync_client::{
    ownership::{Carrier, Catalog, Key},
    workspace::Workspace,
};
use rusqlite::{Connection, OpenFlags};

pub(super) struct Existing {
    db: Connection,
    catalog: Catalog,
    generation: i64,
    managed: Vec<String>,
}

impl Existing {
    pub(super) async fn find(
        role: Role,
        source: &ConfigurationSource,
        before: &mut ConfigurationDocuments,
    ) -> Result<Option<Self>> {
        let layout = RoleLayout::current(role)?;
        let base = source.base_directory();
        let mut service = None;
        for text in &before.documents {
            for resource in resources(text)? {
                if matches!(
                    (role, resource["kind"].as_str()),
                    (Role::Ingress, Some("IngressService")) | (Role::Egress, Some("EgressService"))
                ) && service.replace(resource["spec"].clone()).is_some()
                {
                    return Err("ambiguous role storage configuration".into());
                }
            }
        }
        let data = match role {
            Role::Ingress => {
                let settings = service.map(serde_json::from_value).transpose()?;
                layout
                    .ingress_storage_paths(base, settings.as_ref())
                    .0
                    .join("sync")
            }
            Role::Egress => {
                let settings: pathchord_policy::EgressServiceSpec = service
                    .map(serde_json::from_value)
                    .transpose()?
                    .unwrap_or_default();
                RoleLayout::resolve_path(
                    base,
                    settings.authorization_db.as_deref(),
                    &layout.authorization_db,
                )
                .with_added_extension("sync")
            }
        };
        let path = data.join("workspace.sqlite");
        if !path.try_exists()? {
            return Ok(None);
        }
        source.validate_private_path("sync data", &data)?;
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.is_file() || !std::fs::symlink_metadata(&data)?.is_dir() {
            return Err("invalid sync workspace path".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                return Err("sync workspace must be private".into());
            }
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        if !db.table_exists(None, "workspace")? {
            return Ok(None);
        }
        let workspace = Workspace::open(&mut db, source, role, None)?;
        let generations = workspace.generations()?;
        if generations.recovering {
            workspace.load().await?;
            *before = source.load().await?;
        }
        let managed = workspace.managed_documents()?;
        let generation = generations.persisted;
        let catalog = Catalog::load(&db)?;
        Ok(Some(Self {
            db,
            catalog,
            generation,
            managed,
        }))
    }

    pub(super) fn documents(&self) -> &[String] {
        &self.managed
    }

    pub(super) fn check_create(&self, resource: &Value) -> Result<()> {
        let key = Key::from_resource(resource)?;
        if self
            .catalog
            .entry(&key)
            .is_some_and(|entry| entry.pending_delete)
        {
            return Err("resource already has a staged deletion".into());
        }
        Ok(())
    }

    pub(super) async fn adopt(
        &mut self,
        role: Role,
        source: &ConfigurationSource,
        key: &Key,
        before: &ConfigurationDocuments,
        managed: &ResourceChange,
    ) -> Result<()> {
        Workspace::open(&mut self.db, source, role, None)?
            .adopt_localized(self.generation, key, before, managed)
            .await?;
        Ok(())
    }

    pub(super) fn status(&self) -> Value {
        let items: Vec<_> = self
            .catalog
            .declarations()
            .map(|(key, entry)| {
                let owners: Vec<_> = self
                    .catalog
                    .sources(key)
                    .map(|pair| &pair.namespace_id)
                    .collect();
                json!({
                    "resource": key, "ownership": entry.carrier, "sources": owners,
                    "uncommitted": entry.dirty, "pending_delete": entry.pending_delete,
                })
            })
            .collect();
        json!({"workspace_generation":self.generation,"resources":items})
    }

    pub(super) async fn edit(
        &mut self,
        role: Role,
        source: &ConfigurationSource,
        command: &ConfigCommand,
        confirm: fn(&str) -> Result<bool>,
    ) -> Result<Option<Value>> {
        let (selector, dry_run, patch) = match command {
            ConfigCommand::Patch {
                selector,
                file,
                dry_run,
            } => (selector, *dry_run, Some(file)),
            ConfigCommand::Delete { selector, dry_run } => (selector, *dry_run, None),
            _ => return Ok(None),
        };
        let Some((key, entry)) = self
            .catalog
            .materialized()
            .find(|(_, e)| selector.matches(e.definition.resource()))
        else {
            return Ok(None);
        };
        let replacement = if let Some(file) = patch {
            let mut value = entry.definition.resource().clone();
            patch_resource(selector, &mut value, file)?;
            Some(value)
        } else {
            let prompt = if entry.carrier == Carrier::Synced {
                "Stage this deletion locally without publishing it?"
            } else {
                "Delete this local database resource?"
            };
            if !dry_run && !confirm(prompt)? {
                return Err("deletion cancelled".into());
            }
            None
        };
        let mut workspace = Workspace::open(&mut self.db, source, role, None)?;
        let result = workspace
            .edit_resource(self.generation, key, replacement, dry_run)
            .await?;
        Ok(Some(
            json!({"written":!dry_run,"workspace_generation":result.generation,
            "activation":if dry_run {"preview"} else {"pending_reload"}}),
        ))
    }
}

pub(super) fn check_adoption(
    existing: Option<&Existing>,
    source: &ConfigurationSource,
    file: &Path,
    resource: &Value,
) -> Result<Option<Key>> {
    let key = Key::from_resource(resource)?;
    let carrier = existing
        .and_then(|w| w.catalog.entry(&key))
        .map(|e| e.carrier);
    if carrier == Some(Carrier::Synced)
        || (carrier.is_none() && file.starts_with(source.path().join("synced")))
    {
        return Err(format!(
            "{}/{} requires sync localize before adoption",
            key.kind, key.name
        )
        .into());
    }
    if carrier == Some(Carrier::Localized) {
        if file
            != source
                .path()
                .join(pathchord_sync_client::workspace::relative(&key)?)
        {
            return Err("localized resource is not in its owning file".into());
        }
        return Ok(Some(key));
    }
    Ok(None)
}

pub(super) async fn inspect(
    role: Role,
    source: &ConfigurationSource,
) -> Result<(ConfigurationDocuments, Option<Value>)> {
    let mut loaded = source.load().await?;
    let Some(existing) = Existing::find(role, source, &mut loaded).await? else {
        return Ok((loaded, None));
    };
    let status = existing.status();
    for doc in existing.managed {
        loaded.files.push(PathBuf::from("local database"));
        loaded.documents.push(doc);
    }
    Ok((loaded, Some(status)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_sync_client::ownership::{Change, Choice, Definition, Incoming, Pair, Policy};
    use pathchord_sync_protocol::offline::Version;
    use std::fs;

    const NS: &str = "11111111-1111-4111-8111-111111111111";

    async fn fixture(
        directory: bool,
        user: bool,
    ) -> (PathBuf, ConfigurationSource, Connection, Key, Pair) {
        let root = std::env::temp_dir().join(crate::request_id().unwrap());
        let config = root.join("config");
        let data = root.join("state/sync");
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(&data).unwrap();
        let file = config.join("main.yaml");
        let mut original = format!(
            "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {{name: ingress}}\nspec: {{dataDir: '../state'}}\n---\n{}",
            include_str!("../../../../examples/ingress-direct.yaml")
        );
        let definition = Definition::projected(&json!({"resource":{"apiVersion":"pathchord.io/v1","kind":"TransitProxy","metadata":{"name":"direct"},"spec":{"protocol":"direct"}}}), None).unwrap();
        let key = definition.key().unwrap();
        let mut changes = Vec::new();
        if user {
            original.push_str("\n---\n");
            original.push_str(&serde_yaml::to_string(definition.resource()).unwrap());
            changes.push(Change::User(definition.clone()));
        }
        fs::write(&file, original).unwrap();
        let source = ConfigurationSource::bind(if directory { config } else { file })
            .await
            .unwrap();
        let path = data.join("workspace.sqlite");
        let mut db = Connection::open(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let pair = Pair {
            namespace_id: NS.into(),
            resource_id: "22222222-2222-4222-8222-222222222222".into(),
        };
        changes.push(Change::Apply {
            incoming: Incoming {
                pair: pair.clone(),
                version: Version {
                    namespace_id: NS.into(),
                    epoch: "33333333-3333-4333-8333-333333333333".into(),
                    revision: 1,
                },
                verified: None,
            },
            definition,
            choice: Choice::Automatic,
            restore: false,
        });
        let mut workspace = Workspace::open(&mut db, &source, Role::Ingress, None).unwrap();
        workspace
            .apply(0, &changes, &Policy::default(), |_, e| {
                Some(e.definition.resource().clone())
            })
            .await
            .unwrap();
        (root, source, db, key, pair)
    }

    #[tokio::test]
    async fn adopts_associated_user_yaml_and_refuses_sync_ownership_before_confirmation() {
        for user in [true, false] {
            for bulk in [false, true] {
                let (root, source, db, key, pair) = fixture(true, user).await;
                let file = if user {
                    PathBuf::from("main.yaml")
                } else {
                    pathchord_sync_client::workspace::relative(&key).unwrap()
                };
                let before = fs::read(source.path().join(&file)).unwrap();
                let command = ConfigCommand::Adopt {
                    resource: (!bulk).then(|| "TransitProxy/direct".into()),
                    namespace: "default".into(),
                    all_from: bulk.then_some(file.clone()),
                };
                let result = edit(
                    Role::Ingress,
                    &source,
                    command,
                    Output::Json,
                    if user {
                        |_| Ok(true)
                    } else {
                        |_| panic!("unexpected adoption prompt")
                    },
                )
                .await;
                if user {
                    result.unwrap();
                    let loaded = source.load().await.unwrap();
                    let owners: Vec<_> = loaded
                        .files
                        .iter()
                        .zip(loaded.documents)
                        .filter(|(_, text)| {
                            resources(text)
                                .unwrap()
                                .iter()
                                .any(|r| Key::from_resource(r).unwrap() == key)
                        })
                        .map(|(path, _)| path)
                        .collect();
                    assert_eq!(owners, vec![&source.path().join(MANAGED)]);
                } else {
                    assert!(result.unwrap_err().to_string().contains("sync localize"));
                    assert_eq!(fs::read(source.path().join(file)).unwrap(), before);
                    assert!(!source.path().join(MANAGED).exists());
                }
                let catalog = Catalog::load(&db).unwrap();
                assert!(catalog.association(&pair).unwrap().key == key);
                assert_eq!(catalog.sources(&key).count(), 1);
                drop(db);
                fs::remove_dir_all(root).unwrap();
            }
        }
    }

    fn select() -> Selector {
        Selector {
            resource: "TransitProxy/direct".into(),
            namespace: "default".into(),
        }
    }

    #[tokio::test]
    async fn sync_edits_are_visible_and_confirmed_deletion_only_stages_a_change() {
        for directory in [true, false] {
            let (root, source, db, key, pair) = fixture(directory, false).await;
            let role = Role::Ingress;
            let file = root.join("patch.yaml");
            let (before, status) = inspect(role, &source).await.unwrap();
            validate(role, &source, &before.documents).unwrap();
            assert_eq!(status.unwrap()["resources"][0]["sources"], json!([NS]));
            let initial = Catalog::load(&db).unwrap();
            let entry = initial.entry(&key).unwrap();
            fs::write(
                &file,
                serde_yaml::to_string(entry.definition.resource()).unwrap(),
            )
            .unwrap();
            let create = ConfigCommand::Create {
                file: file.clone(),
                dry_run: false,
            };
            assert!(
                edit(role, &source, create, Output::Json, |_| panic!())
                    .await
                    .is_err()
            );
            fs::write(&file, "spec: {weight: 9}").unwrap();
            edit(
                role,
                &source,
                ConfigCommand::Patch {
                    selector: select(),
                    file,
                    dry_run: false,
                },
                Output::Json,
                |_| panic!(),
            )
            .await
            .unwrap();
            let delete = || ConfigCommand::Delete {
                selector: select(),
                dry_run: false,
            };
            assert!(
                edit(role, &source, delete(), Output::Json, |_| Ok(false))
                    .await
                    .is_err()
            );
            let patched = Catalog::load(&db).unwrap();
            let entry = patched.entry(&key).unwrap();
            assert!(entry.dirty && !entry.pending_delete);
            assert_eq!(entry.definition.resource()["spec"]["weight"], 9);
            edit(role, &source, delete(), Output::Json, |_| Ok(true))
                .await
                .unwrap();
            let (after, status) = inspect(role, &source).await.unwrap();
            validate(role, &source, &after.documents).unwrap();
            assert_eq!(status.unwrap()["resources"][0]["pending_delete"], true);
            assert!(after.documents.iter().all(|d| !d.contains("TransitProxy")));
            let current = Catalog::load(&db).unwrap();
            assert!(current.entry(&key).unwrap().dirty);
            assert!(!current.is_unlinked(&pair));
            assert!(!root.join("config/managed.yaml").exists());
            drop(db);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn localized_adoption_recovers_one_declaration_and_keeps_exclusions() {
        let (root, source, mut db, key, pair) = fixture(true, false).await;
        let role = Role::Ingress;
        let generated = source
            .path()
            .join(pathchord_sync_client::workspace::relative(&key).unwrap());
        Workspace::open(&mut db, &source, role, None)
            .unwrap()
            .apply(
                1,
                &[Change::Localize(key.clone())],
                &Policy::default(),
                |_, e| Some(e.definition.resource().clone()),
            )
            .await
            .unwrap();
        let old = fs::read(&generated).unwrap();
        db.execute_batch("CREATE TRIGGER interrupt BEFORE UPDATE OF previous ON workspace WHEN OLD.previous IS NOT NULL AND NEW.previous IS NULL BEGIN SELECT RAISE(ABORT,'lost acknowledgement'); END;").unwrap();
        let command = ConfigCommand::Adopt {
            resource: Some("TransitProxy/direct".into()),
            namespace: "default".into(),
            all_from: None,
        };
        assert!(
            edit(role, &source, command, Output::Json, |_| Ok(true))
                .await
                .is_err()
        );
        assert!(!generated.exists());
        let managed = source.path().join(MANAGED);
        let committed = fs::read(&managed).unwrap();
        // Simulate a reset before the two-file rename as well.
        fs::remove_file(&managed).unwrap();
        fs::write(&generated, old).unwrap();
        db.execute_batch("DROP TRIGGER interrupt").unwrap();
        for _ in 0..2 {
            let (current, _) = inspect(role, &source).await.unwrap();
            validate(role, &source, &current.documents).unwrap();
            assert_eq!(fs::read(&managed).unwrap(), committed);
            assert!(!generated.exists());
        }
        let catalog = Catalog::load(&db).unwrap();
        assert!(catalog.is_unlinked(&pair));
        assert_eq!(catalog.entry(&key).unwrap().carrier, Carrier::User);
        assert_eq!(catalog.materialized().count(), 0);
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn patches_a_local_database_resource_beside_a_read_only_file() {
        let (root, source, mut db, key, pair) = fixture(false, false).await;
        Workspace::open(&mut db, &source, Role::Ingress, None)
            .unwrap()
            .apply(
                1,
                &[Change::Localize(key.clone())],
                &Policy::default(),
                |_, e| Some(e.definition.resource().clone()),
            )
            .await
            .unwrap();
        let before = fs::read(source.path()).unwrap();
        let original = fs::metadata(source.path()).unwrap().permissions();
        let mut permissions = original.clone();
        permissions.set_readonly(true);
        fs::set_permissions(source.path(), permissions).unwrap();
        let file = root.join("patch.yaml");
        fs::write(&file, "spec: {weight: 3}").unwrap();
        for dry_run in [true, false] {
            let command = ConfigCommand::Patch {
                selector: Selector {
                    resource: "TransitProxy/direct".into(),
                    namespace: "default".into(),
                },
                file: file.clone(),
                dry_run,
            };
            edit(Role::Ingress, &source, command, Output::Json, |_| panic!())
                .await
                .unwrap();
            let catalog = Catalog::load(&db).unwrap();
            let entry = catalog.entry(&key).unwrap();
            assert_eq!(
                entry.definition.resource()["spec"]["weight"],
                if dry_run { Value::Null } else { json!(3) }
            );
            assert_eq!(entry.carrier, Carrier::Localized);
            assert!(catalog.is_unlinked(&pair));
            assert_eq!(fs::read(source.path()).unwrap(), before);
            assert!(
                fs::metadata(source.path())
                    .unwrap()
                    .permissions()
                    .readonly()
            );
        }
        fs::set_permissions(source.path(), original).unwrap();
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
