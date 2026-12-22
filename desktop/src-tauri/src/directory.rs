//! Native folder selection. A single-use review token authorizes the switch.
use crate::{Host, Result, mcp, profiles};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

pub struct Selection {
    pub token: String,
    pub path: PathBuf,
    pub running: bool,
    snapshot: Option<Snapshot>,
}

#[derive(PartialEq)]
struct Snapshot {
    preferences: String,
    source: String,
    identity: String,
    device: String,
    counts: Value,
}

fn snapshot(path: &Path) -> Result<Option<Snapshot>> {
    let prefs = path.join("preferences.json");
    if !prefs.try_exists().map_err(|_| "storage")? {
        return Ok(None);
    }
    profiles::private_dir(path)?;
    let preferences = profiles::read(&prefs)?;
    let device = serde_json::from_str::<crate::Preferences>(&preferences)
        .map_err(|_| "storage")?
        .device;
    let source = profiles::read(&path.join("config/managed.yaml"))?;
    let identity =
        pathchord_config::read_path_identity(&path.join("identity.key")).map_err(|_| "identity")?;
    Ok(Some(Snapshot {
        preferences: profiles::revision(&preferences),
        source: profiles::revision(&source),
        identity: profiles::revision_bytes(&identity),
        device,
        counts: counts(&source)?,
    }))
}

pub fn remembered(file: &Path, default: PathBuf) -> Result<PathBuf> {
    if !file.try_exists().map_err(|_| "storage")? {
        return Ok(default);
    }
    let path: PathBuf = serde_json::from_str(&profiles::read(file)?).map_err(|_| "storage")?;
    if !path.is_absolute() || !path.join("config/managed.yaml").is_file() {
        return Err("storage");
    }
    Ok(path)
}

impl Host {
    pub fn review_directory(&mut self, path: PathBuf) -> Result<Value> {
        self.selection = None;
        if self.attached.is_some() || self.guarded() {
            return Err("independent");
        }
        if !path.is_absolute() || path.to_str().is_none() {
            return Err("invalid");
        }
        let active = self.root.canonicalize().map_err(|_| "storage")?;
        if path.exists() {
            let selected = path.canonicalize().map_err(|_| "storage")?;
            if selected == active {
                return Err("sameDirectory");
            }
            if selected.starts_with(&active) || active.starts_with(&selected) {
                return Err("nestedDirectory");
            }
        }
        let snapshot = snapshot(&path)?;
        let token = format!("{:032x}", crate::random_id().map_err(|_| "storage")?);
        let running = self.owned.is_some();
        let mut view =
            json!({"path":path,"running":running,"token":token,"new":snapshot.is_none()});
        if let Some(saved) = &snapshot {
            view["device"] = json!(saved.device);
            view["counts"] = saved.counts.clone();
        }
        self.selection = Some(Selection {
            token,
            path,
            running,
            snapshot,
        });
        Ok(view)
    }

    pub fn counts(&self) -> Result<Value> {
        counts(&self.edit_source()?.0)
    }
}

fn counts(source: &str) -> Result<Value> {
    let rows = Host::editor_rows(source)?;
    let count = |kinds: &[&str]| {
        rows.iter()
            .filter(|r| r["kind"].as_str().is_some_and(|k| kinds.contains(&k)))
            .count()
    };
    Ok(
        json!({"egresses":count(&["Egress"]),"subscriptions":count(&["Subscription"]),
            "nodes":count(&["TransitProxy"]),"listeners":count(&["Listener"]),
            "rules":count(&["EgressRule","ProxyRule"]),"dns":count(&["DNSPolicy"])}),
    )
}

pub fn prepare_root(path: &Path) -> Result<()> {
    if !path.exists() {
        return profiles::private_dir(path);
    }
    let metadata = path.symlink_metadata().map_err(|_| "storage")?;
    if !metadata.is_dir() {
        return Err("private");
    }
    if !path.join("preferences.json").is_file() {
        if fs::read_dir(path).map_err(|_| "storage")?.next().is_some() {
            return Err("notEmpty");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.uid() != nix::unistd::Uid::effective().as_raw() {
                return Err("private");
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| "private")?;
        }
    }
    profiles::private_dir(path)
}

pub async fn switch(shared: &mut mcp::Shared, token: &str, file: &Path) -> Result<()> {
    let mut current = shared.lock().await;
    let selection = current
        .selection
        .take()
        .filter(|s| s.token == token && s.running == current.owned.is_some())
        .ok_or("conflict")?;
    if current.attached.is_some() || current.guarded() {
        return Err("conflict");
    }
    if snapshot(&selection.path).map_err(|_| "conflict")? != selection.snapshot {
        return Err("conflict");
    }
    prepare_root(&selection.path)?;
    let mut next = Host::open(selection.path)?;
    if next.root.join("mcp-pending.json").exists() {
        return Err("recovery");
    }
    next.initialize().await?;
    next.resume_recovery().await?;
    profiles::validate(&next.directory()?)?;
    // Recheck after acquiring the destination lock and validating the graph.
    if selection.snapshot.is_some() && snapshot(&next.root)? != selection.snapshot {
        return Err("conflict");
    }
    let capture = current.owned.as_ref().and_then(|o| o.capture.clone());
    if selection.running {
        current.stop().await?
    }
    let replacement = Arc::new(Mutex::new(next));
    let mut next = replacement.lock().await;
    let result = async {
        if next.prefs.mcp {
            next.mcp = Some(mcp::start(&replacement, &next)?)
        }
        if selection.running {
            next.start().await?
        }
        mcp::recovery::write(file, &next.root)
    }
    .await;
    if let Err(reason) = result {
        if next.owned.is_some() {
            next.stop().await.map_err(|_| "recovery")?
        }
        if selection.running {
            current
                .start_with_capture(capture)
                .await
                .map_err(|_| "recovery")?;
            return Err("restored");
        }
        return Err(reason);
    }
    current.remote = None;
    current.mcp = None;
    drop(current);
    drop(next);
    mcp::recovery::supervise(&replacement);
    *shared = replacement;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires role binaries and isolated runtime"]
    async fn restart_on_switch_and_restore_on_port_conflict() {
        use std::net::TcpListener;
        let base = std::env::temp_dir().join(format!(
            "switch-{:016x}",
            crate::random_id().unwrap() as u64
        ));
        let a = base.join("a");
        let b = base.join("b");
        let pointer = base.join("current.json");
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        for (dir, port) in [
            (
                &a,
                TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port(),
            ),
            (&b, occupied.local_addr().unwrap().port()),
        ] {
            let mut h = Host::open(dir.clone()).unwrap();
            let review = h
                .preview(
                    "test".into(),
                    profiles::DEFAULT.replace(":7890", &format!(":{port}")),
                )
                .unwrap();
            h.save(review["token"].as_str().unwrap().into())
                .await
                .unwrap();
        }
        let mut current = Host::open(a.clone()).unwrap();
        assert_eq!(current.review_directory(a.clone()), Err("sameDirectory"));
        assert_eq!(
            current.review_directory(a.join("state")),
            Err("nestedDirectory")
        );
        let device = current.prefs.device.clone();
        assert_eq!(current.counts().unwrap()["listeners"], 1);
        current.start().await.unwrap();
        let mut shared = Arc::new(Mutex::new(current));
        let pid = shared.lock().await.owned.as_ref().unwrap().child.id();
        for name in ["config/managed.yaml", "preferences.json", "identity.key"] {
            let view = shared.lock().await.review_directory(b.clone()).unwrap();
            assert_eq!(view["counts"]["listeners"], 1);
            assert_ne!(view["device"], device);
            let file = b.join(name);
            let saved = fs::read(&file).unwrap();
            let mut changed = saved.clone();
            changed.push(b'\n');
            fs::write(&file, &changed).unwrap();
            assert_eq!(
                switch(&mut shared, view["token"].as_str().unwrap(), &pointer).await,
                Err("conflict")
            );
            assert_eq!(shared.lock().await.owned.as_ref().unwrap().child.id(), pid);
            assert!(!pointer.exists());
            fs::write(&file, &saved).unwrap();
        }
        let review = shared.lock().await.review_directory(b.clone()).unwrap();
        let token = review["token"].as_str().unwrap();
        assert_eq!(switch(&mut shared, token, &pointer).await, Err("restored"));
        assert!(!pointer.exists());
        assert_eq!(shared.lock().await.prefs.device, device);
        assert!(shared.lock().await.owned.is_some());
        drop(occupied);
        assert_eq!(switch(&mut shared, token, &pointer).await, Err("conflict"));
        let review = shared.lock().await.review_directory(b.clone()).unwrap();
        switch(&mut shared, review["token"].as_str().unwrap(), &pointer)
            .await
            .unwrap();
        assert_eq!(remembered(&pointer, a.clone()).unwrap(), b);
        assert_ne!(shared.lock().await.prefs.device, device);
        assert!(shared.lock().await.owned.is_some());
        shared.lock().await.stop().await.unwrap();
        let review = shared.lock().await.review_directory(a.clone()).unwrap();
        switch(&mut shared, review["token"].as_str().unwrap(), &pointer)
            .await
            .unwrap();
        assert!(shared.lock().await.owned.is_none());
        assert_eq!(shared.lock().await.prefs.device, device);
        drop(shared);
        fs::remove_dir_all(base).unwrap();
    }
}
