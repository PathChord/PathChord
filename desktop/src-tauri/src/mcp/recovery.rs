//! Only the trusted host creates journal paths and snapshots. A remote
//! transaction cannot nominate a file to read, replace or restore.
use super::{
    Host, Result, Shared, Value,
    catalog::Access,
    json,
    remote::{audit, now},
};
use crate::profiles;
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

const JOURNAL: &str = "mcp-pending.json";
pub const WINDOW: u64 = 120;

#[derive(Serialize, Deserialize, Clone)]
pub struct Pending {
    pub id: String,
    pub client: String,
    pub key: String,
    pub scopes: Vec<String>,
    pub deadline: u64,
    pub generation: u64,
    pub profile: String,
    pub before: String,
    pub after: String,
    pub running: bool,
    pub expected_running: bool,
    pub proxy: Option<Value>,
    pub verified: bool,
    #[serde(default)]
    pub proxy_target: Option<Value>,
}

pub fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut f = atomic_write_file::AtomicWriteFile::open(path).map_err(|_| "storage")?;
    serde_json::to_writer(&mut f, value).map_err(|_| "storage")?;
    f.flush().and_then(|_| f.commit()).map_err(|_| "storage")
}

impl Host {
    pub async fn close_management(&mut self) -> Result<()> {
        self.remote = None;
        self.mcp = None;
        if self.guarded() {
            self.recover().await?;
        }
        if self.owned.is_some() {
            self.stop().await?
        }
        Ok(())
    }
    pub fn guarded(&self) -> bool {
        self.management.pending.is_some()
    }
    pub fn expired(&self) -> bool {
        self.management.pending.as_ref().is_some_and(|p| {
            p.deadline <= now()
                || self
                    .management
                    .timer
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(WINDOW))
        })
    }
    pub async fn resume_recovery(&mut self) -> Result<()> {
        let receipts = self.root.join("mcp-receipts.json");
        if receipts.try_exists().map_err(|_| "storage")? {
            self.management.receipts =
                serde_json::from_slice(&std::fs::read(receipts).map_err(|_| "storage")?)
                    .map_err(|_| "recovery")?;
        }
        let path = self.root.join(JOURNAL);
        if path.try_exists().map_err(|_| "storage")? {
            let bytes = std::fs::read(&path).map_err(|_| "storage")?;
            self.management.pending = Some(serde_json::from_slice(&bytes).map_err(|_| "recovery")?);
            // The old supervisor was lost. Do not extend the deadline, even
            // if wall time moved backward across the restart.
            if let Some(p) = self.management.pending.as_ref()
                && self
                    .management
                    .receipts
                    .get(&p.key)
                    .is_some_and(|(_, result)| {
                        result["transaction"] == p.id && result["state"] == "confirmed"
                    })
            {
                std::fs::remove_file(&path).map_err(|_| "storage")?;
                self.management.pending = None;
            } else {
                self.recover().await?;
            }
        }
        Ok(())
    }
    async fn verify_pending(&mut self, p: &Pending) -> Result<u64> {
        if self.prefs.selected != p.profile || self.edit_source()?.1 != p.after {
            return Err("conflict");
        }
        if p.expected_running {
            if self.owned.is_none() {
                return Err("recovery");
            }
            let view = self.state().await?;
            if view["owner"] != "desktop" || view["ready"] != true {
                return Err("recovery");
            }
            if let Some(expected) = &p.proxy_target {
                let proxy = self.review_proxy().await?;
                if proxy["enabled"] != expected["enabled"]
                    || (expected["enabled"] == true
                        && (proxy["listener_id"] != expected["listener_id"]
                            || proxy["effect_verified"] != true))
                {
                    return Err("recovery");
                }
            }
            view["generation"].as_u64().ok_or("recovery")
        } else if self.owned.is_none() {
            profiles::validate(&self.directory()?)?;
            Ok(0)
        } else {
            Err("conflict")
        }
    }
    fn finalize(&mut self, outcome: &str) -> Result<Value> {
        let p = self.management.pending.as_ref().ok_or("conflict")?;
        let result = json!({"transaction":p.id,"state":outcome,"generation":p.generation});
        let key = p.key.clone();
        let actor = p.client.clone();
        if let Some(receipt) = self.management.receipts.get_mut(&key) {
            let previous = std::mem::replace(&mut receipt.1, result.clone());
            if self.flush_receipts().is_err() {
                if let Some(receipt) = self.management.receipts.get_mut(&key) {
                    receipt.1 = previous
                }
                return Err("storage");
            }
        }
        self.management.pending = None;
        self.management.timer = None;
        self.management.conflict = false;
        let _ = audit(self, &actor, "confirmed_commit", outcome);
        std::fs::remove_file(self.root.join(JOURNAL)).map_err(|_| "storage")?;
        Ok(result)
    }
    pub async fn recover(&mut self) -> Result<Value> {
        let p = self.management.pending.clone().ok_or("conflict")?;
        if self.prefs.selected != p.profile || self.attached.is_some() {
            return Err("conflict");
        }
        let (current, rev) = self.edit_source()?;
        let changed = current != p.before;
        if self
            .owned
            .as_mut()
            .is_some_and(|child| child.child.try_wait().is_ok_and(|s| s.is_some()))
        {
            self.owned = None;
        }
        if changed && rev != p.after {
            return Err("conflict");
        }
        if self.owned.is_some() && (changed || !p.running) {
            self.stop().await?;
        }
        if changed {
            profiles::editor::replace(&self.directory()?, &current, &p.before).await?;
        }
        if p.running && self.owned.is_none() {
            self.start().await?
        }
        if let Some(old) = &p.proxy {
            let current = self.review_proxy().await?;
            if old["enabled"] != current["enabled"] || old["listener_id"] != current["listener_id"]
            {
                if let Some(expected) = &p.proxy_target
                    && (current["enabled"] != expected["enabled"]
                        || (current["enabled"] == true
                            && current["listener_id"] != expected["listener_id"]))
                {
                    return Err("conflict");
                }
                let generation = self.state().await?["generation"]
                    .as_u64()
                    .ok_or("recovery")?;
                if old["enabled"] == true {
                    self.mutate(
                        "enable",
                        old["listener_id"].as_str().ok_or("recovery")?,
                        0,
                        generation,
                    )
                    .await?;
                } else if current["enabled"] == true {
                    self.mutate("disable", "", 0, generation).await?;
                }
            }
        }
        self.finalize("rolled_back")
    }
    pub async fn finish_change(
        &mut self,
        client: &str,
        a: &Access,
        args: &Value,
        confirm: bool,
    ) -> Result<Value> {
        let p = self.management.pending.clone().ok_or("conflict")?;
        if client != p.client || args["transaction"] != p.id || !p.scopes.iter().all(|s| a.has(s)) {
            return Err("denied");
        }
        if !confirm || self.expired() {
            return self.recover().await;
        }
        if args["generation"] != p.generation || !p.verified {
            return Err("conflict");
        }
        if self.verify_pending(&p).await != Ok(p.generation) || self.expired() {
            return self.recover().await;
        }
        self.finalize("confirmed")
    }
    pub async fn guarded_change(
        &mut self,
        client: &str,
        key: String,
        name: &str,
        args: &Value,
        scopes: Vec<String>,
        candidate: Option<(String, String)>,
    ) -> Result<Value> {
        if self.guarded() || self.attached.is_some() {
            return Err("conflict");
        }
        let (before, revision) = self.edit_source()?;
        let dir = self.directory()?;
        let running = self.owned.is_some();
        if self.owned.as_ref().is_some_and(|o| o.capture.is_some())
            || profiles::capture_settings(&dir)?.0
        {
            return Err("denied");
        }
        let proxy = if cfg!(windows) && running {
            Some(self.review_proxy().await?)
        } else {
            None
        };
        if let Some(observed) = args.get("generation")
            && (!running || &self.state().await?["generation"] != observed)
        {
            return Err("conflict");
        }
        let after = match &candidate {
            Some((base, source)) => {
                if base != &revision {
                    return Err("conflict");
                }
                let review = profiles::inspect_at(source, Some(&dir))?;
                self.check_pins(&review)?;
                format!("{}-{}", self.prefs.selected, profiles::revision(source))
            }
            None => revision,
        };
        let expected_running = match name {
            "start_service" | "restart_service" => true,
            "stop_service" => false,
            _ => running,
        };
        let mut p = Pending {
            id: super::identifier()?,
            client: client.into(),
            key,
            scopes,
            deadline: now().checked_add(WINDOW).ok_or("control")?,
            generation: 0,
            profile: self.prefs.selected.clone(),
            before,
            after,
            running,
            expected_running,
            proxy,
            proxy_target: match name {
                "enable_system_proxy" => Some(json!({"enabled":true,"listener_id":args["id"]})),
                "disable_system_proxy" => Some(json!({"enabled":false})),
                _ => None,
            },
            verified: false,
        };
        write(&self.root.join(JOURNAL), &p)?;
        self.management.timer = Some(Instant::now());
        self.management.pending = Some(p.clone());
        let applied = async {
            if let Some((_, source)) = candidate {
                if running {
                    self.stop().await?
                }
                profiles::editor::replace(&dir, &p.before, &source).await?;
                if profiles::capture_settings(&dir)?.0 {
                    return Err("denied");
                }
                if running {
                    self.start().await?
                }
            } else {
                match name {
                    "start_service" => self.start().await?,
                    "stop_service" => self.stop().await?,
                    "restart_service" => {
                        self.stop().await?;
                        self.start().await?
                    }
                    "enable_system_proxy" | "disable_system_proxy" => {
                        self.mutate(
                            if name == "enable_system_proxy" {
                                "enable"
                            } else {
                                "disable"
                            },
                            args["id"].as_str().unwrap_or(""),
                            0,
                            args["generation"].as_u64().ok_or("invalid")?,
                        )
                        .await?
                    }
                    _ => return Err("invalid"),
                }
            }
            p.generation = self.verify_pending(&p).await?;
            if self.expired() {
                return Err("timeout");
            }
            p.verified = true;
            write(&self.root.join(JOURNAL), &p)?;
            Ok(())
        }
        .await;
        if let Err(reason) = applied {
            self.recover().await.map_err(|_| "recovery")?;
            return Err(reason);
        }
        let result = json!({"transaction":p.id,"generation":p.generation,"deadline":p.deadline,"state":"pending"});
        self.management.pending = Some(p);
        Ok(result)
    }
}

pub fn supervise(shared: &Shared) {
    let weak = Arc::downgrade(shared);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let Some(owner) = weak.upgrade() else { break };
            let mut h = owner.lock().await;
            if h.expired() && h.recover().await.is_err() {
                h.management.conflict = true;
                drop(h);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    });
}
