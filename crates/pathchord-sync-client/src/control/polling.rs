//! Scheduled reads never imply permission to apply, sign or deliver a change.
//! Keep HTTP futures cancellable and independent of the foreground control gate.
use super::*;
use crate::source::{Status, Trigger};
use std::{collections::BTreeMap, time::Duration};
use tokio::{sync::watch, task::JoinSet, time::Instant};

#[derive(PartialEq, Eq, Clone)]
struct Revision {
    destination: i64,
    manual: i64,
    epoch: String,
    settings: String,
    token_hash: [u8; 32],
}

fn revision(db: &Connection, b: &Binding) -> Result<Revision> {
    b.allow(db, Transfer::Refresh)?;
    let (destination, manual) = db.query_row(
        "SELECT d.generation,COALESCE(p.serial,0) FROM sync_destinations d
        LEFT JOIN sync_poll p USING(ns) WHERE d.ns=? AND d.epoch=?",
        params![b.settings.namespace_id, b.epoch],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(Revision {
        destination,
        manual,
        epoch: b.epoch.clone(),
        settings: serde_json::to_string(&b.settings)?,
        token_hash: Sha256::digest(b.token.as_bytes()).into(),
    })
}

fn changed(db: &Connection, b: &Binding, download: &remote::Download) -> Result<bool> {
    let ns = &b.settings.namespace_id;
    let directory: Option<String> = db
        .query_row("SELECT pages FROM sync_directory WHERE ns=?", [ns], |r| {
            r.get(0)
        })
        .optional()?;
    if download.mode != b.mode || directory.as_ref() != Some(&download.directory) {
        return Ok(true);
    }
    if b.settings.direction == Direction::Push {
        return Ok(false);
    }
    let mut stmt = db.prepare("SELECT record FROM sync_inbox WHERE ns=? ORDER BY rowid")?;
    let mut rows = stmt.query([ns])?;
    for item in &download.records {
        let Some(row) = rows.next()? else {
            return Ok(true);
        };
        if row.get::<_, String>(0)? != serde_json::to_string(item)? {
            return Ok(true);
        }
    }
    Ok(rows.next()?.is_some())
}

impl Controller {
    // Never create a workspace merely because a standalone service started.
    async fn poll_store<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let source = ConfigurationSource::bind(self.config.clone()).await?;
        source.validate_private_path("sync data", &self.data)?;
        let permit = self.gate.clone().lock_owned().await;
        let c = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if !c.data.join("workspace.sqlite").is_file() {
                return Err(MISSING);
            }
            let mut db = c.open()?;
            if db.table_exists(None, "workspace")?
                && db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspace WHERE previous IS NOT NULL)",
                    [],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(STORE);
            }
            work(&mut db)
        })
        .await
        .map_err(|_| STORE)?
    }

    /// Hosts drive this future alongside their service and drop it at shutdown.
    /// Hosts without a network monitor use ordinary timers and bounded retries.
    pub async fn run_polling<T: Send + Sync>(&self, mut network: Option<watch::Receiver<T>>) -> ! {
        let mut updates = self.bindings.subscribe();
        let (recovered, _) = watch::channel(());
        let mut jobs = JoinSet::new();
        let mut active = BTreeMap::<String, (Revision, tokio::task::AbortHandle)>::new();
        loop {
            let bindings = self
                .poll_store(|db| {
                    let mut stmt = db.prepare("SELECT ns FROM sync_bindings")?;
                    let mut found = BTreeMap::new();
                    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
                        let ns = row?;
                        let Ok(b) = Binding::load(db, &ns) else {
                            continue;
                        };
                        if b.settings.direction != Direction::Manual
                            && let Ok(key) = revision(db, &b)
                        {
                            found.insert(ns, (key, b));
                        }
                    }
                    Ok(found)
                })
                .await;
            let retry = matches!(bindings, Err(Failure(Code::PersistenceUnavailable, ..)));
            let bindings = bindings.unwrap_or_default();
            active.retain(|ns, (key, task)| {
                if bindings.get(ns).is_some_and(|(k, _)| k == key) && !task.is_finished() {
                    return true;
                }
                task.abort();
                false
            });
            for (ns, (key, b)) in bindings {
                active.entry(ns).or_insert_with(|| {
                    let c = self.clone();
                    let captured = key.clone();
                    let events = recovered.subscribe();
                    (
                        key,
                        jobs.spawn(async move { c.poll_binding(b, captured, events).await }),
                    )
                });
            }
            loop {
                tokio::select! {
                    _ = updates.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)), if retry => break,
                    _ = jobs.join_next(), if !jobs.is_empty() => {},
                    event = async { network.as_mut().unwrap().changed().await }, if network.is_some() => {
                        if event.is_ok() { recovered.send_replace(()) } else { network = None }
                    }
                }
            }
        }
    }

    async fn poll_binding(&self, b: Binding, key: Revision, mut recovered: watch::Receiver<()>) {
        let Ok(mut schedule) = Source::new(b.settings.clone()) else {
            return;
        };
        let clock = Instant::now();
        while let Some(due) = schedule.next_check() {
            tokio::select! {
                _ = tokio::time::sleep(due.saturating_sub(clock.elapsed())) => {},
                update = recovered.changed() => {
                    if update.is_err() { return }
                    schedule.network_recovered(clock.elapsed());
                }
            }
            let Ok(attempt) = schedule.begin(Trigger::Scheduled, clock.elapsed()) else {
                continue;
            };
            let ns = b.settings.namespace_id.clone();
            let expected = key.clone();
            let Ok(b) = self
                .poll_store(move |db| {
                    let binding = Binding::load(db, &ns)?;
                    if revision(db, &binding)? != expected {
                        return Err(STALE);
                    }
                    Ok(binding)
                })
                .await
            else {
                return;
            };
            let outcome = self.download(&b).await;
            let result = match &outcome {
                Ok(Some(_)) => Ok(()),
                Err(Failure(_, _, Some(error))) => Err(*error),
                Err(Failure(Code::CapabilityDenied, ..)) => Err(source::Error::Access),
                Err(Failure(Code::GenerationConflict, ..)) => Err(source::Error::Transient(None)),
                _ => Err(source::Error::Response),
            };
            attempt.finish(clock.elapsed(), result);
            let status = match schedule.status() {
                Status::Ready => "ready",
                Status::AccessLost => "access_lost",
                Status::Blocked => "blocked",
                Status::Backoff { .. } => "backoff",
            };
            let delay = schedule.next_check().map(|due| {
                due.saturating_sub(clock.elapsed())
                    .as_millis()
                    .min(i64::MAX as u128) as i64
            });
            let ns = b.settings.namespace_id.clone();
            let expected = key.clone();
            let saved = self
                .poll_store(move |db| persist(db, &ns, &expected, outcome, status, delay))
                .await;
            if matches!(saved, Err(Failure(Code::PersistenceUnavailable, ..))) {
                tokio::time::sleep(Duration::from_secs(30)).await;
                self.bindings.send_replace(());
            }
            if saved.is_err() {
                return;
            }
        }
    }
}

fn persist(
    db: &mut Connection,
    ns: &str,
    expected: &Revision,
    outcome: Result<Option<remote::Download>>,
    status: &str,
    delay: Option<i64>,
) -> Result<()> {
    let tx = db.transaction()?;
    let current = Binding::load(&tx, ns)?;
    if revision(&tx, &current)? != *expected {
        return Err(STALE);
    }
    let updated = match outcome {
        Ok(Some(download)) => {
            if current.mode == "signed" && download.mode != "signed" {
                return Err(STALE);
            }
            if changed(&tx, &current, &download)? {
                Controller::stage(&tx, &current, &download)?;
                true
            } else {
                false
            }
        }
        Ok(None) => {
            recovery::freeze(&tx, ns, &current.epoch)?;
            true
        }
        Err(_) => false,
    };
    if updated {
        tx.execute(
            "UPDATE local_sync SET generation=generation+1 WHERE singleton=1",
            [],
        )?;
        tx.execute(
            "INSERT INTO sync_audit VALUES(NULL,'scheduler','sync.fetch',?)",
            [status],
        )?;
    }
    tx.execute(
                    "INSERT INTO sync_poll(ns,status,last_success,next_attempt)
                    VALUES(?1,?2,CASE WHEN ?2='ready' THEN unixepoch() END,unixepoch()+(?3+999)/1000)
                    ON CONFLICT(ns) DO UPDATE SET status=excluded.status,last_success=COALESCE(excluded.last_success,last_success),next_attempt=excluded.next_attempt",
                    params![ns,status,delay],
                )?;
    tx.commit()?;
    Ok(())
}
