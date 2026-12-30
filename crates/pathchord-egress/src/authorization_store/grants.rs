//! One store is bound to one canonical Egress. Grants are keyed by exact
//! Ingress identity, TLS fingerprint and source. Retain withdrawn grant floors
//! across device deletion, and keep permanent denials independent of records.
use super::*;
use AuthorizationStoreError as Error;
use pathchord_peer_trust::{Action, Approved, Role};
use std::collections::{HashMap, HashSet};

type Key = [u8; 32];
type Result<T> = std::result::Result<T, Error>;
const LOCAL: &str = "Local";
const ALL: &str = "*";

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    let present:i64=tx.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN
         ('authorization_grant_schema','authorization_grants','authorization_denials','authorization_history')",
        [],|row|row.get(0))?;
    if present != 0 {
        if present == 4
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM authorization_grant_schema WHERE version=1)",
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(());
        }
        return Err(Error::InvalidField {
            field: "incomplete authorization grant schema",
        });
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS authorization_grant_schema (
             version INTEGER PRIMARY KEY CHECK(version=1), incomplete INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS authorization_grants (
             ingress_id TEXT NOT NULL, fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
             source TEXT NOT NULL, epoch TEXT, revision INTEGER, expires INTEGER,
             active INTEGER NOT NULL CHECK(active IN (0,1)),
             PRIMARY KEY(ingress_id,fingerprint,source));
         CREATE INDEX IF NOT EXISTS authorization_expiry ON authorization_grants(expires)
             WHERE active=1 AND expires IS NOT NULL;
         CREATE TABLE IF NOT EXISTS authorization_denials (
             source TEXT NOT NULL, fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
             PRIMARY KEY(source,fingerprint));
         CREATE TABLE IF NOT EXISTS authorization_history (
             source TEXT NOT NULL, epoch TEXT NOT NULL, active INTEGER NOT NULL,
             PRIMARY KEY(source,epoch));",
    )?;
    // Only records still present supply reliable key evidence. Never match a
    // historical revocation to a newly enrolled key merely by reused name.
    tx.execute_batch(
        "INSERT INTO authorization_grants(ingress_id,fingerprint,source,active)
            SELECT ingress_id,ingress_public_key,'Local',state!='revoked' FROM authorizations
            UNION SELECT ingress_id,public_key,'Local',state!='revoked'
            FROM authorization_staged_keys JOIN authorizations USING(ingress_id);
         INSERT OR IGNORE INTO authorization_denials
            SELECT '*',fingerprint FROM authorization_grants WHERE active=0;
         UPDATE authorization_grants SET active=0 WHERE fingerprint IN (SELECT fingerprint FROM authorization_denials);
         INSERT INTO authorization_grant_schema SELECT 1,count(*) FROM authorization_audit a
           WHERE a.operation='revoke' AND a.result='applied' AND EXISTS(
             SELECT 1 FROM authorization_audit d WHERE d.ingress_id=a.ingress_id
             AND d.operation='delete' AND d.result='applied' AND d.event_id>a.event_id);")?;
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Index {
    grants: HashMap<IngressId, HashMap<Key, u64>>,
    denied: HashSet<Key>,
}
impl Index {
    pub(super) fn read(db: &Connection) -> Result<Self> {
        let mut index = Self::default();
        let mut stmt=db.prepare("SELECT ingress_id,fingerprint,max(coalesce(expires,9223372036854775807))
            FROM authorization_grants g WHERE active=1 AND NOT EXISTS(
                SELECT 1 FROM authorization_denials d WHERE d.fingerprint=g.fingerprint AND d.source IN ('*',g.source))
            GROUP BY ingress_id,fingerprint")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id = IngressId::new(row.get::<_, String>(0)?);
            index.grants.entry(id).or_default().insert(
                decode_key(row.get(1)?)?,
                from_sql_u64(row.get(2)?, "expiry")?,
            );
        }
        let mut stmt =
            db.prepare("SELECT fingerprint FROM authorization_denials WHERE source='*'")?;
        for key in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            index.denied.insert(decode_key(key?)?);
        }
        Ok(index)
    }
    pub(crate) fn denied(&self, key: &Key) -> bool {
        self.denied.contains(key)
    }
    pub(crate) fn permits(&self, id: &IngressId, key: &Key) -> bool {
        self.grants
            .get(id)
            .and_then(|g| g.get(key))
            .is_some_and(|until| now_ms().is_ok_and(|now| now < *until))
    }
    pub(crate) fn expired(&self) -> bool {
        now_ms().map_or(true, |now| {
            self.grants
                .values()
                .any(|keys| keys.values().any(|until| *until <= now))
        })
    }
}

pub(super) fn available(db: &Connection, source: &str, key: &Key) -> Result<()> {
    if *key == [0; 32] {
        return Err(Error::InvalidField {
            field: "public_key",
        });
    }
    let blocked=db.query_row("SELECT EXISTS(SELECT 1 FROM authorization_denials WHERE fingerprint=? AND source IN ('*',?))",params![key,source],|r|r.get::<_,bool>(0))?;
    if blocked {
        return Err(Error::RevokedIsTerminal);
    }
    Ok(())
}

fn bound(db: &Connection, id: &str, key: &Key) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM authorizations WHERE ingress_id=?1 AND ingress_public_key=?2
        UNION ALL SELECT 1 FROM authorization_staged_keys WHERE ingress_id=?1 AND public_key=?2)",
        params![id, key],
        |r| r.get(0),
    )?)
}
fn granted(db: &Connection, id: &str, key: &Key, source: Option<&str>) -> Result<bool> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM authorization_grants g
        WHERE ingress_id=?1 AND fingerprint=?2 AND (?3 IS NULL OR source=?3)
        AND active=1 AND (expires IS NULL OR expires>?4)
        AND NOT EXISTS(SELECT 1 FROM authorization_denials d WHERE d.fingerprint=g.fingerprint AND d.source IN ('*',g.source)))",
        params![id,key,source,to_sql_i64(now_ms()?,"clock")?],|r|r.get(0))?)
}

pub(super) fn local(tx: &Transaction<'_>, id: &str, key: &Key) -> Result<()> {
    available(tx, LOCAL, key)?;
    if granted(tx, id, key, Some(LOCAL))? {
        return Err(Error::AlreadyEnrolled);
    }
    tx.execute(
        "INSERT INTO authorization_grants(ingress_id,fingerprint,source,active)
         VALUES(?,?,'Local',1) ON CONFLICT DO UPDATE SET active=1",
        params![id, key],
    )?;
    Ok(())
}

fn deny(tx: &Transaction<'_>, source: &str, key: &Key) -> Result<bool> {
    let added = tx.execute(
        "INSERT OR IGNORE INTO authorization_denials VALUES(?,?)",
        params![source, key],
    )?;
    if added == 0 {
        return Ok(false);
    }
    // A fingerprint can occur under multiple peer IDs. Mark the generation
    // of every affected record so Session diagnostics reflect this decision.
    tx.execute("UPDATE authorizations SET record_generation=(SELECT generation+1 FROM authorization_metadata)
        WHERE ingress_id IN (SELECT ingress_id FROM authorization_grants WHERE fingerprint=?1 AND (source=?2 OR ?2='*') AND active=1)",
        params![key,source])?;
    tx.execute(
        "UPDATE authorization_grants SET active=0 WHERE fingerprint=?1 AND (source=?2 OR ?2='*')",
        params![key, source],
    )?;
    Ok(true)
}

pub(super) fn revoke_device(tx: &Transaction<'_>, id: &str) -> Result<()> {
    let mut stmt = tx.prepare(
        "SELECT ingress_public_key FROM authorizations WHERE ingress_id=?1
        UNION SELECT public_key FROM authorization_staged_keys WHERE ingress_id=?1",
    )?;
    let keys = stmt
        .query_map([id], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for key in keys {
        deny(tx, ALL, &decode_key(key)?)?;
    }
    Ok(())
}

pub(super) fn revoke_key(tx: &Transaction<'_>, id: &str, key: &Key) -> Result<bool> {
    if !bound(tx, id, key)? {
        return Err(Error::NotFound);
    }
    deny(tx, ALL, key)
}
pub(super) fn remove_source(tx: &Transaction<'_>, id: &str, key: &Key, source: &str) -> Result<()> {
    if !bound(tx,id,key)?||tx.execute("UPDATE authorization_grants SET active=0 WHERE ingress_id=? AND fingerprint=? AND source=? AND active=1",params![id,key,source])?!=1{
        return Err(Error::NotFound);
    }
    Ok(())
}
pub(super) fn retire(tx: &Transaction<'_>, id: &str, promote: bool) -> Result<()> {
    let sql = if promote {
        "SELECT ingress_public_key FROM authorizations WHERE ingress_id=?"
    } else {
        "SELECT public_key FROM authorization_staged_keys WHERE ingress_id=?"
    };
    if promote {
        let staged = tx
            .query_row(
                "SELECT public_key FROM authorization_staged_keys WHERE ingress_id=?",
                [id],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let key = decode_key(staged)?;
        if !granted(tx, id, &key, None)? {
            return Err(Error::RevokedIsTerminal);
        }
    }
    tx.execute(
        &format!(
            "UPDATE authorization_grants SET active=0 WHERE ingress_id=? AND fingerprint=({sql})"
        ),
        [id, id],
    )?;
    Ok(())
}

pub(super) fn sync(
    tx: &Transaction<'_>,
    id: &str,
    a: &Approved,
    current: Option<AuthorizationState>,
) -> Result<(bool, Option<AuthorizationState>)> {
    let source = a.source();
    let key = a.fingerprint();
    if a.role() != Role::Ingress || a.peer() != id || a.target() != metadata(tx)?.1 {
        return Err(Error::IdentityMismatch);
    }
    if let Action::Compromise { global } = a.action() {
        // Directory entries are independent of the resource grant history.
        // Preserve verified denials even when an older grant is no longer visible.
        return Ok((deny(tx, if global { ALL } else { source }, &key)?, current));
    }
    let revision = to_sql_i64(a.revision(), "revision")?;
    let expiry = a
        .expires_at_ms()
        .map(|n| to_sql_i64(n, "expiry"))
        .transpose()?;
    if expiry.is_some_and(|end| now_ms().map_or(true, |now| end <= now as i64)) {
        return Err(Error::Deadline);
    }
    let prior_epoch = tx
        .query_row(
            "SELECT active FROM authorization_history WHERE source=? AND epoch=?",
            params![source, a.epoch()],
            |r| r.get::<_, bool>(0),
        )
        .optional()?;
    match prior_epoch {
        Some(false) => return Err(Error::IdempotencyConflict),
        // The source coordinator supplies a locally confirmed Epoch. Never
        // permit a previously superseded Epoch to become active again.
        None => {
            tx.execute(
                "UPDATE authorization_history SET active=0 WHERE source=?",
                [source],
            )?;
            tx.execute(
                "INSERT INTO authorization_history VALUES(?,?,1)",
                params![source, a.epoch()],
            )?;
        }
        Some(true) => (),
    }
    let stale = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM authorization_grants
         WHERE ingress_id=? AND fingerprint=? AND source=? AND epoch=? AND revision>=?)",
        params![id, key, source, a.epoch(), revision],
        |r| r.get::<_, bool>(0),
    )?;
    if stale {
        return Err(Error::IdempotencyConflict);
    }
    if current == Some(AuthorizationState::Revoked) {
        return Err(Error::RevokedIsTerminal);
    }
    let adding = a.action() != Action::Remove;
    if adding {
        available(tx, source, &key)?;
    }
    match a.action() {
        Action::Add if current.is_none() => {
            tx.execute(
                "INSERT INTO authorizations VALUES(?,?,'enabled','{}',0)",
                params![id, key],
            )?;
        }
        Action::Add => {
            if !bound(tx, id, &key)? {
                return Err(Error::IdentityConflict);
            }
        }
        Action::Rotate { prior } | Action::Replace { prior } => {
            let primary = tx
                .query_row(
                    "SELECT ingress_public_key FROM authorizations WHERE ingress_id=?",
                    [id],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            if primary != prior {
                return Err(Error::IdentityConflict);
            }
            let stage = tx
                .query_row(
                    "SELECT public_key FROM authorization_staged_keys WHERE ingress_id=?",
                    [id],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM authorization_grants
                WHERE ingress_id=? AND fingerprint=? AND source=? AND epoch=? AND revision>=?)",
                params![id, prior, source, a.epoch(), revision],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::IdempotencyConflict);
            }
            if matches!(a.action(), Action::Rotate { .. }) {
                available(tx, source, &prior)?;
                if !granted(tx, id, &prior, None)? {
                    return Err(Error::NotFound);
                }
                match stage {
                    Some(existing) if existing != key => return Err(Error::AlreadyExists),
                    None => {
                        tx.execute(
                            "INSERT INTO authorization_staged_keys VALUES(?,?)",
                            params![id, key],
                        )?;
                    }
                    _ => (),
                }
            } else {
                if stage.as_deref() == Some(key.as_slice()) {
                    return Err(Error::StagedKeyMismatch);
                }
                // A replacement withdraws only the issuer's previous grant.
                // No independent grant transfers to the successor. A surviving
                // primary leaves at most one slot for the reviewed replacement.
                tx.execute(
                    "UPDATE authorization_grants SET active=0,epoch=?,revision=?
                     WHERE ingress_id=? AND fingerprint=? AND source=?",
                    params![a.epoch(), revision, id, prior, source],
                )?;
                if granted(tx, id, &prior, None)? {
                    if stage.is_some() {
                        return Err(Error::AlreadyExists);
                    }
                    tx.execute(
                        "INSERT INTO authorization_staged_keys VALUES(?,?)",
                        params![id, key],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE authorizations SET ingress_public_key=? WHERE ingress_id=?",
                        params![key, id],
                    )?;
                }
            }
        }
        Action::Remove => {}
        Action::Compromise { .. } => unreachable!(),
    }
    // Keep a withdrawal floor even when the association was already absent.
    tx.execute(
        "INSERT INTO authorization_grants VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(ingress_id,fingerprint,source) DO UPDATE SET epoch=excluded.epoch,
        revision=excluded.revision,expires=excluded.expires,active=excluded.active",
        params![id, key, source, a.epoch(), revision, expiry, adding],
    )?;
    Ok((
        true,
        if adding {
            Some(current.unwrap_or(AuthorizationState::Enabled))
        } else {
            current
        },
    ))
}

// Track the precise effective grant set before/after a mutation. Avoid
// aborting unrelated handshakes when only one of several grants is removed.
pub(super) fn effective(tx: &Transaction<'_>) -> Result<HashSet<(String, Key)>> {
    let mut stmt=tx.prepare("SELECT DISTINCT ingress_id,fingerprint FROM authorization_grants g
        JOIN authorizations USING(ingress_id) WHERE active=1 AND state='enabled' AND (expires IS NULL OR expires>?)
        AND NOT EXISTS(SELECT 1 FROM authorization_denials d WHERE d.fingerprint=g.fingerprint AND d.source IN ('*',g.source))")?;
    let mut keys = HashSet::new();
    let mut rows = stmt.query([to_sql_i64(now_ms()?, "clock")?])?;
    while let Some(row) = rows.next()? {
        keys.insert((row.get(0)?, decode_key(row.get(1)?)?));
    }
    Ok(keys)
}

impl AuthorizationStore {
    pub fn incomplete_revocations(&self) -> Result<u64> {
        let db = self.connection.lock().map_err(|_| Error::Lock)?;
        from_sql_u64(
            db.query_row(
                "SELECT incomplete FROM authorization_grant_schema WHERE version=1",
                [],
                |r| r.get(0),
            )?,
            "incomplete",
        )
    }
    pub fn has_source_grants(&self, source: &str) -> Result<bool> {
        let db = self.connection.lock().map_err(|_| Error::Lock)?;
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM authorization_grants WHERE source=? AND active=1)",
            [source],
            |r| r.get(0),
        )?)
    }
    pub fn grant_sources(&self, id: &IngressId, key: &Key) -> Result<Vec<String>> {
        let db = self.connection.lock().map_err(|_| Error::Lock)?;
        let mut query=db.prepare("SELECT source FROM authorization_grants g
            WHERE ingress_id=? AND fingerprint=? AND active=1 AND (expires IS NULL OR expires>?)
            AND NOT EXISTS(SELECT 1 FROM authorization_denials d WHERE d.fingerprint=g.fingerprint AND d.source IN ('*',g.source))
            ORDER BY source")?;
        let sources = query.query_map(
            params![id.as_str(), key, to_sql_i64(now_ms()?, "clock")?],
            |r| r.get(0),
        )?;
        Ok(sources.collect::<rusqlite::Result<_>>()?)
    }
    /// Persistence only. A running Egress uses EgressNode::apply_sync to
    /// complete the live cleanup barrier and store its idempotent receipt.
    pub fn apply_sync(
        &self,
        approved: &Approved,
        expected_generation: u64,
        actor: &str,
        request_id: &str,
    ) -> Result<AuthorizationMutationResult> {
        self.mutate(AuthorizationMutationRequest {
            ingress_id: IngressId::new(approved.peer()),
            expected_generation,
            actor_id: actor.into(),
            request_id: request_id.into(),
            mutation: AuthorizationMutation::Sync(approved.clone()),
        })
    }

    pub(crate) async fn expiry_due(&self) -> Result<()> {
        loop {
            let notified = self.expiry_changed.notified();
            let next: Option<i64> = {
                let db = self.connection.lock().map_err(|_| Error::Lock)?;
                db.query_row("SELECT min(expires) FROM authorization_grants WHERE active=1 AND expires IS NOT NULL",[],|r|r.get(0))?
            };
            if let Some(deadline) = next {
                let delay = from_sql_u64(deadline, "expiry")?.saturating_sub(now_ms()?);
                if delay == 0 {
                    return Ok(());
                }
                tokio::select! {
                    _=notified=>(),
                    _=tokio::time::sleep(std::time::Duration::from_millis(delay.min(60_000)))=>(),
                }
            } else {
                notified.await;
            }
        }
    }

    pub(crate) fn expire_grants(&self) -> Result<bool> {
        let mut db = self.connection.lock().map_err(|_| Error::Lock)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = to_sql_i64(now_ms()?, "clock")?;
        let pending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM authorization_grants WHERE active=1 AND expires<=?)",
            [now],
            |r| r.get(0),
        )?;
        if !pending {
            return Ok(false);
        }
        let expired=tx.query_row("SELECT EXISTS(SELECT 1 FROM authorization_grants g JOIN authorizations USING(ingress_id)
            WHERE active=1 AND expires<=?1 AND state='enabled' AND NOT EXISTS(
               SELECT 1 FROM authorization_grants other WHERE other.ingress_id=g.ingress_id AND other.fingerprint=g.fingerprint
               AND other.active=1 AND (other.expires IS NULL OR other.expires>?1)))",[now],|r|r.get(0))?;
        tx.execute(
            "UPDATE authorization_metadata SET generation=generation+1",
            [],
        )?;
        tx.execute("UPDATE authorizations SET record_generation=(SELECT generation FROM authorization_metadata)
           WHERE ingress_id IN (SELECT ingress_id FROM authorization_grants WHERE active=1 AND expires<=?)",[now])?;
        tx.execute("INSERT INTO authorization_audit(timestamp_ms,actor_id,operation,request_id,ingress_id,expected_generation,applied_generation,result,source)
           SELECT ?1,'clock','expire-grant','',ingress_id,generation-1,generation,'applied',source
           FROM authorization_grants,authorization_metadata WHERE active=1 AND expires<=?1",[now])?;
        tx.execute(
            "UPDATE authorization_grants SET active=0 WHERE active=1 AND expires<=?",
            [now],
        )?;
        tx.commit()?;
        Ok(expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthorizationDecision, DenialReason};
    use pathchord_peer_trust::{Entry, VerifiedContinuity};
    const A: &str = "00000000-0000-4000-8000-000000000001";
    const B: &str = "00000000-0000-4000-8000-000000000002";
    const EPOCH: &str = "00000000-0000-4000-8000-000000000003";
    const ID: &str = "phone";
    const EXIT: &str = "exit";
    fn store() -> AuthorizationStore {
        AuthorizationStore::open_in_memory(EgressId::new(EXIT), [9; 32]).unwrap()
    }
    fn reopen(db: AuthorizationStore) -> AuthorizationStore {
        AuthorizationStore::from_connection(
            db.connection.into_inner().unwrap(),
            EgressId::new(EXIT),
            [9; 32],
            None,
        )
        .unwrap()
    }
    fn request(
        id: &str,
        generation: u64,
        mutation: AuthorizationMutation,
    ) -> AuthorizationMutationRequest {
        AuthorizationMutationRequest {
            actor_id: "operator".into(),
            request_id: id.into(),
            expected_generation: generation,
            ingress_id: IngressId::new(ID),
            mutation,
        }
    }
    fn apply(
        db: &AuthorizationStore,
        mutation: AuthorizationMutation,
    ) -> Result<AuthorizationMutationResult> {
        let generation = db.generation()?;
        db.mutate(request(
            &format!("mutation-{generation}"),
            generation,
            mutation,
        ))
    }
    fn enroll(key: u8) -> AuthorizationMutation {
        AuthorizationMutation::Enroll {
            public_key: [key; 32],
            administrator_labels: BTreeMap::new(),
        }
    }
    fn entry(source: &str, key: u8, revision: u64, action: Action) -> Entry {
        Entry {
            source: source.into(),
            epoch: EPOCH.into(),
            revision,
            peer: ID.into(),
            target: EXIT.into(),
            role: Role::Ingress,
            action,
            fingerprint: [key; 32],
            expires_at_ms: None,
        }
    }
    fn approved(entry: &Entry) -> Approved {
        let preview = entry.preview().unwrap();
        if matches!(entry.action, Action::Rotate { .. }) {
            // The role consumes locally verified continuity. The Path
            // adapter exercises the actual credential proof separately.
            let proof = VerifiedContinuity::verify(entry, |prior, message| {
                prior != entry.fingerprint && !message.is_empty()
            })
            .unwrap();
            entry.confirm_rotation(preview, proof).unwrap()
        } else {
            entry.confirm(preview).unwrap()
        }
    }
    fn sync(db: &AuthorizationStore, entry: Entry) -> Result<AuthorizationMutationResult> {
        let generation = db.generation()?;
        db.apply_sync(
            &approved(&entry),
            generation,
            "reviewer",
            &format!("sync-{generation}"),
        )
    }
    fn decision(db: &AuthorizationStore, key: u8) -> AuthorizationDecision {
        db.snapshot()
            .unwrap()
            .authorize(&IngressId::new(ID), &[key; 32])
    }
    fn eligible(db: &AuthorizationStore, key: u8) -> bool {
        matches!(decision(db, key), AuthorizationDecision::Authorized { .. })
    }
    #[test]
    fn overlapping_grants_survive_source_withdrawal_but_never_bypass_a_local_block() {
        use AuthorizationMutation as M;
        let db = store();
        sync(&db, entry(A, 1, 1, Action::Add)).unwrap();
        assert!(eligible(&db, 1));
        assert!(matches!(
            sync(&db, entry(B, 2, 1, Action::Add)),
            Err(Error::IdentityConflict)
        ));
        apply(&db, enroll(1)).unwrap();
        apply(&db, M::Disable).unwrap();
        sync(&db, entry(B, 1, 1, Action::Add)).unwrap();
        assert_eq!(
            decision(&db, 1),
            AuthorizationDecision::Denied(DenialReason::Disabled)
        );
        assert_eq!(
            db.grant_sources(&IngressId::new(ID), &[1; 32])
                .unwrap()
                .len(),
            3
        );
        let db = reopen(db);
        apply(&db, M::Enable).unwrap();
        let remove = |source: &str| M::RemoveSource {
            public_key: [1; 32],
            source: source.into(),
        };
        assert!(apply(&db, remove(LOCAL)).unwrap().cleanup_complete);
        assert!(
            sync(&db, entry(A, 1, 2, Action::Remove))
                .unwrap()
                .cleanup_complete
        );
        assert!(eligible(&db, 1));
        let receipt = apply(&db, remove(B)).unwrap();
        assert!(!receipt.cleanup_complete);
        let db = reopen(db);
        assert!(!eligible(&db, 1));
        assert!(matches!(
            sync(&db, entry(B, 1, 1, Action::Add)),
            Err(Error::IdempotencyConflict)
        ));
        assert!(!eligible(&db, 1));
        sync(&db, entry(B, 1, 2, Action::Add)).unwrap();
        assert!(eligible(&db, 1));
        assert_eq!(
            db.grant_sources(&IngressId::new(ID), &[1; 32]).unwrap(),
            [B]
        );
    }

    #[test]
    fn migration_marks_existing_grants_local_and_preserves_both_legacy_revocations() {
        let db = store();
        let connection = db.connection.into_inner().unwrap();
        connection.execute_batch("DROP TABLE authorization_grants;
         DROP TABLE authorization_denials; DROP TABLE authorization_grant_schema; DROP TABLE authorization_history;
         UPDATE authorization_metadata SET generation=12;
         INSERT INTO authorizations VALUES('old',zeroblob(32),'revoked','{}',9);
         INSERT INTO authorizations VALUES('phone',zeroblob(32),'disabled','{}',12);
         INSERT INTO authorization_audit(timestamp_ms,actor_id,operation,request_id,ingress_id,expected_generation,applied_generation,result)
           VALUES(1,'local','revoke','1','phone',4,5,'applied'),(2,'local','delete','2','phone',5,6,'applied');").unwrap();
        for (id, primary, staged) in [("old", 1u8, 2u8), (ID, 3, 4)] {
            connection
                .execute(
                    "UPDATE authorizations SET ingress_public_key=? WHERE ingress_id=?",
                    params![[primary; 32], id],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO authorization_staged_keys VALUES(?,?)",
                    params![id, [staged; 32]],
                )
                .unwrap();
        }
        let db =
            AuthorizationStore::from_connection(connection, EgressId::new(EXIT), [9; 32], None)
                .unwrap();
        assert_eq!(db.generation().unwrap(), 12);
        assert_eq!(db.incomplete_revocations().unwrap(), 1);
        for key in [3, 4] {
            assert_eq!(
                decision(&db, key),
                AuthorizationDecision::Denied(DenialReason::Disabled)
            );
            assert_eq!(
                db.grant_sources(&IngressId::new(ID), &[key; 32]).unwrap(),
                [LOCAL]
            );
        }
        db.mutate(AuthorizationMutationRequest {
            ingress_id: IngressId::new("old"),
            ..request("cleanup", 12, AuthorizationMutation::Delete)
        })
        .unwrap();
        let db = reopen(db);
        assert_eq!(db.generation().unwrap(), 13);
        for key in [1, 2] {
            assert_eq!(
                decision(&db, key),
                AuthorizationDecision::Denied(DenialReason::Revoked)
            );
            assert!(matches!(
                sync(
                    &db,
                    Entry {
                        peer: "new".into(),
                        ..entry(A, key, 1, Action::Add)
                    }
                ),
                Err(Error::RevokedIsTerminal)
            ));
        }
        apply(&db, AuthorizationMutation::Enable).unwrap();
        assert!(eligible(&db, 3) && eligible(&db, 4));
    }

    #[test]
    fn device_revoke_and_key_only_revocation_are_distinct_generation_checked_and_terminal() {
        use AuthorizationMutation as M;
        for target in [None, Some(1), Some(2)] {
            let db = store();
            apply(&db, enroll(1)).unwrap();
            apply(
                &db,
                M::StageKey {
                    public_key: [2; 32],
                },
            )
            .unwrap();
            sync(&db, entry(A, 1, 1, Action::Add)).unwrap();
            sync(&db, entry(B, 2, 1, Action::Add)).unwrap();
            let mutation = target.map_or(M::Revoke, |key| M::RevokeKey {
                public_key: [key; 32],
            });
            assert!(matches!(
                db.mutate(request("review", 3, mutation.clone())),
                Err(Error::GenerationConflict { .. })
            ));
            assert!(matches!(
                apply(
                    &db,
                    M::RevokeKey {
                        public_key: [7; 32]
                    }
                ),
                Err(Error::NotFound)
            ));
            assert!(eligible(&db, 1) && eligible(&db, 2));
            let request = request("review", 4, mutation);
            let receipt = db.mutate(request.clone()).unwrap();
            assert_eq!(receipt.applied_generation, 5);
            assert!(!receipt.cleanup_complete);
            let db = reopen(db);
            assert!(db.mutate(request).unwrap().replayed);
            assert_eq!(eligible(&db, 1), target == Some(2));
            assert_eq!(eligible(&db, 2), target == Some(1));
            let snapshot = db.snapshot().unwrap();
            assert_eq!(
                snapshot.records().next().unwrap().ingress_public_key,
                [1; 32]
            );
            assert_eq!(snapshot.staged_keys[&IngressId::new(ID)], [2; 32]);
            assert_eq!(snapshot.tls_keys().count(), usize::from(target.is_some()));
            if target == Some(1) {
                apply(&db, M::PromoteKey).unwrap();
                assert_eq!(
                    db.snapshot()
                        .unwrap()
                        .records()
                        .next()
                        .unwrap()
                        .ingress_public_key,
                    [2; 32]
                );
            } else {
                assert!(matches!(
                    apply(&db, M::PromoteKey),
                    Err(Error::RevokedIsTerminal)
                ));
            }
            if target.is_some() {
                apply(&db, M::Disable).unwrap();
            }
            apply(&db, M::Delete).unwrap();
            let db = reopen(db);
            for key in [1, 2] {
                if target.is_none() || target == Some(key) {
                    assert!(matches!(
                        apply(&db, enroll(key)),
                        Err(Error::RevokedIsTerminal)
                    ));
                    assert!(matches!(
                        sync(&db, entry(B, key, 9, Action::Add)),
                        Err(Error::RevokedIsTerminal)
                    ));
                }
            }
            apply(&db, enroll(8)).unwrap();
            assert!(eligible(&db, 8));
        }
    }

    #[test]
    fn synchronized_rotation_is_bounded_and_a_compromised_predecessor_requires_replacement() {
        let db = store();
        sync(&db, entry(A, 1, 1, Action::Add)).unwrap();
        let rotation = Action::Rotate { prior: [1; 32] };
        sync(&db, entry(A, 2, 2, rotation)).unwrap();
        assert!(eligible(&db, 1) && eligible(&db, 2));
        assert!(matches!(
            sync(&db, entry(A, 3, 3, rotation)),
            Err(Error::AlreadyExists)
        ));
        apply(&db, AuthorizationMutation::CancelKey).unwrap();
        assert!(!eligible(&db, 2));
        sync(&db, entry(A, 2, 3, rotation)).unwrap();
        sync(&db, entry(A, 1, 4, Action::Compromise { global: true })).unwrap();
        assert!(!eligible(&db, 1) && eligible(&db, 2));
        assert!(matches!(
            sync(&db, entry(A, 3, 5, rotation)),
            Err(Error::RevokedIsTerminal)
        ));
        sync(&db, entry(A, 3, 6, Action::Replace { prior: [1; 32] })).unwrap();
        assert!(eligible(&db, 3) && eligible(&db, 2));
        assert_eq!(
            db.grant_sources(&IngressId::new(ID), &[3; 32]).unwrap(),
            [A]
        );
    }

    #[test]
    fn revocations_catch_up_without_ordinary_grant_visibility_and_are_scoped_to_the_reviewed_target()
     {
        let db = store();
        let initial = entry(A, 1, 1, Action::Add);
        for wrong in [
            Entry {
                role: Role::Egress,
                ..initial.clone()
            },
            Entry {
                target: "other".into(),
                ..initial.clone()
            },
        ] {
            assert!(matches!(sync(&db, wrong), Err(Error::IdentityMismatch)));
        }
        assert_eq!(db.generation().unwrap(), 0);
        sync(&db, entry(A, 1, 2, Action::Compromise { global: false })).unwrap();
        assert!(matches!(sync(&db, initial), Err(Error::RevokedIsTerminal)));
        sync(&db, entry(B, 1, 3, Action::Add)).unwrap();
        apply(&db, enroll(1)).unwrap();
        assert!(eligible(&db, 1));
        let other = Entry {
            peer: "elsewhere".into(),
            ..entry(B, 1, 4, Action::Add)
        };
        sync(&db, other).unwrap();
        sync(&db, entry(A, 1, 5, Action::Compromise { global: true })).unwrap();
        let db = reopen(db);
        assert!(!eligible(&db, 1));
        let snapshot = db.snapshot().unwrap();
        assert!(
            snapshot
                .records()
                .all(|r| r.record_generation == snapshot.generation())
        );
        assert_eq!(snapshot.tls_keys().count(), 0);
    }
    #[tokio::test]
    async fn expiration_changes_generation_and_only_the_final_grant_requires_session_cleanup() {
        let db = store();
        sync(&db, entry(A, 1, 1, Action::Add)).unwrap();
        sync(&db, entry(B, 1, 2, Action::Add)).unwrap();
        for (source, last) in [(A, false), (B, true)] {
            let before = db.generation().unwrap();
            // A deterministic wall-clock expiration, including the interval
            // before the maintenance task can persist a new generation.
            db.connection
                .lock()
                .unwrap()
                .execute(
                    "UPDATE authorization_grants SET expires=1 WHERE source=?",
                    [source],
                )
                .unwrap();
            assert_eq!(eligible(&db, 1), !last);
            db.expiry_due().await.unwrap();
            assert_eq!(db.expire_grants().unwrap(), last);
            assert_eq!(db.generation().unwrap(), before + 1);
            assert!(!db.expire_grants().unwrap());
        }
        assert!(!eligible(&reopen(db), 1));
    }

    #[test]
    fn source_replacement_cannot_erase_an_independent_grant_or_inherit_local_authority() {
        let db = store();
        apply(&db, enroll(1)).unwrap();
        sync(&db, entry(A, 1, 10, Action::Add)).unwrap();
        let replace = Action::Replace { prior: [1; 32] };
        assert!(matches!(
            sync(&db, entry(A, 2, 9, replace)),
            Err(Error::IdempotencyConflict)
        ));
        let result = sync(&db, entry(A, 2, 11, replace)).unwrap();
        assert!(result.cleanup_complete);
        assert!(eligible(&db, 1) && eligible(&db, 2));
        assert_eq!(
            db.grant_sources(&IngressId::new(ID), &[1; 32]).unwrap(),
            [LOCAL]
        );
        assert_eq!(
            db.grant_sources(&IngressId::new(ID), &[2; 32]).unwrap(),
            [A]
        );
        assert_eq!(
            db.snapshot().unwrap().staged_keys[&IngressId::new(ID)],
            [2; 32]
        );
    }
}
