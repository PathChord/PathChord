//! Single-use invitations share the authorization transaction and audit log.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pathchord_core::management::RequestEnvelope;
use serde_json::{Value, json};
type Error = AuthorizationStoreError;
const INVITATION_TTL_MS: i64 = 600_000;
const MAX_OPEN: i64 = 128;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS device_invitations (
    id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    receipt_hash BLOB UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('issued','pending','approved','rejected','cancelled','expired')),
    expires_at_ms INTEGER NOT NULL,
    ingress_id TEXT,
    public_key TEXT
);
CREATE INDEX IF NOT EXISTS device_invitation_state ON device_invitations(state, expires_at_ms);
CREATE TABLE IF NOT EXISTS invitation_results (
    actor_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY (actor_id, request_id),
    FOREIGN KEY (actor_id, request_id) REFERENCES authorization_requests(actor_id, request_id)
);
"#;

fn invalid() -> Error {
    Error::InvalidField {
        field: "invitation",
    }
}

fn field<'a>(body: &'a Value, name: &str) -> Result<&'a str, Error> {
    body.get(name).and_then(Value::as_str).ok_or_else(invalid)
}

fn identifier<'a>(body: &'a Value, name: &str) -> Result<&'a str, Error> {
    let id = field(body, name)?;
    if id.len() > 128
        || !id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(invalid());
    }
    Ok(id)
}

fn digest(body: &Value, name: &str) -> Result<[u8; 32], Error> {
    let mut output = [0u8; 32];
    let encoded = field(body, name)?;
    if encoded.len() != 43
        || URL_SAFE_NO_PAD.decode_slice(encoded, &mut output).ok() != Some(32)
        || output == [0; 32]
    {
        return Err(invalid());
    }
    Ok(output)
}

fn record(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(
        json!({"id": row.get::<_,String>(0)?, "state":row.get::<_,String>(1)?,
        "expires_at_ms":row.get::<_,i64>(2)?, "ingress_id":row.get::<_,Option<String>>(3)?,
        "public_key":row.get::<_,Option<String>>(4)?}),
    )
}

fn receipt(tx: &Transaction<'_>, hash: &[u8; 32]) -> Result<Value, Error> {
    tx.query_row(
        "SELECT state,expires_at_ms FROM device_invitations WHERE receipt_hash=?1",
        [hash.as_slice()],
        |row| Ok(json!({"state":row.get::<_,String>(0)?, "expires_at_ms":row.get::<_,i64>(1)?})),
    )
    .optional()?
    .ok_or(Error::NotFound)
}

fn change(
    tx: &Transaction<'_>,
    req: &RequestEnvelope,
    now: i64,
    generation: i64,
) -> Result<(Value, i64), Error> {
    let body = &req.body;
    if req.operation == "invite.list" {
        let mut query = tx.prepare(
            "SELECT id,state,expires_at_ms,ingress_id,public_key FROM device_invitations
        ORDER BY state IN ('issued','pending') DESC, expires_at_ms DESC,id LIMIT ?1",
        )?;
        let items = query
            .query_map([MAX_OPEN], record)?
            .collect::<Result<Vec<_>, _>>()?;
        return Ok((json!({"items":items}), generation));
    }
    if req.operation == "invite.receipt" {
        return Ok((receipt(tx, &digest(body, "receipt_hash")?)?, generation));
    }
    if req.operation == "invite.submit" {
        let token = digest(body, "token_hash")?;
        let secret = digest(body, "receipt_hash")?;
        let ingress = identifier(body, "ingress_id")?;
        digest(body, "public_key")?;
        if token == secret {
            return Err(invalid());
        }
        let updated = tx.execute(
            "UPDATE OR IGNORE device_invitations
             SET state='pending',receipt_hash=?1,ingress_id=?2,public_key=?3
             WHERE token_hash=?4 AND state='issued' AND expires_at_ms>?5",
            params![
                secret.as_slice(),
                ingress,
                field(body, "public_key")?,
                token.as_slice(),
                now
            ],
        )?;
        if updated != 1 {
            return Err(Error::NotFound);
        }
        return Ok((receipt(tx, &secret)?, generation));
    }
    let id = identifier(body, "id")?;
    let mut applied = generation;
    match req.operation.as_str() {
        "invite.create" => {
            let count: i64 = tx.query_row(
                "SELECT count(*) FROM device_invitations WHERE state IN ('issued','pending')",
                [],
                |row| row.get(0),
            )?;
            if count >= MAX_OPEN {
                return Err(Error::ResourceLimit);
            }
            let created = tx.execute(
                "INSERT OR IGNORE INTO device_invitations(id,token_hash,state,expires_at_ms)
                 VALUES(?1,?2,'issued',?3)",
                params![
                    id,
                    digest(body, "token_hash")?.as_slice(),
                    now + INVITATION_TTL_MS
                ],
            )?;
            if created != 1 {
                return Err(invalid());
            }
        }
        "invite.cancel" => {
            let cancelled = tx.execute(
                "UPDATE device_invitations SET state='cancelled'
                 WHERE id=?1 AND state IN ('issued','pending')",
                [id],
            )?;
            if cancelled != 1 {
                return Err(Error::NotFound);
            }
        }
        "invite.approve" | "invite.reject" => {
            let ingress = identifier(body, "ingress_id")?;
            let public_key = digest(body, "public_key")?;
            let approve = req.operation == "invite.approve";
            let state = if approve { "approved" } else { "rejected" };
            let updated = tx.execute(
                "UPDATE device_invitations SET state=?1
                 WHERE id=?2 AND ingress_id=?3 AND public_key=?4
                 AND state='pending' AND expires_at_ms>?5",
                params![state, id, ingress, field(body, "public_key")?, now],
            )?;
            if updated != 1 {
                return Err(Error::NotFound);
            }
            if approve {
                let request = AuthorizationMutationRequest {
                    actor_id: req.actor.id.clone(),
                    request_id: req.request_id.clone(),
                    expected_generation: from_sql_u64(generation, "generation")?,
                    ingress_id: IngressId::new(ingress),
                    mutation: AuthorizationMutation::Enroll {
                        public_key,
                        administrator_labels: BTreeMap::new(),
                    },
                };
                validate_request(&request)?;
                apply_mutation(tx, &request, record_state(tx, &request.ingress_id)?)?;
                applied = generation.checked_add(1).ok_or_else(invalid)?;
                tx.execute(
                    "UPDATE authorization_metadata SET generation=?1 WHERE singleton=1",
                    [applied],
                )?;
                tx.execute(
                    "UPDATE authorizations SET record_generation=?1 WHERE ingress_id=?2",
                    params![applied, ingress],
                )?;
            }
        }
        _ => return Err(invalid()),
    }
    let value = tx.query_row(
        "SELECT id,state,expires_at_ms,ingress_id,public_key FROM device_invitations WHERE id=?1",
        [id],
        record,
    )?;
    Ok((value, applied))
}

impl AuthorizationStore {
    pub(crate) fn invitation(
        &self,
        req: &RequestEnvelope,
        source: &str,
        fingerprint: &str,
    ) -> Result<(u64, Value, bool), Error> {
        let mut connection = self.connection.lock().map_err(|_| Error::Lock)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = to_sql_i64(now_ms()?, "timestamp")?;
        let current: i64 = tx.query_row(
            "SELECT generation FROM authorization_metadata WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let admin = matches!(
            req.operation.as_str(),
            "invite.create" | "invite.cancel" | "invite.approve" | "invite.reject"
        );
        if admin {
            if req.request_id.is_empty() || req.request_id.len() > 255 || req.actor.id.len() > 255 {
                return Err(invalid());
            }
            let cached = tx.query_row("SELECT a.fingerprint,a.applied_generation,r.result FROM authorization_requests a
                LEFT JOIN invitation_results r USING(actor_id,request_id) WHERE a.actor_id=?1 AND a.request_id=?2",
                params![req.actor.id,req.request_id],|row|Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?,row.get::<_,Option<String>>(2)?))).optional()?;
            if let Some((prior, applied, result)) = cached {
                if prior != fingerprint {
                    return Err(Error::IdempotencyConflict);
                }
                return Ok((
                    from_sql_u64(applied, "generation")?,
                    serde_json::from_str(&result.ok_or(Error::IdempotencyConflict)?)?,
                    true,
                ));
            }
            let expected = req
                .expected_generation
                .as_ref()
                .filter(|g| g.scope == "authorization")
                .ok_or_else(invalid)?
                .value;
            let actual = from_sql_u64(current, "generation")?;
            if expected != actual {
                return Err(Error::GenerationConflict {
                    expected,
                    current: actual,
                });
            }
        }
        tx.execute("UPDATE device_invitations SET state='expired' WHERE expires_at_ms<=?1 AND state IN ('issued','pending')",[now])?;
        let (value, applied) = change(&tx, req, now, current)?;
        if admin || req.operation == "invite.submit" {
            tx.execute("INSERT INTO authorization_audit(timestamp_ms,actor_id,operation,request_id,ingress_id,expected_generation,applied_generation,result,source)
                VALUES (?1,?2,?3,?4,?5,?6,?7,'applied',?8)",params![now,req.actor.id,req.operation,req.request_id,
                    value["ingress_id"].as_str().or_else(||req.body["ingress_id"].as_str()).unwrap_or(""),current,applied,source])?;
        }
        if admin {
            tx.execute("INSERT INTO authorization_requests(actor_id,request_id,fingerprint,applied_generation,cleanup_complete) VALUES (?1,?2,?3,?4,1)",
                params![req.actor.id,req.request_id,fingerprint,applied])?;
            tx.execute(
                "INSERT INTO invitation_results VALUES (?1,?2,?3)",
                params![req.actor.id, req.request_id, value.to_string()],
            )?;
        }
        if pathchord_core::management::local_commit_expired() {
            return Err(Error::Deadline);
        }
        if req.operation == "invite.approve"
            && value["expires_at_ms"]
                .as_u64()
                .is_none_or(|deadline| now_ms().map_or(true, |t| t >= deadline))
        {
            return Err(Error::NotFound);
        }
        tx.commit()?;
        if admin {
            pathchord_core::management::local_commit_completed();
        }
        Ok((from_sql_u64(applied, "generation")?, value, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthorizationControlDispatcher;
    use pathchord_core::management::{
        Actor, ErrorCode, GenerationExpectation, LOCAL_API_VERSION, ManagementDispatcher,
        ManagementSource,
    };

    fn hash(key: u8) -> String {
        URL_SAFE_NO_PAD.encode([key; 32])
    }
    fn admin(operation: &str, body: Value) -> RequestEnvelope {
        RequestEnvelope {
            api_version: LOCAL_API_VERSION.into(),
            operation: operation.into(),
            request_id: operation.into(),
            actor: Actor {
                id: "admin".into(),
                capabilities: vec!["authorization:write".into(), "status:read".into()],
            },
            expected_generation: Some(GenerationExpectation {
                scope: "authorization".into(),
                value: 0,
            }),
            body,
        }
    }
    fn exchange(operation: &str, body: Value) -> RequestEnvelope {
        let mut request = admin(operation, body);
        request.actor = Actor {
            id: "invitation-exchange".into(),
            capabilities: vec!["invitation:exchange".into()],
        };
        request.expected_generation = None;
        request
    }
    fn create() -> RequestEnvelope {
        admin("invite.create", json!({"id":"device","token_hash":hash(1)}))
    }
    fn submit(receipt: u8) -> RequestEnvelope {
        exchange(
            "invite.submit",
            json!({"token_hash":hash(1),"receipt_hash":hash(receipt),"ingress_id":"phone","public_key":hash(2)}),
        )
    }
    fn review(operation: &str) -> RequestEnvelope {
        admin(
            operation,
            json!({"id":"device","ingress_id":"phone","public_key":hash(2)}),
        )
    }
    fn dispatcher() -> AuthorizationControlDispatcher {
        AuthorizationControlDispatcher::new(std::sync::Arc::new(
            AuthorizationStore::open_in_memory(EgressId::new("exit"), [9; 32]).unwrap(),
        ))
    }
    #[tokio::test]
    async fn requires_opt_in_and_isolates_submission_from_management() {
        let disabled = dispatcher();
        assert_eq!(
            disabled.dispatch(create()).await.error.unwrap().code,
            ErrorCode::UnsupportedOperation
        );
        let mut server = dispatcher().with_invitation_exchange(true);
        let response = server.dispatch(create()).await;
        assert!(response.ok);
        assert!(!serde_json::to_string(&response).unwrap().contains(&hash(1)));
        assert_eq!(
            server.dispatch(submit(3)).await.error.unwrap().code,
            ErrorCode::CapabilityDenied
        );
        let forged = admin("invite.submit", submit(3).body);
        assert_eq!(
            server
                .dispatch_from(forged, ManagementSource::Web)
                .await
                .error
                .unwrap()
                .code,
            ErrorCode::CapabilityDenied
        );
        let list = exchange("invite.list", json!({}));
        assert_eq!(
            server
                .dispatch_from(list, ManagementSource::Web)
                .await
                .error
                .unwrap()
                .code,
            ErrorCode::CapabilityDenied
        );
        let response = server
            .dispatch_from(submit(3), ManagementSource::Web)
            .await
            .result
            .unwrap();
        assert_eq!(response["state"], "pending");
        assert_eq!(response.as_object().unwrap().len(), 2);
        let mut events = admin("events.subscribe", json!({}));
        events.actor.capabilities.push("metrics:read".into());
        let events = server.dispatch(events).await.result.unwrap();
        let serialized = events.to_string();
        assert!(serialized.contains("invite.submit"));
        for private in [hash(1), hash(2), hash(3)] {
            assert!(!serialized.contains(&private));
        }
        assert_eq!(server.store().generation().unwrap(), 0);
        let mut wrong = review("invite.approve");
        wrong.body["public_key"] = json!(hash(8));
        assert!(!server.dispatch(wrong).await.ok);
        let mut approval = review("invite.approve");
        approval.request_id = "real-approval".into();
        let approved = server.dispatch(approval.clone()).await;
        assert!(approved.ok);
        assert_eq!(approved.observed_generation.value, 1);
        assert_eq!(server.dispatch(approval).await, approved);
        assert_eq!(server.store().snapshot().unwrap().records().count(), 1);
        assert_eq!(
            server
                .store()
                .grant_sources(&IngressId::new("phone"), &[2; 32])
                .unwrap(),
            ["Local"]
        );
        let status = server
            .dispatch_from(
                exchange("invite.receipt", json!({"receipt_hash":hash(3)})),
                ManagementSource::Web,
            )
            .await;
        assert_eq!(status.result.unwrap()["state"], "approved");
    }

    #[test]
    fn simultaneous_submissions_consume_once_across_restart() {
        let store = AuthorizationStore::open_in_memory(EgressId::new("exit"), [9; 32]).unwrap();
        store.invitation(&create(), "local", "create").unwrap();
        std::thread::scope(|scope| {
            let a = scope.spawn(|| store.invitation(&submit(3), "web", "a"));
            let b = scope.spawn(|| store.invitation(&submit(4), "web", "b"));
            assert_ne!(a.join().unwrap().is_ok(), b.join().unwrap().is_ok());
        });
        let reopened = AuthorizationStore::from_connection(
            store.connection.into_inner().unwrap(),
            EgressId::new("exit"),
            [9; 32],
            None,
        )
        .unwrap();
        assert!(reopened.invitation(&submit(5), "web", "c").is_err());
        assert_eq!(reopened.generation().unwrap(), 0);
        std::thread::scope(|scope| {
            let a =
                scope.spawn(|| reopened.invitation(&review("invite.approve"), "local", "approve"));
            let b =
                scope.spawn(|| reopened.invitation(&review("invite.cancel"), "local", "cancel"));
            let approved = a.join().unwrap().is_ok();
            assert_ne!(approved, b.join().unwrap().is_ok());
            assert_eq!(
                reopened.snapshot().unwrap().records().count(),
                usize::from(approved)
            );
        });
    }

    #[tokio::test]
    async fn expiration_and_rejection_are_terminal() {
        for expired in [true, false] {
            let mut server = dispatcher().with_invitation_exchange(true);
            assert!(server.dispatch(create()).await.ok);
            assert!(
                server
                    .dispatch_from(submit(3), ManagementSource::Web)
                    .await
                    .ok
            );
            if expired {
                server
                    .store()
                    .connection
                    .lock()
                    .unwrap()
                    .execute("UPDATE device_invitations SET expires_at_ms=0", [])
                    .unwrap();
            } else {
                assert!(server.dispatch(review("invite.reject")).await.ok);
            }
            assert!(!server.dispatch(review("invite.approve")).await.ok);
            let list = server
                .dispatch(admin("invite.list", json!({})))
                .await
                .result
                .unwrap();
            assert_eq!(
                list["items"][0]["state"],
                if expired { "expired" } else { "rejected" }
            );
            assert_eq!(server.store().generation().unwrap(), 0);
        }
    }

    #[test]
    fn invitation_approval_cannot_reenroll_a_permanently_denied_key() {
        let store = AuthorizationStore::open_in_memory(EgressId::new("exit"), [9; 32]).unwrap();
        store.invitation(&create(), "local", "create").unwrap();
        store.invitation(&submit(3), "web", "submit").unwrap();
        for (generation, mutation) in [
            AuthorizationMutation::Enroll {
                public_key: [2; 32],
                administrator_labels: BTreeMap::new(),
            },
            AuthorizationMutation::Revoke,
            AuthorizationMutation::Delete,
        ]
        .into_iter()
        .enumerate()
        {
            store
                .mutate(AuthorizationMutationRequest {
                    actor_id: "admin".into(),
                    request_id: format!("mutation-{generation}"),
                    ingress_id: IngressId::new("other"),
                    expected_generation: generation as u64,
                    mutation,
                })
                .unwrap();
        }
        let mut approve = review("invite.approve");
        approve.expected_generation.as_mut().unwrap().value = 3;
        assert!(matches!(
            store.invitation(&approve, "local", "approve"),
            Err(Error::RevokedIsTerminal)
        ));
        assert_eq!(store.generation().unwrap(), 3);
        assert_eq!(store.snapshot().unwrap().records().count(), 0);
    }

    #[test]
    fn failed_audit_rolls_back_approval_and_authorization_together() {
        let store = AuthorizationStore::open_in_memory(EgressId::new("exit"), [9; 32]).unwrap();
        store.invitation(&create(), "local", "create").unwrap();
        store.invitation(&submit(3), "web", "submit").unwrap();
        store.connection.lock().unwrap().execute_batch("CREATE TRIGGER audit_failure BEFORE INSERT ON authorization_audit BEGIN SELECT RAISE(ABORT, 'unavailable'); END;").unwrap();
        assert!(
            store
                .invitation(&review("invite.approve"), "local", "approve")
                .is_err()
        );
        let (_, list, _) = store
            .invitation(&admin("invite.list", json!({})), "local", "list")
            .unwrap();
        assert_eq!(list["items"][0]["state"], "pending");
        assert_eq!(store.snapshot().unwrap().records().count(), 0);
    }
}
