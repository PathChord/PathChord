//! Egress-owned local authorization control dispatcher.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pathchord_core::management::{
    ErrorBody, ErrorCode, GenerationExpectation, LOCAL_API_VERSION, ManagementDispatcher,
    ManagementSource, RequestEnvelope, ResponseEnvelope, SyncDispatcher, SyncOperation, SyncRole,
};
use serde_json::{Value, json};

use crate::{
    AuthorizationCleanup, AuthorizationMutation, AuthorizationMutationRequest,
    AuthorizationMutationResult, AuthorizationRecord, AuthorizationState, AuthorizationStore,
    AuthorizationStoreError, IngressId,
};

const AUTHORIZATION_SCOPE: &str = "authorization";
const MAX_AUTHORIZATION_EVENTS: usize = 2048;

#[derive(Default)]
struct AuthorizationEvents {
    next_id: u64,
    events: VecDeque<Value>,
}

type CleanupFuture = Pin<Box<dyn Future<Output = Result<AuthorizationCleanup, String>> + Send>>;
type CleanupHook = dyn Fn(IngressId) -> CleanupFuture + Send + Sync;
type StatusFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
type StatusHook = dyn Fn() -> StatusFuture + Send + Sync;
type ResourcesHook = dyn Fn() -> StatusFuture + Send + Sync;

#[derive(Clone)]
pub struct AuthorizationControlDispatcher {
    store: Arc<AuthorizationStore>,
    cleanup_hook: Arc<CleanupHook>,
    invitation_exchange: bool,
    status_hook: Arc<StatusHook>,
    resources_hook: Arc<ResourcesHook>,
    events: Arc<Mutex<AuthorizationEvents>>,
    sync: Option<Arc<dyn SyncDispatcher>>,
}

impl std::fmt::Debug for AuthorizationControlDispatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthorizationControlDispatcher")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl AuthorizationControlDispatcher {
    #[must_use]
    pub fn new(store: Arc<AuthorizationStore>) -> Self {
        Self {
            store,
            sync: None,
            invitation_exchange: false,
            cleanup_hook: Arc::new(|_| Box::pin(async { Ok(AuthorizationCleanup::default()) })),
            status_hook: Arc::new(|| Box::pin(async { Ok(Value::Object(Default::default())) })),
            resources_hook: Arc::new(|| {
                Box::pin(async { Err("resource observations unavailable".into()) })
            }),
            events: Arc::new(Mutex::new(AuthorizationEvents::default())),
        }
    }

    #[must_use]
    pub fn with_sync_dispatcher(mut self, dispatcher: Arc<dyn SyncDispatcher>) -> Self {
        self.sync = Some(dispatcher);
        self
    }

    #[must_use]
    pub fn with_invitation_exchange(mut self, enabled: bool) -> Self {
        self.invitation_exchange = enabled;
        self
    }

    #[must_use]
    pub fn with_cleanup_hook<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(IngressId) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<AuthorizationCleanup, String>> + Send + 'static,
    {
        self.cleanup_hook = Arc::new(move |id| Box::pin(hook(id)));
        self
    }

    #[must_use]
    pub fn with_status_hook<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        self.status_hook = Arc::new(move || Box::pin(hook()));
        self
    }

    #[must_use]
    pub fn with_resources_hook<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        self.resources_hook = Arc::new(move || Box::pin(hook()));
        self
    }

    #[must_use]
    pub fn store(&self) -> &Arc<AuthorizationStore> {
        &self.store
    }

    pub async fn dispatch(&self, request: RequestEnvelope) -> ResponseEnvelope {
        self.dispatch_with_source(request, ManagementSource::Local)
            .await
    }

    fn audit_sync_denial(
        &self,
        request: &RequestEnvelope,
        operation: SyncOperation,
        source: ManagementSource,
        code: ErrorCode,
    ) -> bool {
        self.store
            .record_mutation_failure(crate::authorization_store::AuthorizationFailureAudit {
                actor: safe_audit_identifier(&request.actor.id),
                request_id: safe_audit_identifier(&request.request_id),
                operation: operation.as_str(),
                ingress_id: "",
                expected_generation: None,
                result: "denied",
                reason: if code == ErrorCode::CapabilityDenied {
                    "CAPABILITY_DENIED"
                } else {
                    "INVALID_REQUEST"
                },
                source: source.as_str(),
            })
            .is_ok()
    }

    async fn dispatch_with_source(
        &self,
        request: RequestEnvelope,
        source: ManagementSource,
    ) -> ResponseEnvelope {
        // Keep private source input out of the authorization failure cache,
        // and never hold the authorization writer while waiting on sync I/O.
        if request.operation.starts_with("sync.") {
            let generation = GenerationExpectation {
                scope: "sync".into(),
                value: 0,
            };
            if let (Some(dispatcher), Some(operation)) =
                (&self.sync, SyncOperation::parse(&request.operation))
            {
                if let Err(error) = operation.authorize_from(&request, SyncRole::Egress, source) {
                    // Dispatch was refused before the sync owner could log
                    // it. Store only the trusted operation and identifiers.
                    if !self.audit_sync_denial(&request, operation, source, error.code) {
                        return failure(
                            request.request_id,
                            generation,
                            ErrorCode::PersistenceUnavailable,
                            "sync audit unavailable",
                            None,
                        );
                    }
                    return ResponseEnvelope::failure(request.request_id, generation, error);
                }
                return dispatcher.dispatch_sync(request, source).await;
            }
            return failure(
                request.request_id,
                generation,
                ErrorCode::UnsupportedOperation,
                "synchronization operation unavailable",
                None,
            );
        }
        let audit = request.clone();
        // Serialize the complete check/apply/failure-cache transaction for all
        // dispatcher clones that share this store, including asynchronous cleanup.
        let _mutation_guard = if is_authorization_mutation(&audit.operation) {
            Some(self.store.lock_mutations().await)
        } else {
            None
        };
        let fingerprint =
            eligible_failure_cache(&audit).then(|| authorization_request_fingerprint(&audit));
        let (mut response, replayed) = if let Some(fingerprint) = &fingerprint {
            match self
                .store
                .replay_failed_request(&audit.actor.id, &audit.request_id, fingerprint)
            {
                Ok(Some(response)) => (response, true),
                Ok(None) => (self.dispatch_inner(request, source).await, false),
                Err(error) => (self.store_failure(audit.request_id.clone(), error), false),
            }
        } else {
            (self.dispatch_inner(request, source).await, false)
        };
        if !replayed && fingerprint.is_some() && cacheable_authorization_failure(&response) {
            sanitize_authorization_failure(&mut response);
        }
        if !response.ok && is_authorization_mutation(&audit.operation) {
            let reason = response
                .error
                .as_ref()
                .map_or("UNKNOWN", |error| match error.code {
                    ErrorCode::MalformedRequest => "MALFORMED_REQUEST",
                    ErrorCode::AuthenticationRequired => "AUTHENTICATION_REQUIRED",
                    ErrorCode::CapabilityDenied => "CAPABILITY_DENIED",
                    ErrorCode::ValidationFailed => "VALIDATION_FAILED",
                    ErrorCode::NotFound => "NOT_FOUND",
                    ErrorCode::GenerationConflict => "GENERATION_CONFLICT",
                    ErrorCode::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
                    ErrorCode::ResourceLimit => "RESOURCE_LIMIT",
                    ErrorCode::PersistenceUnavailable => "PERSISTENCE_UNAVAILABLE",
                    ErrorCode::UnsupportedOperation => "UNSUPPORTED_OPERATION",
                });
            let actor = safe_audit_identifier(&audit.actor.id);
            let request_id = safe_audit_identifier(&audit.request_id);
            let ingress = audit
                .body
                .get("ingress_id")
                .and_then(Value::as_str)
                .map_or("invalid", safe_audit_identifier);
            let audit_result = if response
                .error
                .as_ref()
                .and_then(|error| error.details.as_ref())
                .and_then(|details| details.get("pending_apply"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                "pending_cleanup"
            } else {
                "denied"
            };
            if self
                .store
                .record_mutation_failure(crate::authorization_store::AuthorizationFailureAudit {
                    actor,
                    operation: &audit.operation,
                    request_id,
                    ingress_id: ingress,
                    expected_generation: audit
                        .expected_generation
                        .as_ref()
                        .filter(|value| value.scope == AUTHORIZATION_SCOPE)
                        .map(|value| value.value),
                    result: audit_result,
                    reason,
                    source: source.as_str(),
                })
                .is_err()
            {
                return failure(
                    audit.request_id,
                    self.observed_generation(),
                    ErrorCode::PersistenceUnavailable,
                    "authorization audit is unavailable",
                    None,
                );
            }
            self.emit_event(
                "audit.notice",
                ingress,
                self.observed_generation().value,
                json!({"operation": audit.operation, "result": audit_result, "reason": reason}),
            );
            if !replayed
                && cacheable_authorization_failure(&response)
                && let Some(fingerprint) = &fingerprint
            {
                response = match self.store.remember_failed_request(
                    &audit.actor.id,
                    &audit.request_id,
                    fingerprint,
                    &response,
                ) {
                    Ok(response) => response,
                    Err(error) => self.store_failure(audit.request_id.clone(), error),
                };
            }
        }
        response
    }

    async fn dispatch_inner(
        &self,
        request: RequestEnvelope,
        source: ManagementSource,
    ) -> ResponseEnvelope {
        let observed = self.observed_generation();
        if request.api_version != LOCAL_API_VERSION {
            return failure(
                request.request_id,
                observed,
                ErrorCode::UnsupportedOperation,
                "unsupported local API version",
                None,
            );
        }
        if request.actor.id.is_empty() {
            return failure(
                request.request_id,
                observed,
                ErrorCode::AuthenticationRequired,
                "actor identity is required",
                None,
            );
        }
        match request.operation.as_str() {
            "invite.create" | "invite.cancel" | "invite.reject" | "invite.approve"
            | "invite.list" | "invite.submit" | "invite.receipt" => {
                self.invitation(request, source)
            }
            "status.get" => self.status(request).await,
            "metrics.snapshot" => self.metrics_snapshot(request).await,
            "diagnostics.get" => self.metrics_snapshot(request).await,
            "sessions.list" => {
                self.metric_resources(request, "session_metrics", "session_id")
                    .await
            }
            "sessions.get" => self.session_detail(request).await,
            "metrics.paths" => {
                self.metric_resources(request, "path_metrics", "path_id")
                    .await
            }
            "metrics.streams" => {
                self.metric_resources(request, "stream_metrics", "stream_id")
                    .await
            }
            "events.subscribe" => self.events(request),
            "authorizations.list" => self.list(request).await,
            "authorizations.get" => self.get(request).await,
            "authorizations.enroll" => self.mutate(request, MutationKind::Enroll, source).await,
            "authorizations.stage_key" => {
                self.mutate(request, MutationKind::StageKey, source).await
            }
            "authorizations.promote_key" => {
                self.mutate(request, MutationKind::PromoteKey, source).await
            }
            "authorizations.cancel_key" => {
                self.mutate(request, MutationKind::CancelKey, source).await
            }
            "authorizations.enable" => self.mutate(request, MutationKind::Enable, source).await,
            "authorizations.disable" => self.mutate(request, MutationKind::Disable, source).await,
            "authorizations.revoke" => self.mutate(request, MutationKind::Revoke, source).await,
            "authorizations.revoke_key" => {
                self.mutate(request, MutationKind::RevokeKey, source).await
            }
            "authorizations.remove_source" => {
                self.mutate(request, MutationKind::RemoveSource, source)
                    .await
            }
            "authorizations.delete" => self.mutate(request, MutationKind::Delete, source).await,
            operation => failure(
                request.request_id,
                observed,
                ErrorCode::UnsupportedOperation,
                "operation is not supported by the Egress control plane",
                Some(json!({"operation": operation})),
            ),
        }
    }

    fn invitation(&self, request: RequestEnvelope, source: ManagementSource) -> ResponseEnvelope {
        if !self.invitation_exchange {
            return failure(
                request.request_id,
                self.observed_generation(),
                ErrorCode::UnsupportedOperation,
                "pairing exchange disabled",
                None,
            );
        }
        let exchange = matches!(
            request.operation.as_str(),
            "invite.submit" | "invite.receipt"
        );
        if exchange {
            if source != ManagementSource::Web
                || request.actor.id != "invitation-exchange"
                || request.actor.capabilities != ["invitation:exchange"]
            {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::CapabilityDenied,
                    "invitation exchange only",
                    None,
                );
            }
        } else {
            let cap = if request.operation == "invite.list" {
                "status:read"
            } else {
                "authorization:write"
            };
            if let Some(denial) = require_capability(&request, cap, self.observed_generation()) {
                return denial;
            }
        }
        match self.store.invitation(
            &request,
            source.as_str(),
            &authorization_request_fingerprint(&request),
        ) {
            Ok((applied, result, replayed)) => {
                if !replayed && request.operation == "invite.approve" {
                    self.emit_authorization_change(
                        &IngressId::new(result["ingress_id"].as_str().unwrap_or_default()),
                        &AuthorizationMutationResult {
                            applied_generation: applied,
                            state: Some(AuthorizationState::Enabled),
                            replayed,
                            cleanup: AuthorizationCleanup::default(),
                            cleanup_complete: true,
                            key_authorized: None,
                        },
                    );
                } else if !replayed
                    && matches!(
                        request.operation.as_str(),
                        "invite.create" | "invite.submit" | "invite.cancel" | "invite.reject"
                    )
                {
                    // Wake administrative subscribers without publishing a device,
                    // invitation ID, public key or exchange digest on the event bus.
                    self.emit_event(
                        "audit.notice",
                        "invitations",
                        applied,
                        json!({"operation":request.operation,"result":"applied"}),
                    );
                }
                ResponseEnvelope::success(request.request_id, generation(applied), result)
            }
            Err(err) => self.store_failure(request.request_id, err),
        }
    }

    async fn status(&self, request: RequestEnvelope) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "status:read", self.observed_generation())
        {
            return response;
        }
        let snapshot = match self.store.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return self.store_failure(request.request_id, error),
        };
        let mut runtime = match (self.status_hook)().await {
            Ok(runtime) => runtime,
            Err(_) => {
                return failure(
                    request.request_id,
                    generation(snapshot.generation()),
                    ErrorCode::PersistenceUnavailable,
                    "Egress runtime status is unavailable",
                    None,
                );
            }
        };
        if let Some(runtime) = runtime.as_object_mut() {
            // Per-key evidence belongs to authorized enrollment views only.
            runtime.remove("authorization_key_activity");
        }
        if !request
            .actor
            .capabilities
            .iter()
            .any(|cap| cap == "metrics:read")
            && let Some(runtime) = runtime.as_object_mut()
        {
            runtime.remove("path_diagnostics");
        }
        ResponseEnvelope::success(
            request.request_id,
            generation(snapshot.generation()),
            json!({
                "egress_id": snapshot.egress_id().as_str(),
                "authorization_generation": snapshot.generation(),
                "egress_public_key": URL_SAFE_NO_PAD.encode(snapshot.egress_public_key()),
                "pairing_exchange_url": runtime.get("pairing_exchange_url").filter(|_| self.invitation_exchange),
                "runtime": runtime,
            }),
        )
    }

    async fn metrics_snapshot(&self, request: RequestEnvelope) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "metrics:read", self.observed_generation())
        {
            return response;
        }
        let snapshot = match self.store.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return self.store_failure(request.request_id, error),
        };
        let runtime = match (self.status_hook)().await {
            Ok(runtime) => runtime,
            Err(_) => {
                return failure(
                    request.request_id,
                    generation(snapshot.generation()),
                    ErrorCode::PersistenceUnavailable,
                    "Egress runtime status is unavailable",
                    None,
                );
            }
        };
        ResponseEnvelope::success(
            request.request_id,
            generation(snapshot.generation()),
            json!({
                "captured_at_ms": now_ms(),
                "snapshot_generation": snapshot.generation(),
                "freshness": if runtime.get("running").and_then(Value::as_bool).is_some() {"fresh"} else {"unavailable"},
                "generation": snapshot.generation(),
                "runtime": {
                    "sessions": runtime.get("active_sessions"),
                    "ready_paths": runtime.get("active_paths"),
                    "streams": runtime.get("active_streams"),
                    "target_connections": runtime.get("active_target_connections")
                },
                "path_diagnostics": runtime.get("path_diagnostics"),
                "egress": runtime.get("egress"),
                "authorizations": snapshot.records().count()
            }),
        )
    }

    async fn session_detail(&self, mut request: RequestEnvelope) -> ResponseEnvelope {
        let Some(id) = request.body.get("session_id").and_then(Value::as_str) else {
            return failure(
                request.request_id,
                self.observed_generation(),
                ErrorCode::ValidationFailed,
                "session_id is required",
                None,
            );
        };
        let id = id.to_owned();
        request.body = json!({"page_size":2});
        self.metric_resources_for(request, "session_metrics", "session_id", Some(&id))
            .await
    }

    async fn metric_resources(
        &self,
        request: RequestEnvelope,
        resource: &str,
        id_field: &str,
    ) -> ResponseEnvelope {
        self.metric_resources_for(request, resource, id_field, None)
            .await
    }

    async fn metric_resources_for(
        &self,
        request: RequestEnvelope,
        resource: &str,
        id_field: &str,
        detail_id: Option<&str>,
    ) -> ResponseEnvelope {
        let capability = if resource == "session_metrics" {
            "status:read"
        } else {
            "metrics:read"
        };
        if let Some(response) = require_capability(&request, capability, self.observed_generation())
        {
            return response;
        }
        let query = match ResourceListQuery::parse(&request.body, id_field) {
            Ok(query) => query,
            Err(message) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    message,
                    None,
                );
            }
        };
        let runtime = match (self.resources_hook)().await {
            Ok(runtime) => runtime,
            Err(_) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::PersistenceUnavailable,
                    "Egress runtime status is unavailable",
                    None,
                );
            }
        };
        let Some(mut items) = runtime.get(resource).and_then(Value::as_array).cloned() else {
            return failure(
                request.request_id,
                self.observed_generation(),
                ErrorCode::PersistenceUnavailable,
                "Egress resource observations are unavailable",
                None,
            );
        };
        if let Some(id) = detail_id {
            let mut matching = items
                .into_iter()
                .filter(|item| item["session_id"].as_str() == Some(id));
            let row = matching.next();
            let observed = self.observed_generation();
            return match (row, matching.next()) {
                (Some(row), None) => ResponseEnvelope::success(request.request_id, observed, row),
                (None, _) => failure(
                    request.request_id,
                    observed,
                    ErrorCode::NotFound,
                    "Session was not found",
                    None,
                ),
                _ => failure(
                    request.request_id,
                    observed,
                    ErrorCode::ValidationFailed,
                    "Session ID is ambiguous across Ingress identities",
                    None,
                ),
            };
        }
        items.retain(|item| {
            query
                .filters
                .iter()
                .all(|(key, value)| item.get(key) == Some(value))
        });
        sort_resource_rows(
            &mut items,
            &query.sort,
            query.descending,
            &[id_field, "session_id"],
        );
        let end = query
            .offset
            .saturating_add(query.page_size)
            .min(items.len());
        let next = (end < items.len()).then(|| query.token(end));
        let page = items.get(query.offset..end).unwrap_or_default().to_vec();
        ResponseEnvelope::success(
            request.request_id,
            self.observed_generation(),
            json!({"items": page, "next_page_token": next}),
        )
    }

    fn events(&self, request: RequestEnvelope) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "metrics:read", self.observed_generation())
        {
            return response;
        }
        let cursor = match request.body.get("last_event_id") {
            None | Some(Value::Null) => None,
            Some(value) => match value.as_u64() {
                Some(value) => Some(value),
                None => {
                    return failure(
                        request.request_id,
                        self.observed_generation(),
                        ErrorCode::ValidationFailed,
                        "invalid event cursor",
                        None,
                    );
                }
            },
        };
        let events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let oldest = events.events.front().and_then(|event| event["id"].as_u64());
        let reset_required = cursor.is_some_and(|last| {
            last > events.next_id || oldest.is_some_and(|first| last.saturating_add(1) < first)
        });
        let items: Vec<_> = events
            .events
            .iter()
            .filter(|event| {
                cursor.is_none_or(|last| event["id"].as_u64().is_some_and(|id| id > last))
            })
            .cloned()
            .collect();
        ResponseEnvelope::success(
            request.request_id,
            self.observed_generation(),
            json!({"items": items, "reset_required": reset_required, "latest_event_id": events.next_id}),
        )
    }

    async fn list(&self, request: RequestEnvelope) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "status:read", self.observed_generation())
        {
            return response;
        }
        let query = match ResourceListQuery::parse(&request.body, "ingress_id") {
            Ok(query) => query,
            Err(message) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    message,
                    None,
                );
            }
        };
        let snapshot = match self.store.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return self.store_failure(request.request_id, error),
        };
        let runtime = (self.status_hook)().await.ok();
        let mut items: Vec<_> = snapshot
            .records()
            .map(|record| record_value(&snapshot, record, runtime.as_ref()))
            .collect();
        items.retain(|item| {
            query
                .filters
                .iter()
                .all(|(key, expected)| item.get(key) == Some(expected))
        });
        sort_resource_rows(&mut items, &query.sort, query.descending, &["ingress_id"]);
        let end = query
            .offset
            .saturating_add(query.page_size)
            .min(items.len());
        let next = (end < items.len()).then(|| query.token(end));
        let items = items.get(query.offset..end).unwrap_or_default().to_vec();
        ResponseEnvelope::success(
            request.request_id,
            generation(snapshot.generation()),
            json!({"items": items, "next_page_token": next}),
        )
    }

    async fn get(&self, request: RequestEnvelope) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "status:read", self.observed_generation())
        {
            return response;
        }
        let ingress_id = match body_string(&request.body, "ingress_id") {
            Ok(value) => value,
            Err(message) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    message,
                    Some(json!({"field": "ingress_id"})),
                );
            }
        };
        let snapshot = match self.store.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return self.store_failure(request.request_id, error),
        };
        let Some(record) = snapshot
            .records()
            .find(|record| record.ingress_id.as_str() == ingress_id)
        else {
            return failure(
                request.request_id,
                generation(snapshot.generation()),
                ErrorCode::NotFound,
                "authorization record was not found",
                None,
            );
        };
        let runtime = (self.status_hook)().await.ok();
        let mut result = record_value(&snapshot, record, runtime.as_ref());
        if request
            .actor
            .capabilities
            .iter()
            .any(|c| c == "authorization:write")
        {
            let preview = (|| -> Result<(), AuthorizationStoreError> {
                result["grant_sources"] = json!(
                    self.store
                        .grant_sources(&record.ingress_id, &record.ingress_public_key)?
                );
                if let Some(staged) = snapshot.staged_keys.get(&record.ingress_id) {
                    result["staged_grant_sources"] =
                        json!(self.store.grant_sources(&record.ingress_id, staged)?);
                }
                let current = self.store.generation()?;
                if snapshot.generation() != current {
                    return Err(AuthorizationStoreError::GenerationConflict {
                        expected: snapshot.generation(),
                        current,
                    });
                }
                Ok(())
            })();
            if let Err(error) = preview {
                return self.store_failure(request.request_id, error);
            }
        }
        ResponseEnvelope::success(
            request.request_id,
            generation(snapshot.generation()),
            result,
        )
    }

    async fn mutate(
        &self,
        request: RequestEnvelope,
        kind: MutationKind,
        source: ManagementSource,
    ) -> ResponseEnvelope {
        if let Some(response) =
            require_capability(&request, "authorization:write", self.observed_generation())
        {
            return response;
        }
        let expected_generation = match request.expected_generation.as_ref() {
            Some(expected) if expected.scope == AUTHORIZATION_SCOPE => expected.value,
            None if !matches!(
                kind,
                MutationKind::PromoteKey
                    | MutationKind::CancelKey
                    | MutationKind::Revoke
                    | MutationKind::RevokeKey
                    | MutationKind::RemoveSource
            ) && request
                .actor
                .capabilities
                .iter()
                .any(|value| value == "force") =>
            {
                self.store
                    .snapshot()
                    .map(|snapshot| snapshot.generation())
                    .unwrap_or(0)
            }
            Some(_) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    "authorization generation precondition is required",
                    Some(json!({"scope": AUTHORIZATION_SCOPE})),
                );
            }
            None => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    "expected_generation is required for this mutation",
                    Some(json!({"scope": AUTHORIZATION_SCOPE})),
                );
            }
        };
        let ingress_id = match body_string(&request.body, "ingress_id") {
            Ok(value) => IngressId::new(value),
            Err(message) => {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    message,
                    Some(json!({"field": "ingress_id"})),
                );
            }
        };
        let mutation = match self.mutation(&request, kind) {
            Ok(mutation) => mutation,
            Err(response) => return *response,
        };
        // Preserve existing unattended local promotion and its idempotency
        // fingerprint. Web requests and new interactive clients bind the
        // reviewed fingerprint and generation to the transaction.
        let legacy_promotion = source == ManagementSource::Local
            && kind == MutationKind::PromoteKey
            && request.body.get("staged_public_key").is_none()
            && request.body.get("offline_acknowledged").is_none();
        let review = if matches!(kind, MutationKind::PromoteKey | MutationKind::CancelKey)
            && !legacy_promotion
        {
            let Some((encoded, staged_public_key)) = request.body["staged_public_key"]
                .as_str()
                .and_then(|key| decode_public_key(key).ok().map(|bytes| (key, bytes)))
            else {
                return failure(
                    request.request_id,
                    self.observed_generation(),
                    ErrorCode::ValidationFailed,
                    "staged fingerprint is required",
                    Some(json!({"reason":"staged_key_mismatch"})),
                );
            };
            let offline_acknowledged = request.body["offline_acknowledged"] == true;
            let observed_session = if kind == MutationKind::PromoteKey && !offline_acknowledged {
                let runtime = (self.status_hook)().await.ok();
                key_activity(runtime.as_ref(), ingress_id.as_str(), encoded)["active_session_count"]
                    .as_u64()
                    .is_some_and(|count| count > 0)
            } else {
                false
            };
            Some(crate::authorization_store::RotationReview {
                staged_public_key,
                offline_acknowledged,
                observed_session,
            })
        } else {
            None
        };
        let reviewed_keys =
            if kind == MutationKind::Revoke && request.body.get("reviewed_public_keys").is_some() {
                let keys = request.body["reviewed_public_keys"]
                    .as_array()
                    .filter(|items| (1..=2).contains(&items.len()))
                    .and_then(|items| {
                        items
                            .iter()
                            .map(|v| decode_public_key(v.as_str()?).ok())
                            .collect::<Option<Vec<_>>>()
                    });
                let Some(keys) = keys else {
                    return failure(
                        request.request_id,
                        self.observed_generation(),
                        ErrorCode::ValidationFailed,
                        "invalid device fingerprint preview",
                        None,
                    );
                };
                Some(keys)
            } else {
                None
            };
        let actor_id = request.actor.id.clone();
        let mut result = match self.store.mutate_reviewed(
            AuthorizationMutationRequest {
                actor_id: request.actor.id,
                request_id: request.request_id.clone(),
                expected_generation,
                ingress_id: ingress_id.clone(),
                mutation,
            },
            source.as_str(),
            review,
            reviewed_keys.as_deref(),
        ) {
            Ok(result) => result,
            Err(error) => return self.store_failure(request.request_id, error),
        };
        let cleanup_was_pending = !result.cleanup_complete;
        if !result.replayed {
            self.emit_authorization_change(&ingress_id, &result);
        }
        if matches!(
            kind,
            MutationKind::Disable
                | MutationKind::Revoke
                | MutationKind::RevokeKey
                | MutationKind::RemoveSource
                | MutationKind::Delete
                | MutationKind::PromoteKey
                | MutationKind::CancelKey
        ) && !result.cleanup_complete
        {
            let cleanup = match (self.cleanup_hook)(ingress_id.clone()).await {
                Ok(cleanup) => cleanup,
                Err(_) => {
                    return failure(
                        request.request_id,
                        generation(result.applied_generation),
                        ErrorCode::PersistenceUnavailable,
                        "authorization generation is pending live-resource cleanup",
                        Some(json!({"pending_apply": true})),
                    );
                }
            };
            if self
                .store
                .record_cleanup(&actor_id, &request.request_id, cleanup)
                .is_err()
            {
                return failure(
                    request.request_id,
                    generation(result.applied_generation),
                    ErrorCode::PersistenceUnavailable,
                    "authorization cleanup result is not durable",
                    Some(json!({"pending_apply": true})),
                );
            }
            result.cleanup = cleanup;
            result.cleanup_complete = true;
        }
        if cleanup_was_pending && result.cleanup_complete {
            self.emit_authorization_change(&ingress_id, &result);
        }
        self.mutation_success(request.request_id, &ingress_id, result)
    }

    fn emit_authorization_change(
        &self,
        ingress_id: &IngressId,
        result: &AuthorizationMutationResult,
    ) {
        self.emit_event("authorization.changed", ingress_id.as_str(), result.applied_generation,
            json!({"state": result.state.map(state_name), "cleanup_complete": result.cleanup_complete, "cleanup": {
                "paths": result.cleanup.paths, "sessions": result.cleanup.sessions,
                "streams": result.cleanup.streams, "target_connections": result.cleanup.target_connections
            }}));
    }

    fn emit_event(
        &self,
        event_type: &str,
        resource_id: &str,
        generation_value: u64,
        payload: Value,
    ) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        events.next_id = events.next_id.saturating_add(1);
        let event = json!({"id": events.next_id, "type": event_type,
            "generation": generation(generation_value), "emitted_at": now_ms(),
            "resource_type": if event_type == "audit.notice" {"audit"} else {"authorization"},
            "resource_id": resource_id, "payload": payload});
        events.events.push_back(event);
        while events.events.len() > MAX_AUTHORIZATION_EVENTS {
            events.events.pop_front();
        }
    }

    fn mutation(
        &self,
        request: &RequestEnvelope,
        kind: MutationKind,
    ) -> Result<AuthorizationMutation, Box<ResponseEnvelope>> {
        let invalid = || {
            Box::new(failure(
                request.request_id.clone(),
                self.observed_generation(),
                ErrorCode::ValidationFailed,
                "invalid authorization target",
                None,
            ))
        };
        if kind == MutationKind::Revoke
            && request.body.as_object().is_none_or(|o| {
                o.keys()
                    .any(|k| !matches!(k.as_str(), "ingress_id" | "reviewed_public_keys"))
            })
        {
            return Err(invalid());
        }
        let simple = match kind {
            MutationKind::Enable => Some(AuthorizationMutation::Enable),
            MutationKind::Disable => Some(AuthorizationMutation::Disable),
            MutationKind::Revoke => Some(AuthorizationMutation::Revoke),
            MutationKind::RevokeKey | MutationKind::RemoveSource => {
                let body = request.body.as_object().ok_or_else(invalid)?;
                let expected = if kind == MutationKind::RevokeKey {
                    2
                } else {
                    3
                };
                if body.len() != expected {
                    return Err(invalid());
                }
                let public_key = body
                    .get("public_key")
                    .and_then(Value::as_str)
                    .and_then(|s| decode_public_key(s).ok())
                    .ok_or_else(invalid)?;
                if kind == MutationKind::RevokeKey {
                    Some(AuthorizationMutation::RevokeKey { public_key })
                } else {
                    let source = body
                        .get("source")
                        .and_then(Value::as_str)
                        .filter(|s| valid_grant_source(s))
                        .ok_or_else(invalid)?;
                    Some(AuthorizationMutation::RemoveSource {
                        public_key,
                        source: source.to_owned(),
                    })
                }
            }
            MutationKind::Delete => Some(AuthorizationMutation::Delete),
            MutationKind::PromoteKey => Some(AuthorizationMutation::PromoteKey),
            MutationKind::CancelKey => Some(AuthorizationMutation::CancelKey),
            MutationKind::Enroll | MutationKind::StageKey => None,
        };
        if let Some(mutation) = simple {
            return Ok(mutation);
        }

        let snapshot = self
            .store
            .snapshot()
            .map_err(|error| Box::new(self.store_failure(request.request_id.clone(), error)))?;
        let egress_id = body_string(&request.body, "egress_id").map_err(|message| {
            Box::new(failure(
                request.request_id.clone(),
                generation(snapshot.generation()),
                ErrorCode::ValidationFailed,
                message,
                Some(json!({"field": "egress_id"})),
            ))
        })?;
        if egress_id != snapshot.egress_id().as_str() {
            return Err(Box::new(failure(
                request.request_id.clone(),
                generation(snapshot.generation()),
                ErrorCode::ValidationFailed,
                "enrollment names a different Egress",
                Some(json!({"field": "egress_id"})),
            )));
        }
        let encoded_key = body_string(&request.body, "public_key").map_err(|message| {
            Box::new(failure(
                request.request_id.clone(),
                generation(snapshot.generation()),
                ErrorCode::ValidationFailed,
                message,
                Some(json!({"field": "public_key"})),
            ))
        })?;
        let public_key = decode_public_key(encoded_key).map_err(|message| {
            Box::new(failure(
                request.request_id.clone(),
                generation(snapshot.generation()),
                ErrorCode::ValidationFailed,
                message,
                Some(json!({"field": "public_key"})),
            ))
        })?;
        if kind == MutationKind::StageKey {
            return Ok(AuthorizationMutation::StageKey { public_key });
        }
        let administrator_labels = labels(&request.body).map_err(|message| {
            Box::new(failure(
                request.request_id.clone(),
                generation(snapshot.generation()),
                ErrorCode::ValidationFailed,
                message,
                Some(json!({"field": "administrator_labels"})),
            ))
        })?;
        Ok(AuthorizationMutation::Enroll {
            public_key,
            administrator_labels,
        })
    }

    fn mutation_success(
        &self,
        request_id: String,
        ingress_id: &IngressId,
        result: AuthorizationMutationResult,
    ) -> ResponseEnvelope {
        let mut resource = json!({"id":ingress_id.as_str(),"state":result.state.map(state_name)});
        if let Some(authorized) = result.key_authorized {
            resource["key_authorized"] = json!(authorized);
        }
        ResponseEnvelope::success(
            request_id,
            generation(result.applied_generation),
            json!({
                "applied_generation": generation(result.applied_generation),
                "resource": resource,
                "cleanup": {
                    "paths": result.cleanup.paths,
                    "sessions": result.cleanup.sessions,
                    "streams": result.cleanup.streams,
                    "target_connections": result.cleanup.target_connections,
                },
            }),
        )
    }

    fn store_failure(
        &self,
        request_id: String,
        error: AuthorizationStoreError,
    ) -> ResponseEnvelope {
        let observed = self.observed_generation();
        let (code, message, details) = match error {
            AuthorizationStoreError::GenerationConflict { expected, current } => (
                ErrorCode::GenerationConflict,
                "authorization generation conflict",
                Some(json!({"expected": expected, "current": current})),
            ),
            AuthorizationStoreError::AlreadyEnrolled => (
                ErrorCode::ValidationFailed,
                "identity already enrolled",
                Some(json!({"reason":"already_enrolled"})),
            ),
            AuthorizationStoreError::IdentityConflict => (
                ErrorCode::ValidationFailed,
                "different identity enrolled",
                Some(json!({"reason":"identity_conflict"})),
            ),
            AuthorizationStoreError::StagedKeyMismatch => (
                ErrorCode::ValidationFailed,
                "staged key mismatch",
                Some(json!({"reason":"staged_key_mismatch"})),
            ),
            AuthorizationStoreError::OfflineAcknowledgmentRequired => (
                ErrorCode::ValidationFailed,
                "offline promotion requires acknowledgment",
                Some(json!({"reason":"offline_acknowledgment_required"})),
            ),
            AuthorizationStoreError::AlreadyExists => (
                ErrorCode::ValidationFailed,
                "authorization record already exists",
                None,
            ),
            AuthorizationStoreError::NotFound => (
                ErrorCode::NotFound,
                "authorization record was not found",
                None,
            ),
            AuthorizationStoreError::RevokedIsTerminal => (
                ErrorCode::ValidationFailed,
                "revoked authorization state is terminal",
                Some(json!({"reason":"revoked"})),
            ),
            AuthorizationStoreError::IdempotencyConflict => (
                ErrorCode::IdempotencyConflict,
                "request ID was reused with different input",
                None,
            ),
            AuthorizationStoreError::ResourceLimit => (
                ErrorCode::ResourceLimit,
                "authorization failure cache is full",
                None,
            ),
            AuthorizationStoreError::InvalidField { field } => (
                ErrorCode::ValidationFailed,
                "authorization request is invalid",
                Some(json!({"field": field})),
            ),
            AuthorizationStoreError::Deadline
            | AuthorizationStoreError::Sql(_)
            | AuthorizationStoreError::IdentityMismatch
            | AuthorizationStoreError::Snapshot(_)
            | AuthorizationStoreError::Json(_)
            | AuthorizationStoreError::Lock
            | AuthorizationStoreError::Clock => (
                ErrorCode::PersistenceUnavailable,
                "authorization store is unavailable",
                None,
            ),
        };
        failure(request_id, observed, code, message, details)
    }

    fn observed_generation(&self) -> GenerationExpectation {
        generation(
            self.store
                .snapshot()
                .map(|snapshot| snapshot.generation())
                .unwrap_or(0),
        )
    }
}

#[async_trait::async_trait]
impl ManagementDispatcher for AuthorizationControlDispatcher {
    fn observed_generation_reader(&self) -> Arc<dyn Fn() -> GenerationExpectation + Send + Sync> {
        let store = Arc::clone(&self.store);
        Arc::new(move || generation(store.generation().unwrap_or(0)))
    }

    async fn dispatch(&mut self, request: RequestEnvelope) -> ResponseEnvelope {
        AuthorizationControlDispatcher::dispatch(self, request).await
    }

    async fn dispatch_from(
        &mut self,
        request: RequestEnvelope,
        source: ManagementSource,
    ) -> ResponseEnvelope {
        self.dispatch_with_source(request, source).await
    }

    fn record_sync_denial(
        &mut self,
        request: RequestEnvelope,
        source: ManagementSource,
        code: ErrorCode,
    ) -> bool {
        SyncOperation::parse(&request.operation)
            .is_some_and(|op| self.audit_sync_denial(&request, op, source, code))
    }

    async fn record_authentication_failure(&mut self, source: &str) {
        if self.store.record_authentication_failure(source).is_ok() {
            self.emit_event(
                "audit.notice",
                source,
                self.observed_generation().value,
                json!({"operation": "authentication.failure", "result": "denied"}),
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationKind {
    Enroll,
    StageKey,
    PromoteKey,
    CancelKey,
    Enable,
    Disable,
    Revoke,
    RevokeKey,
    RemoveSource,
    Delete,
}

fn require_capability(
    request: &RequestEnvelope,
    capability: &str,
    observed: GenerationExpectation,
) -> Option<ResponseEnvelope> {
    if request
        .actor
        .capabilities
        .iter()
        .any(|candidate| candidate == capability)
    {
        None
    } else {
        Some(failure(
            request.request_id.clone(),
            observed,
            ErrorCode::CapabilityDenied,
            "actor lacks the required capability",
            Some(json!({"capability": capability})),
        ))
    }
}

fn body_string<'a>(body: &'a Value, field: &'static str) -> Result<&'a str, &'static str> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("required string field is missing or empty")
}

fn is_authorization_mutation(operation: &str) -> bool {
    matches!(
        operation,
        "invite.create"
            | "invite.approve"
            | "invite.reject"
            | "invite.cancel"
            | "authorizations.enroll"
            | "authorizations.stage_key"
            | "authorizations.promote_key"
            | "authorizations.cancel_key"
            | "authorizations.enable"
            | "authorizations.disable"
            | "authorizations.revoke"
            | "authorizations.revoke_key"
            | "authorizations.remove_source"
            | "authorizations.delete"
    )
}

fn eligible_failure_cache(request: &RequestEnvelope) -> bool {
    is_authorization_mutation(&request.operation)
        && request.api_version == LOCAL_API_VERSION
        && !request.actor.id.is_empty()
        && request.actor.id.len() <= 255
        && !request.actor.id.chars().any(char::is_control)
        && !request.request_id.is_empty()
        && request.request_id.len() <= 255
        && !request.request_id.chars().any(char::is_control)
        && request
            .actor
            .capabilities
            .iter()
            .any(|value| value == "authorization:write")
}

fn authorization_request_fingerprint(request: &RequestEnvelope) -> String {
    let capabilities: std::collections::BTreeSet<_> = request.actor.capabilities.iter().collect();
    let canonical = json!({"api_version": request.api_version, "operation": request.operation,
        "expected_generation": request.expected_generation, "body": request.body, "capabilities": capabilities});
    crate::authorization_store::fingerprint_digest(&canonical.to_string())
}

fn cacheable_authorization_failure(response: &ResponseEnvelope) -> bool {
    response.error.as_ref().is_some_and(|error| {
        matches!(
            error.code,
            ErrorCode::ValidationFailed
                | ErrorCode::NotFound
                | ErrorCode::GenerationConflict
                | ErrorCode::UnsupportedOperation
        ) && !error.details.as_ref().is_some_and(|details| {
            details.get("pending_apply").and_then(Value::as_bool) == Some(true)
                || details.get("retryable").and_then(Value::as_bool) == Some(true)
        })
    })
}

fn sanitize_authorization_failure(response: &mut ResponseEnvelope) {
    let Some(error) = response.error.as_mut() else {
        return;
    };
    error.message = match error.code {
        ErrorCode::ValidationFailed => "authorization request is invalid".to_owned(),
        ErrorCode::NotFound => "authorization record was not found".to_owned(),
        ErrorCode::GenerationConflict => "authorization generation conflict".to_owned(),
        ErrorCode::UnsupportedOperation => "operation is unsupported".to_owned(),
        _ => return,
    };
    // Retain only store-generated numeric generations or known reason codes.
    // Never cache arbitrary request fields or caller-supplied text.
    if error.code != ErrorCode::GenerationConflict {
        error.details = error
            .details
            .as_ref()
            .and_then(|d| d["reason"].as_str())
            .filter(|reason| {
                matches!(
                    *reason,
                    "already_enrolled"
                        | "identity_conflict"
                        | "revoked"
                        | "staged_key_mismatch"
                        | "offline_acknowledgment_required"
                )
            })
            .map(|reason| json!({"reason":reason}));
    }
}

fn safe_audit_identifier(value: &str) -> &str {
    if !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:".contains(&byte))
    {
        value
    } else {
        "invalid"
    }
}

fn labels(body: &Value) -> Result<BTreeMap<String, String>, &'static str> {
    let Some(value) = body.get("administrator_labels") else {
        return Ok(BTreeMap::new());
    };
    let Some(object) = value.as_object() else {
        return Err("administrator_labels must be an object of string values");
    };
    object
        .iter()
        .map(|(key, value)| {
            value
                .as_str()
                .map(|value| (key.clone(), value.to_owned()))
                .ok_or("administrator_labels must be an object of string values")
        })
        .collect()
}

fn valid_grant_source(value: &str) -> bool {
    value == "Local"
        || value.len() == 36
            && value.bytes().enumerate().all(|(index, b)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
                }
            })
}

fn decode_public_key(value: &str) -> Result<[u8; 32], &'static str> {
    if value.contains('=') {
        return Err("public_key must be unpadded base64url");
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "public_key must be unpadded base64url")?
        .try_into()
        .map_err(|_| "public_key must decode to exactly 32 bytes")
}

struct ResourceListQuery {
    page_size: usize,
    offset: usize,
    filters: BTreeMap<String, Value>,
    sort: String,
    descending: bool,
    scope: u64,
}

impl ResourceListQuery {
    fn parse(body: &Value, id_field: &str) -> Result<Self, &'static str> {
        let object = body.as_object().ok_or("list query must be an object")?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "page_size" | "page_token" | "filter" | "sort" | "direction"
            )
        }) {
            return Err("unknown list query field");
        }
        let page_size = match object.get("page_size") {
            None => 100,
            Some(value) => value
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| (1..=1000).contains(n))
                .ok_or("invalid page_size")?,
        };
        let filter_allowed = |key: &str| match id_field {
            "session_id" => matches!(key, "egress_id" | "state" | "admission_generation"),
            "ingress_id" => matches!(key, "ingress_id" | "egress_id" | "state"),
            _ => matches!(key, "egress_id" | "session_id" | "state"),
        };
        let sort_allowed = |key: &str| key == id_field || filter_allowed(key);
        let filters: BTreeMap<String, Value> = match object.get("filter") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(fields))
                if fields.iter().all(|(key, value)| {
                    filter_allowed(key)
                        && if key == "admission_generation" {
                            value.as_u64().is_some()
                        } else {
                            value.as_str().is_some_and(|s| s.len() <= 256)
                        }
                }) =>
            {
                fields.clone().into_iter().collect()
            }
            _ => return Err("invalid filter"),
        };
        let sort = match object.get("sort") {
            None => id_field,
            Some(Value::String(value))
                if sort_allowed(value)
                    || (id_field == "ingress_id"
                        && matches!(
                            value.as_str(),
                            "public_key"
                                | "generation"
                                | "active_path_count"
                                | "active_session_count"
                        ))
                    || (id_field == "session_id"
                        && matches!(
                            value.as_str(),
                            "ingress_id"
                                | "ready_path_count"
                                | "usable_path_count"
                                | "replication_downstream_used_bps"
                        ))
                    || (id_field == "path_id"
                        && matches!(
                            value.as_str(),
                            "endpoint_index"
                                | "rtt_ms"
                                | "jitter_ms"
                                | "loss_ppm"
                                | "throughput_bps"
                                | "reordering_events"
                                | "frame_sent"
                                | "frame_received"
                                | "frame_lost"
                                | "frame_duplicate"
                                | "congestion_window"
                        ))
                    || (id_field == "stream_id"
                        && matches!(
                            value.as_str(),
                            "bytes_sent"
                                | "bytes_received"
                                | "bytes_acked"
                                | "retransmissions"
                                | "reorder_buffer_bytes"
                                | "receive_window"
                                | "opened_at_ms"
                                | "closed_at_ms"
                        )) =>
            {
                value
            }
            _ => return Err("invalid metric sort"),
        }
        .to_owned();
        let descending = match object.get("direction") {
            None => false,
            Some(value) if value == "asc" => false,
            Some(value) if value == "desc" => true,
            _ => return Err("invalid direction"),
        };
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let key = KEY.get_or_init(RandomState::new);
        let scope = key.hash_one((
            id_field,
            &sort,
            descending,
            serde_json::to_string(&filters).expect("query filters are JSON values"),
        ));
        let mut query = Self {
            page_size,
            offset: 0,
            filters,
            sort,
            descending,
            scope,
        };
        if let Some(token) = object.get("page_token").filter(|value| !value.is_null()) {
            let token = token
                .as_str()
                .filter(|t| t.len() <= 128)
                .ok_or("invalid page_token")?;
            let bytes = URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| "invalid page_token")?;
            let encoded = std::str::from_utf8(&bytes).map_err(|_| "invalid page_token")?;
            let (offset, _) = encoded.split_once(':').ok_or("invalid page_token")?;
            query.offset = offset
                .parse::<usize>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("invalid page_token")?;
            if query.token(query.offset) != token {
                return Err("invalid page_token for this query");
            }
        }
        Ok(query)
    }

    fn token(&self, offset: usize) -> String {
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let tag = KEY
            .get_or_init(RandomState::new)
            .hash_one((self.scope, offset));
        URL_SAFE_NO_PAD.encode(format!("{offset}:{tag:016x}"))
    }
}

fn sort_resource_rows(items: &mut [Value], sort: &str, descending: bool, identity: &[&str]) {
    use pathchord_core::management::compare_resource_values;
    items.sort_by(|left, right| {
        let order = compare_resource_values(left.get(sort), right.get(sort));
        let order = if descending { order.reverse() } else { order };
        identity.iter().fold(order, |order, key| {
            order.then_with(|| compare_resource_values(left.get(key), right.get(key)))
        })
    });
}

fn key_activity(runtime: Option<&Value>, ingress_id: &str, fingerprint: &str) -> Value {
    let evidence = runtime
        .filter(|value| value["running"] == true)
        .and_then(|value| value.get("authorization_key_activity"))
        .and_then(Value::as_object);
    let counts = evidence.map(|all| {
        let entry = all.get(ingress_id).and_then(|keys| keys.get(fingerprint));
        (
            entry.and_then(|v| v[0].as_u64()).unwrap_or(0),
            entry.and_then(|v| v[1].as_u64()).unwrap_or(0),
        )
    });
    json!({
        "freshness": if counts.is_some() {"fresh"} else {"unknown"},
        "active_path_count": counts.map(|c| c.0),
        "active_session_count": counts.map(|c| c.1),
    })
}

fn record_value(
    snapshot: &crate::AuthorizationSnapshot,
    record: &AuthorizationRecord,
    runtime: Option<&Value>,
) -> Value {
    let egress_id = snapshot.egress_id().as_str();
    let primary = URL_SAFE_NO_PAD.encode(record.ingress_public_key);
    let staged = snapshot
        .staged_keys
        .get(&record.ingress_id)
        .map(|key| URL_SAFE_NO_PAD.encode(key));
    let all_activity = runtime
        .and_then(|value| value.get("authorization_activity"))
        .and_then(Value::as_object);
    let activity = all_activity.and_then(|value| value.get(record.ingress_id.as_str()));
    let active_path_count = all_activity.map(|_| {
        activity
            .and_then(|value| value.get(0))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    });
    let active_session_count = all_activity.map(|_| {
        activity
            .and_then(|value| value.get(1))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    });
    json!({
        "ingress_id": record.ingress_id.as_str(),
        "egress_id": egress_id,
        "public_key": primary,
        "staged_public_key": staged,
        "primary_activity": key_activity(runtime, record.ingress_id.as_str(), &primary),
        "staged_activity": staged.as_ref().map(|key| key_activity(runtime, record.ingress_id.as_str(), key)),
        "state": state_name(record.state),
        "administrator_labels": record.administrator_labels,
        "generation": record.record_generation,
        "active_path_count": active_path_count,
        "active_session_count": active_session_count,
    })
}

const fn state_name(state: AuthorizationState) -> &'static str {
    match state {
        AuthorizationState::Enabled => "enabled",
        AuthorizationState::Disabled => "disabled",
        AuthorizationState::Revoked => "revoked",
    }
}

fn generation(value: u64) -> GenerationExpectation {
    GenerationExpectation {
        scope: AUTHORIZATION_SCOPE.to_owned(),
        value,
    }
}

fn failure(
    request_id: String,
    observed: GenerationExpectation,
    code: ErrorCode,
    message: &'static str,
    details: Option<Value>,
) -> ResponseEnvelope {
    ResponseEnvelope::failure(
        request_id,
        observed,
        ErrorBody {
            code,
            message: message.to_owned(),
            details,
        },
    )
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_core::management::Actor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dispatcher() -> AuthorizationControlDispatcher {
        AuthorizationControlDispatcher::new(Arc::new(
            AuthorizationStore::open(":memory:", crate::EgressId::new("egress-a"), [9; 32])
                .expect("store"),
        ))
    }

    fn request(
        operation: &str,
        request_id: &str,
        expected_generation: Option<u64>,
        body: Value,
    ) -> RequestEnvelope {
        RequestEnvelope {
            api_version: LOCAL_API_VERSION.to_owned(),
            operation: operation.to_owned(),
            request_id: request_id.to_owned(),
            actor: Actor {
                id: "local-admin".to_owned(),
                capabilities: vec!["status:read".to_owned(), "authorization:write".to_owned()],
            },
            expected_generation: expected_generation.map(generation),
            body,
        }
    }

    #[test]
    fn opaque_cursors_bind_the_offset_to_the_resource_and_query() {
        let body = json!({"filter":{"state":"enabled"}});
        let query = ResourceListQuery::parse(&body, "ingress_id").unwrap();
        let token = query.token(1);
        let valid = json!({"filter":{"state":"enabled"}, "page_token":token});
        assert_eq!(
            ResourceListQuery::parse(&valid, "ingress_id")
                .unwrap()
                .offset,
            1
        );
        for invalid in [
            json!({"page_token":token}),
            json!({"filter":{"state":"enabled"},"sort":"state","page_token":token}),
            json!({"page_token":"0"}),
        ] {
            assert!(ResourceListQuery::parse(&invalid, "ingress_id").is_err());
        }
        assert!(ResourceListQuery::parse(&valid, "path_id").is_err());
        assert!(
            ResourceListQuery::parse(&json!({"filter":{"session_id":"1"}}), "session_id").is_err()
        );
    }

    #[tokio::test]
    async fn enrollment_mutations_are_typed_and_idempotent() {
        let dispatcher = dispatcher();
        let enroll = request(
            "authorizations.enroll",
            "req-enroll",
            Some(0),
            json!({
                "ingress_id": "ingress-a",
                "egress_id": "egress-a",
                "public_key": URL_SAFE_NO_PAD.encode([7; 32]),
                "administrator_labels": {"admin.region": "jp"},
            }),
        );
        let first = dispatcher.dispatch(enroll.clone()).await;
        assert!(first.ok);
        assert_eq!(first.observed_generation.value, 1);
        let result = first.result.clone().expect("result");
        assert_eq!(result["resource"]["state"], "enabled");
        assert_eq!(result["cleanup"]["paths"], 0);

        let replay = dispatcher.dispatch(enroll).await;
        assert!(replay.ok);
        assert_eq!(replay, first);

        let list = dispatcher
            .dispatch(request("authorizations.list", "req-list", None, json!({})))
            .await;
        let items = list.result.expect("list")["items"]
            .as_array()
            .expect("items")
            .clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["ingress_id"], "ingress-a");
        assert_eq!(items[0]["administrator_labels"]["admin.region"], "jp");
    }

    #[tokio::test]
    async fn authorization_list_and_events_reflect_live_mutations() {
        let dispatcher = dispatcher().with_status_hook(|| async {
            Ok(json!({
                "running": true, "active_sessions": 1, "active_paths": 2,
                "active_streams": 3, "active_target_connections": 1,
                "authorization_activity": {"ingress-a": [2, 1]}
            }))
        }).with_resources_hook(|| async {
            Ok(json!({
                "path_metrics": [{"path_id": "p1", "session_id": "s1", "egress_id": "egress-a", "state": "active"}],
                "stream_metrics": [{"stream_id": "1", "session_id": "s1", "egress_id": "egress-a", "state": "open"}]
            }))
        });
        for (index, id) in ["ingress-a", "ingress-b"].iter().enumerate() {
            let enroll = request(
                "authorizations.enroll",
                &format!("enroll-{index}"),
                Some(index as u64),
                json!({"ingress_id": id, "egress_id": "egress-a", "public_key": URL_SAFE_NO_PAD.encode([7 + index as u8; 32])}),
            );
            assert!(dispatcher.dispatch(enroll).await.ok);
        }
        let first = dispatcher
            .dispatch(request(
                "authorizations.list",
                "list",
                None,
                json!({"page_size": 1, "sort": "ingress_id", "filter": {"state": "enabled"}}),
            ))
            .await
            .result
            .unwrap();
        assert_eq!(first["items"][0]["active_path_count"], 2);
        assert_eq!(first["items"][0]["active_session_count"], 1);
        let second = dispatcher
            .dispatch(request(
                "authorizations.list",
                "list-next",
                None,
                json!({"page_size": 1,"filter":{"state":"enabled"}, "page_token": first["next_page_token"]}),
            ))
            .await
            .result
            .unwrap();
        assert_eq!(second["items"][0]["ingress_id"], "ingress-b");
        assert_eq!(second["items"][0]["active_path_count"], 0);
        let mut events = request("events.subscribe", "events", None, json!({}));
        events.actor.capabilities.push("metrics:read".into());
        let result = dispatcher.dispatch(events).await.result.unwrap();
        assert_eq!(result["items"].as_array().unwrap().len(), 2);
        assert_eq!(result["items"][0]["type"], "authorization.changed");
        assert_eq!(result["items"][0]["generation"]["scope"], "authorization");
        let mut paths = request(
            "metrics.paths",
            "paths",
            None,
            json!({"filter": {"state": "active"}}),
        );
        paths.actor.capabilities.push("metrics:read".into());
        let paths = dispatcher.dispatch(paths).await.result.unwrap();
        assert_eq!(paths["items"][0]["path_id"], "p1");
        let denied = dispatcher
            .dispatch(request(
                "authorizations.disable",
                "stale",
                Some(0),
                json!({"ingress_id": "ingress-a"}),
            ))
            .await;
        assert_eq!(denied.error.unwrap().code, ErrorCode::GenerationConflict);
        let mut events = request(
            "events.subscribe",
            "events-after-denial",
            None,
            json!({"last_event_id": 2}),
        );
        events.actor.capabilities.push("metrics:read".into());
        let events = dispatcher.dispatch(events).await.result.unwrap();
        assert_eq!(events["items"][0]["type"], "audit.notice");
        assert_eq!(
            events["items"][0]["payload"]["reason"],
            "GENERATION_CONFLICT"
        );
    }

    #[tokio::test]
    async fn cleanup_is_applied_once_and_replayed_with_the_mutation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let dispatcher = dispatcher().with_cleanup_hook(move |_| {
            let hook_calls = Arc::clone(&hook_calls);
            async move {
                hook_calls.fetch_add(1, Ordering::Relaxed);
                Ok(AuthorizationCleanup {
                    paths: 1,
                    sessions: 1,
                    streams: 2,
                    target_connections: 2,
                })
            }
        });
        let enroll = request(
            "authorizations.enroll",
            "req-enroll-cleanup",
            Some(0),
            json!({
                "ingress_id": "ingress-a",
                "egress_id": "egress-a",
                "public_key": URL_SAFE_NO_PAD.encode([7; 32]),
            }),
        );
        assert!(dispatcher.dispatch(enroll).await.ok);
        let disable = request(
            "authorizations.disable",
            "req-disable-cleanup",
            Some(1),
            json!({"ingress_id": "ingress-a"}),
        );
        let first = dispatcher.dispatch(disable.clone()).await;
        assert!(first.ok);
        assert_eq!(first.result.as_ref().unwrap()["cleanup"]["paths"], 1);
        let replay = dispatcher.dispatch(disable).await;
        assert!(replay.ok);
        assert_eq!(replay.result.as_ref().unwrap()["cleanup"]["streams"], 2);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn pending_authorization_cleanup_emits_commit_and_recovery_events() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let dispatcher = dispatcher().with_cleanup_hook(move |_| {
            let attempt = hook_calls.fetch_add(1, Ordering::Relaxed);
            async move {
                if attempt == 0 {
                    Err("temporary".to_owned())
                } else {
                    Ok(AuthorizationCleanup::default())
                }
            }
        });
        assert!(dispatcher.dispatch(request("authorizations.enroll", "enroll", Some(0),
            json!({"ingress_id": "ingress-a", "egress_id": "egress-a", "public_key": URL_SAFE_NO_PAD.encode([7; 32])}))).await.ok);
        let disable = request(
            "authorizations.disable",
            "disable",
            Some(1),
            json!({"ingress_id": "ingress-a"}),
        );
        assert!(!dispatcher.dispatch(disable.clone()).await.ok);
        assert!(dispatcher.dispatch(disable).await.ok);
        let mut events = request(
            "events.subscribe",
            "events",
            None,
            json!({"last_event_id": 1}),
        );
        events.actor.capabilities.push("metrics:read".into());
        let items = dispatcher.dispatch(events).await.result.unwrap()["items"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(items[0]["type"], "authorization.changed");
        assert_eq!(items[0]["payload"]["cleanup_complete"], false);
        assert_eq!(items.last().unwrap()["payload"]["cleanup_complete"], true);
    }

    #[tokio::test]
    async fn generation_and_terminal_state_errors_are_typed() {
        let dispatcher = dispatcher();
        let enroll = request(
            "authorizations.enroll",
            "req-enroll",
            Some(0),
            json!({
                "ingress_id": "ingress-a",
                "egress_id": "egress-a",
                "public_key": URL_SAFE_NO_PAD.encode([7; 32]),
            }),
        );
        assert!(dispatcher.dispatch(enroll).await.ok);

        let stale = dispatcher
            .dispatch(request(
                "authorizations.disable",
                "req-stale",
                Some(0),
                json!({"ingress_id": "ingress-a"}),
            ))
            .await;
        assert_eq!(
            stale.error.expect("error").code,
            ErrorCode::GenerationConflict
        );

        assert!(
            dispatcher
                .dispatch(request(
                    "authorizations.revoke",
                    "req-revoke",
                    Some(1),
                    json!({"ingress_id": "ingress-a"}),
                ))
                .await
                .ok
        );
        let enable = dispatcher
            .dispatch(request(
                "authorizations.enable",
                "req-enable",
                Some(2),
                json!({"ingress_id": "ingress-a"}),
            ))
            .await;
        assert_eq!(
            enable.error.expect("error").code,
            ErrorCode::ValidationFailed
        );
    }

    async fn staged_dispatcher() -> AuthorizationControlDispatcher {
        let dispatcher = dispatcher();
        for (operation, generation, key) in [
            ("authorizations.enroll", 0, [7; 32]),
            ("authorizations.stage_key", 1, [8; 32]),
        ] {
            let response = dispatcher.dispatch(request(operation, operation, Some(generation),
                json!({"ingress_id":"ingress-a","egress_id":"egress-a","public_key":URL_SAFE_NO_PAD.encode(key)}))).await;
            assert!(response.ok);
        }
        dispatcher
    }

    #[tokio::test]
    async fn targeted_key_operations_check_ownership_replay_and_precise_cleanup() {
        let count = Arc::new(AtomicUsize::new(0));
        let observe = Arc::clone(&count);
        let dispatcher = staged_dispatcher().await.with_cleanup_hook(move |_| {
            observe.fetch_add(1, Ordering::Relaxed);
            async {
                Ok(AuthorizationCleanup {
                    sessions: 1,
                    ..Default::default()
                })
            }
        });
        let primary = URL_SAFE_NO_PAD.encode([7; 32]);
        let staged = URL_SAFE_NO_PAD.encode([8; 32]);
        let body = json!({"ingress_id":"ingress-a","public_key":primary});
        let preview = dispatcher
            .dispatch(request(
                "authorizations.get",
                "preview",
                None,
                json!({"ingress_id":"ingress-a"}),
            ))
            .await;
        assert_eq!(preview.observed_generation, generation(2));
        let details = preview.result.unwrap();
        assert_eq!(details["grant_sources"], json!(["Local"]));
        assert_eq!(details["staged_grant_sources"], json!(["Local"]));
        for (request_id, operation, expected, body) in [
            (
                "other-key",
                "authorizations.revoke_key",
                Some(2),
                json!({"ingress_id":"ingress-a","public_key":URL_SAFE_NO_PAD.encode([6;32])}),
            ),
            (
                "other-source",
                "authorizations.remove_source",
                Some(2),
                json!({"ingress_id":"ingress-a","public_key":staged,"source":"*"}),
            ),
            (
                "wrong-operation",
                "authorizations.revoke",
                Some(2),
                body.clone(),
            ),
            ("old", "authorizations.revoke_key", Some(1), body.clone()),
            ("force", "authorizations.revoke_key", None, body.clone()),
        ] {
            let mut r = request(operation, request_id, expected, body);
            r.actor.capabilities.push("force".into());
            assert!(!dispatcher.dispatch(r).await.ok);
        }
        let mut r = request("authorizations.revoke_key", "denied", Some(2), body.clone());
        r.actor.capabilities = vec!["sync:trust".into()];
        assert_eq!(
            dispatcher.dispatch(r).await.error.unwrap().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(dispatcher.observed_generation(), generation(2));
        let change = request("authorizations.revoke_key", "revoke-primary", Some(2), body);
        let result = dispatcher.dispatch(change.clone()).await;
        assert!(result.ok);
        assert_eq!(
            result.result.as_ref().unwrap()["resource"]["key_authorized"],
            false
        );
        let snapshot = dispatcher.store.snapshot().unwrap();
        let ingress = IngressId::new("ingress-a");
        assert!(matches!(
            snapshot.authorize(&ingress, &[8; 32]),
            crate::AuthorizationDecision::Authorized { .. }
        ));
        assert!(matches!(
            snapshot.authorize(&ingress, &[7; 32]),
            crate::AuthorizationDecision::Denied(_)
        ));
        let remove = request(
            "authorizations.remove_source",
            "remove-staged",
            Some(3),
            json!({"ingress_id":"ingress-a","public_key":staged,"source":"Local"}),
        );
        let removed = dispatcher.dispatch(remove.clone()).await;
        assert!(removed.ok);
        assert_eq!(
            removed.result.as_ref().unwrap()["resource"]["key_authorized"],
            false
        );
        assert_eq!(removed, dispatcher.dispatch(remove).await);
        assert_eq!(result, dispatcher.dispatch(change).await);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        assert_eq!(dispatcher.observed_generation(), generation(4));
    }

    #[tokio::test]
    async fn device_revoke_binds_reviewed_keys_and_generation_before_commit() {
        let dispatcher = staged_dispatcher().await;
        let primary = URL_SAFE_NO_PAD.encode([7; 32]);
        let staged = URL_SAFE_NO_PAD.encode([8; 32]);
        let action = |rid: &str, keys: Value| {
            request(
                "authorizations.revoke",
                rid,
                Some(2),
                json!({"ingress_id":"ingress-a","reviewed_public_keys":keys}),
            )
        };
        assert!(
            !dispatcher
                .dispatch(action("incomplete", json!([primary])))
                .await
                .ok
        );
        assert!(
            !dispatcher
                .dispatch(action("mismatch", json!([staged, primary])))
                .await
                .ok
        );
        assert_eq!(dispatcher.observed_generation(), generation(2));
        let approved = action("confirmed", json!([primary, staged]));
        let result = dispatcher.dispatch(approved.clone()).await;
        assert!(result.ok);
        assert_eq!(result, dispatcher.dispatch(approved).await);
        assert_eq!(
            dispatcher
                .dispatch(action("confirmed", json!([primary])))
                .await
                .error
                .unwrap()
                .code,
            ErrorCode::IdempotencyConflict
        );
    }

    #[tokio::test]
    async fn sync_delegate_receives_the_authenticated_actor_and_transport_only_after_validation() {
        struct Handler;
        #[async_trait::async_trait]
        impl SyncDispatcher for Handler {
            async fn dispatch_sync(
                &self,
                r: RequestEnvelope,
                origin: ManagementSource,
            ) -> ResponseEnvelope {
                assert_eq!(r.operation, "sync.status");
                ResponseEnvelope::success(
                    r.request_id,
                    GenerationExpectation {
                        scope: "sync".into(),
                        value: 5,
                    },
                    json!({"actor":r.actor.id,"origin":origin.as_str()}),
                )
            }
        }
        let dispatcher = dispatcher().with_sync_dispatcher(Arc::new(Handler));
        let mut status = request("sync.status", "read", None, json!({}));
        assert_eq!(
            dispatcher
                .dispatch(status.clone())
                .await
                .error
                .unwrap()
                .code,
            ErrorCode::CapabilityDenied
        );
        status.actor.capabilities.push("sync:read".into());
        let result = dispatcher
            .dispatch_with_source(status, ManagementSource::Web)
            .await;
        assert_eq!(
            result.result.unwrap(),
            json!({"actor":"local-admin","origin":"web"})
        );
        for cap in ["sync:trust", "sync:admin"] {
            let mut init = request("sync.initialize_signing", "init", None, json!({}));
            init.actor.capabilities.push(cap.to_owned());
            init.expected_generation = Some(GenerationExpectation {
                scope: "sync".into(),
                value: 5,
            });
            assert_eq!(
                dispatcher.dispatch(init).await.error.unwrap().code,
                ErrorCode::CapabilityDenied
            );
        }
    }

    #[tokio::test]
    async fn authorization_reads_scope_observations_to_the_authenticated_key() {
        let dispatcher = staged_dispatcher().await;
        let primary = URL_SAFE_NO_PAD.encode([7; 32]);
        let staged = URL_SAFE_NO_PAD.encode([8; 32]);
        for (has_primary, has_staged) in
            [(true, false), (false, true), (true, true), (false, false)]
        {
            let mut keys = json!({});
            if has_primary {
                keys[&primary] = json!([3, 1]);
            }
            if has_staged {
                keys[&staged] = json!([4, 2]);
            }
            let source = dispatcher.clone().with_status_hook(move || {
                let runtime =
                    json!({"running":true,"authorization_key_activity":{"ingress-a":keys}});
                async move { Ok(runtime) }
            });
            let record = source
                .dispatch(request(
                    "authorizations.get",
                    "get",
                    None,
                    json!({"ingress_id":"ingress-a"}),
                ))
                .await
                .result
                .unwrap();
            assert_eq!(record["staged_public_key"], staged);
            assert_eq!(
                record["primary_activity"],
                json!({"freshness":"fresh","active_path_count":if has_primary {3} else {0},"active_session_count":u64::from(has_primary)})
            );
            assert_eq!(
                record["staged_activity"],
                json!({"freshness":"fresh","active_path_count":if has_staged {4} else {0},"active_session_count":if has_staged {2} else {0}})
            );
            let status = source
                .dispatch(request("status.get", "status", None, json!({})))
                .await
                .result
                .unwrap();
            assert_eq!(status["egress_public_key"], URL_SAFE_NO_PAD.encode([9; 32]));
            assert!(
                status["runtime"]
                    .get("authorization_key_activity")
                    .is_none()
            );
        }
        let record = dispatcher
            .with_status_hook(|| async { Err("unavailable".into()) })
            .dispatch(request(
                "authorizations.get",
                "get",
                None,
                json!({"ingress_id":"ingress-a"}),
            ))
            .await
            .result
            .unwrap();
        for side in ["primary_activity", "staged_activity"] {
            assert_eq!(record[side]["freshness"], "unknown");
            assert!(record[side]["active_session_count"].is_null());
        }
    }

    #[tokio::test]
    async fn rotation_review_fences_a_stale_key_and_allows_replay_after_cleanup() {
        let dispatcher = staged_dispatcher().await;
        let body =
            json!({"ingress_id":"ingress-a","staged_public_key":URL_SAFE_NO_PAD.encode([8;32])});
        let promote = request(
            "authorizations.promote_key",
            "promote",
            Some(2),
            body.clone(),
        );
        let error = dispatcher.dispatch(promote.clone()).await.error.unwrap();
        assert_eq!(
            error.details,
            Some(json!({"reason":"offline_acknowledgment_required"}))
        );
        let bad = request(
            "authorizations.cancel_key",
            "wrong",
            Some(2),
            json!({"ingress_id":"ingress-a","staged_public_key":URL_SAFE_NO_PAD.encode([1;32])}),
        );
        assert_eq!(
            dispatcher.dispatch(bad).await.error.unwrap().details,
            Some(json!({"reason":"staged_key_mismatch"}))
        );
        let cancel = request("authorizations.cancel_key", "cancel", Some(2), body.clone());
        let first = dispatcher.dispatch(cancel.clone()).await;
        assert!(first.ok);
        assert_eq!(dispatcher.dispatch(cancel).await, first);
        let stage = request(
            "authorizations.stage_key",
            "restage",
            Some(3),
            json!({"ingress_id":"ingress-a","egress_id":"egress-a","public_key":URL_SAFE_NO_PAD.encode([8;32])}),
        );
        assert!(dispatcher.dispatch(stage).await.ok);
        let stale = request("authorizations.cancel_key", "stale", Some(2), body.clone());
        assert_eq!(
            dispatcher.dispatch(stale).await.error.unwrap().code,
            ErrorCode::GenerationConflict
        );
        let mut confirmed = request("authorizations.promote_key", "confirmed", Some(4), body);
        confirmed.body["offline_acknowledged"] = json!(true);
        assert!(dispatcher.dispatch(confirmed).await.ok);
        let snapshot = dispatcher.store.snapshot().unwrap();
        assert!(snapshot.staged_keys.is_empty());
        assert_eq!(
            snapshot.records().next().unwrap().ingress_public_key,
            [8; 32]
        );
    }

    #[tokio::test]
    async fn duplicate_and_revoked_enrollments_only_disclose_safe_reasons() {
        let dispatcher = staged_dispatcher().await;
        for (key, reason) in [(7, "already_enrolled"), (6, "identity_conflict")] {
            let duplicate = request(
                "authorizations.enroll",
                reason,
                Some(2),
                json!({"ingress_id":"ingress-a","egress_id":"egress-a","public_key":URL_SAFE_NO_PAD.encode([key;32]), "administrator_labels":{"note":"secret"}}),
            );
            let result = dispatcher.dispatch(duplicate).await;
            assert!(!serde_json::to_string(&result).unwrap().contains("secret"));
            assert_eq!(
                result.error.unwrap().details,
                Some(json!({"reason":reason}))
            );
        }
        assert!(
            dispatcher
                .dispatch(request(
                    "authorizations.revoke",
                    "revoke",
                    Some(2),
                    json!({"ingress_id":"ingress-a"})
                ))
                .await
                .ok
        );
        let cancel = request(
            "authorizations.cancel_key",
            "revoked",
            Some(3),
            json!({"ingress_id":"ingress-a","staged_public_key":URL_SAFE_NO_PAD.encode([8;32])}),
        );
        assert_eq!(
            dispatcher.dispatch(cancel).await.error.unwrap().details,
            Some(json!({"reason":"revoked"}))
        );
    }

    #[tokio::test]
    async fn concurrent_revocation_and_rotation_share_a_generation_fence() {
        let dispatcher = staged_dispatcher().await.with_status_hook(|| async {
            Ok(json!({"running":true,"authorization_key_activity":{"ingress-a":{(URL_SAFE_NO_PAD.encode([8;32])):[1,1]}}}))
        });
        let promote = request(
            "authorizations.promote_key",
            "reviewed",
            Some(2),
            json!({"ingress_id":"ingress-a","staged_public_key":URL_SAFE_NO_PAD.encode([8;32])}),
        );
        let revoke = request(
            "authorizations.revoke",
            "revoke",
            Some(2),
            json!({"ingress_id":"ingress-a"}),
        );
        let (a, b) = tokio::join!(dispatcher.dispatch(promote), dispatcher.dispatch(revoke));
        assert_ne!(a.ok, b.ok);
        let failed = if a.ok { b } else { a };
        assert_eq!(failed.error.unwrap().code, ErrorCode::GenerationConflict);
        assert_eq!(dispatcher.store.generation().unwrap(), 3);
    }

    #[tokio::test]
    async fn reviewed_web_promotion_requires_proof_for_the_staged_key() {
        let dispatcher = staged_dispatcher().await;
        let body = json!({"ingress_id":"ingress-a"});
        let promote = request("authorizations.promote_key", "missing", Some(2), body);
        assert!(
            !dispatcher
                .dispatch_with_source(promote, ManagementSource::Web)
                .await
                .ok
        );
        let dispatcher = dispatcher.with_status_hook(|| async {
            Ok(json!({"running":true,"authorization_key_activity":{"ingress-a":{(URL_SAFE_NO_PAD.encode([8;32])):[1,1]}}}))
        });
        let promote = request(
            "authorizations.promote_key",
            "reviewed",
            Some(2),
            json!({"ingress_id":"ingress-a","staged_public_key":URL_SAFE_NO_PAD.encode([8;32])}),
        );
        assert!(
            dispatcher
                .dispatch_with_source(promote, ManagementSource::Web)
                .await
                .ok
        );
    }

    #[tokio::test]
    async fn read_only_web_actors_cannot_rotate_keys() {
        let dispatcher = staged_dispatcher().await;
        for operation in [
            "authorizations.stage_key",
            "authorizations.promote_key",
            "authorizations.cancel_key",
        ] {
            let mut action = request(
                operation,
                "read-only",
                Some(2),
                json!({"ingress_id":"ingress-a"}),
            );
            action.actor.capabilities = vec!["status:read".to_owned()];
            let error = dispatcher
                .dispatch_with_source(action, ManagementSource::Web)
                .await
                .error
                .unwrap();
            assert_eq!(error.code, ErrorCode::CapabilityDenied);
        }
        assert_eq!(dispatcher.store.generation().unwrap(), 2);
    }
}
