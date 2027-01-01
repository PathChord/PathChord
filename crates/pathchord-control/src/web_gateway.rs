use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_stream::stream;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ORIGIN, RETRY_AFTER, VARY,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, options, patch, post};
use axum::{Json, Router};
use getrandom::fill;
use pathchord_core::management::{ManagementDispatcher, ManagementSource, SyncOperation, SyncRole};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::{
    Actor, ErrorCode, GenerationExpectation, LOCAL_API_VERSION, RequestEnvelope, ResponseEnvelope,
};

mod enrollment;
mod invitations;
mod rules;
mod sync;
pub use rules::{WebRuleRequest, WebRuleStore};

const INDEX_HTML: &str = include_str!("../web-assets/index.html");
const APP_CSS: &str = include_str!("../web-assets/app.css");
const APP_JS: &str = concat!(
    include_str!("../web-assets/locale.js"),
    "\n",
    include_str!("../web-assets/observations.js"),
    "\n",
    include_str!("../web-assets/devices.js"),
    "\n",
    include_str!("../web-assets/sync.js"),
    "\n",
    include_str!("../web-assets/app.js")
);
const MAX_WEB_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct WebBearerToken(Zeroizing<String>);

impl WebBearerToken {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    fn matches(&self, candidate: &str) -> bool {
        let expected = self.0.as_bytes();
        let candidate = candidate.as_bytes();
        expected.len() == candidate.len() && bool::from(expected.ct_eq(candidate))
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::fmt::Debug for WebBearerToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WebBearerToken([REDACTED])")
    }
}

#[derive(Clone)]
pub struct WebGatewayConfig {
    pub bind: SocketAddr,
    /// Exposes Egress-only authorization routes when the dispatcher owns an
    /// authorization store. Ingress dispatchers leave this disabled.
    pub authorizations_enabled: bool,
    pub pairing_exchange_enabled: bool,
    pub bearer_token: Option<WebBearerToken>,
    /// Only a standalone Ingress supplies a persisted rule store.
    pub rule_store: Option<Arc<dyn WebRuleStore>>,
    pub allowed_origins: BTreeSet<String>,
    /// Confirms that an external TLS or equivalent protected channel terminates before this bind.
    pub protected_transport: bool,
    pub actor_id: String,
    pub actor_capabilities: BTreeSet<String>,
    pub max_concurrent_requests: usize,
    pub max_sse_clients: usize,
    pub max_requests_per_minute: u32,
    pub event_poll_interval: Duration,
    pub heartbeat_interval: Duration,
}

impl std::fmt::Debug for WebGatewayConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebGatewayConfig")
            .field("bind", &self.bind)
            .field("authorizations_enabled", &self.authorizations_enabled)
            .field("bearer_token", &self.bearer_token)
            .field("allowed_origins", &self.allowed_origins)
            .field("protected_transport", &self.protected_transport)
            .field("actor_id", &self.actor_id)
            .field("actor_capabilities", &self.actor_capabilities)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("max_sse_clients", &self.max_sse_clients)
            .field("max_requests_per_minute", &self.max_requests_per_minute)
            .field("event_poll_interval", &self.event_poll_interval)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .finish()
    }
}

impl Default for WebGatewayConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:0".parse().expect("literal loopback address"),
            authorizations_enabled: false,
            pairing_exchange_enabled: false,
            bearer_token: None,
            rule_store: None,
            allowed_origins: BTreeSet::new(),
            protected_transport: false,
            actor_id: "web-admin".to_owned(),
            actor_capabilities: BTreeSet::from([
                "authorization:write".to_owned(),
                "listeners:read".to_owned(),
                "metrics:read".to_owned(),
                "nodes:read".to_owned(),
                "nodes:write".to_owned(),
                "rules:read".to_owned(),
                "status:read".to_owned(),
                "subscriptions:write".to_owned(),
                "system_proxy:write".to_owned(),
            ]),
            max_concurrent_requests: 64,
            max_sse_clients: 8,
            max_requests_per_minute: 600,
            event_poll_interval: Duration::from_millis(500),
            heartbeat_interval: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Error)]
pub enum WebGatewayError {
    #[error("Web Gateway configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("Web Gateway I/O failed: {0}")]
    Io(#[source] std::io::Error),
}

pub type SharedManagementDispatcher<D> = Arc<Mutex<D>>;

pub struct WebGateway {
    listener: TcpListener,
    app: Router,
}

impl std::fmt::Debug for WebGateway {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebGateway")
            .field("local_addr", &self.listener.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl WebGateway {
    pub async fn bind<D>(
        config: WebGatewayConfig,
        dispatcher: SharedManagementDispatcher<D>,
    ) -> Result<Self, WebGatewayError>
    where
        D: ManagementDispatcher,
    {
        validate_config(&config)?;
        let listener = TcpListener::bind(config.bind)
            .await
            .map_err(WebGatewayError::Io)?;
        let generation = dispatcher.lock().await.observed_generation_reader();
        let app = build_router(WebState::new(config, dispatcher, generation));
        Ok(Self { listener, app })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, WebGatewayError> {
        self.listener.local_addr().map_err(WebGatewayError::Io)
    }

    /// Reports the kernel's actual family mode for an IPv6 wildcard listener.
    pub fn wildcard_accepts_ipv4(&self) -> Result<bool, WebGatewayError> {
        let bound = self.local_addr()?;
        if bound.is_ipv6() && bound.ip().is_unspecified() {
            return socket2::SockRef::from(&self.listener)
                .only_v6()
                .map(|only_v6| !only_v6)
                .map_err(WebGatewayError::Io);
        }
        Ok(bound.is_ipv4())
    }

    pub async fn run(self) -> Result<(), WebGatewayError> {
        self.run_until_shutdown(std::future::pending()).await
    }

    pub async fn run_until_shutdown<F>(self, shutdown: F) -> Result<(), WebGatewayError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        axum::serve(self.listener, self.app)
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(WebGatewayError::Io)
    }
}

struct WebState<D> {
    // A new binding (including a changed principal) invalidates Console observations.
    context_id: Arc<str>,
    generation: Arc<dyn Fn() -> GenerationExpectation + Send + Sync>,
    dispatcher: SharedManagementDispatcher<D>,
    config: Arc<WebGatewayConfig>,
    requests: Arc<Semaphore>,
    sse_clients: Arc<Semaphore>,
    rate: Arc<StdMutex<RateWindow>>,
}

impl<D> Clone for WebState<D> {
    fn clone(&self) -> Self {
        Self {
            context_id: Arc::clone(&self.context_id),
            dispatcher: Arc::clone(&self.dispatcher),
            generation: Arc::clone(&self.generation),
            config: Arc::clone(&self.config),
            requests: Arc::clone(&self.requests),
            sse_clients: Arc::clone(&self.sse_clients),
            rate: Arc::clone(&self.rate),
        }
    }
}

impl<D> WebState<D> {
    fn new(
        config: WebGatewayConfig,
        dispatcher: SharedManagementDispatcher<D>,
        generation: Arc<dyn Fn() -> GenerationExpectation + Send + Sync>,
    ) -> Self {
        let requests = Arc::new(Semaphore::new(config.max_concurrent_requests));
        let sse_clients = Arc::new(Semaphore::new(config.max_sse_clients));
        Self {
            dispatcher,
            generation,
            config: Arc::new(config),
            context_id: request_id(&HeaderMap::new()).into(),
            requests,
            sse_clients,
            rate: Arc::new(StdMutex::new(RateWindow {
                started_at: Instant::now(),
                requests: 0,
            })),
        }
    }
}

#[derive(Debug)]
struct RateWindow {
    started_at: Instant,
    requests: u32,
}

fn validate_config(config: &WebGatewayConfig) -> Result<(), WebGatewayError> {
    if config.actor_id.is_empty()
        || config.max_concurrent_requests == 0
        || config.max_sse_clients == 0
        || config.max_requests_per_minute == 0
        || config.event_poll_interval.is_zero()
        || config.heartbeat_interval.is_zero()
    {
        return Err(WebGatewayError::InvalidConfig(
            "limits and actor must be non-zero",
        ));
    }
    if config
        .bearer_token
        .as_ref()
        .is_some_and(|token| token.len() < 16)
    {
        return Err(WebGatewayError::InvalidConfig("bearer token is too short"));
    }
    if config.pairing_exchange_enabled
        && (!config.authorizations_enabled
            || !config.protected_transport
            || config
                .bearer_token
                .as_ref()
                .is_none_or(|token| token.len() < 32))
    {
        return Err(WebGatewayError::InvalidConfig(
            "pairing exchange requires protected Egress and a 32-byte management bearer",
        ));
    }
    if !config.bind.ip().is_loopback()
        && (!config.protected_transport
            || config
                .bearer_token
                .as_ref()
                .is_none_or(|token| token.len() < 32)
            || config.allowed_origins.is_empty())
    {
        return Err(WebGatewayError::InvalidConfig(
            "non-loopback bind requires a 32-byte bearer token and allowed origins",
        ));
    }
    for origin in &config.allowed_origins {
        let parsed = url::Url::parse(origin)
            .map_err(|_| WebGatewayError::InvalidConfig("allowed origin is invalid"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(WebGatewayError::InvalidConfig("allowed origin is invalid"));
        }
    }
    Ok(())
}

fn build_router<D>(state: WebState<D>) -> Router
where
    D: ManagementDispatcher,
{
    let mut api = Router::new()
        .route("/api/v1/capabilities", get(console_capabilities::<D>))
        .route("/api/v1/status", get(get_status::<D>))
        .route("/api/v1/nodes", get(get_nodes::<D>))
        .route("/api/v1/nodes/{node_id}", get(get_node::<D>))
        .route(
            "/api/v1/proxy-rules/runtime",
            get(get_proxy_rules_runtime::<D>),
        )
        .route(
            "/api/v1/proxy-rules/runtime/{rule_id}/pin",
            post(pin_proxy_rule::<D>),
        )
        .route(
            "/api/v1/proxy-rules/runtime/{rule_id}/unpin",
            post(unpin_proxy_rule::<D>),
        )
        .route(
            "/api/v1/nodes/{node_id}/labels",
            patch(patch_node_labels::<D>),
        )
        .route("/api/v1/nodes/{node_id}/tags", patch(patch_node_tags::<D>))
        .route("/api/v1/sessions", get(get_sessions::<D>))
        .route("/api/v1/sessions/{session_id}", get(get_session::<D>))
        .route("/api/v1/connections", get(get_connections::<D>))
        .route("/api/v1/listeners", get(get_listeners::<D>))
        .route(
            "/api/v1/subscriptions",
            get(get_subscriptions::<D>).post(create_subscription::<D>),
        )
        .route(
            "/api/v1/subscriptions/{subscription_id}",
            delete(delete_subscription::<D>),
        )
        .route(
            "/api/v1/subscriptions/{subscription_id}/refresh",
            post(refresh_subscription::<D>),
        )
        .route(
            "/api/v1/subscriptions/{subscription_id}/enable",
            post(enable_subscription::<D>),
        )
        .route(
            "/api/v1/subscriptions/{subscription_id}/disable",
            post(disable_subscription::<D>),
        )
        .route("/api/v1/metrics/snapshot", get(get_metrics::<D>))
        .route("/metrics", get(get_prometheus::<D>))
        .route("/api/v1/metrics/paths", get(get_path_metrics::<D>))
        .route("/api/v1/metrics/streams", get(get_stream_metrics::<D>))
        .route(
            "/api/v1/system-proxy",
            get(get_system_proxy::<D>)
                .put(enable_system_proxy::<D>)
                .delete(disable_system_proxy::<D>),
        )
        .route(
            "/api/v1/system-proxy/enable",
            post(enable_system_proxy::<D>),
        )
        .route(
            "/api/v1/system-proxy/disable",
            post(disable_system_proxy::<D>),
        )
        .route("/api/v1/events", get(events::<D>))
        .route("/api/v1/{*rest}", options(preflight));

    if !state.config.authorizations_enabled
        && state.config.bearer_token.is_some()
        && state.config.rule_store.is_some()
    {
        api = api
            .route(
                "/api/v1/egresses",
                get(rules::egresses::<D>).post(rules::add_egress::<D>),
            )
            .route("/api/v1/rules", get(rules::get::<D>).put(rules::put::<D>))
            .route("/api/v1/rules/preview", post(rules::preview::<D>));
    }
    if state.config.bearer_token.is_some() {
        api = sync::routes(api);
    }
    if state.config.authorizations_enabled {
        api = enrollment::routes(api, state.config.bearer_token.is_some())
            .route(
                "/api/v1/authorizations",
                get(get_authorizations::<D>).post(enroll_authorization::<D>),
            )
            .route(
                "/api/v1/authorizations/{ingress_id}",
                get(get_authorization::<D>).delete(delete_authorization::<D>),
            )
            .route(
                "/api/v1/authorizations/{ingress_id}/enable",
                post(enable_authorization::<D>),
            )
            .route(
                "/api/v1/authorizations/{ingress_id}/disable",
                post(disable_authorization::<D>),
            )
            .route(
                "/api/v1/authorizations/{ingress_id}/revoke",
                post(revoke_authorization::<D>),
            );
    }

    if state.config.pairing_exchange_enabled {
        api = invitations::admin_routes(api);
    }
    api = api
        .layer(axum::extract::DefaultBodyLimit::max(MAX_WEB_REQUEST_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_guard::<D>,
        ));

    if state.config.pairing_exchange_enabled {
        api = api.merge(invitations::exchange_routes(&state));
    }
    Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(styles))
        .route("/assets/app.js", get(script))
        .merge(api)
        .with_state(state)
}

async fn gateway_guard<D>(
    State(state): State<WebState<D>>,
    request: Request,
    next: Next,
) -> Response
where
    D: ManagementDispatcher,
{
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if origin
        .as_deref()
        .is_some_and(|value| !origin_allowed(&state.config, value))
    {
        state
            .dispatcher
            .lock()
            .await
            .record_authentication_failure("web-origin")
            .await;
        return state.failure(
            request.headers(),
            ErrorCode::CapabilityDenied,
            "origin is not allowed",
        );
    }
    if request.method() == Method::OPTIONS {
        return cors_response(preflight().await, origin.as_deref());
    }
    let headers = request.headers();
    let failure =
        |code, message| cors_response(state.failure(headers, code, message), origin.as_deref());
    if let Some(token) = &state.config.bearer_token {
        let supplied = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if supplied.is_none_or(|value| !token.matches(value)) {
            state
                .dispatcher
                .lock()
                .await
                .record_authentication_failure("web-bearer")
                .await;
            return failure(
                ErrorCode::AuthenticationRequired,
                "bearer authentication is required",
            );
        }
    }
    if !take_rate_slot(&state) {
        let mut response = failure(ErrorCode::ResourceLimit, "request rate limit exceeded");
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }
    let permit = match Arc::clone(&state.requests).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return failure(
                ErrorCode::ResourceLimit,
                "concurrent request limit exceeded",
            );
        }
    };
    let response = next.run(request).await;
    drop(permit);
    cors_response(response, origin.as_deref())
}

fn take_rate_slot<D>(state: &WebState<D>) -> bool {
    let mut rate = state
        .rate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if rate.started_at.elapsed() >= Duration::from_secs(60) {
        rate.started_at = Instant::now();
        rate.requests = 0;
    }
    if rate.requests >= state.config.max_requests_per_minute {
        false
    } else {
        rate.requests += 1;
        true
    }
}

fn origin_allowed(config: &WebGatewayConfig, origin: &str) -> bool {
    if config.allowed_origins.contains(origin) {
        return true;
    }
    if !config.bind.ip().is_loopback() {
        return false;
    }
    url::Url::parse(origin).ok().is_some_and(|origin| {
        origin.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    })
}

fn cors_response(mut response: Response, origin: Option<&str>) -> Response {
    if let Some(origin) = origin.and_then(|value| HeaderValue::from_str(value).ok()) {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        response
            .headers_mut()
            .insert(VARY, HeaderValue::from_static("Origin"));
        if response.headers().contains_key(RETRY_AFTER) {
            response.headers_mut().insert(
                axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static("Retry-After"),
            );
        }
    }
    response
}

async fn preflight() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    response.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, Last-Event-ID, X-Request-ID, X-PathChord-Generation",
        ),
    );
    response
}

async fn index() -> Response {
    let mut response = Html(INDEX_HTML).into_response();
    secure_asset_headers(&mut response, "text/html; charset=utf-8");
    response
}

async fn styles() -> Response {
    let mut response = APP_CSS.into_response();
    secure_asset_headers(&mut response, "text/css; charset=utf-8");
    response
}

async fn script() -> Response {
    let mut response = APP_JS.into_response();
    secure_asset_headers(&mut response, "text/javascript; charset=utf-8");
    response
}

fn secure_asset_headers(response: &mut Response, content_type: &'static str) {
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
}

// This is a presentation allowlist for the current gateway actor. Each actual
// operation still goes through its normal dispatcher checks and redaction.
async fn console_capabilities<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response {
    let config = &state.config;
    let has = |cap: &str| config.actor_capabilities.contains(cap);
    let egress = config.authorizations_enabled;
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    if has("status:read") {
        reads.extend(["status", "sessions"]);
        if egress {
            reads.push("devices");
            if config.pairing_exchange_enabled {
                reads.push("invitations");
            }
            if has("authorization:write") {
                writes.push("devices");
                if config.bearer_token.is_some() {
                    writes.push("rotation");
                }
            }
        } else {
            reads.extend(["subscriptions", "proxy"]);
            if has("subscriptions:write") {
                writes.push("subscriptions");
            }
            if has("system_proxy:write") {
                writes.push("proxy");
            }
        }
    }
    if has("metrics:read") {
        reads.extend(["metrics", "events", "paths"]);
        if !egress {
            reads.push("connections");
        }
    }
    if !egress {
        if has("listeners:read") {
            reads.push("listeners");
        }
        if has("nodes:read") {
            reads.push("nodes");
            if has("nodes:write") && has("status:read") {
                writes.push("nodes");
            }
        }
        if has("rules:read") && config.bearer_token.is_some() && config.rule_store.is_some() {
            reads.push("rules");
            if has("resources:write") {
                reads.push("egresses");
                writes.push("egresses");
            }
            if has("rules:write") {
                writes.push("rules");
            }
        }
    }
    let sync_operations = sync::discovery(config);
    if sync_operations.contains(&SyncOperation::Status) {
        reads.push("sync");
        if sync_operations.iter().any(|op| op.is_mutation()) {
            writes.push("sync");
        }
    }
    let mut response = management_response(
        ResponseEnvelope::success(
            request_id(&headers),
            (state.generation)(),
            json!({
                "role": if egress { "egress" } else { "ingress" },
                "context": state.context_id.as_ref(),
                "reads": reads,
                "sync_operations": sync_operations,
                "sync_peer_review": sync_operations.contains(&SyncOperation::Review)
                    && has("config:apply") && has(if egress {"authorization:write"}else{"enrollment:write"}),
                "writes": writes,
            }),
        ),
        StatusCode::OK,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn get_status<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "status.get", Value::Object(Map::new())).await
}

async fn get_nodes<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "nodes.list", query_body(query)).await
}

async fn get_node<D>(
    State(state): State<WebState<D>>,
    Path(node_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "nodes.get", json!({"node_id": node_id})).await
}

async fn get_proxy_rules_runtime<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(
        &state,
        &headers,
        "proxy_rules.runtime_list",
        query_body(query),
    )
    .await
}

async fn pin_proxy_rule<D>(
    State(state): State<WebState<D>>,
    Path(rule_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    mutation_with_resource(
        &state,
        &headers,
        payload,
        "proxy_rules.pin",
        "rule_id",
        rule_id,
        StatusCode::OK,
    )
    .await
}

async fn unpin_proxy_rule<D>(
    State(state): State<WebState<D>>,
    Path(rule_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(
        &state,
        "proxy_rules.unpin",
        &headers,
        json!({"rule_id": rule_id}),
        true,
        StatusCode::OK,
    )
    .await
}

async fn get_sessions<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "sessions.list", query_body(query)).await
}

async fn get_session<D>(
    State(state): State<WebState<D>>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(
        &state,
        &headers,
        "sessions.get",
        json!({"session_id": session_id}),
    )
    .await
}

async fn get_connections<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "connections.list", query_body(query)).await
}

async fn get_listeners<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "listeners.list", query_body(query)).await
}

async fn get_subscriptions<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "subscriptions.list", query_body(query)).await
}

async fn get_metrics<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(
        &state,
        &headers,
        "metrics.snapshot",
        Value::Object(Map::new()),
    )
    .await
}

async fn get_prometheus<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    let request = request_envelope(
        &state,
        "metrics.snapshot",
        request_id(&headers),
        None,
        json!({}),
    );
    let response = state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await;
    if !response.ok {
        return management_response(response, StatusCode::OK);
    }
    let Some(snapshot) = response.result else {
        return state.failure(
            &headers,
            ErrorCode::PersistenceUnavailable,
            "metric snapshot is unavailable",
        );
    };
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        crate::metrics_export::prometheus(&snapshot),
    )
        .into_response()
}

async fn get_path_metrics<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "metrics.paths", query_body(query)).await
}

async fn get_stream_metrics<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "metrics.streams", query_body(query)).await
}

async fn get_authorizations<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(&state, &headers, "authorizations.list", query_body(query)).await
}

async fn get_authorization<D>(
    State(state): State<WebState<D>>,
    Path(ingress_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(
        &state,
        &headers,
        "authorizations.get",
        json!({"ingress_id": ingress_id}),
    )
    .await
}

async fn get_system_proxy<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    get_operation(
        &state,
        &headers,
        "system_proxy.get",
        Value::Object(Map::new()),
    )
    .await
}

async fn get_operation<D>(
    state: &WebState<D>,
    headers: &HeaderMap,
    operation: &'static str,
    body: Value,
) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(state, operation, headers, body, false, StatusCode::OK).await
}

async fn patch_node_labels<D>(
    State(state): State<WebState<D>>,
    Path(node_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    mutation_with_resource(
        &state,
        &headers,
        payload,
        "nodes.patch_labels",
        "node_id",
        node_id,
        StatusCode::OK,
    )
    .await
}

async fn patch_node_tags<D>(
    State(state): State<WebState<D>>,
    Path(node_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    mutation_with_resource(
        &state,
        &headers,
        payload,
        "nodes.patch_tags",
        "node_id",
        node_id,
        StatusCode::OK,
    )
    .await
}

async fn create_subscription<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    let body = match json_body(&state, &headers, payload) {
        Ok(body) => body,
        Err(response) => return *response,
    };
    dispatch_http(
        &state,
        "subscriptions.create",
        &headers,
        body,
        true,
        StatusCode::CREATED,
    )
    .await
}

async fn delete_subscription<D>(
    State(state): State<WebState<D>>,
    Path(subscription_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(
        &state,
        "subscriptions.delete",
        &headers,
        json!({"id": subscription_id}),
        true,
        StatusCode::OK,
    )
    .await
}

async fn refresh_subscription<D>(
    State(state): State<WebState<D>>,
    Path(subscription_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    mutation_with_resource(
        &state,
        &headers,
        payload,
        "subscriptions.refresh",
        "id",
        subscription_id,
        StatusCode::OK,
    )
    .await
}

async fn enable_subscription<D>(
    State(state): State<WebState<D>>,
    Path(subscription_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    subscription_state_mutation(&state, &headers, subscription_id, true).await
}

async fn disable_subscription<D>(
    State(state): State<WebState<D>>,
    Path(subscription_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    subscription_state_mutation(&state, &headers, subscription_id, false).await
}

async fn subscription_state_mutation<D>(
    state: &WebState<D>,
    headers: &HeaderMap,
    subscription_id: String,
    enabled: bool,
) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(
        state,
        if enabled {
            "subscriptions.enable"
        } else {
            "subscriptions.disable"
        },
        headers,
        json!({"id": subscription_id}),
        true,
        StatusCode::OK,
    )
    .await
}

async fn enroll_authorization<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    let body = match json_body(&state, &headers, payload) {
        Ok(body) => body,
        Err(response) => return *response,
    };
    dispatch_http(
        &state,
        "authorizations.enroll",
        &headers,
        body,
        true,
        StatusCode::CREATED,
    )
    .await
}

async fn enable_authorization<D>(
    State(state): State<WebState<D>>,
    Path(ingress_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    authorization_state_mutation(&state, &headers, ingress_id, "authorizations.enable").await
}

async fn disable_authorization<D>(
    State(state): State<WebState<D>>,
    Path(ingress_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    authorization_state_mutation(&state, &headers, ingress_id, "authorizations.disable").await
}

async fn revoke_authorization<D>(
    State(state): State<WebState<D>>,
    Path(ingress_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    authorization_state_mutation(&state, &headers, ingress_id, "authorizations.revoke").await
}

async fn delete_authorization<D>(
    State(state): State<WebState<D>>,
    Path(ingress_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    D: ManagementDispatcher,
{
    authorization_state_mutation(&state, &headers, ingress_id, "authorizations.delete").await
}

async fn authorization_state_mutation<D>(
    state: &WebState<D>,
    headers: &HeaderMap,
    ingress_id: String,
    operation: &'static str,
) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(
        state,
        operation,
        headers,
        json!({"ingress_id": ingress_id}),
        true,
        StatusCode::OK,
    )
    .await
}

async fn enable_system_proxy<D>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response
where
    D: ManagementDispatcher,
{
    let body = match json_body(&state, &headers, payload) {
        Ok(body) => body,
        Err(response) => return *response,
    };
    dispatch_http(
        &state,
        "system_proxy.enable",
        &headers,
        body,
        true,
        StatusCode::OK,
    )
    .await
}

async fn disable_system_proxy<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    dispatch_http(
        &state,
        "system_proxy.disable",
        &headers,
        Value::Object(Map::new()),
        true,
        StatusCode::OK,
    )
    .await
}

async fn mutation_with_resource<D>(
    state: &WebState<D>,
    headers: &HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
    operation: &'static str,
    field: &'static str,
    resource_id: String,
    status: StatusCode,
) -> Response
where
    D: ManagementDispatcher,
{
    let mut body = match json_body(state, headers, payload) {
        Ok(Value::Object(body)) => body,
        Ok(_) => {
            return state.failure(
                headers,
                ErrorCode::MalformedRequest,
                "JSON body must be an object",
            );
        }
        Err(response) => return *response,
    };
    body.insert(field.to_owned(), Value::String(resource_id));
    dispatch_http(state, operation, headers, Value::Object(body), true, status).await
}

fn json_body<D>(
    state: &WebState<D>,
    headers: &HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Result<Value, Box<Response>> {
    payload.map(|Json(value)| value).map_err(|rejection| {
        Box::new(if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            state.failure(
                headers,
                ErrorCode::ResourceLimit,
                "JSON body exceeds the size limit",
            )
        } else {
            state.failure(
                headers,
                ErrorCode::MalformedRequest,
                "JSON body is malformed",
            )
        })
    })
}

async fn dispatch_http<D>(
    state: &WebState<D>,
    operation: &'static str,
    headers: &HeaderMap,
    body: Value,
    mutation: bool,
    success_status: StatusCode,
) -> Response
where
    D: ManagementDispatcher,
{
    let request_id = request_id(headers);
    let expected_generation = if mutation {
        match expected_generation(headers, operation) {
            Ok(value) => value,
            Err(()) => {
                return state.failure(
                    headers,
                    ErrorCode::ValidationFailed,
                    "generation header is invalid",
                );
            }
        }
    } else {
        None
    };
    let request = request_envelope(state, operation, request_id, expected_generation, body);
    let mut response = state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await;
    redact_response(operation, &state.config.actor_capabilities, &mut response);
    if operation == "status.get"
        && state.config.authorizations_enabled
        && let Some(Value::Object(result)) = response.result.as_mut()
    {
        let write = state
            .config
            .actor_capabilities
            .contains("authorization:write");
        result.insert(
            "device_permissions".into(),
            json!({
                "write": write,
                "rotation": write && state.config.bearer_token.is_some()
            }),
        );
    }
    management_response(response, success_status)
}

fn management_response(mut response: ResponseEnvelope, success_status: StatusCode) -> Response {
    let status = if response.ok {
        success_status
    } else {
        response
            .error
            .as_ref()
            .map_or(StatusCode::INTERNAL_SERVER_ERROR, |error| {
                error_status(error.code)
            })
    };
    if let Some(error) = &mut response.error
        && error.code == ErrorCode::ResourceLimit
    {
        if error.details.is_none() {
            error.details = Some(json!({"retryable": true}));
        } else if let Some(details) = error.details.as_mut().and_then(Value::as_object_mut) {
            details.entry("retryable").or_insert(Value::Bool(true));
        }
        let mut response = (status, Json(response)).into_response();
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    }
    (status, Json(response)).into_response()
}

fn request_envelope<D>(
    state: &WebState<D>,
    operation: &'static str,
    request_id: String,
    expected_generation: Option<GenerationExpectation>,
    body: Value,
) -> RequestEnvelope {
    RequestEnvelope {
        api_version: LOCAL_API_VERSION.to_owned(),
        operation: operation.to_owned(),
        request_id,
        actor: Actor {
            id: state.config.actor_id.clone(),
            capabilities: state.config.actor_capabilities.iter().cloned().collect(),
        },
        expected_generation,
        body,
    }
}

fn request_id(headers: &HeaderMap) -> String {
    if let Some(value) = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
    {
        return value.to_owned();
    }
    let mut bytes = [0_u8; 16];
    if fill(&mut bytes).is_err() {
        return format!("web-{}", now_ms());
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn expected_generation(
    headers: &HeaderMap,
    operation: &str,
) -> Result<Option<GenerationExpectation>, ()> {
    let Some(value) = headers.get("x-pathchord-generation") else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(())?;
    Ok(Some(GenerationExpectation {
        scope: if operation.starts_with("authorizations.") || operation.starts_with("invite.") {
            "authorization"
        } else if operation.starts_with("sync.") {
            "sync"
        } else {
            "configuration"
        }
        .to_owned(),
        value,
    }))
}

fn query_body(query: BTreeMap<String, String>) -> Value {
    Value::Object(
        query
            .into_iter()
            .map(|(key, value)| {
                let value = match key.as_str() {
                    "page_size" => value
                        .parse::<u64>()
                        .map(Value::from)
                        .unwrap_or(Value::String(value)),
                    "filter" => serde_json::from_str(&value).unwrap_or(Value::String(value)),
                    _ => Value::String(value),
                };
                (key, value)
            })
            .collect(),
    )
}

fn redact_response(
    operation: &str,
    capabilities: &BTreeSet<String>,
    response: &mut ResponseEnvelope,
) {
    if operation != "connections.list" || capabilities.contains("targets:read") {
        return;
    }
    let Some(items) = response
        .result
        .as_mut()
        .and_then(|value| value.get_mut("items"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for item in items {
        if let Some(item) = item.as_object_mut() {
            item.insert("target".to_owned(), Value::Null);
            item.insert(
                "target_redaction_reason".to_owned(),
                Value::String("capability_required".to_owned()),
            );
        }
    }
}

fn error_status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::MalformedRequest | ErrorCode::ValidationFailed => StatusCode::BAD_REQUEST,
        ErrorCode::AuthenticationRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::CapabilityDenied => StatusCode::FORBIDDEN,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::GenerationConflict | ErrorCode::IdempotencyConflict => StatusCode::CONFLICT,
        ErrorCode::ResourceLimit => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::PersistenceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::UnsupportedOperation => StatusCode::NOT_IMPLEMENTED,
    }
}

impl<D> WebState<D> {
    fn failure(&self, headers: &HeaderMap, code: ErrorCode, message: &'static str) -> Response {
        let body = ResponseEnvelope::failure(
            request_id(headers),
            (self.generation)(),
            pathchord_core::management::ErrorBody {
                code,
                message: message.into(),
                details: None,
            },
        );
        management_response(body, StatusCode::OK)
    }
}

async fn events<D>(State(state): State<WebState<D>>, headers: HeaderMap) -> Response
where
    D: ManagementDispatcher,
{
    let permit = match Arc::clone(&state.sse_clients).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return state.failure(
                &headers,
                ErrorCode::ResourceLimit,
                "SSE client limit exceeded",
            );
        }
    };
    let cursor = match headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => match value.parse::<u64>() {
            Ok(value) => Some(value),
            Err(_) => {
                return state.failure(
                    &headers,
                    ErrorCode::ValidationFailed,
                    "Last-Event-ID is invalid",
                );
            }
        },
        None => None,
    };
    // Authorize through the canonical dispatcher before committing an SSE
    // response. Errors can still use their ordinary HTTP status here.
    let initial_events =
        dispatch_for_sse(&state, "events.subscribe", json!({"last_event_id": cursor})).await;
    if !initial_events.ok {
        return management_response(initial_events, StatusCode::OK);
    }
    let heartbeat = state.config.heartbeat_interval;
    let stream_state = state.clone();
    let event_stream = stream! {
        let _permit = permit;
        let mut cursor = cursor;
        let mut initial_events = Some(initial_events);
        loop {
            let response = match initial_events.take() {
                Some(response) => response,
                None => dispatch_for_sse(
                    &stream_state,
                    "events.subscribe",
                    json!({"last_event_id": cursor}),
                ).await,
            };
            if !response.ok {
                break;
            }
            let result = response.result.unwrap_or(Value::Null);
            if cursor.is_none() || result.get("reset_required").and_then(Value::as_bool) == Some(true) {
                let boundary = result.get("latest_event_id").and_then(Value::as_u64).unwrap_or(0);
                let Ok(snapshot) = complete_snapshot_for_sse(&stream_state).await else {
                    // A failed recovery must not acknowledge a cursor whose
                    // required state the client has never received.
                    break;
                };
                let value = json!({
                    "id": boundary,
                    "type": "metrics.snapshot",
                    "generation": snapshot.get("generation").cloned().unwrap_or(Value::Null),
                    "emitted_at": snapshot.pointer("/metrics/captured_at").or_else(|| snapshot.pointer("/metrics/captured_at_ms")).cloned().unwrap_or_else(|| Value::from(now_ms())),
                    "resource_type": "snapshot",
                    "resource_id": "runtime",
                    "payload": snapshot,
                });
                cursor = Some(boundary);
                yield Ok::<Event, Infallible>(Event::default().id(boundary.to_string()).event("metrics.snapshot").data(value.to_string()));
                continue;
            }
            let events = result
                .get("items").cloned()
                .and_then(|value| value.as_array().cloned())
                .unwrap_or_default();
            for item in events {
                let Some(id) = item.get("id").and_then(Value::as_u64) else { continue; };
                let event_type = canonical_event_type(
                    item.get("type").and_then(Value::as_str).unwrap_or("audit.notice")
                );
                let resource_id = item.get("resource_id").and_then(Value::as_str).unwrap_or("unknown");
                let generation = item
                    .get("generation")
                    .cloned()
                    .unwrap_or_else(|| json!({"scope": "observation", "value": 0}));
                let resource_type = event_type.split('.').next().unwrap_or("runtime");
                let value = json!({
                    "id": id,
                    "type": event_type,
                    "generation": generation,
                    "emitted_at": item.get("emitted_at").cloned().unwrap_or(Value::Null),
                    "resource_type": item.get("resource_type").and_then(Value::as_str).unwrap_or(resource_type),
                    "resource_id": resource_id,
                    "payload": item.get("payload").cloned().unwrap_or_else(|| json!({})),
                });
                cursor = Some(id);
                yield Ok::<Event, Infallible>(
                    Event::default()
                        .id(id.to_string())
                        .event(event_type)
                        .data(value.to_string())
                );
            }
            tokio::time::sleep(stream_state.config.event_poll_interval).await;
        }
    };
    Sse::new(event_stream)
        .keep_alive(KeepAlive::new().interval(heartbeat).text("heartbeat"))
        .into_response()
}

async fn complete_snapshot_for_sse<D>(state: &WebState<D>) -> Result<Value, ErrorCode>
where
    D: ManagementDispatcher,
{
    for attempt in 0..3 {
        match complete_snapshot_for_sse_once(state).await {
            Ok(snapshot) => return Ok(snapshot),
            Err(ErrorCode::GenerationConflict) if attempt < 2 => {
                tokio::task::yield_now().await;
            }
            Err(error) => return Err(error),
        }
    }
    Err(ErrorCode::GenerationConflict)
}

async fn complete_snapshot_for_sse_once<D>(state: &WebState<D>) -> Result<Value, ErrorCode>
where
    D: ManagementDispatcher,
{
    let metrics = dispatch_for_sse(state, "metrics.snapshot", json!({})).await;
    if !metrics.ok {
        return Err(metrics
            .error
            .map_or(ErrorCode::PersistenceUnavailable, |error| error.code));
    }
    let Some(metrics_result) = metrics.result.filter(Value::is_object) else {
        return Err(ErrorCode::PersistenceUnavailable);
    };
    let expected_generation = metrics.observed_generation.clone();
    let mut resources = Map::new();
    let operations: &[(&str, &str)] = if state.config.authorizations_enabled {
        &[
            ("authorizations", "authorizations.list"),
            ("sessions", "sessions.list"),
            ("paths", "metrics.paths"),
            ("streams", "metrics.streams"),
        ]
    } else {
        &[
            ("nodes", "nodes.list"),
            ("listeners", "listeners.list"),
            ("sessions", "sessions.list"),
            ("connections", "connections.list"),
            ("subscriptions", "subscriptions.list"),
            ("paths", "metrics.paths"),
            ("streams", "metrics.streams"),
        ]
    };
    for &(name, operation) in operations {
        let mut items = Vec::new();
        let mut token: Option<String> = None;
        let mut complete = false;
        let mut hidden = false;
        let mut page_tokens = BTreeSet::new();
        for _ in 0..64 {
            let response = dispatch_for_sse(
                state,
                operation,
                json!({"page_size": 1000, "page_token": token}),
            )
            .await;
            if !response.ok {
                let code = response
                    .error
                    .map_or(ErrorCode::PersistenceUnavailable, |error| error.code);
                if code == ErrorCode::CapabilityDenied {
                    hidden = true;
                    break;
                }
                return Err(code);
            }
            if response.observed_generation != expected_generation {
                return Err(ErrorCode::GenerationConflict);
            }
            let Some(result) = response.result else {
                return Err(ErrorCode::PersistenceUnavailable);
            };
            let Some(page) = result.get("items").and_then(Value::as_array) else {
                return Err(ErrorCode::PersistenceUnavailable);
            };
            items.extend(page.iter().cloned());
            token = match result.get("next_page_token") {
                Some(Value::Null) => None,
                Some(Value::String(next)) if !next.is_empty() => {
                    if !page_tokens.insert(next.clone()) {
                        return Err(ErrorCode::ResourceLimit);
                    }
                    Some(next.clone())
                }
                _ => return Err(ErrorCode::PersistenceUnavailable),
            };
            if token.is_none() {
                complete = true;
                break;
            }
        }
        if !complete && !hidden {
            return Err(ErrorCode::ResourceLimit);
        }
        resources.insert(
            name.to_owned(),
            if complete {
                Value::Array(items)
            } else {
                Value::Null
            },
        );
    }
    Ok(
        json!({"generation": metrics.observed_generation, "metrics": metrics_result, "resources": resources}),
    )
}

async fn dispatch_for_sse<D>(
    state: &WebState<D>,
    operation: &'static str,
    body: Value,
) -> ResponseEnvelope
where
    D: ManagementDispatcher,
{
    let request = request_envelope(state, operation, request_id(&HeaderMap::new()), None, body);
    state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await
}

fn canonical_event_type(value: &str) -> &'static str {
    match value {
        "nodechanged" | "node.changed" => "node.changed",
        "subscriptionchanged" | "subscription.changed" => "subscription.changed",
        "subscriptionrefreshrequested" => "subscription.changed",
        "observationchanged" | "metrics.snapshot" => "metrics.snapshot",
        "systemproxychanged" | "system_proxy.changed" => "system_proxy.changed",
        "auditnotice" | "audit.notice" => "audit.notice",
        "authorizationchanged" | "authorization.changed" => "authorization.changed",
        "pathchanged" | "path.changed" => "path.changed",
        "sessionchanged" | "session.changed" => "session.changed",
        "streamchanged" | "stream.changed" => "stream.changed",
        "connectionchanged" | "connection.changed" => "connection.changed",
        _ => "audit.notice",
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::Client;
    use tokio::sync::oneshot;

    struct RunningGateway {
        address: SocketAddr,
        shutdown: Option<oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<Result<(), WebGatewayError>>,
    }

    impl RunningGateway {
        fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.address, path)
        }

        async fn stop(mut self) {
            if let Some(shutdown) = self.shutdown.take() {
                let _ = shutdown.send(());
            }
            self.task.await.unwrap().unwrap();
        }
    }

    async fn start(config: WebGatewayConfig) -> RunningGateway {
        let dispatcher = Arc::new(Mutex::new(|request: RequestEnvelope| {
            ResponseEnvelope::success(
                request.request_id,
                GenerationExpectation {
                    scope: "observation".into(),
                    value: 0,
                },
                json!({}),
            )
        }));
        start_with(config, dispatcher).await
    }

    async fn start_with<D: ManagementDispatcher>(
        config: WebGatewayConfig,
        dispatcher: SharedManagementDispatcher<D>,
    ) -> RunningGateway {
        let gateway = WebGateway::bind(config, dispatcher).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(gateway.run_until_shutdown(async move {
            let _ = signal.await;
        }));
        RunningGateway {
            address,
            shutdown: Some(shutdown),
            task,
        }
    }

    struct FakeRuleStore;

    #[async_trait::async_trait]
    impl WebRuleStore for FakeRuleStore {
        async fn handle(
            &self,
            request: WebRuleRequest,
        ) -> Result<Value, (ErrorCode, &'static str)> {
            Ok(json!({"editable": true, "saved": matches!(request, WebRuleRequest::Replace(_))}))
        }
    }

    #[tokio::test]
    async fn sync_web_audits_missing_signing_capabilities_without_dispatching_private_input() {
        #[derive(Default)]
        struct Audit(bool);
        #[async_trait::async_trait]
        impl ManagementDispatcher for Audit {
            async fn dispatch(&mut self, _: RequestEnvelope) -> ResponseEnvelope {
                panic!("denied action dispatched")
            }
            fn record_sync_denial(
                &mut self,
                r: RequestEnvelope,
                source: ManagementSource,
                code: ErrorCode,
            ) -> bool {
                assert_eq!(source, ManagementSource::Web);
                assert_eq!(code, ErrorCode::CapabilityDenied);
                assert_eq!(r.operation, "sync.initialize_signing");
                assert!(r.body.is_null());
                self.0 = true;
                true
            }
        }
        let token = "0123456789abcdef";
        for egress in [true, false] {
            for cap in ["sync:admin", "sync:trust"] {
                let audit = Arc::new(Mutex::new(Audit::default()));
                let gateway = start_with(
                    WebGatewayConfig {
                        authorizations_enabled: egress,
                        bearer_token: Some(WebBearerToken::new(token)),
                        actor_capabilities: BTreeSet::from([cap.into()]),
                        ..WebGatewayConfig::default()
                    },
                    audit.clone(),
                )
                .await;
                let response = Client::new()
                    .post(gateway.url("/api/v1/sync/initialize-signing"))
                    .bearer_auth(token)
                    .header("x-pathchord-generation", "42")
                    .json(&json!({"publication":{"id":"private-marker"}}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert!(!response.text().await.unwrap().contains("private-marker"));
                assert!(audit.lock().await.0);
                gateway.stop().await;
            }
        }
    }

    #[tokio::test]
    async fn sync_web_only_delegates_reviewed_actions_with_bearer_and_current_grants() {
        let client = Client::new();
        let token = "0123456789abcdef";
        for egress in [false, true] {
            let dispatcher = Arc::new(Mutex::new(|request: RequestEnvelope| {
                assert_eq!(request.actor.id, "web-admin");
                assert_eq!(request.operation, "sync.initialize_signing");
                let generation = request.expected_generation.unwrap();
                assert_eq!(
                    generation,
                    GenerationExpectation {
                        scope: "sync".into(),
                        value: 42
                    }
                );
                ResponseEnvelope::success(request.request_id, generation, json!({"ok":true}))
            }));
            let gateway = start_with(
                WebGatewayConfig {
                    authorizations_enabled: egress,
                    bearer_token: Some(WebBearerToken::new(token)),
                    actor_capabilities: BTreeSet::from([
                        "sync:admin".into(),
                        "sync:read".into(),
                        "sync:trust".into(),
                        "sync:write".into(),
                    ]),
                    ..WebGatewayConfig::default()
                },
                dispatcher,
            )
            .await;
            let api = |name: &str| gateway.url(&format!("/api/v1/sync/{name}"));
            let reported = client
                .get(gateway.url("/api/v1/capabilities"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap();
            let ops = reported["result"]["sync_operations"].as_array().unwrap();
            assert!(ops.contains(&json!("sync.initialize_signing")));
            assert!(!ops.contains(&json!("sync.sign")));
            assert!(!ops.contains(&json!("sync.invite")));
            let url = api("initialize-signing");
            assert_eq!(
                client
                    .post(&url)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            for (action, body) in [
                ("sign", json!({"agent":true})),
                ("invite", json!({})),
                ("preview", json!({"operation":"sync.join","body":{}})),
                (
                    "initialize-signing",
                    json!({"keys":[{"private_key":"private-marker"}]}),
                ),
            ] {
                let res = client
                    .post(api(action))
                    .bearer_auth(token)
                    .header("x-pathchord-generation", "42")
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                assert!(res.status().is_client_error());
                assert!(!res.text().await.unwrap().contains("private-marker"));
            }
            let body = json!({"preview_id":"reviewed","publication":{"signatures":[]}});
            let res = client
                .post(&url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            let res = client
                .post(url)
                .bearer_auth(token)
                .header("x-pathchord-generation", "42")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
            gateway.stop().await;
        }
    }

    #[tokio::test]
    async fn discovery_is_guarded_and_projects_only_role_specific_grants() {
        let token = "0123456789abcdef";
        let client = Client::new();
        let mut contexts = BTreeSet::new();
        for egress in [true, false] {
            let gateway = start(WebGatewayConfig {
                authorizations_enabled: egress,
                bearer_token: Some(WebBearerToken::new(token)),
                actor_id: "private-actor".to_owned(),
                actor_capabilities: BTreeSet::from([
                    "status:read".into(),
                    "nodes:read".into(),
                    "rules:write".into(),
                ]),
                ..WebGatewayConfig::default()
            })
            .await;
            let url = gateway.url("/api/v1/capabilities");
            assert_eq!(
                client.get(&url).send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            let response = client.get(&url).bearer_auth(token).send().await.unwrap();
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let data = response.json::<Value>().await.unwrap();
            let result = &data["result"];
            assert!(!data.to_string().contains("private-actor"));
            assert!(!data.to_string().contains(token));
            assert!(contexts.insert(result["context"].as_str().unwrap().to_owned()));
            assert_eq!(result["writes"], json!([]));
            if egress {
                assert_eq!(result["role"], "egress");
                assert_eq!(result["reads"], json!(["status", "sessions", "devices"]));
            } else {
                assert_eq!(result["role"], "ingress");
                assert_eq!(
                    result["reads"],
                    json!(["status", "sessions", "subscriptions", "proxy", "nodes"])
                );
            }
            gateway.stop().await;
        }
    }

    #[tokio::test]
    async fn web_rules_require_ingress_bearer_and_explicit_write_capability() {
        let token = "0123456789abcdef";
        let client = Client::new();
        for (bearer, egress, write) in [
            (false, false, false),
            (true, true, false),
            (true, false, false),
            (true, false, true),
        ] {
            let mut config = WebGatewayConfig {
                bearer_token: bearer.then(|| WebBearerToken::new(token)),
                authorizations_enabled: egress,
                rule_store: Some(Arc::new(FakeRuleStore)),
                ..WebGatewayConfig::default()
            };
            if write {
                config.actor_capabilities.insert("rules:write".into());
            }
            let gateway = start(config).await;
            let url = gateway.url("/api/v1/rules");
            let response = client.get(&url).bearer_auth(token).send().await.unwrap();
            if !bearer || egress {
                assert!(matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                ));
                gateway.stop().await;
                continue;
            }
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert_eq!(
                response.json::<Value>().await.unwrap()["result"]["editable"],
                write
            );
            assert_eq!(
                client.get(&url).send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                client
                    .get(&url)
                    .bearer_auth(token)
                    .header(ORIGIN, "https://bad.example")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                client
                    .post(gateway.url("/api/v1/egresses"))
                    .bearer_auth(token)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
            let preview = format!("{url}/preview");
            assert_eq!(
                client
                    .post(&preview)
                    .bearer_auth(token)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            assert_eq!(
                client
                    .post(&preview)
                    .bearer_auth(token)
                    .json(&json!({"yaml":"x".repeat(65536)}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::TOO_MANY_REQUESTS
            );
            let response = client
                .put(&url)
                .bearer_auth(token)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if write {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                }
            );
            gateway.stop().await;
        }
    }

    #[tokio::test]
    async fn ingress_gateway_does_not_advertise_egress_authorization_routes() {
        let gateway = start(WebGatewayConfig::default()).await;
        let response = Client::new()
            .get(gateway.url("/api/v1/authorizations"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ));
        gateway.stop().await;
    }

    #[tokio::test]
    async fn rotation_requires_authenticated_egress_and_binds_path_and_generation() {
        let token = "0123456789abcdef";
        let client = Client::new();
        for (egress, bearer) in [(false, true), (true, false), (true, true)] {
            let config = WebGatewayConfig {
                authorizations_enabled: egress,
                bearer_token: bearer.then(|| WebBearerToken::new(token)),
                ..WebGatewayConfig::default()
            };
            let gateway = start_with(
                config,
                Arc::new(Mutex::new(|request: RequestEnvelope| {
                    ResponseEnvelope::success(
                        request.request_id,
                        request.expected_generation.unwrap(),
                        json!({"op":request.operation,"body":request.body}),
                    )
                })),
            )
            .await;
            for action in ["stage-key", "promote-key", "cancel-key"] {
                let url = gateway.url(&format!("/api/v1/authorizations/mobile/{action}"));
                let response = client
                    .post(&url)
                    .bearer_auth(token)
                    .header("X-PathChord-Generation", "42")
                    .json(&json!({"ingress_id":"other","staged_public_key":"expected"}))
                    .send()
                    .await
                    .unwrap();
                if egress && bearer {
                    assert_eq!(response.status(), StatusCode::OK);
                    let body = response.json::<Value>().await.unwrap();
                    assert_eq!(
                        body["observed_generation"],
                        json!({"scope":"authorization","value":42})
                    );
                    assert_eq!(
                        body["result"]["op"],
                        format!("authorizations.{}", action.replace('-', "_"))
                    );
                    assert_eq!(
                        body["result"]["body"],
                        json!({"ingress_id":"mobile","staged_public_key":"expected"})
                    );
                    assert_eq!(
                        client.post(url).send().await.unwrap().status(),
                        StatusCode::UNAUTHORIZED
                    );
                } else {
                    assert!(matches!(
                        response.status(),
                        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                    ));
                }
            }
            gateway.stop().await;
        }
    }

    #[tokio::test]
    async fn device_preview_validates_original_bytes_and_exports_the_running_identity() {
        let config = WebGatewayConfig {
            authorizations_enabled: true,
            ..WebGatewayConfig::default()
        };
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let gateway = start_with(
            config,
            Arc::new(Mutex::new(move |request: RequestEnvelope| {
                assert_eq!(request.operation, "status.get");
                ResponseEnvelope::success(
                    request.request_id,
                    GenerationExpectation {
                        scope: "authorization".into(),
                        value: 2,
                    },
                    json!({"egress_id":"exit","egress_public_key":key}),
                )
            })),
        )
        .await;
        let client = Client::new();
        let url = gateway.url("/api/v1/enrollment/preview");
        let request =
            format!(r#"{{"kind":"request","v":1,"ingressId":"phone","publicKey":"{key}"}}"#);
        let result = client
            .post(&url)
            .body(request.clone())
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(
            result["result"],
            json!({"ingress_id":"phone","public_key":key})
        );
        let duplicate = request.replace(r#""v":1"#, r#""v":2,"v":1"#);
        assert!(
            client
                .post(&url)
                .body(duplicate)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
        let endpoints = json!([{"host":"edge.example","port":7443}]);
        let response = client
            .post(gateway.url("/api/v1/enrollment/connection-card"))
            .json(&endpoints)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        let document: Value =
            serde_json::from_str(response["result"]["document"].as_str().unwrap()).unwrap();
        assert_eq!(
            document,
            json!({"kind":"connection","v":1,"egressId":"exit","publicKey":key,"endpoints":endpoints})
        );
        let rows = response["result"]["rows"].as_array().unwrap();
        assert!(
            rows.len() >= 21
                && rows
                    .iter()
                    .all(|row| row.as_str().unwrap().len() == rows.len())
        );
        gateway.stop().await;
    }

    #[tokio::test]
    async fn pairing_exchange_is_opt_in_bounded_and_separate_from_administration() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let token = "0123456789abcdef0123456789abcdef";
        let mut config = WebGatewayConfig {
            authorizations_enabled: true,
            pairing_exchange_enabled: true,
            max_requests_per_minute: 4,
            ..WebGatewayConfig::default()
        };
        assert!(validate_config(&config).is_err());
        config.protected_transport = true;
        assert!(validate_config(&config).is_err());
        config.bearer_token = Some(WebBearerToken::new(token));
        validate_config(&config).unwrap();
        let client = Client::new();
        let disabled = start(WebGatewayConfig::default()).await;
        assert!(matches!(
            client
                .post(disabled.url("/api/v1/pairing/submit"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ));
        disabled.stop().await;
        let mut receipt_hash = Value::Null;
        let gateway = start_with(
            config,
            Arc::new(Mutex::new(move |request: RequestEnvelope| {
                assert_eq!(request.actor.id, "invitation-exchange");
                assert_eq!(request.actor.capabilities, ["invitation:exchange"]);
                match request.operation.as_str() {
                    "invite.submit" => {
                        // SHA-256 of the 32 decoded token bytes, encoded as unpadded base64url.
                        assert_eq!(
                            request.body["token_hash"],
                            "dYd7tB05O1-4RVzmDs2N2gAdBjFklrFN-n-JVlbuyko"
                        );
                        assert!(request.body.get("token").is_none());
                        receipt_hash = request.body["receipt_hash"].clone();
                        assert!(receipt_hash.is_string());
                    }
                    "invite.receipt" => {
                        assert_eq!(request.body, json!({"receipt_hash":receipt_hash}))
                    }
                    _ => panic!("unexpected exchange operation"),
                }
                ResponseEnvelope::success(
                    request.request_id,
                    GenerationExpectation {
                        scope: "authorization".into(),
                        value: 3,
                    },
                    json!({"state":"pending","expires_at_ms":42,"private":"sensitive"}),
                )
            })),
        )
        .await;
        let submit = gateway.url("/api/v1/pairing/submit");
        let request = json!({"token":URL_SAFE_NO_PAD.encode([2;32]),"request":{"v":1,"kind":"request","ingressId":"phone","publicKey":URL_SAFE_NO_PAD.encode([1;32])}});
        assert_eq!(
            client
                .post(&submit)
                .bearer_auth(token)
                .json(&request)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(gateway.url("/api/v1/invitations"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(&submit)
                .json(&json!({"token":"x".repeat(17000)}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut extra = request.clone();
        extra["actor"] = json!({"id":"admin"});
        assert_eq!(
            client
                .post(&submit)
                .json(&extra)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = client.post(&submit).json(&request).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let value = response.json::<Value>().await.unwrap();
        let receipt = value["result"]["receipt"].as_str().unwrap();
        assert_eq!(receipt.len(), 43);
        assert_eq!(
            value,
            json!({"ok":true,"result":{"state":"pending","expires_at_ms":42,"receipt":receipt}})
        );
        let value = client
            .post(gateway.url("/api/v1/pairing/receipt"))
            .json(&json!({"receipt":receipt}))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(
            value,
            json!({"ok":true,"result":{"state":"pending","expires_at_ms":42}})
        );
        assert_eq!(
            client
                .post(&submit)
                .json(&request)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        gateway.stop().await;
    }

    #[test]
    fn non_loopback_requires_strong_authentication_and_origins() {
        let mut config = WebGatewayConfig {
            bind: "0.0.0.0:8080".parse().unwrap(),
            ..WebGatewayConfig::default()
        };
        assert!(validate_config(&config).is_err());
        config.bearer_token = Some(WebBearerToken::new("0123456789abcdef0123456789abcdef"));
        assert!(validate_config(&config).is_err());
        config
            .allowed_origins
            .insert("https://console.example.test".into());
        config.protected_transport = true;
        assert!(validate_config(&config).is_ok());
    }

    #[tokio::test]
    async fn bearer_origin_and_rate_limits_fail_closed() {
        let config = WebGatewayConfig {
            bearer_token: Some(WebBearerToken::new("0123456789abcdef")),
            max_requests_per_minute: 1,
            ..WebGatewayConfig::default()
        };
        let gateway = start(config).await;
        let client = Client::new();
        let preflight = client
            .request(Method::OPTIONS, gateway.url("/api/v1/status"))
            .header(ORIGIN, format!("http://{}", gateway.address))
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert!(
            preflight
                .headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .is_some()
        );
        assert_eq!(
            client
                .get(gateway.url("/api/v1/status"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(gateway.url("/api/v1/status"))
                .bearer_auth("0123456789abcdef")
                .header(ORIGIN, "https://evil.example")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let first = client
            .get(gateway.url("/api/v1/status"))
            .bearer_auth("0123456789abcdef")
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = client
            .get(gateway.url("/api/v1/status"))
            .bearer_auth("0123456789abcdef")
            .header("x-request-id", "retry-operator")
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(second.headers()[RETRY_AFTER], "60");
        let rejected: ResponseEnvelope = second.json().await.unwrap();
        assert_eq!(rejected.request_id, "retry-operator");
        assert_eq!(rejected.api_version, LOCAL_API_VERSION);
        assert_eq!(rejected.error.unwrap().details.unwrap()["retryable"], true);
        gateway.stop().await;
    }

    #[test]
    fn generation_header_uses_the_owner_of_the_operation() {
        let mut headers = HeaderMap::new();
        headers.insert("x-pathchord-generation", HeaderValue::from_static("7"));
        assert_eq!(
            expected_generation(&headers, "authorizations.enroll")
                .unwrap()
                .unwrap()
                .scope,
            "authorization"
        );
        assert_eq!(
            expected_generation(&headers, "nodes.patch_tags")
                .unwrap()
                .unwrap()
                .scope,
            "configuration"
        );
    }
}
