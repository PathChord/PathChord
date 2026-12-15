//! Invitation administration uses the normal guarded API. Public operations
//! have an isolated budget, fixed actor, closed input types and minimal results.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use orion::hazardous::hash::sha2::sha256::Sha256;
use pathchord_policy::pairing::Document;
use serde::Deserialize;

pub(super) fn admin_routes<D: ManagementDispatcher>(
    api: Router<WebState<D>>,
) -> Router<WebState<D>> {
    let mut api = api.route("/api/v1/invitations", get(list::<D>));
    for (action, operation) in [
        ("approve", "invite.approve"),
        ("reject", "invite.reject"),
        ("cancel", "invite.cancel"),
    ] {
        api = api.route(
            &format!("/api/v1/invitations/{{id}}/{action}"),
            post(
                move |State(state): State<WebState<D>>,
                      Path(id): Path<String>,
                      headers,
                      payload| async move {
                    mutation_with_resource(
                        &state,
                        &headers,
                        payload,
                        operation,
                        "id",
                        id,
                        StatusCode::OK,
                    )
                    .await
                },
            ),
        );
    }
    api
}

async fn list<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
) -> Response {
    get_operation(&state, &headers, "invite.list", json!({})).await
}

pub(super) fn exchange_routes<D: ManagementDispatcher>(state: &WebState<D>) -> Router<WebState<D>> {
    let mut limits = state.config.as_ref().clone();
    limits.max_requests_per_minute = limits.max_requests_per_minute.min(120);
    limits.max_concurrent_requests = limits.max_concurrent_requests.min(8);
    let budget = WebState::new(
        limits,
        Arc::clone(&state.dispatcher),
        Arc::clone(&state.generation),
    );
    Router::new()
        .route("/api/v1/pairing/submit", post(submit::<D>))
        .route("/api/v1/pairing/receipt", post(receipt::<D>))
        .route_layer(middleware::from_fn_with_state(budget, guard::<D>))
}

fn rejected(status: StatusCode) -> Response {
    (
        status,
        Json(json!({"ok":false,"error":{"message":"Pairing request rejected"}})),
    )
        .into_response()
}

async fn guard<D: ManagementDispatcher>(
    State(budget): State<WebState<D>>,
    request: Request,
    next: Next,
) -> Response {
    // This surface is for native clients. Never accept management credentials
    // or permit a browser origin to use the exchange as an alternate API.
    let headers = request.headers();
    if request.uri().query().is_some()
        || headers.contains_key(AUTHORIZATION)
        || headers.contains_key(ORIGIN)
        || headers.contains_key(axum::http::header::COOKIE)
    {
        return rejected(StatusCode::FORBIDDEN);
    }
    let Ok(_permit) = budget.requests.try_acquire() else {
        return rejected(StatusCode::TOO_MANY_REQUESTS);
    };
    if !take_rate_slot(&budget) {
        return rejected(StatusCode::TOO_MANY_REQUESTS);
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    token: String,
    request: Document,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    receipt: String,
}

async fn parse<T: serde::de::DeserializeOwned>(request: Request) -> Option<T> {
    if !request
        .headers()
        .get(CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return None;
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    .ok()?
    .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn secret_hash(encoded: String) -> Option<String> {
    let encoded = Zeroizing::new(encoded);
    if encoded.len() != 43 {
        return None;
    }
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded.as_bytes()).ok()?);
    if raw.len() != 32 {
        return None;
    }
    Some(digest(&raw))
}

fn digest(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw).expect("32-byte secret").as_ref())
}

async fn submit<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    request: Request,
) -> Response {
    let Some(Submission { token, request }) = parse(request).await else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    if request.encode().is_err() {
        return rejected(StatusCode::BAD_REQUEST);
    }
    let Document::Request {
        ingress_id,
        public_key,
        ..
    } = request
    else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let Some(token_hash) = secret_hash(token) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let mut raw = Zeroizing::new([0u8; 32]);
    if fill(raw.as_mut()).is_err() {
        return rejected(StatusCode::SERVICE_UNAVAILABLE);
    }
    let receipt = URL_SAFE_NO_PAD.encode(raw.as_slice());
    let receipt_hash = digest(raw.as_slice());
    exchange(
        &state,
        "invite.submit",
        json!({ "token_hash":token_hash,"receipt_hash":receipt_hash,
        "ingress_id": ingress_id,"public_key":public_key }),
        Some(receipt),
    )
    .await
}

async fn receipt<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    request: Request,
) -> Response {
    let Some(receipt_hash) = parse::<Receipt>(request)
        .await
        .and_then(|body| secret_hash(body.receipt))
    else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    exchange(
        &state,
        "invite.receipt",
        json!({"receipt_hash":receipt_hash}),
        None,
    )
    .await
}

async fn exchange<D: ManagementDispatcher>(
    state: &WebState<D>,
    op: &'static str,
    body: Value,
    receipt: Option<String>,
) -> Response {
    let request = RequestEnvelope {
        api_version: LOCAL_API_VERSION.into(),
        request_id: request_id(&HeaderMap::new()),
        actor: Actor {
            id: "invitation-exchange".into(),
            capabilities: vec!["invitation:exchange".into()],
        },
        operation: op.into(),
        expected_generation: None,
        body,
    };
    let response = state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await;
    let Some(result) = response.result.filter(|_| response.ok) else {
        return rejected(StatusCode::FORBIDDEN);
    };
    let mut public = json!({"state":result["state"],"expires_at_ms":result["expires_at_ms"]});
    if let Some(receipt) = receipt {
        public["receipt"] = Value::String(receipt);
    }
    Json(json!({"ok":true,"result":public})).into_response()
}
