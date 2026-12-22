use super::*;

pub enum WebRuleRequest {
    View,
    Egresses,
    AddEgress(Value),
    Preview(Value),
    Replace(Value),
}

#[async_trait::async_trait]
pub trait WebRuleStore: Send + Sync {
    async fn handle(&self, request: WebRuleRequest) -> Result<Value, (ErrorCode, &'static str)>;
}

pub(super) async fn get<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
) -> Response {
    dispatch(state, headers, WebRuleRequest::View).await
}

pub(super) async fn preview<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    match json_body(&state, &headers, payload) {
        Ok(value) => dispatch(state, headers, WebRuleRequest::Preview(value)).await,
        Err(response) => *response,
    }
}

pub(super) async fn put<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    match json_body(&state, &headers, payload) {
        Ok(value) => dispatch(state, headers, WebRuleRequest::Replace(value)).await,
        Err(response) => *response,
    }
}

pub(super) async fn egresses<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
) -> Response {
    dispatch(state, headers, WebRuleRequest::Egresses).await
}
pub(super) async fn add_egress<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    match json_body(&state, &headers, payload) {
        Ok(value) => dispatch(state, headers, WebRuleRequest::AddEgress(value)).await,
        Err(response) => *response,
    }
}
async fn dispatch<D>(state: WebState<D>, headers: HeaderMap, request: WebRuleRequest) -> Response {
    let config = &state.config;
    let resources = matches!(
        request,
        WebRuleRequest::Egresses | WebRuleRequest::AddEgress(_)
    );
    let write = config.actor_capabilities.contains(if resources {
        "resources:write"
    } else {
        "rules:write"
    });
    let Some(store) = config.rule_store.as_ref().filter(|_| {
        config.actor_capabilities.contains("rules:read")
            && (!resources || write)
            && (write || !matches!(request, WebRuleRequest::Replace(_)))
    }) else {
        return state.failure(&headers, ErrorCode::CapabilityDenied, "rule access denied");
    };
    let mut result = match store.handle(request).await {
        Ok(result) => result,
        Err((code, message)) => return state.failure(&headers, code, message),
    };
    if !write {
        result["editable"] = json!(false);
    }
    let mut response = management_response(
        ResponseEnvelope::success(request_id(&headers), (state.generation)(), result),
        StatusCode::OK,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
