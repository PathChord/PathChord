//! The Web surface only advertises the reviewed subset of the typed registry.
//! Even read requests use JSON bodies to keep source filters out of URLs.
use super::*;

pub(super) fn discovery(config: &WebGatewayConfig) -> Vec<SyncOperation> {
    if config.bearer_token.is_none() {
        return Vec::new();
    }
    let actor = Actor {
        id: config.actor_id.clone(),
        capabilities: config.actor_capabilities.iter().cloned().collect(),
    };
    SyncOperation::ALL
        .iter()
        .copied()
        .filter(|op| op.permitted(&actor, ManagementSource::Web))
        .collect()
}

pub(super) fn routes<D: ManagementDispatcher>(mut api: Router<WebState<D>>) -> Router<WebState<D>> {
    for &op in SyncOperation::ALL {
        if !op.web_allowed() {
            continue;
        }
        let action = op.as_str().trim_start_matches("sync.").replace('_', "-");
        api = api.route(
            &format!("/api/v1/sync/{action}"),
            post(
                move |State(state): State<WebState<D>>, headers, payload| async move {
                    dispatch(&state, op, headers, payload).await
                },
            ),
        );
    }
    api
}

async fn dispatch<D: ManagementDispatcher>(
    state: &WebState<D>,
    operation: SyncOperation,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let body = match json_body(state, &headers, payload) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let generation = if operation.is_mutation() {
        match expected_generation(&headers, operation.as_str()) {
            Ok(v) => v,
            Err(()) => {
                return state.failure(
                    &headers,
                    ErrorCode::ValidationFailed,
                    "generation header is invalid",
                );
            }
        }
    } else {
        None
    };
    let mut request = request_envelope(
        state,
        operation.as_str(),
        request_id(&headers),
        generation,
        body,
    );
    let role = if state.config.authorizations_enabled {
        SyncRole::Egress
    } else {
        SyncRole::Ingress
    };
    if let Err(error) = operation.authorize_from(&request, role, ManagementSource::Web) {
        request.body = Value::Null;
        state.dispatcher.lock().await.record_sync_denial(
            request,
            ManagementSource::Web,
            error.code,
        );
        return state.failure(
            &headers,
            error.code,
            "sync operation unavailable to this actor",
        );
    }
    let response = state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await;
    let mut result = management_response(response, StatusCode::OK);
    result
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    result
}
