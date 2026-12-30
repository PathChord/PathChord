use super::*;
use pathchord_policy::pairing::{Document, Endpoint};
use qrcodegen::{QrCode, QrCodeEcc};

pub(super) fn routes<D: ManagementDispatcher>(
    api: Router<WebState<D>>,
    authenticated: bool,
) -> Router<WebState<D>> {
    let mut api = api
        .route(
            "/api/v1/enrollment/connection-card",
            post(connection_card::<D>),
        )
        .route("/api/v1/enrollment/preview", post(preview::<D>));
    if authenticated {
        for (suffix, operation) in [
            ("stage-key", "authorizations.stage_key"),
            ("promote-key", "authorizations.promote_key"),
            ("cancel-key", "authorizations.cancel_key"),
            ("remove-source", "authorizations.remove_source"),
            ("revoke-key", "authorizations.revoke_key"),
        ] {
            api = api.route(
                &format!("/api/v1/authorizations/{{ingress_id}}/{suffix}"),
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
                            "ingress_id",
                            id,
                            StatusCode::OK,
                        )
                        .await
                    },
                ),
            );
        }
    }
    api
}

// Send exact bytes for review so that duplicate JSON keys cannot be silently
// collapsed by the browser's JSON.parse or by an intermediate Value.
async fn preview<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state
        .config
        .actor_capabilities
        .contains("authorization:write")
    {
        return state.failure(
            &headers,
            ErrorCode::CapabilityDenied,
            "enrollment requires authorization:write",
        );
    }
    let Ok(Document::Request {
        ingress_id,
        public_key,
        ..
    }) = Document::decode(&body)
    else {
        return state.failure(
            &headers,
            ErrorCode::ValidationFailed,
            "Invalid device request",
        );
    };
    management_response(
        ResponseEnvelope::success(
            request_id(&headers),
            (state.generation)(),
            json!({
                "ingress_id": ingress_id, "public_key": public_key,
            }),
        ),
        StatusCode::OK,
    )
}

async fn connection_card<D: ManagementDispatcher>(
    State(state): State<WebState<D>>,
    headers: HeaderMap,
    payload: Result<Json<Vec<Endpoint>>, JsonRejection>,
) -> Response {
    let Ok(Json(endpoints)) = payload else {
        return state.failure(
            &headers,
            ErrorCode::ValidationFailed,
            "Invalid connection endpoints",
        );
    };
    let request = request_envelope(&state, "status.get", request_id(&headers), None, json!({}));
    let mut response = state
        .dispatcher
        .lock()
        .await
        .dispatch_from(request, ManagementSource::Web)
        .await;
    if response.ok {
        let Some(status) = response.result.take() else {
            return state.failure(
                &headers,
                ErrorCode::PersistenceUnavailable,
                "Missing Egress status",
            );
        };
        let (Some(id), Some(key)) = (
            status["egress_id"].as_str(),
            status["egress_public_key"].as_str(),
        ) else {
            return state.failure(
                &headers,
                ErrorCode::PersistenceUnavailable,
                "Missing Egress identity",
            );
        };
        let document = Document::Connection {
            v: 1,
            egress_id: id.into(),
            public_key: key.into(),
            endpoints,
        };
        let Ok(bytes) = document.encode() else {
            return state.failure(
                &headers,
                ErrorCode::ValidationFailed,
                "Check the advertised host and port",
            );
        };
        let rows = QrCode::encode_binary(&bytes, QrCodeEcc::Medium)
            .ok()
            .map(|symbol| {
                (0..symbol.size())
                    .map(|y| {
                        (0..symbol.size())
                            .map(|x| if symbol.get_module(x, y) { '1' } else { '0' })
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
            });
        response.result =
            Some(json!({ "document": String::from_utf8_lossy(&bytes), "rows": rows }));
    }
    management_response(response, StatusCode::OK)
}
