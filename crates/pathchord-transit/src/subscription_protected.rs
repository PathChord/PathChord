//! Protected HTTP/1 transport. Each redirect needs its own prepared socket.
//! The caller bounds the whole chain (including TLS and response bodies).

use std::sync::Arc;

use http::{HeaderMap, Request, header};
use hyper_util::rt::TokioIo;
use tokio::task::JoinSet;
use url::{Position, Url};

use super::{
    DEFAULT_SUBSCRIPTION_USER_AGENT, HttpSubscriptionFetcher, SubscriptionDocument,
    SubscriptionDownloadBudget, SubscriptionError, SubscriptionFetchRequest,
};
use crate::{BoxedTransitConnection, Endpoint};

pub(super) async fn fetch(
    mut url: Url,
    mut headers: HeaderMap,
    request: &SubscriptionFetchRequest,
    budget: Option<&SubscriptionDownloadBudget>,
) -> Result<SubscriptionDocument, SubscriptionError> {
    use SubscriptionError::{Fetch, InvalidUrl};
    headers
        .entry(header::USER_AGENT)
        .or_insert(http::HeaderValue::from_static(
            DEFAULT_SUBSCRIPTION_USER_AGENT,
        ));
    for _ in 0..=5 {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(InvalidUrl);
        }
        let endpoint = Endpoint {
            host: url
                .host()
                .ok_or(InvalidUrl)?
                .to_string()
                .trim_matches(['[', ']'])
                .to_owned(),
            port: url.port_or_known_default().ok_or(InvalidUrl)?,
        };
        let socket = crate::connect_tcp_endpoint(&endpoint, request.timeout)
            .await
            .map_err(|_| Fetch)?;
        let stream: BoxedTransitConnection = if url.scheme() == "https" {
            let roots = crate::tls::load_truststore(&["system".into()]).map_err(|_| Fetch)?;
            let tls = crate::tls::client_builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name =
                rustls::pki_types::ServerName::try_from(endpoint.host).map_err(|_| InvalidUrl)?;
            Box::new(
                tokio_rustls::TlsConnector::from(Arc::new(tls))
                    .connect(name, socket)
                    .await
                    .map_err(|_| Fetch)?,
            )
        } else {
            Box::new(socket)
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Fetch)?;
        // A cancelled request or a redirect must also drop the connection driver.
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let mut get = Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .header(
                header::HOST,
                &url[Position::BeforeHost..Position::AfterPort],
            )
            .header(header::CONNECTION, "close")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|_| InvalidUrl)?;
        get.headers_mut().extend(headers.clone());
        let response = sender.send_request(get).await.map_err(|_| Fetch)?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or(InvalidUrl)?;
            let next = url.join(location).map_err(|_| InvalidUrl)?;
            if next.origin() != url.origin() {
                headers.remove(header::AUTHORIZATION);
            }
            if url.scheme() == "https" && next.scheme() != "https" {
                return Err(InvalidUrl);
            }
            url = next;
            continue;
        }
        return HttpSubscriptionFetcher::read_response(
            response.map(reqwest::Body::wrap).into(),
            request,
            budget,
        )
        .await;
    }
    Err(Fetch)
}
