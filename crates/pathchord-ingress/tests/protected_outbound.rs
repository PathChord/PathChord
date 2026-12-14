//! Isolated process because a VPN protector has service-wide ownership.
#![cfg(unix)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pathchord_ingress::{
    DnsRouteAdapter, DnsRouteRequest, DnsRouteSelection, IngressDataPlane, IngressDataPlaneConfig,
    LocalDnsAdapter, TransitProbeConfig, TransitProbeFailure,
};
use pathchord_policy::{
    Endpoint as PolicyEndpoint, FallbackAction, Generation, PolicyConfig, TransitProxyConfig,
    TransitProxyId, ValidatedPolicySnapshot,
};
use pathchord_transit::{
    ConnectRequest, DirectTransitAdapter, Endpoint, HttpConnectTransitAdapter,
    HttpSubscriptionFetcher, ShadowsocksTransitAdapter, SubscriptionCredential,
    SubscriptionCredentialProvider, SubscriptionDownloadBudget, SubscriptionFetchRequest,
    SubscriptionFetcher, TransitAdapter, outbound::install_protector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(2);

struct Credentials;
impl SubscriptionCredentialProvider for Credentials {
    fn bearer_token(&self, _: &str) -> Option<String> {
        Some("fixture-token".into())
    }
}

async fn respond(listener: TcpListener, response: String) -> String {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut data = vec![];
    while !data.ends_with(b"\r\n\r\n") {
        data.push(stream.read_u8().await.unwrap());
    }
    stream.write_all(response.as_bytes()).await.unwrap();
    String::from_utf8(data).unwrap().to_ascii_lowercase()
}

#[tokio::test]
async fn protection_precedes_each_attempt_and_redirect() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let protect = |allowed| {
        let calls = calls.clone();
        install_protector(
            move |fd| {
                assert!(fd >= 0);
                calls.fetch_add(1, Ordering::SeqCst);
                allowed
            },
            vec![],
        )
    };
    let denied = protect(false).unwrap();
    assert!(protect(true).is_err());
    let destination = Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    };
    let request = ConnectRequest {
        destination: destination.clone(),
    };
    let direct = DirectTransitAdapter::new("direct", LIMIT);
    let endpoint = PolicyEndpoint {
        host: destination.host.clone(),
        port: destination.port,
    };
    let node = TransitProxyConfig {
        id: TransitProxyId::new("probe"),
        protocol: "direct".into(),
        endpoint: endpoint.clone(),
        source: None,
        credentials_ref: None,
        labels: Default::default(),
        tags: Default::default(),
        weight: 100,
        options: Default::default(),
    };
    let policy = ValidatedPolicySnapshot::new(
        Generation::new(1),
        PolicyConfig {
            transit_proxies: vec![node.clone()],
            fallback: Some(FallbackAction::Reject),
            ..Default::default()
        },
    )
    .unwrap();
    let plane = IngressDataPlane::new(IngressDataPlaneConfig::new("vpn", None, policy)).unwrap();
    plane
        .configure_node_probe(Some(TransitProbeConfig::new(destination)))
        .await
        .unwrap();
    let proxy = HttpConnectTransitAdapter::from_config(
        &TransitProxyConfig {
            protocol: "http".into(),
            ..node.clone()
        },
        None,
        LIMIT,
    )
    .unwrap();
    let shadowsocks = ["aes-256-gcm", "aes-192-gcm", "xchacha20"].map(|cipher| {
        ShadowsocksTransitAdapter::from_subscription(
            &TransitProxyConfig {
                protocol: "ss".into(),
                ..node.clone()
            },
            &SubscriptionCredential::new(
                [
                    ("cipher".into(), cipher.into()),
                    ("password".into(), "fixture-password".into()),
                ]
                .into(),
            ),
            LIMIT,
        )
        .unwrap()
    });
    let dns = LocalDnsAdapter::new(vec![endpoint]).unwrap();
    let fetcher = HttpSubscriptionFetcher::with_credentials(Arc::new(Credentials)).unwrap();
    let subscription = SubscriptionFetchRequest {
        url: format!("http://{addr}/subscription"),
        user_agent: None,
        credentials_ref: Some("test".into()),
        timeout: LIMIT,
        max_bytes: 10,
    };
    let attempts = 2;
    let calls_per_attempt = 7 + shadowsocks.len() * 2;
    for attempt in 1..=attempts {
        assert!(direct.connect(request.clone()).await.is_err());
        assert!(direct.connect_path(request.clone()).await.is_err());
        assert!(direct.connect_udp(request.clone()).await.is_err());
        assert!(proxy.connect(request.clone()).await.is_err());
        for adapter in &shadowsocks {
            assert!(adapter.connect(request.clone()).await.is_err());
            assert!(adapter.connect_udp(request.clone()).await.is_err());
        }
        assert!(
            dns.exchange(DnsRouteRequest {
                selection: DnsRouteSelection::Local,
                wire_query: vec![0; 12],
            })
            .await
            .is_err()
        );
        assert!(fetcher.fetch(subscription.clone()).await.is_err());
        plane.probe_transits().await;
        let observation = &plane.transit_observations().await[&node.id];
        assert_eq!(
            observation.last_error,
            Some(TransitProbeFailure::Connection)
        );
        assert_eq!(calls.load(Ordering::SeqCst), calls_per_attempt * attempt);
    }
    // Check the kernel listeners as well as the application-level errors.
    assert!(
        timeout(Duration::from_millis(20), tcp.accept())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(20), udp.recv(&mut [0; 64]))
            .await
            .is_err()
    );
    drop(denied);

    let _permit = protect(true).unwrap();
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = other.local_addr().unwrap();
    let budget = SubscriptionDownloadBudget::new(10);
    let (initial, redirected, document) = timeout(LIMIT, async {
        tokio::join!(
            respond(tcp, format!("HTTP/1.1 302 Found\r\nLocation: http://{location}/node\r\nContent-Length: 0\r\n\r\n")),
            respond(other, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".into()),
            fetcher.fetch_document_with_budget(subscription, &budget),
        )
    }).await.unwrap();
    assert!(initial.contains("authorization: bearer fixture-token"));
    assert!(!redirected.contains("authorization:"));
    assert_eq!(document.unwrap().body, b"abc");
    assert_eq!(budget.remaining(), 7);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_per_attempt * attempts + 2
    );
}
