use super::*;
use pathchord_policy::{SubscriptionRefresh, SubscriptionSource};

struct ScriptedFetcher(
    std::sync::Mutex<std::collections::VecDeque<Result<Vec<u8>, SubscriptionError>>>,
);
impl ScriptedFetcher {
    fn new(values: impl IntoIterator<Item = Result<Vec<u8>, SubscriptionError>>) -> Self {
        Self(std::sync::Mutex::new(values.into_iter().collect()))
    }
}
#[async_trait]
impl SubscriptionFetcher for ScriptedFetcher {
    async fn fetch(&self, _: SubscriptionFetchRequest) -> Result<Vec<u8>, SubscriptionError> {
        self.0.lock().unwrap().pop_front().expect("scripted fetch")
    }
}
fn temp_directory(label: &str) -> PathBuf {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "pathchord-import-{label}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn config(format: SubscriptionSourceType) -> SubscriptionConfig {
    SubscriptionConfig {
        id: SubscriptionId::new("fixture"),
        enabled: true,
        source: SubscriptionSource {
            source_type: format,
            url: "https://provider.invalid/sub".to_owned(),
            credentials_ref: None,
            user_agent: None,
        },
        refresh: SubscriptionRefresh::default(),
        cache: None,
    }
}

async fn prepare_imported_nodes(manager: &mut SubscriptionManager) {
    let registry = crate::AdapterRegistry::for_configs(
        Arc::new(crate::NoTransitCredentials),
        std::time::Duration::from_secs(1),
        manager.snapshot().nodes.values().map(|node| &node.config),
    )
    .unwrap();
    let prepared = manager.snapshot().prepare_adapters(&registry).await;
    manager.commit_prepared_adapters(prepared).unwrap();
}

fn imports(format: SubscriptionSourceType, source: &str) -> Vec<NormalizedNode> {
    normalize(
        &config(format),
        source.as_bytes(),
        &KNOWN_PROTOCOLS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    )
    .unwrap()
}

fn base64(value: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

#[test]
fn clash_tls_http_and_transport_options_are_preserved() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: secure-http, type: http, server: proxy.test, port: 443, tls: true, servername: tls.test, skip-cert-verify: true, alpn: [http/1.1], username: user, password: sample-password}
  - name: vless-ws
    type: vless
    server: proxy.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    client-fingerprint: chrome
    reality-opts: {public-key: public-test-key, short-id: abcdef}
    network: ws
    ws-opts: {path: /socket, headers: {Host: ws.test}, max-early-data: 1024, early-data-header-name: Sec-WebSocket-Protocol}
    smux: {enabled: true, protocol: h2mux, max-connections: 2}
    udp: false
"#,
    );
    assert_eq!(nodes[0].config.protocol, "https");
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    let tls = nodes[0].config.options.tls.as_ref().unwrap();
    assert!(tls.enabled && tls.insecure);
    assert_eq!(tls.server_name.as_deref(), Some("tls.test"));
    assert_eq!(tls.alpn, ["http/1.1"]);
    let node = &nodes[1];
    assert!(node.diagnostic.is_none());
    let tls = node.config.options.tls.as_ref().unwrap();
    assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
    assert_eq!(tls.reality.as_ref().unwrap().short_id, "abcdef");
    let transport = node.config.options.transport.as_ref().unwrap();
    assert_eq!(transport.kind, "ws");
    assert_eq!(transport.path.as_deref(), Some("/socket"));
    assert_eq!(transport.headers["Host"], "ws.test");
    assert_eq!(transport.max_early_data, Some(1024));
    assert_eq!(node.config.options.packet_encoding, None);
    assert_eq!(
        node.config
            .options
            .multiplex
            .as_ref()
            .unwrap()
            .max_connections,
        Some(2)
    );
    assert_eq!(node.config.options.udp, Some(false));
}

#[test]
fn clash_h2_transport_alias_is_normalized_with_its_options() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - name: h2-node
    type: vless
    server: proxy.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: h2
    h2-opts: {host: [front.test], path: /tunnel}
"#,
    );
    assert!(nodes[0].diagnostic.is_none());
    let transport = nodes[0].config.options.transport.as_ref().unwrap();
    assert_eq!(transport.kind, "h2");
    assert_eq!(transport.host, ["front.test"]);
    assert_eq!(transport.path.as_deref(), Some("/tunnel"));
}

#[test]
fn clash_carrier_defaults_preserve_source_semantics() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: http, type: vmess, uuid: text-id, server: proxy.test, port: 443, cipher: auto, tls: true, network: http, http-opts: {method: POST, path: [/a, "/b?x=1"], headers: {X-Route: [one, two]}}}
  - {name: grpc, type: vless, uuid: text-id, server: proxy.test, port: 443, network: grpc}
  - {name: ws, type: vless, uuid: text-id, server: proxy.test, port: 443, network: ws, tls: true, ws-opts: {headers: {Host: front.test}}}
  - {name: wss-sni, type: vless, uuid: text-id, server: proxy.test, port: 443, network: ws, tls: true, servername: tls.test, ws-opts: {headers: {Host: front.test}}}
"#,
    );
    for node in &nodes {
        assert!(node.diagnostic.is_none(), "{:?}", node.diagnostic);
    }
    let http = nodes[0].config.options.transport.as_ref().unwrap();
    assert_eq!(http.kind, "http1");
    let request = http.http_request.as_ref().unwrap();
    assert_eq!(request.method.as_deref(), Some("POST"));
    assert_eq!(request.paths, ["/a", "/b%3Fx=1"]);
    assert_eq!(request.header_values["X-Route"], ["one", "two"]);
    assert_eq!(
        nodes[1]
            .config
            .options
            .transport
            .as_ref()
            .unwrap()
            .service_name
            .as_deref(),
        Some("GunService")
    );
    for (node, expected) in nodes[2..].iter().zip(["front.test", "tls.test"]) {
        assert_eq!(
            node.config
                .options
                .tls
                .as_ref()
                .unwrap()
                .server_name
                .as_deref(),
            Some(expected)
        );
    }
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[{"tag":"grpc","type":"vless","uuid":"text-id","server":"proxy.test","server_port":443,"transport":{"type":"grpc"}}]}"#,
    );
    assert!(nodes[0].diagnostic.is_none());
    assert!(
        nodes[0]
            .config
            .options
            .transport
            .as_ref()
            .unwrap()
            .service_name
            .is_none()
    );
}

#[test]
fn inactive_clash_transport_options_do_not_select_another_carrier() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: stale-options, type: vless, uuid: fixture-id, server: proxy.test, port: 443, network: tcp, http-opts: {path: [/tunnel]}}
  - {name: empty-options, type: vless, uuid: fixture-id, server: proxy.test, port: 443, grpc-opts: {}}
"#,
    );
    assert!(nodes[0].config.options.transport.is_none());
    assert!(nodes[0].diagnostic.is_some());
    assert!(nodes[1].config.options.transport.is_none());
    assert!(nodes[1].diagnostic.is_none());
}

#[test]
fn retired_meek_share_links_are_rejected_without_exposing_the_url() {
    let vmess = base64(
        r#"{"v":"2","ps":"vmess-meek","add":"proxy.test","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"meek","type":"none","host":"","path":"https://front.test/vmess?token=vmess-secret","tls":"tls"}"#,
    );
    let source = format!(
        "vless://11111111-1111-1111-1111-111111111111@proxy.test:443?type=meek&security=tls&url=https%3A%2F%2Ffront.test%2Fvless%3Ftoken%3Dvless-secret\nvmess://{vmess}"
    );
    let nodes = imports(SubscriptionSourceType::Uri, &source);
    assert_eq!(nodes.len(), 2);
    for node in &nodes {
        assert!(node.diagnostic.is_some());
        assert!(node.credential.field("meek_url").is_none());
        let public = serde_json::to_string(&node.config).unwrap();
        assert!(!public.contains("secret"));
        assert!(!format!("{:?}", node.credential).contains("secret"));
    }

    let invalid = imports(
        SubscriptionSourceType::Uri,
        "vless://11111111-1111-1111-1111-111111111111@proxy.test:443?type=meek&security=tls&url=https%3A%2F%2Ffront.test&path=private-path-sentinel",
    );
    assert!(invalid[0].diagnostic.is_some());
    assert!(
        !serde_json::to_string(&invalid[0].config)
            .unwrap()
            .contains("private-path-sentinel")
    );
}

#[tokio::test]
async fn vmess_framing_options_survive_import_and_require_a_compatible_cipher() {
    let clash = r#"
proxies:
  - {name: padded, type: vmess, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, cipher: aes-128-gcm, global-padding: true, authenticated-length: true}
  - {name: invalid, type: vmess, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, cipher: none, global-padding: true}
"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(clash.as_bytes().to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["vmess".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::Clash))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let selected: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(selected.len(), 1);
    let framing = selected[0].config.options.vmess.as_ref().unwrap();
    assert!(framing.global_padding && framing.authenticated_length);
    assert!(manager.snapshot().nodes.values().any(|node| {
        node.config.labels["source.name"] == "invalid"
            && matches!(node.state, DynamicNodeState::Unavailable(_))
    }));

    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[{"type":"vmess","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","security":"aes-128-gcm","global_padding":true,"authenticated_length":true}]}"#,
    );
    let framing = nodes[0].config.options.vmess.as_ref().unwrap();
    assert!(framing.global_padding && framing.authenticated_length);
    assert!(nodes[0].credential.field("sing_box_outbound").is_none());
}

#[tokio::test]
async fn vmess_packet_encodings_are_prepared_from_subscription_forms() {
    let clash = b"proxies:\n - {name: packet, type: vmess, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, cipher: aes-128-gcm, udp: true, packet-encoding: packet}\n";
    let sing_box = br#"{"outbounds":[{"type":"vmess","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","security":"aes-128-gcm","packet_encoding":"xudp"}]}"#;
    for (source_type, source, expected) in [
        (
            SubscriptionSourceType::Clash,
            clash.as_slice(),
            "packetaddr",
        ),
        (SubscriptionSourceType::SingBox, sing_box.as_slice(), "xudp"),
    ] {
        let mut manager = SubscriptionManager::new(
            Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
            std::env::temp_dir(),
            BTreeSet::from(["vmess".into()]),
        );
        assert!(matches!(
            manager.refresh(&config(source_type)).await,
            RefreshOutcome::Published { .. }
        ));
        prepare_imported_nodes(&mut manager).await;
        let selected = manager.snapshot().selectable_nodes().next().unwrap();
        assert_eq!(
            selected.config.options.packet_encoding.as_deref(),
            Some(expected)
        );
        assert!(
            manager
                .snapshot()
                .validated_adapter(&selected.config.id)
                .unwrap()
                .supports_udp()
        );
    }
}

#[tokio::test]
async fn vless_packetaddr_is_prepared_and_vision_conflict_is_unavailable() {
    let source = br#"{"outbounds":[
      {"type":"vless","tag":"packet","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","packet_encoding":"packetaddr"},
      {"type":"vless","tag":"vision","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","packet_encoding":"packetaddr","tls":{"enabled":true}}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["vless".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let selected: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].config.labels["source.name"], "packet");
    assert_eq!(
        selected[0].config.options.packet_encoding.as_deref(),
        Some("packetaddr")
    );
    assert!(
        manager
            .snapshot()
            .nodes
            .values()
            .any(|node| node.config.labels["source.name"] == "vision"
                && matches!(node.state, DynamicNodeState::Unavailable(_)))
    );
}

#[tokio::test]
async fn vless_mux_uses_its_own_datagrams_without_injecting_default_xudp() {
    let sing_box = br#"{"outbounds":[
      {"type":"vless","tag":"default","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"},
      {"type":"vless","tag":"mux","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","multiplex":{"enabled":true,"protocol":"h2mux"}},
      {"type":"vless","tag":"explicit","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","packet_encoding":"xudp","multiplex":{"enabled":true,"protocol":"h2mux"}}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(sing_box.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["vless".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let by_name: BTreeMap<_, _> = manager
        .snapshot()
        .nodes
        .values()
        .map(|node| (node.config.labels["source.name"].as_str(), node))
        .collect();
    assert_eq!(
        by_name["default"].config.options.packet_encoding.as_deref(),
        Some("xudp")
    );
    assert_eq!(by_name["mux"].config.options.packet_encoding, None);
    assert_eq!(by_name["mux"].state, DynamicNodeState::Active);
    assert_eq!(
        by_name["explicit"]
            .config
            .options
            .packet_encoding
            .as_deref(),
        Some("xudp")
    );
    assert!(matches!(
        by_name["explicit"].state,
        DynamicNodeState::Unavailable(_)
    ));

    let clash = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: default, type: vless, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111}
  - {name: mux, type: vless, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, smux: {enabled: true, protocol: h2mux}}
  - {name: explicit, type: vless, server: proxy.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, packet-encoding: xudp, smux: {enabled: true, protocol: h2mux}}
"#,
    );
    assert_eq!(
        clash[0].config.options.packet_encoding.as_deref(),
        Some("xudp")
    );
    assert_eq!(clash[1].config.options.packet_encoding, None);
    assert_eq!(
        clash[2].config.options.packet_encoding.as_deref(),
        Some("xudp")
    );
}

#[test]
fn clash_vless_none_encryption_is_accepted() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - name: vless-none
    type: vless
    server: proxy.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
"#,
    );
    assert_eq!(nodes.len(), 1);
    assert!(nodes[0].diagnostic.is_none());
}

#[test]
fn clash_hysteria2_preserves_certificate_pin_and_equal_hopping_aliases() {
    let pin = "01".repeat(32);
    let document = format!(
        "proxies:\n  - {{name: hy2, type: hysteria2, server: proxy.test, port: 443, password: secret, sni: tls.test, skip-cert-verify: true, fingerprint: '{pin}', ports: '10000-14000', mport: '10000-14000', udp: true}}\n"
    );
    let nodes = imports(SubscriptionSourceType::Clash, &document);
    let node = &nodes[0];
    assert!(node.diagnostic.is_none());
    assert_eq!(node.credential.field("server_ports"), Some("10000-14000"));
    let tls = node.config.options.tls.as_ref().unwrap();
    assert_eq!(tls.server_name.as_deref(), Some("tls.test"));
    assert_eq!(tls.certificate_sha256.as_deref(), Some(pin.as_str()));
    assert!(tls.insecure);
    let conflict = document.replace("mport: '10000-14000'", "mport: '11000-14000'");
    assert!(
        imports(SubscriptionSourceType::Clash, &conflict)[0]
            .diagnostic
            .is_some()
    );
    let malformed = document.replace(&pin, "not-a-sha256");
    assert!(
        imports(SubscriptionSourceType::Clash, &malformed)[0]
            .diagnostic
            .is_some()
    );
}

#[test]
fn clash_xtls_alias_normalizes_to_vless_vision() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - name: xtls-alias
    type: xtls
    server: proxy.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
    flow: xtls-rprx-vision
"#,
    );
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].config.protocol, "vless");
    assert!(nodes[0].diagnostic.is_none());
}

#[test]
fn xtls_alias_without_flow_is_not_silently_downgraded() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - name: incomplete-xtls
    type: xtls
    server: proxy.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
"#,
    );
    assert_eq!(nodes[0].config.protocol, "vless");
    assert_eq!(nodes[0].diagnostic.as_ref().unwrap().fields, ["flow"]);
}

#[test]
fn vless_uri_early_data_defaults_to_the_websocket_protocol_header() {
    let nodes = imports(
        SubscriptionSourceType::Uri,
        "vless://11111111-1111-1111-1111-111111111111@proxy.test:443?type=ws&ed=1024&path=%2Fws#early",
    );
    let transport = nodes[0].config.options.transport.as_ref().unwrap();
    assert_eq!(transport.max_early_data, Some(1024));
    assert_eq!(
        transport.early_data_header_name.as_deref(),
        Some("Sec-WebSocket-Protocol")
    );
    assert!(nodes[0].diagnostic.is_none());
}

#[tokio::test]
async fn trojan_go_links_prepare_dae_transport_variants() {
    let source = concat!(
        "trojan-go://pass%3Aword@proxy.test:443?type=original#tcp\n",
        "trojan-go://secret@proxy.test:443?type=ws&host=front.test&path=%2Ftunnel&sni=tls.test&allowinsecure=1#ws\n",
        "trojan-go://secret@proxy.test:443?type=grpc#grpc-default\n",
        "trojan-go://secret@proxy.test:443?type=grpc&path=custom.service#grpc-path\n",
        "trojan-go://secret@proxy.test:443?type=httpupgrade&host=front.test&path=%2Fupgrade#upgrade"
    );
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.as_bytes().to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["trojan".into()]),
    );
    assert!(matches!(
        manager.refresh(&config(SubscriptionSourceType::Auto)).await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: BTreeMap<_, _> = manager
        .snapshot()
        .selectable_nodes()
        .map(|node| (node.config.labels["source.name"].as_str(), node))
        .collect();
    assert_eq!(nodes.len(), 5);
    assert_eq!(
        nodes["tcp"].credential().field("password"),
        Some("pass:word")
    );
    let ws = nodes["ws"].config.options.transport.as_ref().unwrap();
    assert_eq!(ws.kind, "ws");
    assert_eq!(ws.host, ["front.test"]);
    assert_eq!(ws.path.as_deref(), Some("/tunnel"));
    let tls = nodes["ws"].config.options.tls.as_ref().unwrap();
    assert_eq!(tls.server_name.as_deref(), Some("tls.test"));
    assert!(tls.insecure);
    for (name, service) in [
        ("grpc-default", "/GunService/Tun"),
        ("grpc-path", "/custom.service/Tun"),
    ] {
        let transport = nodes[name].config.options.transport.as_ref().unwrap();
        assert_eq!(transport.kind, "grpc");
        assert_eq!(transport.service_name.as_deref(), Some(service));
        assert!(transport.path.is_none());
    }
    let upgrade = nodes["upgrade"].config.options.transport.as_ref().unwrap();
    assert_eq!(upgrade.kind, "httpupgrade");
    assert_eq!(upgrade.host, ["front.test"]);
    assert_eq!(upgrade.path.as_deref(), Some("/upgrade"));
}

#[tokio::test]
async fn trojan_go_encryption_is_kept_in_private_credentials() {
    let source = concat!(
        "trojan-go://secret@proxy.test?encryption=none#plain\n",
        "trojan-go://secret@proxy.test?type=ws&encryption=ss%3Baes-128-gcm%3Aprivate%3Bvalue#encrypted\n",
        "trojan-go://secret@proxy.test?type=original&encryption=ss%3Baes-128-gcm%3Aprivate%3Bvalue#original-encrypted"
    );
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.as_bytes().to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["trojan".into()]),
    );
    assert!(matches!(
        manager.refresh(&config(SubscriptionSourceType::Auto)).await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: BTreeMap<_, _> = manager
        .snapshot()
        .selectable_nodes()
        .map(|node| (node.config.labels["source.name"].as_str(), node))
        .collect();
    assert_eq!(nodes.len(), 2);
    assert_eq!(
        nodes["encrypted"].credential().field("trojan_go_ss_method"),
        Some("aes-128-gcm")
    );
    assert_eq!(
        nodes["encrypted"]
            .credential()
            .field("trojan_go_ss_password"),
        Some("private;value")
    );
    assert!(!format!("{:?}", nodes["encrypted"].config).contains("private;value"));
    assert!(manager.snapshot().nodes.values().any(|node| {
        node.config.labels["source.name"] == "original-encrypted"
            && node.state
                == DynamicNodeState::Unavailable(NodeUnavailableReason::UnsupportedParameters)
    }));
}

#[test]
fn trojan_go_keeps_unsupported_or_conflicting_parameters_unavailable() {
    let source = concat!(
        "trojan-go://secret@proxy.test?type=ws&path=%2Fws#valid\n",
        "trojan-go://secret@proxy.test?encryption=ss%3Baes-128-gcm%3Bprivate-sentinel#dae-encrypted\n",
        "trojan-go://secret@proxy.test?encryption=ss%3Bunknown%3Aprivate-sentinel#unknown-cipher\n",
        "trojan-go://secret@proxy.test?encryption=ss%3Baes-128-gcm%3A#empty-password\n",
        "trojan-go://secret@proxy.test?encryption=#empty-encryption\n",
        "trojan-go://secret@proxy.test?type=grpc&path=first&serviceName=second#conflict\n",
        "trojan-go://secret:unescaped@proxy.test#userinfo\n",
        "trojan-go://secret@proxy.test?security=none#downgrade\n",
        "trojan-go://secret@proxy.test?type=unknown#unknown\n",
        "trojan-go://secret@proxy.test?type=ws&path=%ZZ#invalid-percent"
    );
    let nodes = imports(SubscriptionSourceType::Uri, source);
    assert_eq!(nodes.len(), 10);
    assert!(nodes[0].diagnostic.is_none());
    assert_eq!(
        nodes[0].config.options.transport.as_ref().unwrap().host,
        ["proxy.test"]
    );
    for node in &nodes[1..] {
        assert!(node.diagnostic.is_some());
        assert!(!format!("{:?}", node.diagnostic).contains("private-sentinel"));
    }
}

#[test]
fn provider_uri_defaults_and_hysteria_pin_are_preserved() {
    let pin = "ab".repeat(32);
    let input = format!(
        "vless://11111111-1111-1111-1111-111111111111@proxy.test:443?security=reality&sni=decoy.test&servername=decoy.test&pbk=key&sid=ab&spx=%2F&type=tcp&flow=xtls-rprx-vision&fp=chrome&encryption=none#vision\n\
         vless://11111111-1111-1111-1111-111111111111@proxy.test:443?security=tls&sni=tls.test&type=ws&host=front.test&path=%2Fws&fp=ios&headerType=none&quicSecurity=none&pcs=&serviceName=&insecure=0#ws\n\
         hysteria2://password@proxy.test:443?sni=tls.test&insecure=false&pinSHA256={pin}&mport=10000-14000#hy2"
    );
    let nodes = imports(SubscriptionSourceType::Uri, &input);
    assert!(nodes.iter().all(|node| node.diagnostic.is_none()));
    assert_eq!(
        nodes[0]
            .config
            .options
            .tls
            .as_ref()
            .unwrap()
            .server_name
            .as_deref(),
        Some("decoy.test")
    );
    let ws = nodes[1].config.options.transport.as_ref().unwrap();
    assert_eq!(ws.kind, "ws");
    assert_eq!(ws.host, ["front.test"]);
    assert_eq!(ws.service_name, None);
    let hy2 = &nodes[2];
    assert_eq!(hy2.credential.field("server_ports"), Some("10000-14000"));
    assert_eq!(
        hy2.config
            .options
            .tls
            .as_ref()
            .unwrap()
            .certificate_sha256
            .as_deref(),
        Some(pin.as_str())
    );
    let conflict = input.replace("servername=decoy.test", "servername=other.test");
    assert!(
        imports(SubscriptionSourceType::Uri, &conflict)[0]
            .diagnostic
            .is_some()
    );
    let unsupported_spider = input.replace("spx=%2F", "spx=%2Fcustom");
    assert!(
        imports(SubscriptionSourceType::Uri, &unsupported_spider)[0]
            .diagnostic
            .is_some()
    );
}

#[test]
fn one_bad_or_unknown_node_does_not_discard_good_nodes_or_expose_values() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: good, type: socks5, server: proxy.test, port: 1080}
  - {name: newer-option, type: http, server: proxy.test, port: 80, future-password: never-expose-this-value}
  - {name: unknown-protocol, type: future-protocol, server: proxy.test, port: 443}
  - {name: incomplete, type: vless, server: proxy.test, port: 443}
  - not-a-node
"#,
    );
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    assert_eq!(
        nodes[1].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::UnsupportedParameters)
    );
    let diagnostic = nodes[1].diagnostic.as_ref().unwrap();
    assert_eq!(diagnostic.fields, ["future-password"]);
    assert!(!format!("{diagnostic:?}").contains("never-expose"));
    assert_eq!(
        nodes[2].diagnostic.as_ref().unwrap().code,
        NodeUnavailableReason::UnsupportedProtocol
    );
    assert_eq!(nodes[3].diagnostic.as_ref().unwrap().fields, ["uuid"]);
    assert_eq!(
        nodes[4].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::InvalidNode)
    );
}

#[tokio::test]
async fn conflicting_credential_aliases_are_unavailable_without_discarding_valid_siblings() {
    let source = r#"
proxies:
  - {name: conflict, type: trojan, server: proxy.test, port: 443, password: first-private-value, auth: second-private-value}
  - {name: good, type: trojan, server: proxy.test, port: 443, password: valid-private-value}
  - {name: equal, type: trojan, server: proxy.test, port: 443, password: matching-private-value, auth: matching-private-value}
"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.as_bytes().to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["trojan".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::Clash))
            .await,
        RefreshOutcome::Published { .. }
    ));
    assert_eq!(manager.snapshot().selectable_nodes().count(), 0);
    prepare_imported_nodes(&mut manager).await;
    assert_eq!(manager.snapshot().selectable_nodes().count(), 2);
    let conflict = manager
        .snapshot()
        .nodes
        .values()
        .find(|node| {
            node.config
                .labels
                .get("source.name")
                .is_some_and(|name| name == "conflict")
        })
        .unwrap();
    assert_eq!(
        conflict.state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::InvalidNode)
    );
    let diagnostic = conflict.diagnostic.as_ref().unwrap();
    assert_eq!(diagnostic.fields, ["auth", "password"]);
    let exposed = format!("{:?}", manager.snapshot());
    for secret in [
        "first-private-value",
        "second-private-value",
        "valid-private-value",
        "matching-private-value",
    ] {
        assert!(!exposed.contains(secret));
    }
}

#[test]
fn clash_nested_unknown_options_and_external_providers_are_visible() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxy-providers: {other: {type: http, url: 'https://private.invalid/secret'}}
proxies:
  - {name: good, type: socks5, server: proxy.test, port: 1080}
  - {name: unknown-ws, type: vless, server: proxy.test, port: 443, uuid: test-id, network: ws, ws-opts: {path: /ws, future-option: secret-value}}
"#,
    );
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    assert_eq!(
        nodes[1].diagnostic.as_ref().unwrap().fields,
        ["ws-opts.future-option"]
    );
    assert_eq!(
        nodes[2].diagnostic.as_ref().unwrap().fields,
        ["proxy-providers"]
    );
    assert!(!format!("{:?}", nodes[2].config).contains("private.invalid"));
}

#[test]
fn sip008_accepts_bare_array_and_versioned_envelope() {
    let node = r#"{"remarks":"SS fixture","server":"proxy.test","server_port":8388,"method":"aes-256-gcm","password":"fixture-password"}"#;
    for text in [
        format!("[{node}]"),
        format!(r#"{{"version":1,"servers":[{node}],"bytes_used":100,"bytes_remaining":200}}"#),
    ] {
        let nodes = imports(SubscriptionSourceType::Sip008, &text);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].state, DynamicNodeState::Active);
        assert_eq!(nodes[0].credential.field("cipher"), Some("aes-256-gcm"));
        assert_eq!(
            nodes[0].credential.field("password"),
            Some("fixture-password")
        );
    }
    assert!(
        normalize(
            &config(SubscriptionSourceType::Sip008),
            br#"{"version":99,"servers":[]}"#,
            &BTreeSet::new()
        )
        .is_err()
    );
}

#[test]
fn uri_subscription_handles_common_schemes_percent_encoding_and_base64_lists() {
    let ss = format!(
        "ss://{}@proxy.test:8388#SS",
        base64("aes-256-gcm:fixture-password")
    );
    let source = format!(
        r#"{ss}
vless://test-uuid@proxy.test:443?security=reality&sni=tls.test&pbk=public-key&sid=abcd&type=ws&path=%2Fsocket&host=ws.test#VLESS
trojan://secret%3Avalue@proxy.test:443?sni=tls.test#Trojan
hy2://user:secret@proxy.test:443?obfs=salamander&obfs-password=obfs-secret#HY2
tuic://test-uuid:fixture-password@proxy.test:443?congestion_control=bbr&alpn=h3#TUIC
http://user:p%40ss@proxy.test:8080#HTTP
https://user:secret@proxy.test#HTTPS
socks5://user:secret@proxy.test:1080#SOCKS
"#
    );
    for input in [source.clone(), base64(&source)] {
        let nodes = imports(SubscriptionSourceType::Auto, &input);
        assert_eq!(nodes.len(), 8);
        assert!(nodes.iter().all(|node| node.diagnostic.is_none()));
        assert_eq!(
            nodes[1]
                .config
                .options
                .transport
                .as_ref()
                .unwrap()
                .path
                .as_deref(),
            Some("/socket")
        );
        assert_eq!(
            nodes[1]
                .config
                .options
                .tls
                .as_ref()
                .unwrap()
                .reality
                .as_ref()
                .unwrap()
                .public_key,
            "public-key"
        );
        assert_eq!(nodes[2].credential.field("password"), Some("secret:value"));
        assert_eq!(nodes[3].credential.field("password"), Some("user:secret"));
        assert_eq!(nodes[5].credential.field("password"), Some("p@ss"));
        assert_eq!(nodes[6].config.endpoint.port, 443);
    }
}

#[test]
fn ss_legacy_and_sip002_plugins_remain_lossless() {
    let source = format!(
        "ss://{}#Legacy\nss://{}@proxy.test:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dhost.test#SIP002",
        base64("aes-256-gcm:password@proxy.test:8388"),
        base64("aes-256-gcm:password")
    );
    let nodes = imports(SubscriptionSourceType::Uri, &source);
    assert_eq!(nodes.len(), 2);
    assert!(nodes.iter().all(|node| node.diagnostic.is_none()));
    assert_eq!(nodes[1].credential.field("plugin"), Some("obfs-local"));
    assert_eq!(
        nodes[1].credential.field("plugin_opts"),
        Some("obfs=http;obfs-host=host.test")
    );
}

#[test]
fn shadowsocks_none_and_plain_allow_empty_or_missing_password_but_not_empty_cipher() {
    let clash = r#"proxies:
  - {name: none, type: ss, server: proxy.test, port: 8388, cipher: none}
  - {name: plain, type: ss, server: proxy.test, port: 8388, cipher: plain, password: ''}
  - {name: invalid, type: ss, server: proxy.test, port: 8388, cipher: '', password: ''}
  - {name: encrypted, type: ss, server: proxy.test, port: 8388, cipher: aes-256-gcm}
"#;
    let nodes = imports(SubscriptionSourceType::Clash, clash);
    assert!(nodes[..2].iter().all(|node| node.diagnostic.is_none()));
    assert!(nodes[2..].iter().all(|node| node.diagnostic.is_some()));
    let uri = format!(
        "ss://none@proxy.test:8388#none\nss://plain:@proxy.test:8388#plain\nss://{}@proxy.test:8388#missing\nss://{}@proxy.test:8388#empty",
        base64("aes-256-gcm:"),
        base64(":password"),
    );
    let nodes = imports(SubscriptionSourceType::Uri, &uri);
    assert!(nodes[..2].iter().all(|node| node.diagnostic.is_none()));
    assert!(nodes[2..].iter().all(|node| node.diagnostic.is_some()));
}

#[tokio::test]
async fn clash_udp_defaults_follow_each_protocol_at_admission() {
    let mut nodes = Vec::new();
    for protocol in [
        "socks5",
        "ss",
        "vless",
        "vmess",
        "trojan",
        "anytls",
        "hysteria2",
        "tuic",
    ] {
        for udp in [None, Some(true), Some(false)] {
            let mut node = serde_json::json!({"type":protocol, "name":format!("{protocol}-{udp:?}"), "server":"proxy.test", "port":443});
            if matches!(protocol, "tuic" | "vmess" | "vless") {
                node["uuid"] = "11111111-1111-1111-1111-111111111111".into();
            }
            if matches!(protocol, "ss" | "trojan" | "anytls" | "hysteria2" | "tuic") {
                node["password"] = "test-password".into();
            }
            if protocol == "ss" {
                node["cipher"] = "aes-128-gcm".into();
            }
            if let Some(udp) = udp {
                node["udp"] = udp.into();
            }
            nodes.push(node);
        }
    }
    let source = serde_json::to_vec(&serde_json::json!({"proxies":nodes})).unwrap();
    let registry = crate::AdapterRegistry::native(
        Arc::new(crate::NoTransitCredentials),
        Duration::from_secs(1),
    );
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source)])),
        std::env::temp_dir(),
        registry.available_protocols(),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::Clash))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    assert_eq!(manager.snapshot().selectable_nodes().count(), nodes.len());
    for node in manager.snapshot().selectable_nodes() {
        let name = &node.config.labels["source.name"];
        let expected = name.ends_with("Some(true)")
            || (name.ends_with("None")
                && matches!(node.config.protocol.as_str(), "hysteria2" | "tuic"));
        assert_eq!(
            manager
                .snapshot()
                .validated_adapter(&node.config.id)
                .unwrap()
                .supports_udp(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn http_basic_credentials_follow_source_defaults() {
    for (format, key) in [
        (SubscriptionSourceType::Clash, "proxies"),
        (SubscriptionSourceType::SingBox, "outbounds"),
    ] {
        for user in [None, Some(""), Some("user")] {
            for pass in [None, Some(""), Some("secret")] {
                let mut node = serde_json::json!({"type":"http","server":"proxy.test"});
                match format {
                    SubscriptionSourceType::Clash => {
                        node["port"] = 80.into();
                    }
                    _ => {
                        node["server_port"] = 80.into();
                    }
                }
                if let Some(value) = user {
                    node["username"] = value.into();
                }
                if let Some(value) = pass {
                    node["password"] = value.into();
                }
                let body = serde_json::json!({(key):[node]}).to_string();
                let node = imports(format, &body).remove(0);
                assert!(node.diagnostic.is_none());
                let auth = user == Some("user")
                    && (format == SubscriptionSourceType::SingBox || pass == Some("secret"));
                assert_eq!(node.credential.field("username"), auth.then_some("user"));
                assert_eq!(
                    node.credential.field("password"),
                    auth.then_some(pass.unwrap_or_default())
                );
            }
        }
    }
}

#[test]
fn clash_tuic_preserves_explicit_alpn_and_millisecond_heartbeats() {
    for (options, alpn, heartbeat) in [
        ("", vec!["h3"], None),
        (", alpn: [], heartbeat-interval: 0", vec![], None),
        (
            ", alpn: [custom], heartbeat-interval: -1",
            vec!["custom"],
            None,
        ),
        (", heartbeat-interval: 600", vec!["h3"], Some("600ms")),
    ] {
        let body = format!(
            "proxies:\n - {{name: node, type: tuic, server: proxy.test, port: 443, uuid: test, password: test{options}}}"
        );
        let node = imports(SubscriptionSourceType::Clash, &body).remove(0);
        assert!(node.diagnostic.is_none());
        assert_eq!(node.config.options.tls.unwrap().alpn, alpn);
        assert_eq!(node.credential.field("heartbeat"), heartbeat);
    }
}

#[test]
fn clash_hopping_normalizes_zero_and_fixed_intervals() {
    for (interval, min, max) in [
        ("0", Some("30s"), None),
        ("2", Some("5s"), None),
        ("9", Some("9s"), None),
        ("0-35", Some("30s"), Some("35s")),
    ] {
        let body = format!(
            "proxies:\n - {{name: node, type: hysteria2, server: proxy.test, ports: '2000-2001', hop-interval: '{interval}', password: secret}}"
        );
        let node = imports(SubscriptionSourceType::Clash, &body).remove(0);
        assert!(node.diagnostic.is_none());
        assert_eq!(node.credential.field("hop_interval"), min);
        assert_eq!(node.credential.field("hop_interval_max"), max);
    }
}

#[tokio::test]
async fn clash_hysteria2_accepts_exact_bandwidth_and_port_only_endpoints() {
    let body = br#"proxies:
 - {name: hop, type: hysteria2, server: proxy.test, ports: '8444-8443/444,444', hop-interval: '12-1', up: 10 Mbps, down: 125 Kbps, password: fixture}
 - {name: invalid, type: hysteria2, server: proxy.test, ports: '65536', password: fixture}
"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(body.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["hysteria2".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::Clash))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(nodes.len(), 1);
    let node = nodes[0];
    assert_eq!(node.config.endpoint.port, 8443);
    assert_eq!(
        node.credential.field("server_ports"),
        Some("8443-8444,444,444")
    );
    assert_eq!(node.credential.field("hop_interval"), Some("5s"));
    assert_eq!(node.credential.field("hop_interval_max"), Some("12s"));
    assert_eq!(node.credential.field("up_mbps"), Some("10"));
    assert_eq!(
        node.credential.field("down_bytes_per_second"),
        Some("15625")
    );
    assert_eq!(clash_bytes_per_second("2 MBps"), Some(2_000_000));
    assert_eq!(clash_bytes_per_second("9bps"), Some(1));
    assert_eq!(clash_bytes_per_second("10"), Some(1_250_000));
    assert_eq!(clash_bytes_per_second("12.5 Mbps"), None);
    assert_eq!(clash_bytes_per_second("100000000000000000000 GBps"), None);
}

#[test]
fn vmess_json_share_retains_authentication_tls_and_transport() {
    let payload = r#"{"v":"2","ps":"VMess","add":"proxy.test","port":"443","id":"fixture-uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.test","path":"/ws","tls":"tls","sni":"tls.test","alpn":"h2,http/1.1","fp":"chrome"}"#;
    let nodes = imports(
        SubscriptionSourceType::Uri,
        &format!("vmess://{}", base64(payload)),
    );
    let node = &nodes[0];
    assert!(node.diagnostic.is_none());
    assert_eq!(node.credential.field("uuid"), Some("fixture-uuid"));
    assert_eq!(node.credential.field("alter_id"), Some("0"));
    assert_eq!(
        node.config.options.transport.as_ref().unwrap().host,
        ["ws.test"]
    );
    assert_eq!(
        node.config
            .options
            .tls
            .as_ref()
            .unwrap()
            .server_name
            .as_deref(),
        Some("tls.test")
    );
}

#[test]
fn vmess_json_grpc_share_uses_path_only_as_the_service_name() {
    let payload = r#"{"v":"2","ps":"VMess","add":"proxy.test","port":"443","id":"00000000-0000-0000-0000-000000000000","aid":"0","net":"grpc","type":"none","path":"custom.service"}"#;
    let nodes = imports(
        SubscriptionSourceType::Uri,
        &format!("vmess://{}", base64(payload)),
    );
    let node = &nodes[0];
    assert!(node.diagnostic.is_none());
    let transport = node.config.options.transport.as_ref().unwrap();
    assert_eq!(transport.service_name.as_deref(), Some("custom.service"));
    assert!(transport.path.is_none());
    assert!(
        crate::AdapterRegistry::native(
            Arc::new(crate::NoTransitCredentials),
            std::time::Duration::from_secs(1),
        )
        .build_with_credential(
            &node.config,
            &crate::TransitCredential::new(node.credential.fields()),
        )
        .is_ok()
    );
}

#[test]
fn unknown_uri_options_are_explicit_and_do_not_poison_other_lines() {
    let nodes = imports(
        SubscriptionSourceType::Uri,
        "socks5://proxy.test:1080\nvless://uuid@proxy.test:443?future_secret=do-not-print\nnot-a-uri",
    );
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    let diagnostic = nodes[1].diagnostic.as_ref().unwrap();
    assert_eq!(diagnostic.fields, ["query.future_secret"]);
    assert!(!format!("{diagnostic:?}").contains("do-not-print"));
    assert_eq!(
        nodes[2].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::InvalidNode)
    );
}

#[test]
fn sing_box_outbound_keeps_one_authoritative_secret_document() {
    let source = r#"{"outbounds":[{"type":"vless","tag":"vless-ws","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"tls.test","insecure":false,"alpn":["h2"],"utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"test-key","short_id":"ab"}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"ws.test"}},"multiplex":{"enabled":true,"protocol":"h2mux","padding":true},"connect_timeout":"10s"}]}"#;
    let nodes = imports(SubscriptionSourceType::SingBox, source);
    let node = &nodes[0];
    assert_eq!(
        node.diagnostic.as_ref().unwrap().code,
        NodeUnavailableReason::AdapterUnavailable
    );
    let outbound: Value =
        serde_json::from_str(node.credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(outbound["uuid"], "fixture-uuid");
    assert_eq!(outbound["connect_timeout"], "10s");
    assert_eq!(outbound["tls"]["reality"]["short_id"], "ab");
    assert_eq!(outbound["transport"]["headers"]["Host"], "ws.test");
    assert_eq!(outbound["multiplex"]["padding"], true);
    assert_eq!(node.config.options, TransitOptions::default());
    assert_eq!(node.credential.fields().len(), 1);
    assert!(!format!("{:?}", node.credential).contains("fixture-uuid"));
}

#[test]
fn unknown_sing_box_fields_are_kept_for_exact_engine_validation() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[{"type":"socks","tag":"good","server":"proxy.test","server_port":1080},{"type":"http","tag":"bad","server":"proxy.test","server_port":80,"tls":{"enabled":true,"future_secret":"secret"}}]}"#,
    );
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].config.protocol, "socks5");
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    assert_eq!(
        nodes[1].diagnostic.as_ref().unwrap().code,
        NodeUnavailableReason::AdapterUnavailable
    );
    let raw: Value =
        serde_json::from_str(nodes[1].credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(raw["tls"]["future_secret"], "secret");
    assert_eq!(nodes[1].config.options, TransitOptions::default());
}

#[tokio::test]
async fn sing_box_original_is_retained_after_preparation_failure_and_cache_restore() {
    let directory = temp_directory("sing-box-original");
    let mut config = config(SubscriptionSourceType::SingBox);
    config.cache = Some(pathchord_policy::SubscriptionCache {
        path: "provider.snapshot".to_owned(),
        max_age_seconds: 3600,
    });
    let source = serde_json::json!({
        "outbounds": [{
            "type": "vmess", "tag": "original", "server": "proxy.test", "server_port": 443,
            "uuid": "04ad65eb-ef04-4ba2-b089-6c1a4d51b4d0",
            "tls": {"enabled": true, "utls": {"enabled": true, "fingerprint": "random"}}
        }]
    });
    let available = BTreeSet::from(["vmess".to_owned()]);
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(
            serde_json::to_vec(&source).unwrap()
        )])),
        &directory,
        available.clone(),
    );
    assert!(matches!(
        manager.refresh(&config).await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let mut restored =
        SubscriptionManager::new(Arc::new(ScriptedFetcher::new([])), &directory, available);
    assert!(matches!(
        restored.load_cache(&config).await.unwrap(),
        CacheLoadOutcome::Loaded { .. }
    ));
    prepare_imported_nodes(&mut restored).await;
    for snapshot in [manager.snapshot(), restored.snapshot()] {
        let node = snapshot.nodes.values().next().unwrap();
        assert_eq!(
            node.state,
            DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
        );
        let original: Value =
            serde_json::from_str(node.credential().original_sing_box_outbound().unwrap()).unwrap();
        assert_eq!(original, source["outbounds"][0]);
        assert!(!format!("{:?}", node.credential()).contains(original["uuid"].as_str().unwrap()));
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn sing_box_proxy_chain_options_remain_unavailable_without_a_native_chain_runtime() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
          {"type":"socks","tag":"base","server":"proxy.test","server_port":1080},
          {"type":"socks","tag":"detoured","server":"proxy.test","server_port":1081,"detour":"base"},
          {"type":"http","tag":"routed","server":"proxy.test","server_port":8080,"route":{"final":"base"}}
        ]}"#,
    );
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    for node in &nodes[1..] {
        assert_eq!(
            node.state,
            DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
        );
        assert!(node.credential.field("sing_box_outbound").is_some());
        assert_eq!(node.config.options, TransitOptions::default());
        assert!(!format!("{:?}", node.credential).contains("proxy.test"));
    }
}

#[test]
fn simple_sing_box_socks_node_uses_the_native_adapter() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[{"type":"socks","server":"proxy.test","server_port":1080}]}"#,
        &BTreeSet::from(["socks5".to_owned()]),
    )
    .unwrap();
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    assert!(nodes[0].credential.field("sing_box_outbound").is_none());
}

#[test]
fn sing_box_preserves_tcp_only_nodes_without_enabling_udp() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
          {"type":"socks","tag":"socket","server":"proxy.test","server_port":1080,"network":"tcp"},
          {"type":"shadowsocks","tag":"ss","server":"proxy.test","server_port":8388,"method":"aes-128-gcm","password":"fixture","network":["tcp"]},
          {"type":"socks","tag":"udp-only","server":"proxy.test","server_port":1080,"network":"udp"}
        ]}"#,
    );
    for node in &nodes[..2] {
        assert!(node.diagnostic.is_none());
        assert_eq!(node.config.options.udp, Some(false));
    }
    assert!(nodes[2].diagnostic.is_some());
    assert!(nodes[2].credential.field("sing_box_outbound").is_some());
}

#[test]
fn sing_box_vmess_preserves_security_defaults_on_tls() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
          {"type":"vmess","tag":"implicit","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","tls":{"enabled":true}},
          {"type":"vmess","tag":"auto","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","security":"auto","tls":{"enabled":true}},
          {"type":"vmess","tag":"explicit","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","security":"aes-128-gcm","tls":{"enabled":true}},
          {"type":"vmess","tag":"plain","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","security":"auto"}
        ]}"#,
    );
    assert!(nodes.iter().all(|node| node.diagnostic.is_none()));
    assert_eq!(nodes[0].credential.field("security"), Some("zero"));
    assert_eq!(nodes[1].credential.field("security"), Some("zero"));
    assert_eq!(nodes[2].credential.field("security"), Some("aes-128-gcm"));
    assert_eq!(
        nodes[3].credential.field("security"),
        Some(crate::vmess::sing_box_default_security(false))
    );
}

#[test]
fn sing_box_hysteria2_preserves_fixed_hopping() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
          {"type":"hysteria2","tag":"closed","server":"proxy.test","server_ports":["2045:2046","2040:2042"],"hop_interval":"7s","password":"fixture","tls":{"enabled":true}},
          {"type":"hysteria2","tag":"weighted","server":"proxy.test","server_ports":["2040:2042","2042:2045"],"password":"fixture","tls":{"enabled":true}},
          {"type":"hysteria2","tag":"random","server":"proxy.test","server_ports":"2040:2042","hop_interval":"7s","hop_interval_max":"10s","password":"fixture","tls":{"enabled":true}}
        ]}"#,
    );
    assert!(nodes[0].diagnostic.is_none());
    assert_eq!(nodes[0].config.endpoint.port, 2040);
    assert_eq!(
        nodes[0].credential.field("server_ports"),
        Some("2040-2042,2045-2046")
    );
    assert_eq!(nodes[0].credential.field("hop_interval"), Some("7s"));
    for node in &nodes[1..] {
        assert!(node.diagnostic.is_some());
        assert!(node.credential.field("sing_box_outbound").is_some());
    }
}

#[tokio::test]
async fn sing_box_socks_udp_over_tcp_versions_are_preserved() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
          {"type":"socks","tag":"default","server":"proxy.test","server_port":1080,"udp_over_tcp":true},
          {"type":"socks","tag":"v1","server":"proxy.test","server_port":1080,"udp_over_tcp":{"enabled":true,"version":1}},
          {"type":"socks","tag":"v2","server":"proxy.test","server_port":1080,"udp_over_tcp":{"enabled":true,"version":2}},
          {"type":"socks","tag":"disabled","server":"proxy.test","server_port":1080,"udp_over_tcp":{"enabled":false,"version":1}},
          {"type":"socks","tag":"invalid","server":"proxy.test","server_port":1080,"udp_over_tcp":{"enabled":true,"version":3}}
        ]}"#,
    );
    assert_eq!(nodes.len(), 5);
    for (node, expected) in nodes.iter().take(4).zip([Some(2), Some(1), Some(2), None]) {
        assert!(node.diagnostic.is_none());
        assert_eq!(node.config.options.udp_over_tcp, expected);
        assert!(node.credential.field("sing_box_outbound").is_none());
    }
    assert_eq!(
        nodes[4].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
    assert!(nodes[4].credential.field("sing_box_outbound").is_some());

    let source = br#"{"outbounds":[{"type":"socks","server":"proxy.test","server_port":1080,"udp_over_tcp":{"enabled":true,"version":2}}]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["socks5".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    assert_eq!(manager.snapshot().selectable_nodes().count(), 0);
    prepare_imported_nodes(&mut manager).await;
    let node = manager.snapshot().selectable_nodes().next().unwrap();
    assert_eq!(node.config.options.udp_over_tcp, Some(2));
    assert!(
        manager
            .snapshot()
            .validated_adapter(&node.config.id)
            .unwrap()
            .supports_udp()
    );
}

#[tokio::test]
async fn shadowsocks_udp_over_tcp_versions_survive_import_and_preparation() {
    let source = br#"{"outbounds":[
      {"type":"shadowsocks","tag":"v2","server":"proxy.test","server_port":8388,"method":"aes-128-gcm","password":"fixture-password","udp_over_tcp":true},
      {"type":"shadowsocks","tag":"v1","server":"proxy.test","server_port":8388,"method":"aes-128-gcm","password":"fixture-password","udp_over_tcp":{"enabled":true,"version":1}}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["ss".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(nodes.len(), 2);
    for node in nodes {
        let expected = if node.config.labels["source.name"] == "v1" {
            1
        } else {
            2
        };
        assert_eq!(node.config.options.udp_over_tcp, Some(expected));
        assert!(
            manager
                .snapshot()
                .validated_adapter(&node.config.id)
                .unwrap()
                .supports_udp()
        );
    }
    let clash = imports(
        SubscriptionSourceType::Clash,
        "proxies:\n - {name: legacy, type: ss, server: proxy.test, port: 8388, cipher: aes-128-gcm, password: fixture, udp: true, udp-over-tcp: true}\n",
    );
    assert!(clash[0].diagnostic.is_none());
    assert_eq!(clash[0].config.options.udp_over_tcp, Some(1));
}

#[tokio::test]
async fn tuic_udp_over_stream_is_prepared_and_conflicts_are_unavailable() {
    let source = br#"{"outbounds":[
      {"type":"tuic","tag":"valid","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"fixture-password","udp_over_stream":true},
      {"type":"tuic","tag":"conflict","server":"proxy.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"fixture-password","udp_over_stream":true,"udp_relay_mode":"native"}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["tuic".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].config.labels["source.name"], "valid");
    assert_eq!(nodes[0].credential.field("udp_over_stream"), Some("true"));
    assert!(
        manager
            .snapshot()
            .validated_adapter(&nodes[0].config.id)
            .unwrap()
            .supports_udp()
    );
    assert!(
        manager
            .snapshot()
            .nodes
            .values()
            .any(|node| node.config.labels["source.name"] == "conflict"
                && matches!(node.state, DynamicNodeState::Unavailable(_)))
    );
}

#[tokio::test]
async fn hysteria2_download_and_upload_rates_are_imported_and_prepared() {
    let source = br#"{"outbounds":[
      {"type":"hysteria2","tag":"down","server":"proxy.test","server_port":443,"password":"fixture-password","down_mbps":7},
      {"type":"hysteria2","tag":"up","server":"proxy.test","server_port":443,"password":"fixture-password","up_mbps":4}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["hysteria2".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(nodes.len(), 2);
    let down = nodes
        .iter()
        .find(|node| node.config.labels["source.name"] == "down")
        .unwrap();
    let up = nodes
        .iter()
        .find(|node| node.config.labels["source.name"] == "up")
        .unwrap();
    assert_eq!(down.credential.field("down_mbps"), Some("7"));
    assert_eq!(up.credential.field("up_mbps"), Some("4"));
}

#[tokio::test]
async fn sing_box_gecko_sizes_are_preserved_and_invalid_ranges_are_unavailable() {
    let source = br#"{"outbounds":[
      {"type":"hysteria2","tag":"valid","server":"proxy.test","server_port":443,"password":"fixture","obfs":{"type":"gecko","password":"fixture-obfs","min_packet_size":700,"max_packet_size":2048}},
      {"type":"hysteria2","tag":"invalid","server":"proxy.test","server_port":443,"password":"fixture","obfs":{"type":"gecko","password":"fixture-obfs","min_packet_size":1401,"max_packet_size":1400}},
      {"type":"hysteria2","tag":"wrong-type","server":"proxy.test","server_port":443,"password":"fixture","obfs":{"type":"salamander","password":"fixture-obfs","min_packet_size":700}}
    ]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["hysteria2".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let nodes: Vec<_> = manager.snapshot().selectable_nodes().collect();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].config.labels["source.name"], "valid");
    assert_eq!(
        nodes[0].credential.field("gecko_min_packet_size"),
        Some("700")
    );
    assert_eq!(
        nodes[0].credential.field("gecko_max_packet_size"),
        Some("2048")
    );
}

#[test]
fn clash_socks_udp_over_tcp_defaults_to_version_one() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - {name: default, type: socks5, server: proxy.test, port: 1080, udp: true, udp-over-tcp: true}
  - {name: v2, type: socks5, server: proxy.test, port: 1080, udp: true, udp-over-tcp: true, udp-over-tcp-version: 2}
  - {name: invalid, type: socks5, server: proxy.test, port: 1080, udp-over-tcp-version: 2}
"#,
    );
    assert_eq!(nodes[0].config.options.udp_over_tcp, Some(1));
    assert_eq!(nodes[1].config.options.udp_over_tcp, Some(2));
    assert!(nodes[0].diagnostic.is_none() && nodes[1].diagnostic.is_none());
    assert_eq!(
        nodes[2].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::InvalidNode)
    );
}

#[tokio::test]
async fn sing_box_http_request_path_stays_private_and_is_prepared() {
    let source = br#"{"outbounds":[{"type":"http","tag":"proxy","server":"proxy.test","server_port":8080,"path":"/tunnel?token=private-path-sentinel"}]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        std::env::temp_dir(),
        BTreeSet::from(["http".into()]),
    );
    assert!(matches!(
        manager
            .refresh(&config(SubscriptionSourceType::SingBox))
            .await,
        RefreshOutcome::Published { .. }
    ));
    prepare_imported_nodes(&mut manager).await;
    let node = manager.snapshot().selectable_nodes().next().unwrap();
    assert_eq!(
        node.credential.field("http_path"),
        Some("/tunnel?token=private-path-sentinel")
    );
    assert!(
        !serde_json::to_string(&node.config)
            .unwrap()
            .contains("private-path-sentinel")
    );
    assert!(!format!("{:?}", node.credential).contains("private-path-sentinel"));
}

#[test]
fn sing_box_policy_outbounds_do_not_create_nodes_or_direct_bypasses() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"},{"type":"selector","tag":"pick","outbounds":["node","direct"]},{"type":"urltest","tag":"test","outbounds":["node"]},{"type":"socks","tag":"node","server":"proxy.test","server_port":1080}]}"#,
        &BTreeSet::from(["direct".to_owned(), "socks5".to_owned()]),
    ).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].config.protocol, "socks5");
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
}

#[test]
fn skipped_sing_box_groups_preserve_existing_duplicate_node_ids() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[{"type":"selector","tag":"same","outbounds":["same"]},{"type":"socks","tag":"same","server":"proxy.test","server_port":1080},{"type":"socks","tag":"same","server":"proxy.test","server_port":1081}]}"#,
        &BTreeSet::from(["socks5".to_owned()]),
    ).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].config.id.as_str(), "fixture-same-2");
    assert_eq!(nodes[1].config.id.as_str(), "fixture-same-3");
}

#[test]
fn sing_box_vless_packet_encoding_preserves_default_and_explicit_empty() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[
          {"type":"vless","tag":"default","server":"proxy.test","server_port":443,"uuid":"fixture"},
          {"type":"vless","tag":"plain","server":"proxy.test","server_port":443,"uuid":"fixture","packet_encoding":""},
          {"type":"vless","tag":"vision","server":"proxy.test","server_port":443,"uuid":"fixture","flow":"xtls-rprx-vision","packet_encoding":""}
        ]}"#,
        &BTreeSet::from(["vless".to_owned()]),
    ).unwrap();
    assert_eq!(
        nodes[0].config.options.packet_encoding.as_deref(),
        Some("xudp")
    );
    assert_eq!(nodes[1].config.options.packet_encoding, None);
    assert_eq!(
        nodes[2].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
}

#[test]
fn sing_box_plain_trojan_is_not_silently_upgraded_to_tls() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[{"type":"trojan","server":"proxy.test","server_port":443,"password":"fixture"}]}"#,
        &BTreeSet::from(["trojan".to_owned()]),
    ).unwrap();
    assert_eq!(
        nodes[0].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
}

#[tokio::test]
async fn sing_box_private_fallback_remains_unavailable_after_cache_reload() {
    let directory = temp_directory("sing-box-cache");
    let mut config = config(SubscriptionSourceType::SingBox);
    config.cache = Some(pathchord_policy::SubscriptionCache {
        path: "cache.json".into(),
        max_age_seconds: 3600,
    });
    let available = BTreeSet::from(["socks5".to_owned(), "http".to_owned()]);
    let document = br#"{"outbounds":[{"type":"socks","tag":"native","server":"proxy.test","server_port":1080},{"type":"http","tag":"unknown","server":"proxy.test","server_port":80,"future_option":"secret"}]}"#;
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(document.to_vec())])),
        &directory,
        available.clone(),
    );
    assert!(matches!(
        manager.refresh(&config).await,
        RefreshOutcome::Published { .. }
    ));
    let mut restored =
        SubscriptionManager::new(Arc::new(ScriptedFetcher::new([])), &directory, available);
    assert!(matches!(
        restored.load_cache(&config).await.unwrap(),
        CacheLoadOutcome::Loaded { .. }
    ));
    assert_eq!(restored.snapshot().selectable_nodes().count(), 0);
    assert!(restored.snapshot().nodes.values().any(|node| {
        node.config.labels["source.name"] == "native" && node.state == DynamicNodeState::Pending
    }));
    prepare_imported_nodes(&mut restored).await;
    let states: BTreeMap<_, _> = restored
        .snapshot()
        .nodes
        .values()
        .map(|node| (node.config.labels["source.name"].as_str(), node.state))
        .collect();
    assert_eq!(states["native"], DynamicNodeState::Active);
    assert_eq!(
        states["unknown"],
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn sing_box_native_nodes_preserve_supported_options_and_unknown_siblings() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[
          {"type":"vless","tag":"reality","server":"proxy.test","server_port":443,"uuid":"6cbf3f72-3417-4922-bde6-67820d041f25","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"decoy.test","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"fixture-key","short_id":"ab"}}},
          {"type":"vmess","tag":"ws","server":"proxy.test","server_port":443,"uuid":"fixture","security":"aes-128-gcm","transport":{"type":"ws","path":"/ws","headers":{"Host":["host.test"]},"max_early_data":1024,"early_data_header_name":"Sec-WebSocket-Protocol"}},
          {"type":"http","tag":"unknown","server":"proxy.test","server_port":80,"future_secret":"never-print"}
        ]}"#,
        &BTreeSet::from(["vless".to_owned(), "vmess".to_owned(), "http".to_owned()]),
    ).unwrap();
    assert_eq!(nodes[0].state, DynamicNodeState::Active);
    assert_eq!(nodes[0].credential.field("flow"), Some("xtls-rprx-vision"));
    let tls = nodes[0].config.options.tls.as_ref().unwrap();
    assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
    assert_eq!(tls.reality.as_ref().unwrap().short_id, "ab");
    assert_eq!(nodes[1].state, DynamicNodeState::Active);
    let transport = nodes[1].config.options.transport.as_ref().unwrap();
    assert_eq!(transport.max_early_data, Some(1024));
    assert_eq!(transport.headers["Host"], "host.test");
    assert!(nodes[1].credential.field("sing_box_outbound").is_none());
    assert_eq!(
        nodes[2].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
    assert!(nodes[2].credential.field("sing_box_outbound").is_some());
    assert!(!format!("{:?}", nodes[2].credential).contains("never-print"));
}

#[test]
fn sing_box_multiple_header_values_remain_unavailable() {
    let nodes = normalize(
        &config(SubscriptionSourceType::SingBox),
        br#"{"outbounds":[{"type":"vless","server":"proxy.test","server_port":443,"uuid":"fixture","transport":{"type":"ws","headers":{"X-Example":["one","two"]}}}]}"#,
        &BTreeSet::from(["vless".to_owned()]),
    ).unwrap();
    assert_eq!(
        nodes[0].state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
    );
    assert!(nodes[0].credential.field("sing_box_outbound").is_some());
}

#[test]
fn sing_box_wireguard_endpoints_and_outbounds_are_imported_together_losslessly() {
    let source = r#"{
      "endpoints":[{"type":"wireguard","tag":"wg","system":false,"address":["10.0.0.2/32"],"private_key":"fixture-private-key","peers":[{"address":"wg.test","port":51820,"public_key":"fixture-public-key","allowed_ips":["0.0.0.0/0"]}]}],
      "outbounds":[{"type":"vless","tag":"vless","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","tls":{"enabled":true,"min_version":"1.3","future_engine_flag":true},"transport":{"type":"grpc","service_name":"service","permit_without_stream":true}}]
    }"#;
    let nodes = imports(SubscriptionSourceType::Auto, source);
    assert_eq!(nodes.len(), 2);
    assert!(nodes.iter().all(|node| {
        node.diagnostic
            .as_ref()
            .is_some_and(|d| d.code == NodeUnavailableReason::AdapterUnavailable)
    }));
    let wg = nodes
        .iter()
        .find(|node| node.config.protocol == "wireguard")
        .unwrap();
    assert_eq!(wg.config.endpoint.host, "wg.test");
    assert_eq!(wg.config.endpoint.port, 51820);
    let raw: Value =
        serde_json::from_str(wg.credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(raw["private_key"], "fixture-private-key");
    assert_eq!(raw["peers"][0]["allowed_ips"][0], "0.0.0.0/0");
    let node = nodes
        .iter()
        .find(|node| node.config.protocol == "vless")
        .unwrap();
    let raw: Value =
        serde_json::from_str(node.credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(raw["tls"]["min_version"], "1.3");
    assert_eq!(raw["tls"]["future_engine_flag"], true);
    assert_eq!(raw["transport"]["permit_without_stream"], true);
    let only_endpoints = r#"{"endpoints":[{"type":"wireguard","system":false,"address":["10.0.0.2/32"],"private_key":"private","peers":[{"address":"wg.test","port":51820,"public_key":"public","allowed_ips":["0.0.0.0/0"]}]}]}"#;
    assert_eq!(
        imports(SubscriptionSourceType::Auto, only_endpoints)[0]
            .config
            .protocol,
        "wireguard"
    );
}

#[test]
fn sing_box_secret_transport_headers_remain_in_the_private_raw_outbound() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[{"type":"vless","server":"proxy.test","server_port":443,"uuid":"fixture-uuid","transport":{"type":"ws","path":"/ws","headers":{"Authorization":"private-header-value","Host":"ws.test"}}}]}"#,
    );
    let node = &nodes[0];
    assert_eq!(
        node.diagnostic.as_ref().unwrap().code,
        NodeUnavailableReason::AdapterUnavailable
    );
    let outbound: Value =
        serde_json::from_str(node.credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(
        outbound["transport"]["headers"]["Authorization"],
        "private-header-value"
    );
    assert_eq!(node.config.options, TransitOptions::default());
    assert!(!format!("{:?}", node.config).contains("private-header-value"));
    assert!(!format!("{:?}", node.credential).contains("private-header-value"));
}

#[test]
fn sing_box_socks_versions_and_snell_documents_align_with_engine_protocols() {
    let nodes = imports(
        SubscriptionSourceType::SingBox,
        r#"{"outbounds":[
      {"type":"socks","tag":"v4","server":"proxy.test","server_port":1080,"version":"4"},
      {"type":"socks","tag":"v4a","server":"proxy.test","server_port":1080,"version":"4a"},
      {"type":"socks","tag":"v5","server":"proxy.test","server_port":1080,"version":"5"},
      {"type":"snell","tag":"snell4","server":"proxy.test","server_port":443,"version":4,"psk":"fixture-psk"},
      {"type":"snell","tag":"snell6","server":"proxy.test","server_port":443,"version":6,"userkey":"fixture-userkey"}
    ]}"#,
    );
    let protocols: Vec<_> = nodes
        .iter()
        .map(|node| node.config.protocol.as_str())
        .collect();
    assert_eq!(protocols, ["socks4", "socks4a", "socks5", "snell", "snell"]);
    assert_eq!(nodes[2].state, DynamicNodeState::Active);
    for index in [0, 1, 3, 4] {
        assert_eq!(
            nodes[index].state,
            DynamicNodeState::Unavailable(NodeUnavailableReason::AdapterUnavailable)
        );
        assert_eq!(
            nodes[index].diagnostic.as_ref().unwrap().code,
            NodeUnavailableReason::AdapterUnavailable
        );
    }
    let raw: Value =
        serde_json::from_str(nodes[3].credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(raw["version"], 4);
    assert_eq!(raw["psk"], "fixture-psk");
    let raw: Value =
        serde_json::from_str(nodes[4].credential.field("sing_box_outbound").unwrap()).unwrap();
    assert_eq!(raw["version"], 6);
    assert_eq!(raw["userkey"], "fixture-userkey");
    assert_eq!(nodes[4].config.options, TransitOptions::default());
}

#[test]
fn clash_snell_preserves_psk_userkey_and_version_without_ignoring_other_options() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"proxies:
      - {name: v4, type: snell, server: proxy.test, port: 443, version: 4, psk: fixture-psk}
      - {name: v6, type: snell, server: proxy.test, port: 443, version: 6, psk: fixture-psk}
      - {name: key, type: snell, server: proxy.test, port: 443, version: 6, userkey: fixture-userkey}
      - {name: unknown, type: snell, server: proxy.test, port: 443, version: 4, psk: fixture-psk, future-option: true}
    "#,
    );
    assert!(
        nodes[..3]
            .iter()
            .all(|node| node.state == DynamicNodeState::Active)
    );
    assert_eq!(nodes[0].credential.field("psk"), Some("fixture-psk"));
    assert_eq!(nodes[1].credential.field("version"), Some("6"));
    assert_eq!(
        nodes[2].credential.field("userkey"),
        Some("fixture-userkey")
    );
    assert_eq!(
        nodes[3].diagnostic.as_ref().unwrap().fields,
        ["future-option"]
    );
}

#[test]
fn surge_quantumult_and_loon_node_lists_normalize_authentication_and_tls() {
    let fixtures = [
        (
            SubscriptionSourceType::Surge,
            "[General]\nloglevel = info\n[Proxy]\nSecure = http, proxy.test, 443, username=user, password=pass, tls=true, sni=tls.test, skip-cert-verify=true\n[Rule]\nFINAL,DIRECT",
        ),
        (
            SubscriptionSourceType::Quantumult,
            "[server_local]\nhttp=proxy.test:443, username=user, password=pass, over-tls=true, tls-host=tls.test, tls-verification=false, tag=Secure",
        ),
        (
            SubscriptionSourceType::Loon,
            "[Proxy]\nSS = Shadowsocks, proxy.test, 8388, aes-256-gcm, \"fixture-password\"",
        ),
    ];
    for (format, text) in fixtures {
        let nodes = imports(format, text);
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].diagnostic.is_none(), "{:?}", nodes[0].diagnostic);
        if format != SubscriptionSourceType::Loon {
            assert_eq!(nodes[0].config.protocol, "https");
            assert_eq!(nodes[0].credential.field("username"), Some("user"));
            assert!(nodes[0].config.options.tls.as_ref().unwrap().insecure);
        } else {
            assert_eq!(nodes[0].credential.field("cipher"), Some("aes-256-gcm"));
        }
    }
}

#[test]
fn auto_detects_loon_positional_credentials_in_sections_and_bare_lists() {
    let list = r#"SS = Shadowsocks, proxy.test, 8388, aes-256-gcm, "fixture-password""#;
    for body in [
        list.to_owned(),
        format!("[Proxy]\n{list}\n[Rule]\nFINAL,DIRECT"),
    ] {
        let nodes = imports(SubscriptionSourceType::Auto, &body);
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].diagnostic.is_none());
        assert_eq!(nodes[0].config.labels["source.format"], "loon");
        assert_eq!(nodes[0].credential.field("cipher"), Some("aes-256-gcm"));
        assert_eq!(
            nodes[0].credential.field("password"),
            Some("fixture-password")
        );
    }
}

#[test]
fn auto_detects_node_lists_with_urls_in_credentials_or_comments() {
    for (body, format, password) in [
        (
            "SS = Shadowsocks, proxy.test, 8388, aes-256-gcm, https://example.test/",
            "loon",
            "https://example.test/",
        ),
        (
            "# https://example.test/list\nNode = http, proxy.test, 80, username=user, password=pass",
            "surge",
            "pass",
        ),
    ] {
        let nodes = imports(SubscriptionSourceType::Auto, body);
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].diagnostic.is_none());
        assert_eq!(nodes[0].config.labels["source.format"], format);
        assert_eq!(nodes[0].credential.field("password"), Some(password));
    }
}

#[test]
fn line_formats_preserve_loon_positional_credentials_and_obfs_plugin_parameters() {
    let nodes = imports(
        SubscriptionSourceType::Loon,
        "[Proxy]\nHTTP = Http, proxy.test, 8080, user, pass\nTrojan = Trojan, proxy.test, 443, fixture-password",
    );
    assert!(nodes.iter().all(|node| node.diagnostic.is_none()));
    assert_eq!(nodes[0].credential.field("username"), Some("user"));
    assert_eq!(nodes[0].credential.field("password"), Some("pass"));
    assert_eq!(
        nodes[1].credential.field("password"),
        Some("fixture-password")
    );
    let nodes = imports(
        SubscriptionSourceType::Quantumult,
        "shadowsocks=proxy.test:8388, method=aes-256-gcm, password=fixture-password, obfs=http, obfs-host=obfs.test, tag=SS",
    );
    assert!(nodes[0].diagnostic.is_none());
    assert_eq!(nodes[0].credential.field("plugin"), Some("obfs-local"));
    assert_eq!(
        nodes[0].credential.field("plugin_opts"),
        Some("obfs=http;obfs-host=obfs.test")
    );
}

#[test]
fn malformed_documents_are_rejected_instead_of_publishing_an_empty_snapshot() {
    for (format, source) in [
        (SubscriptionSourceType::Clash, "not: [closed"),
        (SubscriptionSourceType::Sip008, "{invalid}"),
        (
            SubscriptionSourceType::SingBox,
            r#"{"outbounds":"not-a-list"}"#,
        ),
        (
            SubscriptionSourceType::Auto,
            "not a recognized subscription document",
        ),
        (SubscriptionSourceType::Uri, "not-base64"),
    ] {
        assert!(normalize(&config(format), source.as_bytes(), &BTreeSet::new()).is_err());
    }
}

#[test]
fn auto_detects_each_document_family() {
    for text in [
        "proxies: [{name: test, type: socks5, server: proxy.test, port: 1080}]",
        r#"{"version":1,"servers":[{"server":"proxy.test","server_port":8388,"method":"aes-256-gcm","password":"secret"}]}"#,
        r#"{"outbounds":[{"type":"socks","server":"proxy.test","server_port":1080}]}"#,
        "[Proxy]\nProxy = socks5, proxy.test, 1080",
        "[server_local]\nsocks5=proxy.test:1080, tag=Proxy",
        "socks5://proxy.test:1080",
    ] {
        let nodes = imports(SubscriptionSourceType::Auto, text);
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].diagnostic.is_none());
    }
}

#[test]
fn auto_recognizes_clash_provider_only_documents() {
    for text in [
        r#"{"proxy-providers":{"provider":{"type":"http","url":"https://provider.test/nodes"}}}"#,
        "{proxy-providers: {provider: {type: http, url: 'https://provider.test/nodes'}}}",
        "'proxy-providers': {provider: {type: http, url: 'https://provider.test/nodes'}}",
    ] {
        let (format, nodes) = detect(text.as_bytes()).unwrap();
        assert_eq!(format, "clash");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "provider");
    }
    let malformed = br#"{"proxy-providers":{"provider":{"url":"https://provider.test/nodes"}"#;
    assert!(matches!(
        detect(malformed),
        Err(SubscriptionError::MalformedDocument { format: "clash" })
    ));
}

#[test]
fn secret_http_headers_are_not_published_in_typed_options() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
  - name: secret-header
    type: vless
    server: proxy.test
    port: 443
    uuid: fixture-uuid
    network: ws
    ws-opts:
      headers: {Host: ws.test, Authorization: secret-bearer-value, Cookie: private-cookie}
"#,
    );
    let node = &nodes[0];
    assert_eq!(
        node.state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::UnsupportedParameters)
    );
    assert_eq!(
        node.config
            .options
            .transport
            .as_ref()
            .unwrap()
            .headers
            .len(),
        1
    );
    assert!(!format!("{:?}", node.config).contains("secret-bearer-value"));
    assert!(!format!("{:?}", node.diagnostic).contains("private-cookie"));
}

#[tokio::test]
async fn malformed_cached_labels_cannot_admit_a_node_with_a_valid_receipt() {
    assert_cached_labels_rejected(|labels| {
        labels.insert("source.name".into(), "x".repeat(257));
    })
    .await;
}

#[tokio::test]
async fn cached_nodes_cannot_supply_reserved_labels() {
    for key in ["admin.group", "observed.rtt", "quota.remaining"] {
        assert_cached_labels_rejected(|labels| {
            labels.insert(key.into(), "local".into());
        })
        .await;
    }
}

#[tokio::test]
async fn cached_nodes_require_a_valid_display_name_before_provider_id_assignment() {
    for provider in [false, true] {
        for name in [None, Some("")] {
            assert_cached_labels_rejected(|labels| {
                if provider {
                    labels.insert("source.provider".into(), "nested".into());
                }
                labels.remove("source.name");
                if let Some(name) = name {
                    labels.insert("source.name".into(), name.into());
                }
            })
            .await;
        }
    }
}

async fn assert_cached_labels_rejected(mutate: impl FnOnce(&mut BTreeMap<String, String>)) {
    let directory = temp_directory("cache-labels");
    let mut config = config(SubscriptionSourceType::Clash);
    config.cache = Some(pathchord_policy::SubscriptionCache {
        path: "nodes.json".into(),
        max_age_seconds: 3600,
    });
    let body = b"proxies:
  - {name: good, type: http, server: localhost, port: 8080}
  - {name: bad, type: http, server: localhost, port: 8081}";
    let available = BTreeSet::from(["http".to_owned()]);
    let mut writer = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(body.to_vec())])),
        &directory,
        available.clone(),
    );
    assert!(matches!(
        writer.refresh(&config).await,
        RefreshOutcome::Published { .. }
    ));
    let path = directory.join("nodes.json");
    let mut envelope: CacheEnvelope =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let receipt = envelope.cache_commit.clone().unwrap();
    let bad = envelope
        .nodes
        .iter_mut()
        .find(|node| node.config.endpoint.port == 8081)
        .unwrap();
    let id = bad.config.id.clone();
    mutate(&mut bad.config.labels);
    std::fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    let mut restored =
        SubscriptionManager::new(Arc::new(ScriptedFetcher::new([])), &directory, available);
    assert!(matches!(
        restored
            .load_cache_with_commit(&config, Some(&receipt))
            .await
            .unwrap(),
        CacheLoadOutcome::Loaded { .. }
    ));
    prepare_imported_nodes(&mut restored).await;
    let snapshot = restored.snapshot();
    assert_eq!(
        snapshot
            .selectable_nodes()
            .map(|node| node.config.endpoint.port)
            .collect::<Vec<_>>(),
        [8080]
    );
    assert!(snapshot.validated_adapter(&id).is_none());
    assert!(snapshot.validated_admission(&id).is_none());
    let node = &snapshot.nodes[&id];
    assert_eq!(
        node.state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::InvalidNode)
    );
    assert!(node.config.labels.is_empty());
    assert_eq!(node.diagnostic.as_ref().unwrap().fields, ["labels"]);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn cache_reloads_do_not_revive_nodes_with_invalid_or_unknown_parameters() {
    use pathchord_policy::SubscriptionCache;
    let directory = temp_directory("diagnostic-cache");
    let mut config = config(SubscriptionSourceType::Clash);
    config.cache = Some(SubscriptionCache {
        path: "provider.snapshot".to_owned(),
        max_age_seconds: 3600,
    });
    let source = b"proxies:\n - {name: good, type: socks5, server: proxy.test, port: 1080}\n - {name: bad, type: http, server: proxy.test, port: 80, unsupported-option: secret-value}\n";
    let available = BTreeSet::from(["http".to_owned(), "socks5".to_owned()]);
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([Ok(source.to_vec())])),
        &directory,
        available.clone(),
    );
    assert!(matches!(
        manager.refresh(&config).await,
        RefreshOutcome::Published { .. }
    ));
    let before = manager.snapshot().clone();
    let mut restored =
        SubscriptionManager::new(Arc::new(ScriptedFetcher::new([])), &directory, available);
    assert!(matches!(
        restored.load_cache(&config).await.unwrap(),
        CacheLoadOutcome::Loaded { .. }
    ));
    assert_eq!(restored.snapshot(), &before);
    assert_eq!(restored.snapshot().selectable_nodes().count(), 0);
    prepare_imported_nodes(&mut restored).await;
    assert_eq!(restored.snapshot().selectable_nodes().count(), 1);
    let bad = restored
        .snapshot()
        .nodes
        .values()
        .find(|node| node.config.labels["source.name"] == "bad")
        .unwrap();
    assert_eq!(
        bad.diagnostic.as_ref().unwrap().fields,
        ["unsupported-option"]
    );
    assert_eq!(
        bad.state,
        DynamicNodeState::Unavailable(NodeUnavailableReason::UnsupportedParameters)
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn malformed_document_retains_good_snapshot_but_bad_nodes_publish_independently() {
    let source = b"proxies:\n - {name: good, type: socks5, server: proxy.test, port: 1080}\n - {name: future, type: future-protocol, server: proxy.test, port: 443}\n";
    let mut config = config(SubscriptionSourceType::Auto);
    config.refresh.max_attempts = 1;
    let directory = temp_directory("mixed-validity");
    let mut manager = SubscriptionManager::new(
        Arc::new(ScriptedFetcher::new([
            Ok(source.to_vec()),
            Ok(b"proxies: [not-closed".to_vec()),
        ])),
        &directory,
        BTreeSet::from(["socks5".to_owned()]),
    );
    let RefreshOutcome::Published { diff, .. } = manager.refresh(&config).await else {
        panic!("partial validity should publish");
    };
    assert_eq!(diff.added.len(), 2);
    assert_eq!(diff.unavailable.len(), 1);
    let before = manager.snapshot().clone();
    assert!(matches!(
        manager.refresh(&config).await,
        RefreshOutcome::Retained { .. }
    ));
    assert_eq!(manager.snapshot(), &before);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn sanitized_provider_exports_from_format_specific_user_agents_import() {
    let samples = [
        (
            SubscriptionSourceType::Clash,
            include_str!("../../tests/fixtures/provider-samples/clash-meta.yaml"),
            "clash",
            "vless",
            4,
            4,
        ),
        (
            SubscriptionSourceType::Sip008,
            include_str!("../../tests/fixtures/provider-samples/sip008.json"),
            "sip008",
            "ss",
            3,
            3,
        ),
        (
            SubscriptionSourceType::SingBox,
            include_str!("../../tests/fixtures/provider-samples/sing-box.json"),
            "sing_box",
            "vless",
            4,
            4,
        ),
        (
            SubscriptionSourceType::Uri,
            include_str!("../../tests/fixtures/provider-samples/uri-base64.txt"),
            "uri",
            "vless",
            8,
            8,
        ),
        (
            SubscriptionSourceType::Surge,
            include_str!("../../tests/fixtures/provider-samples/surge.conf"),
            "surge",
            "ss",
            3,
            0,
        ),
        (
            SubscriptionSourceType::Loon,
            include_str!("../../tests/fixtures/provider-samples/loon.conf"),
            "loon",
            "vless",
            2,
            0,
        ),
    ];
    for (source_type, body, source_format, protocol, count, active) in samples {
        let nodes = imports(source_type, body);
        assert_eq!(nodes.len(), count, "{source_format}");
        assert_eq!(
            nodes
                .iter()
                .filter(|node| node.state == DynamicNodeState::Active)
                .count(),
            active,
            "{source_format}",
        );
        for node in &nodes {
            assert_eq!(node.config.labels["source.format"], source_format);
            assert!(
                !format!("{:?} {:?}", node.config, node.diagnostic).contains("fixture-password")
            );
        }
        assert!(nodes.iter().any(|node| node.config.protocol == protocol));
    }
}

#[tokio::test]
async fn foreign_clash_grpc_custom_service_reaches_the_peer_verbatim() {
    for (service, target) in [
        ("/custom", "/custom"),
        ("/svc/Tun|Other", "/svc/Tun|Other"),
        ("nested/svc", "/nested/svc/Tun"),
        ("", "/GunService/Tun"),
    ] {
        let body = serde_json::json!({"proxies":[{
            "name":"test","type":"vless","server":"proxy.test","port":443,
            "uuid":"fixture-id","network":"grpc","grpc-opts":{"grpc-service-name":service}
        }]})
        .to_string();
        let node = imports(SubscriptionSourceType::Clash, &body).remove(0);
        let transport = node.config.options.transport.as_ref().unwrap();
        let grpc = crate::grpc_transport::GrpcConfig::new(&node.config, transport, false).unwrap();
        let (client, server) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, _) = connection.accept().await.unwrap().unwrap();
            request.uri().path_and_query().unwrap().to_string()
        });
        let _stream = grpc.connect(Box::new(client)).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), peer)
                .await
                .unwrap()
                .unwrap(),
            target
        );
    }
    for service in ["/not a path", "/fragment#lost"] {
        let body = serde_json::json!({"proxies":[{
            "name":"test","type":"vless","server":"proxy.test","port":443,
            "uuid":"fixture-id","network":"grpc","grpc-opts":{"grpc-service-name":service}
        }]})
        .to_string();
        let node = imports(SubscriptionSourceType::Clash, &body).remove(0);
        let transport = node.config.options.transport.as_ref().unwrap();
        assert!(crate::grpc_transport::GrpcConfig::new(&node.config, transport, false).is_err());
    }
}

#[tokio::test]
async fn foreign_clash_h2_sends_identity_and_diagnoses_unconsumed_carrier_fields() {
    let nodes = imports(
        SubscriptionSourceType::Clash,
        r#"
proxies:
 - {name: valid, type: vmess, uuid: test, server: proxy.test, port: 443, network: h2}
 - {name: h2-invalid, type: vmess, uuid: test, server: proxy.test, port: 443, network: h2, h2-opts: {headers: {x-test: value}}}
 - {name: http-invalid, type: vmess, uuid: test, server: proxy.test, port: 443, network: http, http-opts: {host: [front.test]}}
"#,
    );
    let http = nodes[0].config.options.transport.as_ref().unwrap();
    let carrier = crate::http_transport::HttpTransport::new(&nodes[0].config, http, false).unwrap();
    let (client, server) = tokio::io::duplex(8192);
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, _) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.headers()[http::header::ACCEPT_ENCODING], "identity");
    });
    let _stream = carrier
        .connect(Box::new(client), Duration::from_secs(3))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
    for (node, field) in nodes[1..].iter().zip(["h2-opts.headers", "http-opts.host"]) {
        assert!(
            node.diagnostic
                .as_ref()
                .unwrap()
                .fields
                .iter()
                .any(|key| key == field)
        );
    }
}

#[tokio::test]
async fn foreign_sing_box_http_paths_match_go_request_uri() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    for (raw, expected) in [
        ("", "/"),
        ("service", "/service"),
        ("sub%2Fname", "/sub/name"),
        ("/sub%2fname", "/sub%2fname"),
        ("/a?b", "/a%3Fb"),
        ("/a#b", "/a%23b"),
        ("a b", "/a%20b"),
        ("/a\tb", "/a%09b"),
        ("/%FF", "/%FF"),
    ] {
        let body = serde_json::json!({"outbounds":[{
            "type":"vless","server":"proxy.test","server_port":443,"uuid":"fixture-id",
            "transport":{"type":"http","path":raw}
        }]})
        .to_string();
        let node = imports(SubscriptionSourceType::SingBox, &body).remove(0);
        let http = node.config.options.transport.as_ref().unwrap();
        let carrier = crate::http_transport::HttpTransport::new(&node.config, http, false).unwrap();
        let (client, server) = tokio::io::duplex(8192);
        let mut stream = carrier
            .connect(Box::new(client), Duration::from_secs(3))
            .await
            .unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.flush().await.unwrap();
        let mut line = String::new();
        BufReader::new(server).read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("PUT {expected} HTTP/1.1\r\n"));
    }
    assert!(sing_box_http_path("/invalid%").is_none());
    assert!(sing_box_http_path("%2Frelative-request-target").is_none());
}
