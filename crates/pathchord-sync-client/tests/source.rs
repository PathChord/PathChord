use pathchord_sync_client::source::{
    Access, Direction, Error, IngressPlan, Network, Origin, ProxyAuth, ProxyEndpoint, Read, Route,
    Settings, Source, Status, Trigger,
};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const NS: &str = "2579b34b-2c42-4673-bba4-383618b050c8";
const ZERO: Duration = Duration::ZERO;
fn sec(n: u64) -> Duration {
    Duration::from_secs(n)
}
fn settings(direction: Direction) -> Settings {
    serde_json::from_value(
        json!({"namespaceId":NS,"origin":"https://sync.invalid","direction":direction}),
    )
    .unwrap()
}
fn full() -> Access {
    Access {
        writable: true,
        scope: Some(Default::default()),
    }
}
fn resource() -> serde_json::Value {
    json!({"kind":"Rule","metadata":{"name":"home","namespace":"default","labels":{"team":"green","zone":"test"}}})
}

#[test]
fn startup_backoff_recovery_and_manual_checks_are_per_binding() {
    let config = settings(Direction::Pull);
    assert_eq!(config.route, Route::Direct);
    assert_eq!(config.interval_seconds.get(), 300);
    let mut first = Source::new(config.clone()).unwrap();
    let mut other_config = config;
    other_config.interval_seconds = 17.try_into().unwrap();
    other_config.namespace_id = "bb45cdcc-8b94-4abf-b9a6-518a780cf123".into();
    let mut other = Source::new(other_config).unwrap();
    for source in [&mut first, &mut other] {
        source
            .begin(Trigger::Scheduled, ZERO)
            .unwrap()
            .finish(sec(1), Ok(()));
        assert_eq!(source.last_success(), Some(sec(1)));
        assert!(matches!(
            source.begin(Trigger::Scheduled, sec(2)),
            Err(Error::NotDue)
        ));
    }
    assert_eq!(first.next_check(), Some(sec(301)));
    assert_eq!(other.next_check(), Some(sec(18)));
    first
        .begin(Trigger::Check, sec(3))
        .unwrap()
        .finish(sec(3), Ok(()));
    first.network_recovered(sec(4));
    other.network_recovered(sec(4));
    assert_eq!(other.next_check(), Some(sec(4)));
    for n in 0..5 {
        let now = first.next_check().unwrap();
        first
            .begin(Trigger::Scheduled, now)
            .unwrap()
            .finish(now, Err(Error::Unavailable));
        let delay = first.next_check().unwrap() - now;
        assert!((Duration::from_millis(500 << n)..=sec(1 << n)).contains(&delay));
        assert_eq!(first.status(), Status::Backoff { failures: n + 1 });
        assert_eq!(first.last_success(), Some(sec(3)));
        assert_eq!(other.next_check(), Some(sec(4)));
    }
    let now = first.next_check().unwrap();
    first
        .begin(Trigger::Scheduled, now)
        .unwrap()
        .finish(now, Err(Error::Transient(None)));
    assert_eq!(first.next_check(), Some(now + sec(300)));
    other
        .begin(Trigger::Scheduled, sec(4))
        .unwrap()
        .finish(sec(4), Err(Error::Transient(Some(sec(90)))));
    other.network_recovered(sec(10));
    assert_eq!(other.next_check(), Some(sec(94)));
    assert!(matches!(
        other.begin(Trigger::Check, sec(20)),
        Err(Error::NotDue)
    ));
}

#[test]
fn manual_only_and_one_way_modes_never_release_an_implicit_upload() {
    for (direction, pull, push) in [
        (Direction::Pull, true, false),
        (Direction::Push, false, true),
        (Direction::Bidirectional, true, true),
        (Direction::Manual, true, true),
    ] {
        let mut source = Source::new(settings(direction)).unwrap();
        source.network_recovered(sec(2));
        if direction == Direction::Manual {
            assert_eq!(source.next_check(), None);
            assert!(source.begin(Trigger::Scheduled, sec(2)).is_err());
        } else {
            let mut attempt = source.begin(Trigger::Scheduled, sec(2)).unwrap();
            assert!(!attempt.can_publish(None, &resource(), Origin::LocalEdit));
            attempt.reconciled(full());
            assert_eq!(attempt.can_import(&resource()), pull);
            assert_eq!(
                attempt.can_publish(None, &resource(), Origin::LocalEdit),
                push
            );
            assert!(!attempt.can_publish(None, &resource(), Origin::ImportedOrLocalized));
            attempt.finish(sec(3), Ok(()));
        }
        assert_eq!(source.begin(Trigger::Pull, sec(4)).is_ok(), pull);
        assert_eq!(source.begin(Trigger::Push, sec(4)).is_ok(), push);
        let mut check = source.begin(Trigger::Check, sec(4)).unwrap();
        check.reconciled(full());
        assert!(!check.can_import(&resource()));
        assert!(!check.can_publish(None, &resource(), Origin::LocalEdit));
        check.finish(sec(5), Ok(()));
        if direction == Direction::Manual {
            assert!(source.next_check().is_none());
        }
    }
}

#[test]
fn local_and_token_selectors_intersect_for_renames_and_access_recovery() {
    let mut config = settings(Direction::Bidirectional);
    config.include = serde_json::from_value(
        json!({"names":["home","office"],"namespaces":["default"],"labels":{"team":"green"}}),
    )
    .unwrap();
    config.exclude = serde_json::from_value(json!([{"names":["office"]}])).unwrap();
    let raw = serde_json::to_string(&config).unwrap();
    let mut source = Source::new(serde_json::from_str(&raw).unwrap()).unwrap();
    let mut attempt = source.begin(Trigger::Scheduled, ZERO).unwrap();
    let constrained = || Access {
        scope: Some(
            serde_json::from_value(json!({"kinds":["Rule"],"labels":{"zone":"test"}})).unwrap(),
        ),
        writable: true,
    };
    attempt.reconciled(constrained());
    assert!(attempt.can_import(&resource()));
    for (path, value) in [
        ("/kind", "Device"),
        ("/metadata/name", "office"),
        ("/metadata/name", "excluded"),
        ("/metadata/namespace", "remote"),
        ("/metadata/labels/zone", "untrusted"),
        ("/metadata/labels/team", "orange"),
    ] {
        let mut hidden = resource();
        *hidden.pointer_mut(path).unwrap() = json!(value);
        assert!(!attempt.can_import(&hidden));
        assert!(!attempt.can_publish(Some(&resource()), &hidden, Origin::LocalEdit));
        assert!(!attempt.can_publish(Some(&hidden), &resource(), Origin::LocalEdit));
    }
    attempt.finish(sec(2), Err(Error::Access));
    assert_eq!(source.status(), Status::AccessLost);
    source.network_recovered(sec(3));
    assert_eq!(source.next_check(), None);
    assert_eq!(serde_json::to_string(source.settings()).unwrap(), raw);
    let mut restored = source.begin(Trigger::Push, sec(4)).unwrap();
    assert!(!restored.can_publish(None, &resource(), Origin::LocalEdit));
    restored.reconciled(Access {
        scope: None,
        writable: true,
    });
    assert!(!restored.can_publish(None, &resource(), Origin::LocalEdit));
    restored.reconciled(Access {
        writable: false,
        ..constrained()
    });
    assert!(!restored.can_publish(None, &resource(), Origin::LocalEdit));
    restored.reconciled(constrained());
    assert!(restored.can_publish(None, &resource(), Origin::LocalEdit));
    assert!(!restored.can_publish(None, &resource(), Origin::ImportedOrLocalized));
    assert!(restored.can_publish(None, &resource(), Origin::ReviewedRepublication));
    let mut update = resource();
    update["operation"] = json!("update");
    assert!(!restored.can_publish(None, &update, Origin::LocalEdit));
    restored.finish(sec(4), Ok(()));
    assert_eq!(source.next_check(), Some(sec(304)));
}

#[test]
fn endpoints_are_https_only_and_proxies_do_not_embed_credentials() {
    for origin in [
        "http://sync.invalid",
        "https://user:secret@sync.invalid",
        "https://sync.invalid/?token=x",
        "https://sync.invalid/#token",
        "https://sync.invalid/path",
    ] {
        let mut config = settings(Direction::Pull);
        config.origin = origin.into();
        assert!(matches!(Source::new(config), Err(Error::Endpoint)));
    }
    for url in [
        "http://user:pass@proxy.invalid",
        "socks5://user:pass@host:1080",
        "ftp://host",
        "http://proxy:0",
    ] {
        assert_eq!(ProxyEndpoint::parse(url), Err(Error::Endpoint));
    }
}

#[tokio::test]
async fn unavailable_stale_or_recursive_resolutions_cannot_create_a_transport() {
    let mut config = settings(Direction::Bidirectional);
    config.route = Route::Ingress;
    let mut source = Source::new(config).unwrap();
    let attempt = source.begin(Trigger::Scheduled, ZERO).unwrap();
    let network = |generation, dependencies: Vec<&str>| Network {
        active_generation: Some(1),
        ingress: Some(IngressPlan {
            generation,
            route: Route::Direct,
            dependencies: dependencies.into_iter().map(String::from).collect(),
        }),
        ..Network::default()
    };
    for (route, expected) in [
        (Network::default(), Error::Unavailable),
        (network(2, vec![]), Error::Unavailable),
        (network(1, vec!["upstream", NS]), Error::Loop),
        (network(1, vec!["a", "b", "a"]), Error::Loop),
    ] {
        assert_eq!(attempt.transport(&route, None).err(), Some(expected));
    }
    assert!(
        attempt
            .transport(&network(1, vec!["previously-active"]), None)
            .is_ok()
    );
    let mut second = settings(Direction::Push);
    second.route = Route::System;
    let mut source = Source::new(second).unwrap();
    let attempt = source.begin(Trigger::Scheduled, ZERO).unwrap();
    assert_eq!(
        attempt.transport(&Network::default(), None).err(),
        Some(Error::Unavailable)
    );
    let captured = Network {
        system: Some(ProxyEndpoint::parse("http://localhost:3456").unwrap()),
        listeners: vec!["127.0.0.1:3456".parse().unwrap()],
        ..Network::default()
    };
    assert_eq!(attempt.transport(&captured, None).err(), Some(Error::Loop));
    let short_ip = Network {
        system: Some(ProxyEndpoint::parse("socks5://127.1:3456").unwrap()),
        listeners: captured.listeners.clone(),
        ..Network::default()
    };
    assert_eq!(attempt.transport(&short_ip, None).err(), Some(Error::Loop));
    let auth = ProxyAuth {
        endpoint: captured.system.as_ref().unwrap(),
        user: "example",
        password: "local-only",
    };
    let changed = Network {
        system: Some(ProxyEndpoint::parse("http://localhost:4567").unwrap()),
        ..Network::default()
    };
    assert_eq!(
        attempt.transport(&changed, Some(auth)).err(),
        Some(Error::Access)
    );
}

#[tokio::test]
async fn failed_http_connect_and_socks_never_retry_directly_or_leak_bearer_tokens() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = target.local_addr().unwrap();
    let token = "x".repeat(43);
    for mode in ["http", "socks5", "system", "ingress"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scheme = if mode == "socks5" { "socks5" } else { "http" };
        let proxy = ProxyEndpoint::parse(&format!("{scheme}://{}", listener.local_addr().unwrap()))
            .unwrap();
        let mut config = settings(Direction::Push);
        config.origin = format!("https://{origin}");
        config.route = match mode {
            "system" => Route::System,
            "ingress" => Route::Ingress,
            _ => Route::Proxy(proxy.clone()),
        };
        let network = Network {
            system: Some(proxy.clone()),
            active_generation: Some(7),
            ingress: Some(IngressPlan {
                generation: 7,
                route: Route::Proxy(proxy),
                dependencies: vec![],
            }),
            ..Network::default()
        };
        let mut source = Source::new(config).unwrap();
        let attempt = source.begin(Trigger::Scheduled, ZERO).unwrap();
        let client = attempt.transport(&network, None).unwrap();
        assert_eq!(
            client.read(&token, Read::Changes, None).await.err(),
            Some(Error::Direction)
        );
        let reject = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(!text.contains(&token));
            if scheme == "socks5" {
                assert_eq!(buf[0], 5);
                stream.write_all(&[5, 255]).await.unwrap();
            } else {
                assert!(text.starts_with(&format!("CONNECT {origin} ")));
                stream
                    .write_all(b"HTTP/1.1 502 Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        };
        let (result, ()) = timeout(sec(4), async {
            tokio::join!(client.read(&token, Read::Revocations, None), reject)
        })
        .await
        .unwrap();
        assert_eq!(result.err(), Some(Error::Transient(None)));
        assert!(
            timeout(Duration::from_millis(20), target.accept())
                .await
                .is_err()
        );
    }
}

#[test]
fn restoring_bindings_and_rechecking_empty_or_restricted_grants_fails_closed() {
    use pathchord_sync_client::source::Sources;
    let mut bindings = Sources::default();
    let mut config = settings(Direction::Pull);
    bindings.bind(config.clone()).unwrap();
    config.origin = "https://other.invalid".into();
    assert_eq!(bindings.bind(config), Err(Error::AlreadyBound));
    bindings.network_recovered(sec(4));
    assert_eq!(bindings.due(sec(4)).collect::<Vec<_>>(), [NS]);
    let source = bindings.get_mut(NS).unwrap();
    assert_eq!(source.settings().origin, "https://sync.invalid");
    let mut attempt = source.begin(Trigger::Scheduled, sec(4)).unwrap();
    let grant = |v| Access::from_api(&json!({"grant":v}));
    attempt.reconciled(grant(json!({"permission":"admin","scope":null})).unwrap());
    assert!(!attempt.can_import(&resource()));
    for bad in [
        json!({"permission":"root"}),
        json!({"permission":"read","scope":{"names":null}}),
        json!({"permission":"write","scope":{}}),
    ] {
        assert!(grant(bad).is_err());
    }
    attempt.reconciled(grant(json!({"permission":"read"})).unwrap());
    assert!(attempt.can_import(&resource()));
}
