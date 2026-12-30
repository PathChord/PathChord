use pathchord_config::Role;
use pathchord_sync_client::{
    projection::{Credential, Origin::*, Policy, PrivateStore, Sensitive::*, Strategy, Withheld},
    source::Source,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const NS: &str = "35147072-909b-451a-8143-d2c15c5f6088";
fn policy(origin: &str) -> Policy {
    let source = Source::new(
        serde_json::from_value(
            json!({"origin":origin,"namespaceId":NS,"direction":"bidirectional"}),
        )
        .unwrap(),
    )
    .unwrap();
    Policy::new(Role::Ingress, &source)
}
fn local() -> Policy {
    policy("https://sync.invalid")
}
fn document(kind: &str, spec: Value) -> Value {
    json!({"apiVersion":"pathchord.io/v1","kind":kind,"metadata":{"name":"office"},"spec":spec})
}
fn proxy() -> Value {
    document(
        "TransitProxy",
        json!({
            "host":"proxy.invalid","protocol":"https","port":443,"credentialsRef":"private-slot",
            "options":{
                "tls":{"enabled":true,"insecure":false,"serverName":"proxy.invalid","certificateSha256":"pin"},
                "headers":{"Authorization":"private-header"},"bindInterface":"local0","routingMark":123,
                "transport":{"type":"ws","path":"/private?key=value","headers":{"Cookie":"private-cookie"}}
            }
        }),
    )
}
fn subscription() -> Value {
    document(
        "Subscription",
        json!({
            "source":{"url":"https://provider.invalid/list?key=private-query","type":"clash","credentialsRef":"provider-slot","userAgent":"agent"},
            "refresh":{"intervalSeconds":3600},"cache":{"path":"/local/private.snapshot","maxAgeSeconds":86400}
        }),
    )
}

#[derive(Default)]
struct Vault(BTreeMap<String, Credential>);
impl PrivateStore for Vault {
    fn resolve(&self, reference: &str) -> Option<Credential> {
        self.0.get(reference).cloned()
    }
    fn stage(&mut self, fields: Credential) -> Option<String> {
        let reference = format!("new-{}", self.0.len());
        self.0.insert(reference.clone(), fields);
        Some(reference)
    }
}
fn vault() -> Vault {
    Vault(BTreeMap::from([
        (
            "private-slot".into(),
            BTreeMap::from([("password".into(), "private-password".into())]),
        ),
        (
            "provider-slot".into(),
            BTreeMap::from([("bearer_token".into(), "private-bearer".into())]),
        ),
    ]))
}

#[test]
fn default_references_never_serialize_slots_or_sensitive_values() {
    let policy = local();
    let mut vault = vault();
    let active = proxy();
    let projected = policy.project(Declaration, &active, &vault).unwrap();
    let content = projected.content(&policy).unwrap();
    assert_eq!(content["resource"]["metadata"]["namespace"], "default");
    assert_eq!(content["requires"].as_array().unwrap().len(), 4);
    for secret in [
        "private-",
        "?key=",
        "local0",
        "routingMark",
        "bindInterface",
        "Authorization",
    ] {
        assert!(!content.to_string().contains(secret));
    }
    assert!(matches!(
        policy.receive(content, None, &vault),
        Err(Withheld::MissingBinding)
    ));
    let staged = policy.receive(content, Some(&active), &vault).unwrap();
    assert!(!staged.needs_confirmation());
    let materialized = staged.materialize(&mut vault, || panic!()).unwrap();
    assert_eq!(active["spec"], materialized["spec"]);
    let mut omitted = content.clone();
    omitted.as_object_mut().unwrap().remove("requires");
    let staged = policy.receive(&omitted, Some(&active), &vault).unwrap();
    assert_eq!(
        staged.materialize(&mut vault, || panic!()).unwrap()["spec"],
        active["spec"]
    );
    vault.0.remove("private-slot");
    assert!(matches!(
        policy.receive(content, Some(&active), &vault),
        Err(Withheld::MissingBinding)
    ));
}

#[test]
fn explicit_class_consent_is_independent_and_rechecked_before_transmission() {
    let mut p = local();
    let mut other = policy("https://other.invalid");
    let mut secrets = vault();
    let proxy = proxy();
    assert!(!p.enable(ProxyCredentials, |warning| {
        assert_eq!(warning.namespace, NS);
        assert_eq!(warning.server, "https://sync.invalid");
        assert!(warning.warning.contains("read"));
        false
    }));
    p.strategy = Strategy::Skip;
    assert!(matches!(
        p.project(Declaration, &proxy, &secrets),
        Err(Withheld::Denied)
    ));
    assert!(matches!(
        p.tombstone(Declaration, &proxy, &secrets),
        Err(Withheld::Denied)
    ));
    assert!(p.enable(ProxyCredentials, |_| true));
    assert!(p.enable(ProxyCredentials, |_| panic!()));
    assert!(matches!(
        p.project(Declaration, &proxy, &secrets),
        Err(Withheld::Denied)
    ));
    p.strategy = Strategy::Reference;
    let projected = p.project(Declaration, &proxy, &secrets).unwrap();
    let content = projected.content(&p).unwrap();
    assert_eq!(content["credentials"]["password"], "private-password");
    assert!(!content.to_string().contains("private-slot"));
    assert!(!content.to_string().contains("private-header"));
    assert!(matches!(
        other.receive(content, None, &secrets),
        Err(Withheld::Denied)
    ));
    other.enable(ProxyCredentials, |_| true);
    assert_eq!(projected.content(&other), Err(Withheld::Denied));
    p.disable(ProxyCredentials);
    assert_eq!(projected.content(&p), Err(Withheld::Denied));
    for class in [ProxyCredentials, Headers, Transport] {
        p.enable(class, |_| true);
    }
    let shared = p.project(Declaration, &proxy, &secrets).unwrap();
    let wire = shared.content(&p).unwrap();
    assert!(wire.get("requires").is_none());
    assert!(wire.to_string().contains("private-header"));
    let prepared = p.receive(wire, None, &secrets).unwrap();
    let materialized = prepared.materialize(&mut secrets, || panic!()).unwrap();
    assert_eq!(materialized["spec"]["credentialsRef"], "new-2");
    assert_eq!(secrets.0["new-2"], secrets.0["private-slot"]);
    assert!(!materialized.to_string().contains("private-password"));
}

#[test]
fn no_signature_can_override_retargeting_a_local_binding() {
    let p = local();
    let mut vault = vault();
    let active = proxy();
    let projected = p.project(Declaration, &active, &vault).unwrap();
    for (pointer, new_value) in [
        ("/spec/host", json!("other.invalid")),
        ("/spec/port", json!(8080)),
        ("/spec/protocol", json!("socks5")),
        ("/spec/options/tls/insecure", json!(true)),
        ("/spec/options/tls/serverName", json!("other.invalid")),
        ("/spec/options/tls/certificateSha256", json!("new")),
        ("/spec/options/transport/type", json!("http")),
    ] {
        let mut wire = projected.content(&p).unwrap().clone();
        *wire["resource"].pointer_mut(pointer).unwrap() = new_value;
        let stage = p.receive(&wire, Some(&active), &vault).unwrap();
        assert!(stage.needs_confirmation());
        assert_eq!(
            stage.materialize(&mut vault, || false),
            Err(Withheld::Reconfirm)
        );
        assert_eq!(active, proxy());
        let confirmed = p
            .receive(&wire, Some(&active), &vault)
            .unwrap()
            .materialize(&mut vault, || true)
            .unwrap();
        assert_eq!(confirmed["spec"]["credentialsRef"], "private-slot");
    }
}

#[test]
fn subscription_is_all_or_nothing_with_private_auth_and_no_cache_material() {
    let mut p = local();
    let active = subscription();
    let mut vault = vault();
    for class in [
        ProxyCredentials,
        Headers,
        Transport,
        AuthenticationIdentities,
    ] {
        p.enable(class, |_| true);
    }
    for strategy in [Strategy::Reference, Strategy::Skip] {
        p.strategy = strategy;
        assert!(matches!(
            p.project(Declaration, &active, &vault),
            Err(Withheld::Denied)
        ));
        assert!(matches!(
            p.tombstone(Declaration, &active, &vault),
            Err(Withheld::Denied)
        ));
        assert!(matches!(
            p.receive(&json!({"resource":active}), None, &vault),
            Err(Withheld::Denied)
        ));
    }
    p.enable(Subscription, |_| true);
    assert!(matches!(
        p.project(Declaration, &active, &Vault::default()),
        Err(Withheld::MissingBinding)
    ));
    let out = p.project(Declaration, &active, &vault).unwrap();
    let wire = out.content(&p).unwrap();
    let raw = wire.to_string();
    assert!(wire.get("requires").is_none());
    assert!(
        wire["resource"]["spec"]["source"]
            .get("credentialsRef")
            .is_none()
    );
    assert_eq!(wire["credentials"]["bearer_token"], "private-bearer");
    assert_eq!(
        wire["resource"]["spec"]["source"]["url"],
        active["spec"]["source"]["url"]
    );
    assert_eq!(
        wire["resource"]["spec"]["refresh"],
        active["spec"]["refresh"]
    );
    assert_eq!(
        wire["resource"]["spec"]["cache"],
        json!({"maxAgeSeconds":86400})
    );
    assert!(!raw.contains("private.snapshot") && !raw.contains("provider-slot"));
    let local = p
        .receive(wire, None, &vault)
        .unwrap()
        .materialize(&mut vault, || panic!())
        .unwrap();
    assert_eq!(local["spec"]["source"]["credentialsRef"], "new-2");
    assert_eq!(
        local["spec"]["source"]["url"],
        active["spec"]["source"]["url"]
    );
    assert!(!local.to_string().contains("private-bearer"));
    assert_ne!(
        local["spec"]["cache"]["path"],
        active["spec"]["cache"]["path"]
    );
    assert_eq!(vault.0["new-2"]["bearer_token"], "private-bearer");
    let mut retargeted = wire.clone();
    retargeted["resource"]["spec"]["source"]["url"] = json!("https://another.invalid/list");
    let staged = p.receive(&retargeted, Some(&active), &vault).unwrap();
    assert_eq!(
        staged.materialize(&mut vault, || false),
        Err(Withheld::Reconfirm)
    );
    assert_eq!(vault.0.len(), 3);
    let withdrawn = p.tombstone(Declaration, &active, &vault).unwrap();
    assert!(withdrawn.content(&p).unwrap()["content"].is_null());
    assert!(
        !withdrawn
            .content(&p)
            .unwrap()
            .to_string()
            .contains("private-")
    );
    p.disable(Subscription);
    assert_eq!(withdrawn.content(&p), Err(Withheld::Denied));
    assert_eq!(out.content(&p), Err(Withheld::Denied));
}

#[test]
fn subscription_rejects_incompatible_auth_legacy_caches_and_untrusted_urls() {
    let mut p = local();
    p.enable(Subscription, |_| true);
    let mut vault = vault();
    for url in [
        "file:///tmp/private",
        "https://u:p@example.invalid",
        "https://u@example.invalid",
        "not a URL",
    ] {
        let mut doc = subscription();
        doc["spec"]["source"]["url"] = json!(url);
        assert!(p.project(Declaration, &doc, &vault).is_err());
        assert!(p.receive(&json!({"resource":doc}), None, &vault).is_err());
    }
    let doc = subscription();
    let mut wire = p
        .project(Declaration, &doc, &vault)
        .unwrap()
        .content(&p)
        .unwrap()
        .clone();
    wire["requires"] = json!(["spec.source.credentialsRef"]);
    assert!(p.receive(&wire, Some(&doc), &vault).is_err());
    wire.as_object_mut().unwrap().remove("requires");
    wire["resource"]["spec"]["cache"]["path"] = json!("/server/cache");
    assert!(matches!(
        p.receive(&wire, None, &vault),
        Err(Withheld::Local)
    ));
    for (path, invalid) in [
        (
            "/spec/source/userAgent",
            json!("agent\r\nProxy-Authorization: private"),
        ),
        ("/spec/source/type", json!("unknown-provider")),
        ("/spec/cache/maxAgeSeconds", json!(10)),
        ("/spec/refresh/intervalSeconds", json!(45)),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(path).unwrap() = invalid;
        assert!(p.project(Declaration, &bad, &vault).is_err())
    }
    vault
        .0
        .get_mut("provider-slot")
        .unwrap()
        .insert("authorization".into(), "hidden".into());
    assert!(matches!(
        p.project(Declaration, &doc, &vault),
        Err(Withheld::Unsafe)
    ));
    assert!(matches!(
        p.project(SubscriptionCache, &proxy(), &vault),
        Err(Withheld::Local)
    ));
    assert!(p.project(Declaration, &proxy(), &vault).is_ok());
}

#[test]
fn closed_schema_excludes_runtime_state_untyped_maps_and_private_material() {
    let mut p = local();
    let mut vault = vault();
    for class in [
        ProxyCredentials,
        Headers,
        Transport,
        AuthenticationIdentities,
        Subscription,
    ] {
        p.enable(class, |_| true);
    }
    for doc in [
        document("Listener", json!({"bind":"127.0.0.1:22","type":"socks5"})),
        document(
            "IngressService",
            json!({"identity":"/path","web":{"tokenFile":"secret"}}),
        ),
        document("GeoIpDatabase", json!({"path":"/private"})),
        document("Preferences", json!({"pin":"eu"})),
        document("ProxyRule", json!({"match":{"future":1}})),
        document("ProxyRule", json!({"match":{"protocols":["unclassified"]}})),
        document(
            "ProxyRule",
            json!({"match.authenticationIdentities":["value"]}),
        ),
        document(
            "Egress",
            json!({"endpoints":[{"port":443,"host":"ok"},{"unknown":true}]}),
        ),
        document("TransitProxy", json!({"protocol":"future-proxy"})),
        document(
            "TransitProxy",
            json!({"protocol":"direct","options":{"engine":{"path":"/private"}}}),
        ),
    ] {
        assert!(p.project(Declaration, &doc, &vault).is_err());
        assert!(p.receive(&json!({"resource":doc}), None, &vault).is_err());
    }
    let mut doc = proxy();
    for (key, entry) in [
        ("memo", json!({"nested":"bad"})),
        ("syncServerToken", json!("forbidden")),
        ("target", json!("https://proxy.invalid/path?token=unsafe")),
        ("key", json!("-----BEGIN PRIVATE KEY-----")),
    ] {
        doc["metadata"]["annotations"] = json!({(key):entry});
        assert!(p.project(Declaration, &doc, &vault).is_err());
    }
    assert!(matches!(
        p.project(Runtime, &proxy(), &vault),
        Err(Withheld::Local)
    ));
    let mut marked = proxy();
    marked["status"] = json!({"selected":true,"region":"private","observed":1});
    assert!(matches!(
        p.project(Declaration, &marked, &vault),
        Err(Withheld::Unsupported)
    ));
    for field in ["private_key", "engine_document", "syncToken", "identity"] {
        vault.0.insert(
            "private-slot".into(),
            BTreeMap::from([(field.into(), "never".into())]),
        );
        assert!(matches!(
            p.project(Declaration, &proxy(), &vault),
            Err(Withheld::Unsafe)
        ));
    }
}

#[test]
fn feature_floors_and_logical_requirements_follow_the_same_inventory() {
    let policy = local();
    let vault = vault();
    let mut doc = document(
        "ProxyRule",
        json!({"order":2,"match":{"protocols":["tcp","udp"],"sourceNetworks":["127.0.0.1"],"authenticationIdentities":["phone"]}}),
    );
    let draft = policy.project(Declaration, &doc, &vault).unwrap();
    assert_eq!(draft.minimum, [0, 3, 5]);
    let wire = draft.content(&policy).unwrap();
    assert_eq!(
        wire["requires"],
        json!(["spec.match.authenticationIdentities"])
    );
    assert_eq!(
        wire["resource"]["spec"]["match"]["protocols"],
        json!(["tcp", "udp"])
    );
    assert!(!wire.to_string().contains("phone"));
    let mut forged = wire.clone();
    forged["requires"] = json!(["spec.match.protocols"]);
    assert!(matches!(
        policy.receive(&forged, Some(&doc), &vault),
        Err(Withheld::Unsafe)
    ));
    doc["metadata"]["annotations"] = json!({"pathchord.io/display-name":"Demo"});
    assert_eq!(
        policy.project(Declaration, &doc, &vault).unwrap().minimum,
        [0, 4, 2]
    );
}

#[test]
fn changing_authentication_and_sensitive_options_requires_local_review_before_storage() {
    let mut policy = local();
    for class in [ProxyCredentials, Headers, Transport] {
        policy.enable(class, |_| true);
    }
    let mut vault = vault();
    let active = proxy();
    let projection = policy.project(Declaration, &active, &vault).unwrap();
    let wire = projection.content(&policy).unwrap();
    let same = policy.receive(wire, Some(&active), &vault).unwrap();
    assert!(!same.needs_confirmation());
    let resource = same.materialize(&mut vault, || panic!()).unwrap();
    assert_eq!(resource["spec"], active["spec"]);
    assert_eq!(vault.0.len(), 2);
    let mut alternative = wire.clone();
    alternative["credentials"] = json!({"username":"new","password":"replacement"});
    let stage = policy.receive(&alternative, Some(&active), &vault).unwrap();
    assert!(stage.needs_confirmation());
    assert_eq!(
        stage.materialize(&mut vault, || false),
        Err(Withheld::Reconfirm)
    );
    assert_eq!(vault.0.len(), 2);
    let target = policy
        .receive(&alternative, Some(&active), &vault)
        .unwrap()
        .materialize(&mut vault, || true)
        .unwrap();
    assert_eq!(target["spec"]["credentialsRef"], "new-2");
    assert_eq!(vault.0["private-slot"]["password"], "private-password");
    assert_eq!(vault.0["new-2"]["username"], "new");
    alternative["resource"]["spec"]["options"]["tls"]["truststore"] = json!(["/untrusted"]);
    assert!(matches!(
        policy.receive(&alternative, Some(&active), &vault),
        Err(Withheld::Local)
    ));
    let mut tls = active.clone();
    tls["spec"]["options"]["tls"]["truststore"] = json!([]);
    assert!(matches!(
        policy.project(Declaration, &tls, &vault),
        Err(Withheld::Unsafe)
    ));
    let staged = policy.receive(wire, Some(&tls), &vault).unwrap();
    assert_eq!(
        staged.materialize(&mut vault, || panic!()).unwrap()["spec"],
        tls["spec"]
    );
}

#[test]
fn queued_references_obey_skip_and_do_not_expose_local_configuration() {
    let mut policy = local();
    let vault = vault();
    let queued = policy.project(Declaration, &proxy(), &vault).unwrap();
    let tombstone = policy.tombstone(Declaration, &proxy(), &vault).unwrap();
    policy.strategy = Strategy::Skip;
    assert_eq!(queued.content(&policy), Err(Withheld::Denied));
    assert_eq!(tombstone.content(&policy), Err(Withheld::Denied));
    let mut malformed = proxy();
    malformed["spec"]["options"]["tls"]["serverName"] = json!("PATHCHORD-IDENTITY-V2\nfixture");
    assert!(matches!(
        policy.project(Declaration, &malformed, &vault),
        Err(Withheld::Unsafe)
    ));
}
