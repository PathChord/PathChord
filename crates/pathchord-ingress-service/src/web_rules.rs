//! A constrained view of the persisted Ingress graph. Never pass diagnostics or
//! source documents through to HTTP: both can contain credentials.
use std::collections::BTreeMap;
use std::sync::Arc;

use orion::hazardous::hash::sha2::sha256::Sha256;
use pathchord_config::{
    ConfigurationDocuments, ConfigurationSource, MAX_CONFIGURATION_BYTES, ResourceChange,
    SourceTransaction,
};
use pathchord_control::{ErrorCode, WebRuleRequest, WebRuleStore};
use pathchord_policy::{
    CompiledPolicy, DISPLAY_NAME_ANNOTATION as DISPLAY_NAME, Generation, KubeConfig,
    decode_resource_yaml, resource_objects, valid_display_name,
};
use serde_json::{Value, json};

type Failure = (ErrorCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;
type Key = (String, String, String);
type Rules = BTreeMap<Key, Value>;
const INVALID: Failure = (
    ErrorCode::ValidationFailed,
    "invalid routing rules or configuration graph",
);
const IO: Failure = (
    ErrorCode::PersistenceUnavailable,
    "rule configuration unavailable",
);
const STALE: Failure = (
    ErrorCode::GenerationConflict,
    "configuration changed, reload rules",
);
const ALIAS: Failure = (
    ErrorCode::ValidationFailed,
    "aliases are not supported in routing documents",
);

pub(super) struct RuleStore {
    source: Arc<ConfigurationSource>,
    pub(super) request: Option<pathchord_policy::pairing::Document>,
    serial: Arc<tokio::sync::Mutex<()>>,
}

impl RuleStore {
    pub(super) fn new(source: ConfigurationSource) -> Self {
        Self {
            source: Arc::new(source),
            serial: Arc::default(),
            request: None,
        }
    }
}

#[async_trait::async_trait]
impl WebRuleStore for RuleStore {
    async fn handle(&self, request: WebRuleRequest) -> Result<Value> {
        let guard = Arc::clone(&self.serial)
            .try_lock_owned()
            .map_err(|_| (ErrorCode::ResourceLimit, "rule editor busy"))?;
        let resources = matches!(
            request,
            WebRuleRequest::Egresses | WebRuleRequest::AddEgress(_)
        );
        let public = self.request.clone();
        let write = matches!(
            request,
            WebRuleRequest::Replace(_) | WebRuleRequest::AddEgress(_)
        );
        let source = Arc::clone(&self.source);
        let mut files = source.load().await.map_err(|_| IO)?;
        // Parsing and compiling the graph may include local geodata reads.
        let (_guard, revision, changes, result) = tokio::task::spawn_blocking(move || {
            let revision = revision_of(&files)?;
            let changes = match request {
                WebRuleRequest::View | WebRuleRequest::Egresses => Vec::new(),
                WebRuleRequest::AddEgress(body) => {
                    append_card(&source, &mut files, &revision, &body)?
                }

                WebRuleRequest::Preview(body) | WebRuleRequest::Replace(body) => {
                    let rules = parse_request(body, &revision, write)?;
                    rewrite(&source, &mut files, rules)?
                }
            };
            let token = if write {
                revision_of(&files)?
            } else {
                revision.clone()
            };
            let result = if resources {
                egress_view(&source, &files, token, public)?
            } else {
                view(&source, &files, token)?
            };
            Ok::<_, Failure>((guard, revision, changes, result))
        })
        .await
        .map_err(|_| IO)??;
        let source = &self.source;
        if write {
            if result["editable"] != true {
                return Err((ErrorCode::CapabilityDenied, "rule editing is disabled"));
            }
            let transaction = SourceTransaction::begin(source.base_directory().to_owned())
                .await
                .map_err(|_| IO)?;
            if revision_of(&source.load_unlocked().await.map_err(|_| IO)?)? != revision {
                return Err(STALE);
            }
            if !changes.is_empty() {
                tokio::task::spawn_blocking(move || transaction.commit(&changes))
                    .await
                    .map_err(|_| IO)?
                    .map_err(|_| IO)?;
            }
        }
        Ok(result)
    }
}

fn egress_view(
    source: &ConfigurationSource,
    files: &ConfigurationDocuments,
    revision: String,
    request: Option<pathchord_policy::pairing::Document>,
) -> Result<Value> {
    let snapshot = KubeConfig::from_documents(files.documents.iter().map(String::as_str))
        .and_then(|g| g.into_validated_snapshot(Generation::new(1)))
        .map_err(|_| INVALID)?;
    CompiledPolicy::compile_with_source(&snapshot, Some(source.base_directory()))
        .map_err(|_| INVALID)?;
    let cfg = snapshot.config();
    if !cfg
        .ingress_service
        .as_ref()
        .and_then(|s| s.web.as_ref())
        .is_some_and(|w| w.edit_resources)
    {
        return Err((ErrorCode::CapabilityDenied, "resource editing disabled"));
    }
    let mut items = Vec::new();
    for text in &files.documents {
        for row in resource_objects(text).map_err(|_| INVALID)? {
            let row = serde_json::to_value(row).map_err(|_| INVALID)?;
            if row["kind"] != "Egress" {
                continue;
            }
            let id = canonical_id(&row)?;
            let e = cfg
                .egresses
                .iter()
                .find(|e| e.id.as_str() == id)
                .ok_or(INVALID)?;
            let name = public_name(&row);
            items.push(json!({"name":id,"displayName":name,"publicKey":e.public_key,
                "endpoints":e.endpoints.iter().map(|a|json!({"host":a.host,"port":a.port})).collect::<Vec<_>>() }));
        }
    }
    let result =
        json!({"revision":revision,"editable":request.is_some(),"request":request,"items":items});
    if result.to_string().len() > 1024 * 1024 - 1024 {
        return Err((ErrorCode::ResourceLimit, "too many Egress entries"));
    }
    Ok(result)
}

fn append_card(
    source: &ConfigurationSource,
    files: &mut ConfigurationDocuments,
    revision: &str,
    body: &Value,
) -> Result<Vec<ResourceChange>> {
    use pathchord_policy::pairing::{Document as Card, connection_resources};
    if body["revision"] != revision {
        return Err(STALE);
    }
    if body["verified"] != true
        || body.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !matches!(k.as_str(), "revision" | "card" | "verified" | "displayName"))
        })
    {
        return Err(INVALID);
    }
    let card =
        Card::decode(body["card"].as_str().ok_or(INVALID)?.as_bytes()).map_err(|_| INVALID)?;
    let mut rows = Vec::new();
    for text in &files.documents {
        for doc in documents(text)? {
            rows.extend_from_slice(doc.objects());
        }
    }
    let mut additions = connection_resources(&card, &rows).map_err(|_| {
        (
            ErrorCode::ValidationFailed,
            "invalid card or conflicting Egress identity",
        )
    })?;
    if let Some(value) = body.get("displayName") {
        let name = value
            .as_str()
            .filter(|s| valid_display_name(s))
            .ok_or(INVALID)?;
        let egress = additions
            .iter_mut()
            .find(|r| r["kind"] == "Egress")
            .ok_or((ErrorCode::ValidationFailed, "Egress already exists"))?;
        egress["metadata"]["annotations"] = json!({(DISPLAY_NAME):name});
    }
    if additions.is_empty() {
        return Ok(Vec::new());
    }
    let (path, text) = files
        .files
        .iter()
        .zip(&mut files.documents)
        .find(|(path, _)| {
            path.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
            })
        })
        .ok_or((ErrorCode::ValidationFailed, "a YAML source is required"))?;
    let before = text.clone();
    for row in &additions {
        text.push_str("\n---\n");
        text.push_str(&serde_yaml::to_string(row).map_err(|_| INVALID)?);
    }
    let change = ResourceChange {
        path: path
            .strip_prefix(source.base_directory())
            .map_err(|_| IO)?
            .to_owned(),
        before: Some(before),
        after: text.clone(),
    };
    if files.documents.iter().map(|s| s.len() as u64).sum::<u64>() > MAX_CONFIGURATION_BYTES {
        return Err(INVALID);
    }
    Ok(vec![change])
}

fn revision_of(files: &ConfigurationDocuments) -> Result<String> {
    let mut hash = Sha256::new();
    for (path, text) in files.files.iter().zip(&files.documents) {
        for part in [path.as_os_str().as_encoded_bytes(), text.as_bytes()] {
            hash.update(&(part.len() as u64).to_be_bytes())
                .map_err(|_| IO)?;
            hash.update(part).map_err(|_| IO)?;
        }
    }
    let bytes = hash.finalize().map_err(|_| IO)?;
    use std::fmt::Write;
    let mut revision = String::new();
    for byte in bytes.as_ref() {
        write!(revision, "{byte:02x}").expect("writing to string");
    }
    Ok(revision)
}

fn key(rule: &Value) -> Option<Key> {
    let kind = rule["kind"].as_str()?;
    if !matches!(kind, "ProxyRule" | "EgressRule" | "FallbackPolicy") {
        return None;
    }
    let meta = &rule["metadata"];
    Some((
        kind.into(),
        meta["namespace"].as_str().unwrap_or("default").into(),
        meta["name"].as_str()?.into(),
    ))
}

fn public_name(row: &Value) -> Option<&str> {
    row["metadata"]["annotations"][DISPLAY_NAME]
        .as_str()
        .filter(|v| valid_display_name(v))
}

fn canonical_id(row: &Value) -> Result<String> {
    let meta = &row["metadata"];
    Ok(pathchord_policy::ResourceIdentity {
        namespace: meta["namespace"].as_str().unwrap_or("default"),
        name: meta["name"].as_str().ok_or(INVALID)?,
    }
    .into_id())
}

fn visible(rule: &Value) -> Value {
    let mut projected = rule.clone();
    if let Some(meta) = projected["metadata"].as_object_mut() {
        meta.retain(|name, _| matches!(name.as_str(), "name" | "namespace"));
        if let Some(name) = public_name(rule) {
            meta.insert("annotations".into(), json!({(DISPLAY_NAME):name}));
        }
    }
    projected
}

fn parse_request(body: Value, revision: &str, write: bool) -> Result<Rules> {
    let fields = body.as_object().ok_or(INVALID)?;
    if fields
        .keys()
        .any(|k| !matches!(k.as_str(), "revision" | "rules" | "yaml"))
    {
        return Err(INVALID);
    }
    if write || fields.contains_key("revision") {
        let token = body["revision"].as_str().ok_or(INVALID)?;
        if token != revision {
            return Err(STALE);
        }
    }
    let values = match (fields.get("rules"), fields.get("yaml")) {
        (Some(Value::Array(values)), None) => values.clone(),
        (None, Some(Value::String(text))) => {
            for doc in noyalib::cst::parse_stream(text).map_err(|_| INVALID)? {
                if !doc.aliases().is_empty() {
                    return Err(ALIAS);
                }
            }
            resource_objects(text)
                .map_err(|_| INVALID)?
                .into_iter()
                .map(|value| serde_json::to_value(value).map_err(|_| INVALID))
                .collect::<Result<Vec<_>>>()?
        }
        _ => return Err(INVALID),
    };
    let mut rules = Rules::new();
    for rule in values {
        let id = key(&rule).ok_or(INVALID)?;
        if visible(&rule) != rule || rules.insert(id, rule).is_some() {
            return Err(INVALID);
        }
    }
    if rules.keys().filter(|key| key.0 == "FallbackPolicy").count() != 1 {
        return Err(INVALID);
    }
    Ok(rules)
}

fn view(
    source: &ConfigurationSource,
    files: &ConfigurationDocuments,
    revision: String,
) -> Result<Value> {
    let snapshot = KubeConfig::from_documents(files.documents.iter().map(String::as_str))
        .and_then(|config| config.into_validated_snapshot(Generation::new(1)))
        .map_err(|_| INVALID)?;
    CompiledPolicy::compile_with_source(&snapshot, Some(source.base_directory()))
        .map_err(|_| INVALID)?;
    let config = snapshot.config();
    let editable = config
        .ingress_service
        .as_ref()
        .and_then(|s| s.web.as_ref())
        .is_some_and(|web| web.edit_rules);
    let mut rules = Vec::new();
    let mut display_names = Vec::new();
    for text in &files.documents {
        for doc in documents(text)? {
            for rule in doc.objects() {
                if matches!(rule["kind"].as_str(), Some("Egress" | "TransitProxy"))
                    && let Some(name) = public_name(rule)
                {
                    let id = canonical_id(rule)?;
                    display_names.push(json!({"kind":rule["kind"],"id":id,"displayName":name}));
                }
                if key(rule).is_some() {
                    rules.push(visible(rule));
                }
            }
        }
    }
    rules.sort_by_key(|rule| {
        (
            rule["kind"] == "FallbackPolicy",
            rule["spec"]["order"].as_u64(),
        )
    });
    let yaml = rules
        .iter()
        .map(serde_yaml::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| INVALID)?
        .join("\n---\n");
    let egresses = config
        .egresses
        .iter()
        .map(|e| e.id.as_str())
        .collect::<Vec<_>>();
    let nodes = config
        .transit_proxies
        .iter()
        .map(|n| n.id.as_str())
        .collect::<Vec<_>>();
    let result = json!({ "yaml":yaml, "rules":rules,"revision":revision,"egresses":egresses,"nodes":nodes,"displayNames":display_names,"editable":editable });
    if result.to_string().len() > 1024 * 1024 - 1024 {
        return Err((ErrorCode::ResourceLimit, "routing response too large"));
    }
    Ok(result)
}

struct Document {
    raw: String,
    value: Value,
}

impl Document {
    fn objects(&self) -> &[Value] {
        if self.value["kind"] == "List" {
            self.value["items"].as_array().map_or(&[], Vec::as_slice)
        } else {
            std::slice::from_ref(&self.value)
        }
    }

    fn replace(
        self,
        pending: &mut Rules,
        additions: &mut Vec<Value>,
        json_file: bool,
    ) -> Result<String> {
        let mut objects = Vec::new();
        let mut owns_fallback = false;
        for old in self.objects() {
            if let Some(id) = key(old) {
                owns_fallback |= id.0 == "FallbackPolicy";
                if let Some(mut updated) = pending.remove(&id) {
                    let display = updated["metadata"]["annotations"][DISPLAY_NAME].clone();
                    for field in ["labels", "annotations"] {
                        if let Some(value) = old["metadata"].get(field) {
                            updated["metadata"][field] = value.clone();
                        }
                    }
                    if !display.is_null() {
                        updated["metadata"]["annotations"][DISPLAY_NAME] = display;
                    }
                    objects.push(updated);
                }
            } else {
                objects.push(old.clone());
            }
        }
        if owns_fallback {
            objects.append(additions);
        }
        if objects == self.objects() {
            return Ok(self.raw);
        }
        let value = if self.value["kind"] == "List" {
            let mut list = self.value;
            list["items"] = Value::Array(objects);
            list
        } else if objects.len() == 1 {
            objects.pop().ok_or(INVALID)?
        } else {
            json!({"apiVersion":"pathchord.io/v1","kind":"List","metadata":{"name":"routing"},"items":objects})
        };
        let text = if json_file {
            format!("{value}\n")
        } else {
            format!(
                "---\n{}\n",
                serde_yaml::to_string(&value)
                    .map_err(|_| INVALID)?
                    .trim_end_matches('\n')
            )
        };
        // Fail closed on scalar changes (including unrelated resources in a List).
        let check = decode_resource_yaml(&text).map_err(|_| INVALID)?;
        if check.len() != 1 || serde_json::to_value(&check[0]).map_err(|_| INVALID)? != value {
            return Err(INVALID);
        }
        Ok(text)
    }
}

fn documents(text: &str) -> Result<Vec<Document>> {
    let values = decode_resource_yaml(text).map_err(|_| INVALID)?;
    let raw =
        noyalib::cst::parse_stream_with_config(text, &noyalib::ParserConfig::serde_yaml_compat())
            .map_err(|_| INVALID)?;
    if values.len() != raw.len() {
        return Err(INVALID);
    }
    raw.into_iter()
        .zip(values)
        .map(|(doc, value)| {
            let item = Document {
                raw: doc.source().to_owned(),
                value: serde_json::to_value(value).map_err(|_| INVALID)?,
            };
            if item.objects().iter().any(|obj| key(obj).is_some()) && !doc.aliases().is_empty() {
                return Err(ALIAS);
            }
            Ok(item)
        })
        .collect()
}

fn rewrite(
    source: &ConfigurationSource,
    files: &mut ConfigurationDocuments,
    mut pending: Rules,
) -> Result<Vec<ResourceChange>> {
    let parsed = files
        .documents
        .iter()
        .map(|text| documents(text))
        .collect::<Result<Vec<_>>>()?;
    let existing = parsed
        .iter()
        .flatten()
        .flat_map(Document::objects)
        .filter_map(key)
        .collect::<std::collections::BTreeSet<_>>();
    let mut additions = Vec::new();
    pending.retain(|id, rule| {
        if existing.contains(id) {
            true
        } else {
            additions.push(rule.clone());
            false
        }
    });
    let mut changes = Vec::new();
    for ((path, text), docs) in files.files.iter().zip(&mut files.documents).zip(parsed) {
        let mut after = String::new();
        for doc in docs {
            after.push_str(&doc.replace(
                &mut pending,
                &mut additions,
                path.extension().is_some_and(|e| e == "json"),
            )?);
        }
        if after != *text {
            changes.push(ResourceChange {
                path: path
                    .strip_prefix(source.base_directory())
                    .map_err(|_| IO)?
                    .to_owned(),
                before: Some(std::mem::replace(text, after)),
                after: text.clone(),
            });
        }
    }
    if !additions.is_empty()
        || !pending.is_empty()
        || files.documents.iter().map(|s| s.len() as u64).sum::<u64>() > MAX_CONFIGURATION_BYTES
    {
        return Err(INVALID);
    }
    if changes.len() > 2 {
        return Err((
            ErrorCode::ValidationFailed,
            "one save may change at most two configuration files",
        ));
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const BASE: &str = include_str!("../../../examples/ingress-direct.yaml");
    const WEB: &str = r#"apiVersion: pathchord.io/v1
kind: IngressService
metadata: {name: ingress}
spec:
  web:
    bind: 127.0.0.1:8888
    tokenFile: ../hidden-token
    editRules: true
"#;

    async fn setup() -> (tempfile::TempDir, RuleStore) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("web.yaml"), WEB).unwrap();
        fs::write(
            dir.path().join("policy.yaml"),
            BASE.replace(
                "name: fallback",
                "name: fallback\n  annotations: {memo: private-value}",
            ),
        )
        .unwrap();
        let source = ConfigurationSource::bind(dir.path().to_owned())
            .await
            .unwrap();
        (dir, RuleStore::new(source))
    }

    #[tokio::test]
    async fn only_the_public_alias_can_be_changed_by_rule_editors() {
        let (dir, store) = setup().await;
        let mut view = store.handle(WebRuleRequest::View).await.unwrap();
        view["rules"][0]["metadata"]["annotations"] = json!({(DISPLAY_NAME):"未匹配流量"});
        let edit = |v: &Value| {
            WebRuleRequest::Replace(json!({"revision":v["revision"],"rules":v["rules"]}))
        };
        let saved = store.handle(edit(&view)).await.unwrap();
        assert_eq!(
            saved["rules"][0]["metadata"]["annotations"][DISPLAY_NAME],
            "未匹配流量"
        );
        assert!(!saved.to_string().contains("private-value"));
        let mut invalid = saved.clone();
        invalid["rules"][0]["metadata"]["annotations"]["memo"] = json!("injected");
        assert!(store.handle(edit(&invalid)).await.is_err());
        let yaml = fs::read_to_string(dir.path().join("policy.yaml")).unwrap();
        assert!(yaml.contains("private-value") && yaml.contains("未匹配流量"));
        assert_eq!(store.handle(WebRuleRequest::View).await.unwrap(), saved);
    }

    #[tokio::test]
    async fn preview_and_save_are_rule_only_and_detect_unrelated_edits() {
        let (dir, store) = setup().await;
        let path = dir.path().join("policy.yaml");
        let original = fs::read_to_string(&path).unwrap();
        let current = store.handle(WebRuleRequest::View).await.unwrap();
        assert_eq!(current["editable"], true);
        for secret in ["hidden-token", "private-value", "9.9.9.9", "Listener"] {
            assert!(!current.to_string().contains(secret));
        }
        let yaml = current["yaml"]
            .as_str()
            .unwrap()
            .replace("direct", "reject");
        let preview = store
            .handle(WebRuleRequest::Preview(json!({"yaml":yaml})))
            .await
            .unwrap();
        assert_eq!(preview["rules"][0]["spec"]["action"], "reject");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let edit = json!({"rules":preview["rules"],"revision":current["revision"]});
        fs::write(
            dir.path().join("web.yaml"),
            format!("{WEB}# unrelated edit\n"),
        )
        .unwrap();
        assert_eq!(
            store
                .handle(WebRuleRequest::Replace(edit.clone()))
                .await
                .unwrap_err(),
            STALE
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        fs::write(dir.path().join("web.yaml"), WEB).unwrap();
        let saved = store.handle(WebRuleRequest::Replace(edit)).await.unwrap();
        assert_ne!(saved["revision"], current["revision"]);
        assert_eq!(store.handle(WebRuleRequest::View).await.unwrap(), saved);
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("private-value"));
        assert!(
            updated.starts_with(
                BASE.split("kind: FallbackPolicy")
                    .next()
                    .unwrap()
                    .trim_end_matches("apiVersion: pathchord.io/v1\n")
            )
        );
        let files = store.source.load().await.unwrap();
        let policy = KubeConfig::from_documents(files.documents.iter().map(String::as_str))
            .unwrap()
            .into_validated_snapshot(Generation::new(2))
            .unwrap();
        assert_eq!(
            policy.config().fallback,
            Some(pathchord_policy::FallbackAction::Reject)
        );
    }

    #[tokio::test]
    async fn invalid_or_unauthorized_replacements_leave_the_graph_intact() {
        let (dir, store) = setup().await;
        let current = store.handle(WebRuleRequest::View).await.unwrap();
        let yaml = current["yaml"].as_str().unwrap();
        for invalid in [
            json!({"yaml":WEB}),
            json!({"yaml":yaml.replace("direct", "invalid")}),
            json!({"yaml":format!("{yaml}---\n{yaml}")}),
            json!({"rules":[]}),
            json!({"yaml":yaml,"rules":current["rules"]}),
            json!({"yaml":"["}),
            json!({"yaml":format!("{yaml}---\napiVersion: pathchord.io/v1\nkind: EgressRule\nmetadata: {{name: invalid}}\nspec: {{order: 1, catchAll: true, egressRef: missing}}\n")}),
        ] {
            let mut edit = invalid;
            edit["revision"] = current["revision"].clone();
            assert_eq!(
                store
                    .handle(WebRuleRequest::Replace(edit))
                    .await
                    .unwrap_err()
                    .0,
                ErrorCode::ValidationFailed
            );
        }
        assert_eq!(store.handle(WebRuleRequest::View).await.unwrap(), current);
        fs::write(
            dir.path().join("web.yaml"),
            WEB.replace("editRules: true", "editRules: false"),
        )
        .unwrap();
        let read_only = store.handle(WebRuleRequest::View).await.unwrap();
        assert_eq!(read_only["editable"], false);
        let edit = json!({"yaml":yaml,"revision":read_only["revision"]});
        assert_eq!(
            store
                .handle(WebRuleRequest::Replace(edit))
                .await
                .unwrap_err()
                .0,
            ErrorCode::CapabilityDenied
        );
    }

    #[tokio::test]
    async fn journal_preserves_mixed_list_and_rejects_three_file_edits() {
        let (dir, store) = setup().await;
        let mixed = dir.path().join("mixed.json");
        let proxy = |name: &str, order: u32| {
            json!({
                "apiVersion":"pathchord.io/v1", "kind":"ProxyRule","metadata":{"name":name},
                "spec":{"match":{"flowTags":[name]},"order":order,"proxy":"direct"}
            })
        };
        let service = serde_yaml::from_str::<Value>(WEB).unwrap();
        fs::remove_file(dir.path().join("web.yaml")).unwrap();
        let list = json!({"apiVersion":"pathchord.io/v1","kind":"List","metadata":{"name":"mixed"},"items":[service,proxy("first",1)]});
        fs::write(&mixed, list.to_string()).unwrap();
        fs::write(
            dir.path().join("second.yaml"),
            proxy("second", 2).to_string(),
        )
        .unwrap();
        let current = store.handle(WebRuleRequest::View).await.unwrap();
        assert_eq!(current["rules"].as_array().unwrap().len(), 3);
        let preview = store
            .handle(WebRuleRequest::Preview(json!({"yaml": current["yaml"]})))
            .await
            .unwrap();
        assert_eq!(preview["rules"], current["rules"]);
        let mut edit = json!({"rules":current["rules"],"revision":current["revision"]});
        edit["rules"][0]["spec"]["order"] = json!(4);
        edit["rules"][1]["spec"]["order"] = json!(5);
        edit["rules"][2]["spec"]["action"] = json!("reject");
        assert_eq!(
            store
                .handle(WebRuleRequest::Replace(edit.clone()))
                .await
                .unwrap_err()
                .0,
            ErrorCode::ValidationFailed
        );
        assert_eq!(store.handle(WebRuleRequest::View).await.unwrap(), current);
        edit["rules"][2]["spec"]["action"] = json!("direct");
        let saved = store.handle(WebRuleRequest::Replace(edit)).await.unwrap();
        assert_eq!(saved["rules"][0]["spec"]["order"], 4);
        assert_eq!(saved["rules"][1]["spec"]["order"], 5);
        let persisted = serde_json::from_slice::<Value>(&fs::read(mixed).unwrap()).unwrap();
        assert_eq!(persisted["items"][0], service);
        assert_eq!(persisted["metadata"], list["metadata"]);
        assert_eq!(store.handle(WebRuleRequest::View).await.unwrap(), saved);
    }

    #[tokio::test]
    async fn card_addition_is_explicit_and_preserves_rules() {
        let (dir, mut store) = setup().await;
        let path = dir.path().join("policy.yaml");
        let before = fs::read_to_string(&path).unwrap();
        assert!(store.handle(WebRuleRequest::Egresses).await.is_err());
        fs::write(
            dir.path().join("web.yaml"),
            WEB.replace("editRules", "editResources"),
        )
        .unwrap();
        let pin = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        store.request = Some(pathchord_policy::pairing::Document::Request {
            v: 1,
            ingress_id: "local".into(),
            public_key: pin.into(),
        });
        let view = store.handle(WebRuleRequest::Egresses).await.unwrap();
        assert!(!view.to_string().contains("private-value"));
        let card = json!({"v":1,"kind":"connection","egressId":"exit","publicKey":pin,"endpoints":[{"host":"example.org","port":443}]});
        let mut body =
            json!({"revision":view["revision"],"verified":false,"card":card.to_string()});
        assert!(
            store
                .handle(WebRuleRequest::AddEgress(body.clone()))
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        body["verified"] = json!(true);
        body["displayName"] = json!("东京出口");
        let saved = store
            .handle(WebRuleRequest::AddEgress(body.clone()))
            .await
            .unwrap();
        assert_eq!(saved["items"][0]["name"], "exit");
        assert_eq!(saved["items"][0]["displayName"], "东京出口");
        assert_eq!(
            store
                .handle(WebRuleRequest::AddEgress(body))
                .await
                .unwrap_err(),
            STALE
        );
        let after = fs::read_to_string(path).unwrap();
        assert!(after.starts_with(&before));
        assert!(!after.contains("EgressRule"));
    }

    #[test]
    fn aliases_and_unauthenticated_opt_in_fail_closed() {
        let aliased = "apiVersion: pathchord.io/v1\nkind: FallbackPolicy\nmetadata: {name: fallback, annotations: {secret: &secret direct}}\nspec: {action: *secret}\n";
        assert!(matches!(documents(aliased), Err(ALIAS)));
        let missing_token = WEB.replace("    tokenFile: ../hidden-token\n", "");
        assert!(
            KubeConfig::from_documents([BASE, &missing_token])
                .unwrap()
                .into_validated_snapshot(Generation::new(1))
                .is_err()
        );
    }
}
