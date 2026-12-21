use super::{
    Host, Result, Value,
    catalog::{Access, Tool},
    identifier, json,
    recovery::{Pending, write},
    remote::{audit, digest, digest_bytes, now},
};
use crate::profiles;
use pathchord_control::management::Change;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Instant,
};

#[derive(Default)]
pub struct Management {
    pub service: bool,
    pub local: Option<Access>,
    drafts: BTreeMap<String, Draft>,
    pub pending: Option<Pending>,
    pub timer: Option<Instant>,
    pub receipts: BTreeMap<String, (String, Value)>,
    pub conflict: bool,
    approvals: BTreeMap<String, Review>,
}
#[derive(Serialize)]
struct Review {
    client: String,
    operation: String,
    target: String,
    description: Value,
    expires: u64,
    approved: bool,
    #[serde(skip)]
    fingerprint: String,
}
struct Draft {
    owner: String,
    base: String,
    rows: Vec<Value>,
    scopes: BTreeSet<String>,
    changes: Vec<Value>,
    expires: u64,
}
#[derive(Serialize, Deserialize)]
struct Snapshot {
    client: String,
    profile: String,
    source: String,
}

fn signature(v: Value) -> String {
    digest(&v.to_string())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn scope(row: &Value) -> Result<&'static str> {
    match row["kind"].as_str() {
        Some("TransitProxy") => Ok("nodes:write"),
        Some("Subscription") => Ok("subscriptions:write"),
        Some("DNSPolicy") => Ok("dns:write"),
        Some("GeoIPDatabase" | "GeoSiteDatabase" | "GeoIpDatabase") => Ok("geodata:write"),
        Some("Egress") => Ok("enrollment:write"),
        Some("ProxyRule" | "EgressRule" | "FallbackPolicy" | "TransitRule" | "TrafficPolicy") => {
            Ok("routing:write")
        }
        Some("Listener") => Ok("profiles:write"),
        _ => Err("invalid"),
    }
}
fn safe_name(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        s.len() <= 255 && !s.contains("://") && !s.contains('@') && !s.chars().any(char::is_control)
    })
}
fn summary(rows: &[Value]) -> Vec<Value> {
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            json!({
                "index":index,
                "kind":row["kind"].as_str(),
                "name":safe_name(&row["metadata"]["name"]),
                "namespace":safe_name(&row["metadata"]["namespace"])
            })
        })
        .collect()
}

impl Management {
    pub fn view(&self) -> Value {
        let reviews = self
            .approvals
            .iter()
            .filter(|(_, r)| r.expires > now() && !r.approved)
            .map(|(id, r)| json!({"id":id,"request":r}))
            .collect::<Vec<_>>();
        json!({"scopes":super::catalog::SCOPES,"reviews":reviews,"conflict":self.conflict,"local":self.local,
            "pending":self.pending.as_ref().map(|p|json!({"id":p.id,"client":p.client,"deadline":p.deadline}))})
    }
    pub fn forget(&mut self, client: &str) {
        self.approvals.retain(|_, r| r.client != client);
        self.drafts.retain(|_, d| d.owner != client);
    }
    pub fn review(&mut self, id: &str, accept: bool) -> Result<()> {
        let r = self
            .approvals
            .get_mut(id)
            .filter(|r| r.expires > now() && !r.approved)
            .ok_or("conflict")?;
        if accept {
            r.approved = true
        } else {
            self.approvals.remove(id);
        }
        Ok(())
    }
    fn draft(&self, id: &str, owner: &str) -> Result<&Draft> {
        self.drafts
            .get(id)
            .filter(|d| d.owner == owner && d.expires > now())
            .ok_or("conflict")
    }
}

fn events(h: &Host) -> Result<Value> {
    let path = h.root.join("mcp-audit.jsonl");
    if !path.exists() {
        return Ok(json!({"events":[]}));
    }
    let meta = path.symlink_metadata().map_err(|_| "storage")?;
    if !meta.is_file() || meta.len() > 9 * 1024 * 1024 {
        return Err("storage");
    }
    let text = fs::read_to_string(path).map_err(|_| "storage")?;
    let events = text
        .lines()
        .rev()
        .take(50)
        .filter_map(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| {
            json!({"time":v["time"].as_u64(),"client":safe_name(&v["client"]),
            "action":safe_name(&v["action"]),"outcome":safe_name(&v["outcome"])})
        })
        .collect::<Vec<_>>();
    Ok(json!({"events":events}))
}
impl Host {
    pub(super) fn flush_receipts(&self) -> Result<()> {
        write(
            &self.root.join("mcp-receipts.json"),
            &self.management.receipts,
        )
    }
    pub(super) fn allowed_for(
        &self,
        access: &Access,
        tool: &Tool,
        args: &Value,
        client: &str,
    ) -> bool {
        let draft = args["draft"].as_str().unwrap_or("");
        if matches!(tool.name, "commit_transaction" | "stage_resource")
            && let Ok(d) = self.management.draft(draft, client)
        {
            if d.scopes.iter().any(|s| !access.has(s)) {
                return false;
            }
            if tool.name == "stage_resource" {
                let old = args["index"].as_u64().and_then(|n| d.rows.get(n as usize));
                if args["operation"] != "insert"
                    && old
                        .and_then(|row| scope(row).ok())
                        .is_some_and(|s| !access.has(s))
                {
                    return false;
                }
                if args["operation"] != "delete"
                    && scope(&args["resource"]).is_ok_and(|s| !access.has(s))
                {
                    return false;
                }
            }
        }
        if tool.name == "restore_snapshot"
            && let Some(id) = args["snapshot"].as_str()
            && let Ok(s) = self.snapshot(id, client)
            && let Ok((current, _)) = self.edit_source()
        {
            for source in [&current, &s.source] {
                if let Ok(rows) = Self::editor_rows(source)
                    && rows
                        .iter()
                        .filter_map(|r| scope(r).ok())
                        .any(|s| !access.has(s))
                {
                    return false;
                }
            }
        }
        if matches!(tool.name, "confirm_transaction" | "rollback_transaction")
            && let Some(p) = self.management.pending.as_ref()
        {
            return client == p.client && p.scopes.iter().all(|s| access.has(s));
        }
        true
    }
    pub fn recent_events(&self) -> Result<Value> {
        events(self)
    }
    fn snapshot(&self, id: &str, client: &str) -> Result<Snapshot> {
        if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid");
        }
        let path = self.root.join(format!("snapshot-{id}.json"));
        let s: Snapshot = serde_json::from_slice(&fs::read(path).map_err(|_| "storage")?)
            .map_err(|_| "invalid")?;
        if s.client != client || s.profile != self.prefs.selected {
            return Err("denied");
        }
        Ok(s)
    }
    fn stage(&mut self, id: &str, client: &str, a: &Access, args: &Value) -> Result<Value> {
        let d = self
            .management
            .drafts
            .get_mut(id)
            .filter(|d| d.owner == client && d.expires > now())
            .ok_or("conflict")?;
        let index =
            usize::try_from(args["index"].as_u64().ok_or("invalid")?).map_err(|_| "invalid")?;
        let op = args["operation"].as_str().ok_or("invalid")?;
        if d.changes.len() >= 128
            || index > d.rows.len()
            || (op != "insert" && index == d.rows.len())
        {
            return Err("invalid");
        }
        let mut scopes = d.scopes.clone();
        let row = &args["resource"];
        if op != "insert" {
            scopes.insert(scope(&d.rows[index])?.into());
        }
        if op != "delete" {
            scopes.insert(scope(row)?.into());
            if row.to_string().contains("<keep-private>") || row.get("desktopDisabled").is_some() {
                return Err("invalid");
            }
        } else if !row.is_null() {
            return Err("invalid");
        }
        if scopes.iter().any(|s| !a.has(s)) {
            return Err("denied");
        }
        let mut rows = d.rows.clone();
        let affected = match op {
            "insert" => {
                rows.insert(index, row.clone());
                row.clone()
            }
            "replace" => {
                rows[index] = row.clone();
                row.clone()
            }
            "delete" => rows.remove(index),
            _ => return Err("invalid"),
        };
        if rows.is_empty()
            || rows.len() > 2048
            || rows.iter().map(|r| r.to_string().len()).sum::<usize>()
                > pathchord_config::MAX_CONFIGURATION_BYTES as usize
        {
            return Err("invalid");
        }
        d.rows = rows;
        d.scopes = scopes;
        d.changes.push(json!({"operation":op,"index":index,"kind":affected["kind"],"name":safe_name(&affected["metadata"]["name"])}));
        Ok(json!({"draft":id,"changes":d.changes,"resources":summary(&d.rows)}))
    }
    pub async fn mcp_call(
        &mut self,
        client: &str,
        access: &Access,
        tool: &Tool,
        args: &Value,
    ) -> Result<Value> {
        if !access.has(tool.scope) || !self.allowed_for(access, tool, args, client) {
            return Err("denied");
        }
        let name = tool.name;
        let key = format!("{client}/{}", args["request_key"].as_str().unwrap_or(""));
        let fingerprint = signature(json!([name, args]));
        if tool.mutation
            && let Some((saved, result)) = self.management.receipts.get(&key)
        {
            return if *saved == fingerprint {
                Ok(result.clone())
            } else {
                Err("conflict")
            };
        }
        if tool.mutation && self.guarded() {
            return Err("conflict");
        }
        let mut scopes = vec![tool.scope.to_owned()];
        if matches!(name, "restore_snapshot" | "commit_transaction") {
            scopes.push("config:read".into());
        }
        let draft = args["draft"].as_str().unwrap_or("");
        let mut candidate = None;
        let mut description = json!({"id":args["id"].as_str(),"profile":args["profile"].as_str(),"node":args["node_id"].as_str(),"name":args["name"].as_str(),"generation":args["generation"].as_u64()});
        if name == "commit_transaction" {
            let d = self.management.draft(draft, client)?;
            if d.changes.is_empty() {
                return Err("invalid");
            }
            scopes.extend(d.scopes.iter().cloned());
            let (_, after, _) = self.candidate(&d.base, d.rows.clone())?;
            let review = profiles::inspect_at(&after, Some(&self.directory()?))?;
            description = json!({"changes":d.changes,"revision":d.base,"peers":review["peers"],"digest":profiles::revision(&after)});
            candidate = Some((d.base.clone(), after));
        } else if name == "restore_snapshot" {
            let snapshot = self.snapshot(args["snapshot"].as_str().ok_or("invalid")?, client)?;
            let (current, base) = self.edit_source()?;
            for row in Self::editor_rows(&snapshot.source)?
                .iter()
                .chain(Self::editor_rows(&current)?.iter())
            {
                if row["kind"] != "IngressService" {
                    scopes.push(scope(row)?.into())
                }
            }
            scopes.sort();
            scopes.dedup();
            description = json!({"snapshot":args["snapshot"],"revision":base});
            candidate = Some((base, snapshot.source));
        }
        if name == "download_geodata" {
            description = json!({"host":args["url"].as_str().and_then(|s|reqwest::Url::parse(s).ok()).and_then(|u|u.host_str().map(str::to_string)),"site":args["site"]});
        }
        if !scopes.iter().all(|s| access.has(s)) {
            return Err("denied");
        }
        if tool.mutation {
            if self.management.receipts.len() >= 4096 {
                return Err("control");
            }
            if scopes.iter().any(|s| access.review.contains(s))
                || scopes.iter().any(|s| s == "enrollment:write")
            {
                if self.management.service {
                    return Err("denied");
                }
                let target = self.prefs.selected.clone();
                let state = self.state().await?;
                let revision = self.edit_source().ok().map(|(_, r)| r);
                let binding = signature(json!([
                    client,
                    target,
                    revision,
                    state["generation"],
                    fingerprint,
                    description,
                    candidate.as_ref().map(|(_, s)| profiles::revision(s))
                ]));
                let reviews = &mut self.management.approvals;
                reviews.retain(|_, r| r.expires > now());
                if let Some(id) = reviews
                    .iter()
                    .find_map(|(id, r)| (r.fingerprint == binding).then_some(id.clone()))
                {
                    if !reviews[&id].approved {
                        return Ok(json!({"state":"approval_required","approval":id}));
                    }
                    reviews.remove(&id);
                } else {
                    if reviews.len() >= 32 {
                        return Err("control");
                    }
                    let id = identifier()?;
                    reviews.insert(
                        id.clone(),
                        Review {
                            client: client.into(),
                            operation: name.into(),
                            target,
                            description,
                            expires: now().saturating_add(300),
                            approved: false,
                            fingerprint: binding,
                        },
                    );
                    return Ok(json!({"state":"approval_required","approval":id}));
                }
            }
            audit(self, client, name, "executing")?;
            // A lost response must never cause a second execution. A crash
            // between an external side effect and its receipt is uncertain.
            self.management.receipts.insert(
                key.clone(),
                (fingerprint.clone(), json!({"state":"uncertain"})),
            );
            if let Err(e) = self.flush_receipts() {
                self.management.receipts.remove(&key);
                return Err(e);
            }
        }
        let result = async {
            let value = match name {
            "commit_transaction"
            | "restore_snapshot"
            | "start_service"
            | "stop_service"
            | "restart_service"
            | "enable_system_proxy"
            | "disable_system_proxy" => {
                let result = self
                    .guarded_change(client, key.clone(), name, args, scopes, candidate)
                    .await?;
                if name == "commit_transaction" {
                    self.management.drafts.remove(draft);
                }
                result
            }
            "confirm_transaction" | "rollback_transaction" => {
                self.finish_change(client, access, args, name == "confirm_transaction")
                    .await?
            }
            "begin_transaction" => {
                self.management.drafts.retain(|_, d| d.expires > now());
                if self.management.drafts.len() >= 16 {
                    return Err("control");
                }
                let id = identifier()?;
                let view = self.open_profile()?;
                let base = view["revision"].as_str().ok_or("invalid")?.to_owned();
                let rows = view["rows"].as_array().ok_or("invalid")?.clone();
                let result = json!({"draft":id,"revision":base,"resources":summary(&rows)});
                self.management.drafts.insert(
                    id,
                    Draft {
                        owner: client.into(),
                        base,
                        rows,
                        scopes: BTreeSet::new(),
                        changes: Vec::new(),
                        expires: now().saturating_add(900),
                    },
                );
                result
            }
            "stage_resource" => self.stage(draft, client, access, args)?,
            "discard_transaction" => {
                self.management.draft(draft, client)?;
                self.management.drafts.remove(draft);
                json!({"discarded":true})
            }
            "preview_changes" | "validate_config" => {
                let d = self.management.draft(draft, client)?;
                self.candidate(&d.base, d.rows.clone())?;
                json!({"valid":true,"changes":d.changes,"revision":d.base,"restart":self.owned.is_some(),"required":d.scopes})
            }
            "create_snapshot" => {
                let id = identifier()?;
                let (source, revision) = self.edit_source()?;
                write(
                    &self.root.join(format!("snapshot-{id}.json")),
                    &Snapshot {
                        client: client.into(),
                        profile: self.prefs.selected.clone(),
                        source,
                    },
                )?;
                json!({"snapshot":id,"revision":revision})
            }
            "probe_nodes" | "set_node_preference" => {
                let change = if name == "probe_nodes" {
                    Change::Probe
                } else {
                    Change::Prefer(args["node_id"].as_str())
                };
                self.delegated_node_action(
                    client,
                    args["request_key"].as_str().ok_or("invalid")?,
                    change,
                    args["generation"].as_u64().ok_or("invalid")?,
                )
                .await?;
                json!({"accepted":true})
            }
            "refresh_subscription" => {
                self.mutate(
                    "refresh",
                    args["id"].as_str().ok_or("invalid")?,
                    args["revision"].as_u64().ok_or("invalid")?,
                    args["generation"].as_u64().ok_or("invalid")?,
                )
                .await?;
                json!({"accepted":true})
            }
            "select_profile" | "delete_profile" => {
                let id = args["profile"].as_str().ok_or("invalid")?;
                let mut prefs = self.prefs.clone();
                if !prefs.profiles.contains_key(id) {
                    return Err("profile");
                }
                if name == "select_profile" {
                    prefs.selected = id.into()
                } else {
                    if prefs.selected == id {
                        return Err("denied");
                    }
                    prefs.profiles.remove(id);
                }
                self.store(prefs)?;
                json!({"accepted":true})
            }
            "create_profile" | "clone_profile" => {
                if self.pending.is_some() {
                    return Err("conflict");
                }
                let title = args["name"].as_str().ok_or("invalid")?;
                let source = if name == "clone_profile" {
                    let (before, _) = self.edit_source()?;
                    let mut rows = profiles::objects(&before)?;
                    rows.retain(|r| r["kind"] != "IngressService");
                    profiles::documents(&rows)?
                } else {
                    profiles::DEFAULT.into()
                };
                let preview = self.preview(title.into(), source)?;
                let token = preview["token"].as_str().ok_or("invalid")?.to_owned();
                self.save(token.clone()).await?;
                json!({"profile":token})
            }
            "download_geodata" => {
                let revision = self.edit_source()?.1;
                let data =
                    crate::geo_download::fetch(args["url"].as_str().ok_or("invalid")?).await?;
                let data = profiles::validate_geo(data, args["site"].as_bool().ok_or("invalid")?)?;
                json!({"reference":self.store_geo(&data,&revision)?})
            }
            _ => self.observe_mcp(access, name, args).await?,
            };
            Ok::<Value,&'static str>(value)
        }.await;
        let result = match result {
            Ok(value) => value,
            Err(reason) => {
                if tool.mutation && !self.guarded() {
                    self.management
                        .receipts
                        .insert(key, (fingerprint, json!({"state":"failed"})));
                    self.flush_receipts()?;
                }
                return Err(reason);
            }
        };
        if tool.mutation {
            self.management
                .receipts
                .insert(key, (fingerprint, result.clone()));
            self.flush_receipts()?;
        }
        Ok(result)
    }
}

impl Host {
    async fn observe_mcp(&mut self, access: &Access, name: &str, args: &Value) -> Result<Value> {
        Ok(match name {
            "get_status" => super::project(&self.state().await?),
            "get_capabilities" => {
                json!({"permissions":access,"tools":Tool::available(self,access).map(|t|t.name).collect::<Vec<_>>()})
            }
            "diagnose" => {
                let state = self.state().await?;
                let advice = if state["unavailable"] == true {
                    "check_control_endpoint"
                } else if state["owner"] == "none" {
                    "select_or_start_profile"
                } else if state["ready"] != true {
                    "inspect_listeners"
                } else if state["connected"] != true {
                    "check_session_and_paths_if_required"
                } else {
                    "none"
                };
                json!({"health":super::project(&state),"recommendation":advice})
            }
            "get_metrics" => {
                let state = self.state().await?;
                json!({"up":state["payload"]["up"].as_u64(),"down":state["payload"]["down"].as_u64(),"streams":state["streams"].as_u64(),"targets":state["targets"].as_u64()})
            }
            "get_recent_events" => events(self)?,
            "list_profiles" => {
                let profiles = self
                    .profiles()?
                    .iter()
                    .map(|row| json!({"id":row["id"],"name":safe_name(&row["name"])}))
                    .collect::<Vec<_>>();
                json!({"profiles":profiles,"selected":self.prefs.selected})
            }
            "list_nodes" | "list_subscriptions" | "list_paths" | "list_connections"
            | "list_sessions" => {
                let mut view = self.inventory(&name[5..]).await?;
                if let Some(items) = view["items"].as_array_mut() {
                    items.truncate(100);
                    for row in items {
                        if let Some(obj) = row.as_object_mut() {
                            obj.retain(|k, v| {
                                k != "name"
                                    && k != "source.subscription"
                                    && v.as_str().is_none_or(|s| {
                                        s.len() <= 255
                                            && !s.contains("://")
                                            && !s.contains('@')
                                            && !s.chars().any(char::is_control)
                                    })
                            });
                        }
                    }
                }
                view
            }
            "get_system_proxy" => {
                let proxy = self.review_proxy().await?;
                json!({"enabled":proxy["enabled"].as_bool(),"listener_id":safe_name(&proxy["listener_id"]),"activation_available":proxy["activation_available"].as_bool(),"effect_verified":proxy["effect_verified"].as_bool()})
            }
            "get_enrollment_request" => json!({"request":self.public_request()?}),
            "explain_route" => self.explain(args)?,
            "get_config_summary" | "list_egresses" | "list_routes" | "list_geodata" | "get_dns" => {
                let view = self.open_profile()?;
                let rows = view["rows"].as_array().ok_or("invalid")?;
                let mut items = summary(rows);
                if name != "get_config_summary" {
                    let wanted = match name {
                        "list_routes" => "routing:write",
                        "list_egresses" => "enrollment:write",
                        "list_geodata" => "geodata:write",
                        _ => "dns:write",
                    };
                    items.retain(|r| scope(r) == Ok(wanted));
                    for item in &mut items {
                        let row = &rows[item["index"].as_u64().unwrap() as usize];
                        item["disabled"] = json!(row["desktopDisabled"] == true);
                        if name == "get_dns" {
                            item["defaultRoute"] = json!(row["spec"]["defaultRoute"].as_str())
                        }
                        if name == "list_geodata" {
                            let path = row["spec"]["path"].as_str().ok_or("invalid")?;
                            let file = self.directory()?.join(path);
                            let bytes = fs::read(file).map_err(|_| "storage")?;
                            let version: String = digest_bytes(&bytes)
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            item["version"] = json!(version);
                        }
                    }
                }
                json!({"resources":items,"revision":view["revision"]})
            }
            _ => return Err("invalid"),
        })
    }
    fn explain(&self, args: &Value) -> Result<Value> {
        use pathchord_policy::*;
        let (source, _) = self.edit_source()?;
        let dir = self.directory()?;
        profiles::inspect_at(&source, Some(&dir))?;
        let graph = KubeConfig::from_yaml(&source)
            .and_then(|g| g.into_validated_snapshot(Generation::new(1)))
            .map_err(|_| "invalid")?;
        let compiled =
            CompiledPolicy::compile_with_source(&graph, Some(&dir)).map_err(|_| "invalid")?;
        let mut catalog = RuntimeCatalog::default();
        for e in &graph.config().egresses {
            catalog.set_egress(
                e.id.clone(),
                EgressRuntimeStatus {
                    state: RuntimeNodeState::Ready,
                    usable_paths: 1,
                    ..Default::default()
                },
            );
        }
        for n in &graph.config().transit_proxies {
            catalog.set_transit_proxy(
                n.id.clone(),
                TransitProxyRuntimeStatus {
                    state: RuntimeNodeState::Ready,
                    capabilities: [FlowProtocol::Tcp, FlowProtocol::Udp].into(),
                    ..Default::default()
                },
            );
        }
        let host = args["host"].as_str().ok_or("invalid")?;
        let listener_id = ListenerId::new(args["listener"].as_str().ok_or("invalid")?);
        if !graph.config().listeners.iter().any(|l| l.id == listener_id) {
            return Err("invalid");
        }
        let context = PolicyContext {
            listener_id,
            source: "127.0.0.1:12345".parse().unwrap(),
            flow_tags: Default::default(),
            authentication_identity: None,
            process: None,
            protocol: if args["protocol"] == "udp" {
                FlowProtocol::Udp
            } else {
                FlowProtocol::Tcp
            },
            target: TargetEndpoint {
                host: host
                    .parse()
                    .map(TargetHost::Ip)
                    .unwrap_or_else(|_| TargetHost::Hostname(host.into())),
                port: args["port"].as_u64().ok_or("invalid")? as u16,
            },
        };
        Ok(match compiled.evaluate(&context, &catalog) {
            Evaluation::Route(RoutePlan::Proxy(plan)) => {
                json!({"decision":"proxy","rule":plan.proxy_rule_id.as_str()})
            }
            Evaluation::Route(RoutePlan::Egress(plan)) => {
                json!({"decision":"egress","rule":plan.egress_rule_id.as_str()})
            }
            Evaluation::Direct { .. } => json!({"decision":"direct"}),
            Evaluation::Reject { reason, .. } => {
                json!({"decision":"reject","reason":format!("{reason:?}")})
            }
        })
    }
}

#[cfg(test)]
impl Management {
    pub(super) fn test_draft(&mut self, owner: &str) {
        self.drafts.insert(
            "draft".into(),
            Draft {
                owner: owner.into(),
                base: "fixture".into(),
                rows: vec![],
                scopes: BTreeSet::new(),
                changes: vec![],
                expires: now() + 60,
            },
        );
    }
}
