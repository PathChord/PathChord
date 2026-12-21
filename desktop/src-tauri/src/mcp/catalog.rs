//! One allowlist for discovery, execution, local grant editing and OAuth scopes.
use super::{Host, Result, Value, json};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Access {
    pub scopes: BTreeSet<String>,
    pub review: BTreeSet<String>,
}
impl Access {
    pub fn limited(nodes: bool) -> Self {
        let mut a = Self::default();
        a.scopes.insert("status:read".into());
        if nodes {
            a.scopes.insert("nodes:write".into());
        }
        a
    }
    pub fn check(&self) -> Result<()> {
        if !self.has("status:read")
            || !self.review.is_subset(&self.scopes)
            || self.scopes.iter().any(|s| !SCOPES.contains(&s.as_str()))
        {
            return Err("invalid");
        }
        Ok(())
    }
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }
}
pub use pathchord_control::management::MCP_SCOPES as SCOPES;
pub struct Tool {
    pub name: &'static str,
    pub scope: &'static str,
    pub desc: &'static str,
    pub args: &'static str,
    pub mutation: bool,
}
macro_rules! tools {
    ($($name:literal,$scope:literal,$desc:literal,$args:literal,$write:literal;)+)=>{
        pub static TOOLS:&[Tool]=&[$(Tool{name:$name,scope:$scope,desc:$desc,args:$args,mutation:$write},)+];
    }
}
tools! {
"get_status","status:read","Read ownership and current Ingress health. Null means unavailable.","",false;
"get_capabilities","status:read","Return current permissions, review requirements and available tools.","",false;
"list_sessions","status:read","Read bounded Session and Path counts.","",false;
"list_paths","metrics:read","List Path health for active Sessions.","",false;
"get_metrics","metrics:read","Read current payload counters.","",false;
"list_connections","metrics:read","Read bounded connection counters without targets.","",false;
"get_recent_events","logs:read","Read recent sanitized management outcomes.","",false;
"diagnose","diagnostics:run","Check readiness and suggest a repair without executing it.","",false;
"list_profiles","profiles:read","List profile identifiers and names.","",false;
"create_profile","profiles:write","Create a direct profile while stopped.","name",true;
"clone_profile","profiles:write","Clone the selected profile while stopped.","name",true;
"select_profile","profiles:write","Select a saved profile while stopped.","profile",true;
"delete_profile","profiles:write","Remove an inactive profile from the catalog.","profile",true;
"list_nodes","nodes:read","Read node identifiers and health.","",false;
"probe_nodes","nodes:write","Run configured node probes.","generation",true;
"set_node_preference","nodes:write","Prefer an eligible ordinary proxy or pass null to clear.","generation node_id",true;
"pin_proxy_rule","nodes:write","Pin an ordinary Proxy rule to an eligible node for new flows.","generation rule_id node_id",true;
"unpin_proxy_rule","nodes:write","Restore automatic selection for an ordinary Proxy rule.","generation rule_id",true;
"list_subscriptions","subscriptions:read","Read subscription identifiers, revisions and state.","",false;
"refresh_subscription","subscriptions:write","Refresh an existing subscription at its observed revision.","generation id revision",true;
"list_routes","routing:read","List configured routing rules in order.","",false;
"explain_route","routing:read","Simulate a flow against the selected profile with static candidates ready. No target connection.","listener host port protocol",false;
"get_dns","dns:read","Read resolver policy summaries.","",false;
"list_geodata","geodata:read","Read local dataset metadata.","",false;
"download_geodata","geodata:write","Validate a public HTTPS dataset and stage a private file reference.","url site",true;
"list_egresses","enrollment:read","List explicitly enrolled Egress associations.","",false;
"get_enrollment_request","enrollment:read","Build a public device enrollment request.","",false;
"get_config_summary","config:read","Inspect the resource names and revision without secrets.","",false;
"begin_transaction","config:read","Create an isolated draft of the current profile.","",false;
"stage_resource","config:apply","Insert, replace or delete a typed resource at an index. An insert at the length appends.","draft operation index resource",false;
"preview_changes","config:read","Validate the draft graph and show resource changes.","draft",false;
"validate_config","config:read","Validate a draft against the current profile revision.","draft",false;
"discard_transaction","config:read","Discard the caller's draft.","draft",false;
"commit_transaction","config:apply","Apply a validated draft. Confirm the returned transaction within 120 seconds.","draft",true;
"create_snapshot","config:read","Store a private profile snapshot and return an opaque identifier.","",true;
"restore_snapshot","config:rollback","Restore an owned snapshot to its original profile.","snapshot",true;
"confirm_transaction","status:read","Confirm a verified change before its deadline.","transaction generation",false;
"rollback_transaction","status:read","Undo your pending change immediately.","transaction",false;
"start_service","service:control","Start the selected desktop profile.","",true;
"stop_service","service:control","Stop owned Ingress.","generation",true;
"restart_service","service:control","Restart owned Ingress.","generation",true;
"get_system_proxy","status:read","Read OS proxy activation availability and state.","",false;
"enable_system_proxy","system-proxy:write","Enable a verified owned Windows listener.","generation id",true;
"disable_system_proxy","system-proxy:write","Restore prior OS proxy settings.","generation",true;
}
impl Tool {
    pub fn available(h: &Host, a: &Access) -> impl Iterator<Item = &'static Self> {
        TOOLS.iter().filter(move |t| {
            if !a.has(t.scope) {
                return false;
            }
            if t.name.contains("system_proxy") && (!cfg!(windows) || h.owned.is_none()) {
                return false;
            }
            if h.attached.is_some()
                && (t.mutation
                    || t.scope.starts_with("config:")
                    || t.scope.starts_with("profiles:")
                    || t.scope.starts_with("enrollment:")
                    || t.scope.starts_with("routing:")
                    || t.scope.starts_with("dns:")
                    || t.scope.starts_with("geodata:"))
            {
                return false;
            }
            if h.management.service
                && (a.review.contains(t.scope) || t.name.contains("system_proxy"))
            {
                return false;
            }
            match t.name {
                "stage_resource" | "commit_transaction" | "restore_snapshot" => {
                    a.has("config:read")
                }
                "probe_nodes"
                | "set_node_preference"
                | "pin_proxy_rule"
                | "unpin_proxy_rule"
                | "refresh_subscription"
                | "stop_service"
                | "restart_service" => h.owned.is_some(),
                "start_service" | "create_profile" | "clone_profile" | "select_profile"
                | "delete_profile" => h.owned.is_none(),
                "list_nodes" | "list_subscriptions" | "list_sessions" | "list_paths"
                | "list_connections" | "get_metrics" => h.endpoint().is_ok(),
                "confirm_transaction" | "rollback_transaction" => h.management.pending.is_some(),
                _ => true,
            }
        })
    }
    pub fn dispatch(h: &Host, a: &Access, client: &str, params: &Value) -> Option<&'static Self> {
        if let Some(key) = params["arguments"]["request_key"].as_str()
            && h.management
                .receipts
                .contains_key(&format!("{client}/{key}"))
        {
            return TOOLS
                .iter()
                .find(|t| t.mutation && a.has(t.scope) && params["name"] == t.name);
        }
        Self::resolve(h, a, params)
    }
    pub fn resolve(h: &Host, a: &Access, params: &Value) -> Option<&'static Self> {
        Self::available(h, a).find(|t| params["name"] == t.name)
    }
    fn keys(&self) -> impl Iterator<Item = &str> {
        self.args
            .split_whitespace()
            .chain(self.mutation.then_some("request_key"))
    }
    pub fn schema(&self) -> Value {
        let keys: Vec<_> = self.keys().collect();
        let mut properties = json!({});
        for k in &keys {
            properties[*k] = match *k {
                "generation" | "index" | "revision" => json!({"type":"integer","minimum":0}),
                "port" => json!({"type":"integer","minimum":1,"maximum":65535}),
                "site" => json!({"type":"boolean"}),
                "node_id" => json!({"type":["string","null"],"minLength":1,"maxLength":255}),
                "resource" => json!({"type":["object","null"]}),
                "operation" => json!({"enum":["insert","replace","delete"]}),
                "protocol" => json!({"enum":["tcp","udp"]}),
                "request_key" => json!({"type":"string","pattern":"^[a-zA-Z0-9_-]{1,64}$"}),
                _ => json!({"type":"string","minLength":1,"maxLength":8192}),
            }
        }
        let mut output = json!({"type":"object"});
        if self.name == "get_status" {
            output = json!({"type":"object","properties":{"owner":{"type":"string"},"connected":{"type":["boolean","null"]},"ready":{"type":["boolean","null"]},"paths":{"type":["integer","null"]},"sessions":{"type":["integer","null"]},"generation":{"type":["integer","null"]}}});
        }
        json!({"name":self.name,"description":self.desc,"inputSchema":{"type":"object","properties":properties,"required":keys,"additionalProperties":false},"outputSchema":output,
        "annotations":{"readOnlyHint":!self.mutation && !matches!(self.name,"confirm_transaction"|"rollback_transaction"|"stage_resource"|"begin_transaction"|"discard_transaction")}})
    }
    pub fn validate(&self, args: &Value) -> bool {
        let Some(m) = args.as_object() else {
            return false;
        };
        m.len() == self.keys().count()
            && self.keys().all(|k| {
                let Some(v) = m.get(k) else { return false };
                match k {
                    "generation" | "index" | "revision" => v.is_u64(),
                    "port" => v.as_u64().is_some_and(|p| (1..=65535).contains(&p)),
                    "site" => v.is_boolean(),
                    "node_id" => {
                        v.is_null()
                            || v.as_str().is_some_and(|s| {
                                !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control)
                            })
                    }
                    "resource" => v.is_null() || v.is_object(),
                    "operation" => matches!(v.as_str(), Some("insert" | "replace" | "delete")),
                    "protocol" => matches!(v.as_str(), Some("tcp" | "udp")),
                    "request_key" => v.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    }),
                    _ => v.as_str().is_some_and(|s| {
                        !s.is_empty() && s.len() <= 8192 && !s.chars().any(char::is_control)
                    }),
                }
            })
    }
}
