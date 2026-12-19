//! Disposable, exclusively owned nftables delivery table for a gateway.
use crate::linux_routing::atomic_write_json;
use pathchord_policy::{CompiledPolicy, FlowProtocol, ListenerConfig, PacketRule};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

type Result<T> = std::result::Result<T, String>;

trait Nft {
    fn run(&self, args: &[&str], input: &str) -> Result<Vec<u8>>;
}

struct System;
impl Nft for System {
    fn run(&self, args: &[&str], input: &str) -> Result<Vec<u8>> {
        let mut task = Command::new("nft")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nftables prerequisite: {e}"))?;
        let written = task.stdin.take().unwrap().write_all(input.as_bytes());
        let result = task.wait_with_output().map_err(|e| e.to_string())?;
        if !result.status.success() {
            return Err(format!(
                "nftables transaction failed: {}",
                String::from_utf8_lossy(&result.stderr)
                    .lines()
                    .next()
                    .unwrap_or("unknown error")
            ));
        }
        written.map_err(|e| e.to_string())?;
        Ok(result.stdout)
    }
}

#[derive(Serialize, Deserialize)]
struct Journal {
    name: String,
    inventory: Option<Value>,
}

pub(crate) struct Delivery {
    journal: PathBuf,
    nft: Box<dyn Nft + Send + Sync>,
    active: bool,
}

impl Delivery {
    pub(crate) fn new(root: &Path) -> Self {
        Self {
            journal: root.join("managed-nft.json"),
            nft: Box::new(System),
            active: false,
        }
    }

    fn inventory(&self, name: &str) -> Result<Option<Value>> {
        let data = self.nft.run(&["-j", "list", "tables"], "")?;
        let tables: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        if !tables["nftables"]
            .as_array()
            .ok_or("invalid nft table listing")?
            .iter()
            .any(|entry| entry["table"]["family"] == "inet" && entry["table"]["name"] == name)
        {
            return Ok(None);
        }
        let data = self
            .nft
            .run(&["-j", "-s", "-a", "list", "table", "inet", name], "")?;
        let mut listing: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        let objects = listing["nftables"]
            .as_array_mut()
            .ok_or("invalid nft inventory")?;
        objects.retain(|v| v.get("metainfo").is_none());
        // Dormant tables have no active hooks. Normalise that one mutable flag
        // so recovery can recognise either side of the activation transaction.
        for object in objects.iter_mut() {
            if let Some(counter) = object.get_mut("counter").and_then(Value::as_object_mut) {
                counter.remove("packets");
                counter.remove("bytes");
            }
            if let Some(table) = object.get_mut("table").and_then(Value::as_object_mut)
                && let Some(flags) = table.get_mut("flags").and_then(Value::as_array_mut)
            {
                flags.retain(|flag| flag != "dormant");
                if flags.is_empty() {
                    table.remove("flags");
                }
            }
        }
        if !objects
            .iter()
            .any(|v| v["table"]["name"] == name && v["table"]["family"] == "inet")
        {
            return Err("unexpected nft table".into());
        }
        Ok(Some(listing))
    }

    pub(crate) fn restore(&mut self) -> Result<()> {
        let data = match std::fs::read(&self.journal) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
            Ok(data) => data,
        };
        let record: Journal = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        if !record
            .name
            .strip_prefix("pc_")
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("invalid nft ownership journal".into());
        }
        if let Some(current) = self.inventory(&record.name)? {
            if record.inventory.as_ref() != Some(&current) {
                return Err("nft ownership conflict, preserving table and journal".into());
            }
            let handle = current["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|v| v["table"]["handle"].as_u64())
                .ok_or("missing nft table handle")?;
            self.nft.run(
                &["-f", "-"],
                &format!("delete table inet handle {handle}\n"),
            )?;
        }
        std::fs::remove_file(&self.journal).map_err(|e| e.to_string())?;
        self.active = false;
        Ok(())
    }

    fn checked_name(&self) -> Result<String> {
        let record: Journal =
            serde_json::from_slice(&std::fs::read(&self.journal).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if record.inventory.is_none() || self.inventory(&record.name)? != record.inventory {
            return Err("nft ownership conflict during publication".into());
        }
        Ok(record.name)
    }

    #[cfg(test)]
    pub(crate) fn install(&mut self, body: &str) -> Result<()> {
        self.stage(body)?;
        self.activate(None)
    }

    fn stage(&mut self, body: &str) -> Result<()> {
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|e| e.to_string())?;
        let name = format!("pc_{:032x}", u128::from_le_bytes(token));
        let script = format!("create table inet {name} {{\nflags dormant;\n{body}\n}}\n");
        self.nft.run(&["-c", "-f", "-"], &script)?;
        let mut record = Journal {
            name,
            inventory: None,
        };
        let save =
            |record: &Journal| atomic_write_json(&self.journal, record).map_err(|e| e.to_string());
        save(&record)?;
        if let Err(error) = self.nft.run(&["-f", "-"], &script) {
            self.restore()?;
            return Err(error);
        }
        self.active = true;
        record.inventory = Some(
            self.inventory(&record.name)?
                .ok_or("nft table was not installed")?,
        );
        save(&record)
    }

    fn activate(&mut self, old: Option<&Self>) -> Result<()> {
        let mut activate = format!("add table inet {}\n", self.checked_name()?);
        if let Some(old) = old {
            writeln!(
                activate,
                "add table inet {} {{ flags dormant; }}",
                old.checked_name()?
            )
            .unwrap();
        }
        if let Err(error) = self.nft.run(&["-f", "-"], &activate) {
            self.restore()?;
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore();
        }
    }
}

#[derive(Default)]
pub(crate) struct Snapshot {
    pub policy: Option<Arc<CompiledPolicy>>,
    pub protected: BTreeSet<SocketAddr>,
    pub pending: bool,
    pub udp_seconds: u64,
    pub cookie: u32,
}

fn packet_rules(rules: &[PacketRule], v4: bool, index: usize) -> (String, String) {
    let mut sets = String::new();
    let mut chain = String::new();
    let (family, kind) = if v4 {
        ("ip", "ipv4_addr")
    } else {
        ("ip6", "ipv6_addr")
    };
    'rules: for (i, rule) in rules.iter().enumerate() {
        let mut expr = String::new();
        for (suffix, field, values) in [
            ("src", "saddr", &rule.sources),
            ("dst", "daddr", &rule.destinations),
            ("host", "daddr", &rule.host_ips),
            ("geo", "daddr", &rule.geo_ips),
        ] {
            if values.is_empty() {
                continue;
            }
            let elements = values
                .iter()
                .filter(|(ip, _)| ip.is_ipv4() == v4)
                .map(|(ip, len)| format!("{ip}/{len}"))
                .collect::<Vec<_>>();
            if elements.is_empty() {
                continue 'rules;
            }
            let name = format!("pc{index}_{i}_{suffix}");
            writeln!(
                sets,
                "set {name} {{ type {kind}; flags interval; auto-merge; elements = {{ {} }}; }}",
                elements.join(", ")
            )
            .unwrap();
            write!(expr, "{family} {field} @{name} ").unwrap();
        }
        if rule.protocols.len() == 1 {
            expr.push_str(if rule.protocols.contains(&FlowProtocol::Udp) {
                "meta l4proto udp "
            } else {
                "meta l4proto tcp "
            });
        }
        if !rule.ports.is_empty() {
            write!(
                expr,
                "th dport {{ {} }} ",
                rule.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
            .unwrap();
        }
        let action = if rule.direct { "bypass" } else { "deliver" };
        writeln!(chain, " {expr}goto {action}{index}").unwrap();
        if expr.is_empty() {
            break;
        }
    }
    (sets, chain)
}

pub(crate) fn capture(
    listener: &ListenerConfig,
    bind: SocketAddr,
    index: usize,
    snapshot: &Snapshot,
) -> Result<String> {
    let interface = listener.interface.as_deref().ok_or("missing interface")?;
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err("unsupported kernelRouting interface name".into());
    }
    let mark = listener.mark.filter(|m| *m != 0).ok_or("invalid mark")?;
    if bind.port() == 0 {
        return Err("kernelRouting requires a fixed listener port".into());
    }
    let (family, kind) = if bind.is_ipv4() {
        ("ip", "ipv4_addr")
    } else {
        ("ip6", "ipv6_addr")
    };
    let mut sources = Vec::new();
    for cidr in &listener.allowed_sources {
        let (ip, len) = cidr.split_once('/').ok_or("missing source prefix")?;
        let ip = ip.parse::<IpAddr>().map_err(|_| "invalid source address")?;
        let len = len.parse::<u8>().map_err(|_| "invalid source prefix")?;
        if ip.is_ipv4() == bind.is_ipv4() {
            sources.push(format!("{ip}/{len}"));
        }
    }
    let protocols = listener
        .protocols
        .iter()
        .map(|proto| match proto {
            FlowProtocol::Tcp => "tcp",
            FlowProtocol::Udp => "udp",
        })
        .collect::<Vec<_>>()
        .join(", ");
    if sources.is_empty() || protocols.is_empty() {
        return Err("empty kernelRouting scope".into());
    }
    let target = if bind.ip().is_unspecified() {
        format!(":{}", bind.port())
    } else {
        bind.to_string()
    };
    let sources = sources.join(", ");
    let mut exclusions = String::new();
    for endpoint in snapshot
        .protected
        .iter()
        .filter(|ep| ep.is_ipv4() == bind.is_ipv4())
    {
        writeln!(
            exclusions,
            " {family} daddr {} th dport {} return",
            endpoint.ip(),
            endpoint.port()
        )
        .unwrap();
    }
    let rules = snapshot
        .policy
        .as_ref()
        .filter(|_| {
            !snapshot.pending
                && listener.process_metadata.is_empty()
                && listener.proxy_ref.is_none()
        })
        .map(|p| p.packet_rules(&listener.id, 262144))
        .unwrap_or_default();
    let (sets, decisions) = packet_rules(&rules, bind.is_ipv4(), index);
    let direct = snapshot.cookie | 1;
    let intercept = snapshot.cookie & !1;
    let seconds = snapshot.udp_seconds.max(1);
    let l3 = if bind.is_ipv4() { "ip" } else { "ip6" };
    let timeout = if listener.protocols.contains(&FlowProtocol::Udp) {
        format!(
            "ct timeout idle{index} {{ protocol udp; l3proto {l3}; policy = {{ unreplied: {seconds}, replied: {seconds} }}; }}"
        )
    } else {
        String::new()
    };
    let set_timeout = if timeout.is_empty() {
        String::new()
    } else {
        format!("meta l4proto udp ct state new ct timeout set \"idle{index}\"")
    };
    let (mark_check, no_hint, cleanup) =
        if listener.backend == pathchord_policy::TransparentBackend::Ebpf {
            let hint = snapshot.cookie;
            // TC only attests source scope. Destination and rule order are
            // evaluated again after defrag and DNAT in this table generation.
            (
                format!("meta mark != {{ 0, {hint} }} return"),
                format!("meta mark 0 goto deliver{index}\n meta mark set 0"),
                format!("meta mark {hint} meta mark set 0"),
            )
        } else {
            ("meta mark != 0 return".into(), String::new(), String::new())
        };
    let clear = if cleanup.is_empty() {
        ""
    } else {
        "meta mark set 0"
    };
    Ok(format!(
        r#"
set lan{index} {{ type {kind}; flags interval; auto-merge; elements = {{ {sources} }}; }}
{sets}
{timeout}
counter intercept{index} {{ }}
counter direct{index} {{ }}
chain input{index} {{
 type filter hook prerouting priority dstnat + 1; policy accept;
 iifname != "{interface}" return
 {mark_check}
 fib daddr type unicast {family} saddr @lan{index} meta l4proto {{ {protocols} }} jump route{index}
 {cleanup}
}}
chain route{index} {{
{exclusions}
 ct state invalid drop
 ct state untracked goto deliver{index}
 {set_timeout}
 ct direction reply return
 ct mark {direct} {clear} counter name direct{index} return
 ct mark != 0 goto deliver{index}
 ct status dnat goto deliver{index}
 {no_hint}
 udp dport 53 goto deliver{index}
{decisions}
 goto deliver{index}
}}
chain bypass{index} {{
 ct mark set {direct} counter name direct{index} return
}}
chain deliver{index} {{
 ct mark 0 ct mark set {intercept}
 meta l4proto {{ {protocols} }} tproxy {family} to {target} meta mark set {mark} counter name intercept{index} accept
 drop
}}
"#
    ))
}

pub(crate) type SharedGateway = Arc<Mutex<Gateway>>;

pub(crate) struct Gateway {
    root: PathBuf,
    scopes: Vec<(ListenerConfig, SocketAddr)>,
    snapshot: Snapshot,
    current: Delivery,
    stopped: bool,
}

impl Gateway {
    pub(crate) fn prepare(
        root: &Path,
        scopes: Vec<(ListenerConfig, SocketAddr)>,
        mut snapshot: Snapshot,
    ) -> Result<Self> {
        let mut current = Delivery::new(root);
        current.restore()?;
        let mut alternate = Delivery::new(root);
        alternate.journal = root.join("managed-nft-alt.json");
        alternate.restore()?;
        alternate.journal = root.join("managed-nft-pending.json");
        alternate.restore()?;
        if scopes.is_empty() {
            return Ok(Self {
                root: root.into(),
                scopes,
                snapshot,
                current,
                stopped: false,
            });
        }
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        snapshot.cookie = u32::from_ne_bytes(bytes) | 0x80000000;
        if scopes.iter().any(|(l, _)| l.mark == Some(snapshot.cookie)) {
            return Err("transient mark conflicts with interception mark".into());
        }
        for (listener, _) in &scopes {
            let interface = listener
                .interface
                .as_deref()
                .ok_or("missing kernelRouting interface")?;
            if !std::fs::read_dir("/sys/class/net")
                .map_err(|e| e.to_string())?
                .flatten()
                .any(|entry| entry.file_name() == interface)
            {
                return Err(format!(
                    "kernelRouting interface {interface} is unavailable"
                ));
            }
        }
        let gateway = Self {
            root: root.into(),
            scopes,
            snapshot,
            current,
            stopped: false,
        };
        let body = gateway.render()?;
        gateway.current.nft.run(
            &["-c", "-f", "-"],
            &format!("create table inet pc_preflight {{\nflags dormant;\n{body}\n}}\n"),
        )?;
        Ok(gateway)
    }
    fn render(&self) -> Result<String> {
        self.scopes
            .iter()
            .enumerate()
            .map(|(i, (l, b))| capture(l, *b, i, &self.snapshot))
            .collect()
    }
    pub(crate) fn counters(&self) -> Result<BTreeMap<pathchord_policy::ListenerId, [u64; 2]>> {
        if !self.current.active {
            return Ok(BTreeMap::new());
        }
        // Avoid dumping potentially large GeoIP sets for a status read.
        let record: Journal = serde_json::from_slice(
            &std::fs::read(&self.current.journal).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let name = record.name;
        if !name
            .strip_prefix("pc_")
            .is_some_and(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("invalid nft table identity".into());
        }
        let data = self
            .current
            .nft
            .run(&["-j", "list", "counters", "table", "inet", &name], "")?;
        let listing: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        let counts = listing["nftables"]
            .as_array()
            .ok_or("invalid counters")?
            .iter()
            .filter_map(|entry| {
                let counter = &entry["counter"];
                Some((counter["name"].as_str()?, counter["packets"].as_u64()?))
            })
            .collect::<BTreeMap<_, _>>();
        self.scopes
            .iter()
            .enumerate()
            .map(|(i, (l, _))| {
                let lookup = |kind: &str| {
                    counts
                        .get(format!("{kind}{i}").as_str())
                        .copied()
                        .ok_or_else(|| "missing packet counter".to_string())
                };
                Ok((l.id.clone(), [lookup("direct")?, lookup("intercept")?]))
            })
            .collect()
    }
    pub(crate) fn hint(&self) -> u32 {
        self.snapshot.cookie
    }
    pub(crate) fn publish(&mut self) -> Result<()> {
        if self.stopped || self.scopes.is_empty() {
            return Ok(());
        }
        let body = self.render()?;
        let mut next = Delivery::new(&self.root);
        if self.current.active && self.current.journal == next.journal {
            next.journal = self.root.join("managed-nft-alt.json");
        }
        next.restore()?;
        next.stage(&body)?;
        next.activate(self.current.active.then_some(&self.current))?;
        self.current = next;
        Ok(())
    }
    /// Keep candidate bypasses dormant until the control transaction commits.
    /// During the handoff only already pinned flows may bypass userspace.
    pub(crate) fn commit_policy<T>(
        &mut self,
        policy: Arc<CompiledPolicy>,
        commit: impl FnOnce() -> std::result::Result<T, crate::ReloadError>,
    ) -> std::result::Result<T, crate::ReloadError> {
        if self.stopped || self.scopes.is_empty() {
            return commit();
        }
        let previous = self.snapshot.policy.replace(policy);
        let stage = (|| -> Result<Delivery> {
            let mut candidate = Delivery::new(&self.root);
            candidate.journal = self.root.join("managed-nft-pending.json");
            if candidate.journal == self.current.journal {
                // publish() selects the primary slot while pending is live.
                candidate.journal = self.root.join("managed-nft-alt.json");
            }
            candidate.restore()?;
            candidate.stage(&self.render()?)?;
            Ok(candidate)
        })();
        let candidate_policy = self.snapshot.policy.take();
        let Ok(mut candidate) = stage else {
            self.snapshot.policy = previous;
            return Err(crate::ReloadError::ControlCommit);
        };
        if self.publish().is_err() {
            self.snapshot.policy = previous;
            return Err(crate::ReloadError::ControlCommit);
        }
        let result = commit();
        if result.is_err() {
            self.snapshot.policy = previous;
            drop(candidate);
            self.publish()
                .map_err(|_| crate::ReloadError::ControlCommit)?;
            return result;
        }
        self.snapshot.policy = candidate_policy;
        // Keep the interception-only generation active on activation failure.
        // The committed userspace policy remains authoritative in that case.
        if let Err(e) = candidate.activate(Some(&self.current)) {
            eprintln!("kernelRouting activation failed, routing through Ingress: {e}");
        } else {
            self.current = candidate;
        }
        result
    }
    pub(crate) fn protect(
        &mut self,
        endpoints: &BTreeSet<SocketAddr>,
        pending: bool,
    ) -> Result<()> {
        if self.snapshot.protected == *endpoints && self.snapshot.pending == pending {
            return Ok(());
        }
        let previous = std::mem::replace(&mut self.snapshot.protected, endpoints.clone());
        let was_pending = std::mem::replace(&mut self.snapshot.pending, pending);
        if let Err(error) = self.publish() {
            // Retry with interception only. Empty exclusions force all
            // eligible new flows through the pending userspace guard.
            self.snapshot.protected.clear();
            self.snapshot.pending = true;
            if self.publish().is_err() {
                self.snapshot.protected = previous;
                self.snapshot.pending = was_pending;
            }
            return Err(error);
        }
        Ok(())
    }
    pub(crate) fn shutdown(&mut self) -> Result<()> {
        self.stopped = true;
        if self.current.active {
            self.current.restore()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct State {
        table: Option<String>,
        active: bool,
        calls: usize,
        fail: usize,
    }
    struct Fake(Arc<Mutex<State>>);
    impl Nft for Fake {
        fn run(&self, args: &[&str], input: &str) -> Result<Vec<u8>> {
            let mut state = self.0.lock().unwrap();
            state.calls += 1;
            if state.calls == state.fail {
                return Err("injected nft failure".into());
            }
            if args.contains(&"list") {
                let entries = state
                    .table
                    .iter()
                    .map(|name| json!({"table":{"family":"inet","name":name,"handle":32}}))
                    .collect::<Vec<_>>();
                return Ok(json!({"nftables":entries}).to_string().into_bytes());
            }
            if args.contains(&"-c") {
                return Ok(vec![]);
            }
            if input.starts_with("create table") {
                assert!(input.contains("flags dormant"));
                state.table = input.split_whitespace().nth(3).map(str::to_owned);
            } else if input.starts_with("add table") {
                state.active = true;
            } else {
                assert_eq!(input, "delete table inet handle 32\n");
                state.table = None;
                state.active = false;
            }
            Ok(vec![])
        }
    }

    #[test]
    fn installation_failures_never_activate_unjournaled_capture() {
        for step in 1..=7 {
            let root = std::env::temp_dir().join(format!("pc-nft-{}-{step}", std::process::id()));
            let state = Arc::new(Mutex::new(State {
                fail: step,
                ..Default::default()
            }));
            let mut delivery = Delivery::new(&root);
            delivery.nft = Box::new(Fake(state.clone()));
            assert!(delivery.install("chain test { }").is_err());
            if step == 5 || step == 6 {
                delivery.restore().unwrap();
            }
            assert!(!state.lock().unwrap().active);
            if matches!(step, 3 | 4) {
                // No verified inventory exists. Never infer ownership from the name alone.
                assert!(
                    delivery
                        .restore()
                        .unwrap_err()
                        .contains("ownership conflict")
                );
                assert!(delivery.journal.exists());
                state.lock().unwrap().table = None;
                delivery.restore().unwrap();
            }
            assert!(state.lock().unwrap().table.is_none());
            assert!(!delivery.journal.exists());
            if root.exists() {
                std::fs::remove_dir(root).unwrap();
            }
        }
    }
}
