//! Best-effort classification only. The destination remains the original IP.
//! Names are shared by flows of one VPN, never persisted or used for trust.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, RecordType};
use pathchord_transit::outbound;

const MAX_IPS: usize = 4096;
const MAX_NAMES_PER_IP: usize = 4;
const MAX_TTL_SECONDS: u32 = 300;
const MAX_ANSWERS: usize = 128;
const MAX_ALIASES: usize = 16;

#[derive(Default)]
pub struct DnsHints(Mutex<Cache>);

// Never expose observed destinations through the runtime's Debug implementation.
impl std::fmt::Debug for DnsHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsHints(..)")
    }
}

#[derive(Default)]
struct Cache {
    generation: Option<u64>,
    entries: BTreeMap<IpAddr, Names>,
    // New addresses cannot be attributed while a dropped answer may still
    // refer to them. Continue processing conflicts for known addresses.
    overflow_until: Option<Instant>,
}

#[derive(Default)]
struct Names {
    names: BTreeMap<Arc<str>, Instant>,
    // Never choose from a partial list of owners of a shared address.
    overflow_until: Option<Instant>,
}

impl Names {
    fn insert(&mut self, name: &Arc<str>, now: Instant, expires: Instant) {
        self.names.retain(|_, until| *until > now);
        if self.names.len() < MAX_NAMES_PER_IP || self.names.contains_key(name) {
            self.names.insert(Arc::clone(name), expires);
        } else {
            self.overflow_until = self.overflow_until.max(Some(expires));
        }
    }

    fn unique(&self, now: Instant) -> Option<String> {
        if self.overflow_until.is_some_and(|until| until > now) {
            return None;
        }
        let mut live = self.names.iter().filter(|(_, until)| **until > now);
        let (name, _) = live.next()?;
        live.next().is_none().then(|| name.to_string())
    }
}

impl DnsHints {
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let cache = self.0.lock().ok()?;
        if cache.generation != outbound::network_plan().map(|plan| plan.generation) {
            return None;
        }
        cache.entries.get(&ip)?.unique(Instant::now())
    }

    /// Called only after the resolver checks response ID, opcode and question.
    pub(crate) fn observe(
        &self,
        response: &Message,
        generation: Option<u64>,
        ttl_limit: u32,
        now: Instant,
    ) {
        let Some((name, ips, ttl)) = addresses(response) else {
            return;
        };
        let expires = now + Duration::from_secs(u64::from(ttl.min(ttl_limit)));
        let Ok(mut cache) = self.0.lock() else {
            return;
        };
        if generation < cache.generation {
            // A delayed answer from a retired network cannot clear new hints.
            return;
        }
        if cache.generation != generation {
            *cache = Cache {
                generation,
                ..Cache::default()
            };
        }
        if cache.entries.len() + ips.len() > MAX_IPS
            && cache.overflow_until.is_none_or(|until| until <= now)
        {
            cache.entries.retain(|_, entry| {
                entry.overflow_until.is_some_and(|until| until > now)
                    || entry.names.values().any(|until| *until > now)
            });
        }
        for ip in ips {
            if let Some(names) = cache.entries.get_mut(&ip) {
                names.insert(&name, now, expires);
            } else if cache.entries.len() == MAX_IPS
                || cache.overflow_until.is_some_and(|until| until > now)
            {
                cache.overflow_until = cache.overflow_until.max(Some(expires));
            } else {
                cache
                    .entries
                    .entry(ip)
                    .or_default()
                    .insert(&name, now, expires);
            }
        }
    }
}

fn addresses(response: &Message) -> Option<(Arc<str>, Vec<IpAddr>, u32)> {
    let [question] = response.queries.as_slice() else {
        return None;
    };
    if response.metadata.op_code != OpCode::Query
        || response.metadata.truncation
        || response.metadata.response_code != ResponseCode::NoError
        || question.query_class != DNSClass::IN
        || !matches!(question.query_type, RecordType::A | RecordType::AAAA)
        || response.answers.len() > MAX_ANSWERS
        || question.name.is_root()
        || !question.name.iter().all(|label| {
            label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
    {
        return None;
    }
    let original = question.name.to_ascii();
    let original = original.trim_end_matches('.').to_ascii_lowercase();
    if original.parse::<IpAddr>().is_ok() {
        return None;
    }
    let mut owner = &question.name;
    let mut ttl = MAX_TTL_SECONDS;
    for _ in 0..=MAX_ALIASES {
        let mut alias = None;
        let mut ips = Vec::new();
        for rr in &response.answers {
            if rr.dns_class != DNSClass::IN || &rr.name != owner {
                continue;
            }
            match (&rr.data, question.query_type) {
                (RData::CNAME(next), _) => {
                    if alias.is_some_and(|other| other != &next.0) {
                        return None;
                    }
                    alias = Some(&next.0);
                }
                (RData::A(ip), RecordType::A) => ips.push(IpAddr::V4(ip.0)),
                (RData::AAAA(ip), RecordType::AAAA) => ips.push(IpAddr::V6(ip.0)),
                _ => continue,
            }
            ttl = ttl.min(rr.ttl);
        }
        if ttl == 0 {
            return None;
        }
        if !ips.is_empty() {
            return alias.is_none().then(|| (Arc::from(original), ips, ttl));
        }
        owner = alias?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{
        Name, Record,
        rdata::{A, AAAA, CNAME},
    };

    fn name(host: &str) -> Name {
        Name::from_ascii(host).unwrap()
    }

    fn response(host: &str, ttl: u32) -> Message {
        let mut message = Message::response(7, OpCode::Query);
        message.add_query(Query::query(name(host), RecordType::A));
        message.add_answer(Record::from_rdata(
            name(host),
            ttl,
            RData::A(A::new(192, 0, 2, 3)),
        ));
        message
    }

    #[test]
    fn cname_uses_original_name_and_shortest_lifetime_only_for_related_answers() {
        let hints = DnsHints::default();
        let mut message = response("WWW.Example.test.", 25);
        message.answers[0].name = name("cdn.example.");
        message.add_answer(Record::from_rdata(
            name("www.example.test."),
            3,
            RData::CNAME(CNAME(name("cdn.example."))),
        ));
        message.add_answer(Record::from_rdata(
            name("unrelated.example."),
            20,
            RData::A(A::new(192, 0, 2, 4)),
        ));
        message.additionals.push(Record::from_rdata(
            name("cdn.example."),
            20,
            RData::A(A::new(192, 0, 2, 5)),
        ));
        let now = Instant::now();
        hints.observe(&message, None, 60, now);
        let cache = hints.0.lock().unwrap();
        assert_eq!(cache.entries.len(), 1);
        let names = &cache.entries[&IpAddr::from([192, 0, 2, 3])];
        assert_eq!(names.unique(now).as_deref(), Some("www.example.test"));
        assert!(names.unique(now + Duration::from_secs(3)).is_none());
    }

    #[test]
    fn ambiguous_hosts_require_unique_live_evidence_and_expire_on_network_change() {
        let hints = DnsHints::default();
        let now = Instant::now();
        let ip = IpAddr::from([192, 0, 2, 3]);
        for (host, ttl) in [("one.test.", 600), ("two.test.", 2)] {
            hints.observe(&response(host, ttl), Some(1), 10, now);
        }
        {
            let cache = hints.0.lock().unwrap();
            let names = &cache.entries[&ip];
            assert_eq!(names.unique(now), None);
            assert_eq!(
                names.unique(now + Duration::from_secs(2)).as_deref(),
                Some("one.test")
            );
            assert_eq!(names.unique(now + Duration::from_secs(10)), None);
        }
        hints.observe(&response("new.test.", 600), Some(2), 600, now);
        hints.observe(&response("old.test.", 600), Some(1), 600, now);
        let cache = hints.0.lock().unwrap();
        assert_eq!(cache.entries[&ip].unique(now).as_deref(), Some("new.test"));
        assert_eq!(
            cache.entries[&ip].unique(now + Duration::from_secs(300)),
            None
        );
    }

    #[test]
    fn rejects_bad_answers_and_accepts_only_matching_address_family() {
        let mut message = response("test.example.", 1);
        message.metadata.truncation = true;
        assert!(addresses(&message).is_none());
        message.metadata.truncation = false;
        message.metadata.response_code = ResponseCode::NXDomain;
        assert!(addresses(&message).is_none());
        message.metadata.response_code = ResponseCode::NoError;
        message.queries[0].query_type = RecordType::AAAA;
        assert!(addresses(&message).is_none());
        let ip = "2001:db8::1".parse().unwrap();
        message.add_answer(Record::from_rdata(
            name("test.example."),
            60,
            RData::AAAA(AAAA(ip)),
        ));
        assert_eq!(addresses(&message).unwrap().1, vec![IpAddr::V6(ip)]);
        message
            .queries
            .push(Query::query(name("second.example."), RecordType::A));
        assert!(addresses(&message).is_none());
        assert!(addresses(&response("example.test.", 0)).is_none());
        let mut invalid = response("one.test.", 30);
        invalid.add_answer(Record::from_rdata(
            name("one.test."),
            60,
            RData::CNAME(CNAME(name("two.test."))),
        ));
        assert!(addresses(&invalid).is_none());
        invalid.answers[0] = Record::from_rdata(
            name("two.test."),
            20,
            RData::CNAME(CNAME(name("one.test."))),
        );
        assert!(addresses(&invalid).is_none());
    }

    #[test]
    fn name_overflow_cannot_turn_a_shared_ip_into_a_unique_match() {
        let mut entry = Names::default();
        let now = Instant::now();
        for n in 0..MAX_NAMES_PER_IP {
            let name: Arc<str> = format!("{n}.test").into();
            entry.insert(&name, now, now + Duration::from_secs(1));
        }
        entry.insert(
            &Arc::from("overflow.test"),
            now,
            now + Duration::from_secs(3),
        );
        let later = now + Duration::from_secs(2);
        entry.insert(&Arc::from("new.test"), later, now + Duration::from_secs(5));
        assert_eq!(entry.unique(later), None);
        assert_eq!(
            entry.unique(now + Duration::from_secs(3)).as_deref(),
            Some("new.test")
        );
    }

    #[test]
    fn capacity_never_evicts_a_live_conflict() {
        let now = Instant::now();
        let hints = DnsHints::default();
        let host = response("one.test.", 30);
        for i in 0..MAX_IPS {
            let mut response = host.clone();
            response.answers[0].data = RData::A(A(std::net::Ipv4Addr::from(i as u32)));
            hints.observe(&response, None, 60, now);
        }
        hints.observe(&host, None, 60, now);
        let mut duplicate = response("two.test.", 30);
        duplicate.answers[0].data = RData::A(A::new(0, 0, 0, 1));
        hints.observe(&duplicate, None, 60, now);
        let cache = hints.0.lock().unwrap();
        assert_eq!(cache.entries.len(), MAX_IPS);
        assert!(
            cache.entries[&IpAddr::from([0, 0, 0, 1])]
                .unique(now)
                .is_none()
        );
    }
}
