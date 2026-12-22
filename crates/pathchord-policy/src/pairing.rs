//! Bounded public documents shared by file and QR pairing.
use crate::config::{
    MAX_EGRESS_ENDPOINTS, normalize_endpoint_host, valid_spec_identifier, validate_host,
    validate_public_key,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Document {
    Request {
        v: u8,
        ingress_id: String,
        public_key: String,
    },
    Connection {
        v: u8,
        egress_id: String,
        public_key: String,
        endpoints: Vec<Endpoint>,
    },
}

impl Document {
    fn validate(&self) -> Result<(), &'static str> {
        let (v, id, key) = match self {
            Self::Request {
                v,
                ingress_id,
                public_key,
            } => (v, ingress_id, public_key),
            Self::Connection {
                v,
                egress_id,
                public_key,
                endpoints,
            } => {
                if !(1..=MAX_EGRESS_ENDPOINTS).contains(&endpoints.len()) {
                    return Err("expected 1 to 32 Egress endpoints");
                }
                let mut seen = BTreeSet::new();
                for Endpoint { host, port } in endpoints {
                    validate_host("host", host).map_err(|_| "invalid Egress host")?;
                    if *port == 0 || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
                        return Err("advertise a reachable host and nonzero port");
                    }
                    if !seen.insert((normalize_endpoint_host(host), *port)) {
                        return Err("duplicate Egress endpoint");
                    }
                }
                (v, egress_id, public_key)
            }
        };
        if *v != 1 {
            return Err("unsupported pairing version");
        }
        if !valid_spec_identifier(id) {
            return Err("invalid pairing identifier");
        }
        validate_public_key("publicKey", key).map_err(|_| "invalid pairing fingerprint")?;
        if key.bytes().all(|b| b == b'A') {
            return Err("invalid zero fingerprint");
        }
        Ok(())
    }
    /// A pairing import cannot rotate an already pinned Egress.
    pub fn accepts_pin(&self, id: &str, pin: &str) -> bool {
        matches!(self, Self::Connection {egress_id, public_key, ..} if egress_id != id || public_key == pin)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BYTES {
            return Err("pairing document exceeds 16 KiB");
        }
        let doc: Self = serde_json::from_slice(bytes).map_err(|_| "invalid pairing document")?;
        doc.validate()?;
        Ok(doc)
    }
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let data = serde_json::to_vec(self).map_err(|_| "cannot encode pairing document")?;
        if data.len() > MAX_BYTES {
            return Err("pairing document exceeds 16 KiB");
        }
        Ok(data)
    }
}

/// Expand a reviewed connection card without changing any routing decision.
/// Reuse the local scheduler and transit inventory when present.
pub fn connection_resources(
    card: &Document,
    existing: &[serde_json::Value],
) -> Result<Vec<serde_json::Value>, &'static str> {
    use serde_json::json;
    card.validate()?;
    let Document::Connection {
        egress_id,
        public_key,
        endpoints,
        ..
    } = card
    else {
        return Err("invalid");
    };
    let local = |row: &&serde_json::Value| {
        row["metadata"]["namespace"].as_str().unwrap_or("default") == "default"
    };
    let mut additions = Vec::new();
    let mut policy = None;
    let mut transport = false;
    for row in existing.iter().filter(local) {
        match row["kind"].as_str() {
            Some("Egress") if row["metadata"]["name"] == *egress_id => {
                if row["spec"]["publicKey"] != *public_key {
                    return Err("pin");
                }
                if row["spec"]["endpoints"] == json!(endpoints) {
                    return Ok(vec![]);
                }
                return Err("duplicate");
            }
            Some("TrafficPolicy") if policy.is_none() => policy = row["metadata"]["name"].as_str(),
            Some("TransitProxy" | "Subscription") => transport = true,
            _ => {}
        }
    }
    let resource = |kind: &str, name: &str, spec: serde_json::Value| json!({"apiVersion":"pathchord.io/v1","kind":kind,"metadata":{"name":name},"spec":spec});
    if policy.is_none() {
        additions.push(resource(
            "TrafficPolicy",
            "default",
            json!({"scheduler":"effectiveCapacityWeighted"}),
        ));
    }
    if !transport {
        additions.push(resource(
            "TransitProxy",
            "direct-path",
            json!({"protocol":"direct"}),
        ));
    }
    additions.push(resource("Egress",egress_id,json!({
        "publicKey":public_key,"endpoints":endpoints,"capabilities":{"tcp":true,"udp":true},
        "pathPool":{"minUsablePaths":1,"targetUsablePaths":2},
        "transit":{"require":{"capabilities":["tcp"]}},"trafficPolicyRef":policy.unwrap_or("default")
    })));
    Ok(additions)
}

/// Use the same canonical origin on both sides. Reject URL components
/// that could change the exchange destination or carry credentials.
pub(crate) fn valid_exchange_origin(origin: &str) -> bool {
    url::Url::parse(origin).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host().is_some()
            && url.port() != Some(0)
            && origin.strip_suffix('/').unwrap_or(origin) == url.origin().ascii_serialization()
    })
}

/// Separate from public documents so normal file exports cannot include secrets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Invitation {
    v: u8,
    kind: String,
    connection: Document,
    exchange_url: String,
    token: String,
}

impl Invitation {
    pub fn new(connection: Document, exchange_url: String, token: String) -> Self {
        Self {
            v: 1,
            kind: "invitation".into(),
            connection,
            exchange_url,
            token,
        }
    }

    /// Consume a validated invitation without serializing a private token to the UI.
    pub fn into_parts(self) -> Result<(Document, String, String), &'static str> {
        self.validate()?;
        Ok((self.connection, self.exchange_url, self.token))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BYTES {
            return Err("invitation exceeds 16 KiB");
        }
        let invitation: Self = serde_json::from_slice(bytes).map_err(|_| "invalid invitation")?;
        invitation.validate()?;
        Ok(invitation)
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.v != 1
            || self.kind != "invitation"
            || !matches!(self.connection, Document::Connection { .. })
        {
            return Err("invalid invitation");
        }
        self.connection.validate()?;
        if !valid_exchange_origin(&self.exchange_url) {
            return Err("expected an HTTPS origin without credentials, path or query");
        }
        validate_public_key("token", &self.token).map_err(|_| "invalid invitation secret")
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "cannot encode invitation")?;
        if bytes.len() > MAX_BYTES {
            return Err("invitation exceeds 16 KiB");
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &str = r#"{"kind":"request","v":1,"ingressId":"phone-1","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}"#;
    const CARD: &str = r#"{"kind":"connection","v":1,"egressId":"exit","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","endpoints":[{"host":"::1","port":443},{"host":"exit.test","port":80}]}"#;
    #[test]
    fn portable_public_documents() {
        for s in [REQUEST, CARD] {
            assert_eq!(
                Document::decode(s.as_bytes()).unwrap().encode().unwrap(),
                s.as_bytes()
            );
        }
    }
    #[test]
    fn secret_invitation_is_separate_from_public_cards() {
        let card = Document::decode(CARD.as_bytes()).unwrap();
        let mut invitation = Invitation::new(
            card,
            "https://pair.example".into(),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
        );
        let bytes = invitation.encode().unwrap();
        assert!(Document::decode(&bytes).is_err());
        assert!(Invitation::decode(&bytes).is_ok());
        for url in [
            "http://pair.example",
            "https://user@pair.example",
            "https://pair.example/api",
            "https://pair.example/?token",
        ] {
            invitation.exchange_url = url.into();
            assert!(invitation.encode().is_err());
        }
    }
    #[test]
    fn existing_pin_must_match() {
        let card = Document::decode(CARD.as_bytes()).unwrap();
        assert!(!card.accepts_pin("exit", "different"));
        assert!(card.accepts_pin("exit", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"));
        assert!(card.accepts_pin("other", "different"));
    }
    #[test]
    fn rejects_invalid_or_ambiguous_input() {
        for s in [
            REQUEST.replace("phone-1", "bad/id"),
            REQUEST.replace("AQE", "AQE="),
            REQUEST.replace("\"v\":1", "\"v\":2"),
            REQUEST.replace("\"v\":1", "\"v\":1,\"v\":1"),
            REQUEST.replace("\"v\":1", "\"privateKey\":\"secret\",\"v\":1"),
            CARD.replace("443", "0"),
            CARD.replace("::1", "::"),
            CARD.replace("::1", "bad/host"),
            CARD.replace("::1", "EXIT.TEST.").replace("443", "80"),
            CARD.replace("\"port\":443", "\"port\":443,\"port\":443"),
            " ".repeat(MAX_BYTES + 1),
        ] {
            assert!(Document::decode(s.as_bytes()).is_err(), "{s}");
        }
    }
}
