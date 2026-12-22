//! Single-use HTTPS pairing. Only the opaque local review handle and public
//! fields reach the renderer. The receipt replaces the invite on submission.
use crate::{Host, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pathchord_policy::pairing::{Document, Invitation, MAX_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Issued,
    Pending,
    Approved,
    Rejected,
    Expired,
    Cancelled,
}

pub struct Pairing {
    origin: String,
    phase: Phase,
    secret: Option<Zeroizing<String>>,
    request: Document,
    expires: Option<u64>,
    checking: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    ok: bool,
    result: Reply,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    state: Phase,
    expires_at_ms: u64,
    receipt: Option<String>,
}

pub struct Exchange {
    uri: String,
    data: Vec<u8>,
    submit: bool,
}

impl Exchange {
    pub async fn send(self) -> Result<Reply> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(6))
            .build()
            .map_err(|_| "exchange")?;
        self.send_with(&client).await
    }

    async fn send_with(self, client: &reqwest::Client) -> Result<Reply> {
        let mut response = client
            .post(&self.uri)
            .header("Content-Type", "application/json")
            .body(self.data)
            .send()
            .await
            .map_err(|_| "exchange")?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|n| n > MAX_BYTES as u64)
        {
            return Err("exchange");
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| "exchange")? {
            if chunk.len() > MAX_BYTES - body.len() {
                return Err("exchange");
            }
            body.extend_from_slice(&chunk);
        }
        parse_reply(&body, self.submit)
    }
}

fn parse_reply(body: &[u8], submit: bool) -> Result<Reply> {
    let envelope: Envelope = serde_json::from_slice(body).map_err(|_| "exchange")?;
    let result = envelope.result;
    if !envelope.ok || result.state == Phase::Issued || result.expires_at_ms == 0 {
        return Err("exchange");
    }
    if submit {
        let receipt = result.receipt.as_deref().ok_or("exchange")?;
        if result.state != Phase::Pending
            || receipt.len() != 43
            || URL_SAFE_NO_PAD.decode_slice(receipt, &mut [0u8; 32]).ok() != Some(32)
        {
            return Err("exchange");
        }
    } else if result.receipt.is_some() {
        return Err("exchange");
    }
    Ok(result)
}

impl Pairing {
    pub fn public(&self) -> Value {
        let Document::Request {
            ingress_id,
            public_key,
            ..
        } = &self.request
        else {
            unreachable!()
        };
        json!({"origin":self.origin,"device":ingress_id,"fingerprint":public_key,"state":self.phase,"expiresAtMs":self.expires})
    }

    fn check_identity(&self, current: &Document) -> Result<()> {
        if current != &self.request {
            return Err("identity");
        }
        Ok(())
    }

    pub fn can_save(&self, current: &Document) -> Result<()> {
        if self.phase != Phase::Approved {
            return Err("pending");
        }
        self.check_identity(current)
    }

    fn prepare(&mut self, submit: bool) -> Result<Exchange> {
        if self.checking {
            return Err("pending");
        }
        let (path, data) = match (self.phase, submit) {
            (Phase::Issued, true) => {
                // Never retry a submission automatically, including lost replies.
                let token = self.secret.take().ok_or("exchange")?;
                #[derive(Serialize)]
                struct Submission<'a> {
                    token: &'a str,
                    request: &'a Document,
                }
                (
                    "submit",
                    serde_json::to_vec(&Submission {
                        token: &token,
                        request: &self.request,
                    }),
                )
            }
            (Phase::Pending, false) => {
                let receipt = self.secret.as_ref().ok_or("exchange")?;
                #[derive(Serialize)]
                struct Check<'a> {
                    receipt: &'a str,
                }
                ("receipt", serde_json::to_vec(&Check { receipt }))
            }
            _ => return Err("conflict"),
        };
        let data = data.map_err(|_| "exchange")?;
        self.checking = true;
        Ok(Exchange {
            uri: format!("{}/api/v1/pairing/{path}", self.origin),
            data,
            submit,
        })
    }

    fn finish(&mut self, result: Result<Reply>) -> Result<()> {
        self.checking = false;
        let reply = result?;
        if let Some(receipt) = reply.receipt {
            self.secret = Some(Zeroizing::new(receipt));
        }
        self.phase = reply.state;
        self.expires = Some(reply.expires_at_ms);
        if self.phase != Phase::Pending {
            self.secret = None
        }
        Ok(())
    }
}

impl Host {
    pub fn request_document(&self) -> Result<Document> {
        let doc = Document::decode(self.public_request()?.as_bytes()).map_err(|_| "identity")?;
        if !matches!(doc, Document::Request { .. }) {
            return Err("identity");
        }
        Ok(doc)
    }

    pub fn pairing_preview(&mut self, text: &str) -> Result<Value> {
        if self.attached.is_some() {
            return Err("stopFirst");
        }
        self.pending = None;
        let (card, invite) = if let Ok(invitation) = Invitation::decode(text.as_bytes()) {
            let (card, origin, token) = invitation.into_parts().map_err(|_| "invalid")?;
            (card, Some((origin, Zeroizing::new(token))))
        } else {
            (
                Document::decode(text.as_bytes()).map_err(|_| "invalid")?,
                None,
            )
        };
        let Document::Connection { ref egress_id, .. } = card else {
            return Err("invalid");
        };
        let json =
            String::from_utf8(card.encode().map_err(|_| "invalid")?).map_err(|_| "invalid")?;
        let mut view = self.preview(egress_id.clone(), json)?;
        if let Some((origin, secret)) = invite {
            // A failed identity read must never leave an ordinary, saveable card.
            let mut pending = self.pending.take().ok_or("conflict")?;
            let pairing = Pairing {
                origin: origin.trim_end_matches('/').into(),
                secret: Some(secret),
                request: self.request_document()?,
                phase: Phase::Issued,
                expires: None,
                checking: false,
            };
            view["invitation"] = pairing.public();
            pending.pairing = Some(pairing);
            self.pending = Some(pending);
        }
        Ok(view)
    }

    pub fn prepare_exchange(&mut self, handle: &str, submit: bool) -> Result<Exchange> {
        if self.attached.is_some() {
            return Err("stopFirst");
        }
        let pending = self
            .pending
            .as_ref()
            .filter(|p| p.token == handle)
            .ok_or("conflict")?;
        let pairing = pending.pairing.as_ref().ok_or("conflict")?;
        if submit {
            self.check_pins(&pending.summary)?;
            pairing.check_identity(&self.request_document()?)?;
        }
        self.pending
            .as_mut()
            .and_then(|p| p.pairing.as_mut())
            .ok_or("conflict")?
            .prepare(submit)
    }

    pub fn finish_exchange(&mut self, handle: &str, result: Result<Reply>) -> Result<Value> {
        let pending = self
            .pending
            .as_mut()
            .filter(|p| p.token == handle)
            .ok_or("conflict")?;
        let pairing = pending.pairing.as_mut().ok_or("conflict")?;
        pairing.finish(result)?;
        let mut summary = pending.summary.clone();
        summary["invitation"] = pairing.public();
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn key(n: u8) -> String {
        URL_SAFE_NO_PAD.encode([n; 32])
    }
    fn exchange() -> Pairing {
        Pairing {
            origin: "https://pair.example".to_string(),
            request: Document::Request {
                v: 1,
                ingress_id: "desktop-1".into(),
                public_key: key(3),
            },
            phase: Phase::Issued,
            secret: Some(Zeroizing::new(key(1))),
            expires: None,
            checking: false,
        }
    }
    fn reply(state: &str, receipt: Option<String>) -> Vec<u8> {
        let mut result = json!({"state":state,"expires_at_ms":1890000000000_u64});
        if let Some(receipt) = receipt {
            result["receipt"] = json!(receipt)
        }
        serde_json::to_vec(&json!({"ok":true,"result":result})).unwrap()
    }

    #[test]
    fn submission_is_single_use_and_only_approval_unlocks_save() {
        let mut p = exchange();
        assert_eq!(p.can_save(&p.request), Err("pending"));
        assert!(p.prepare(false).is_err());
        assert!(!p.public().to_string().contains(&key(1)));
        let sent = p.prepare(true).unwrap();
        assert_eq!(sent.uri, "https://pair.example/api/v1/pairing/submit");
        let body: Value = serde_json::from_slice(&sent.data).unwrap();
        assert_eq!(body["token"], key(1));
        assert_eq!(body["request"]["publicKey"], key(3));
        assert!(p.prepare(true).is_err());
        p.finish(parse_reply(&reply("pending", Some(key(2))), true))
            .unwrap();
        assert_eq!(p.can_save(&p.request), Err("pending"));
        assert!(!p.public().to_string().contains(&key(2)));
        let check = p.prepare(false).unwrap();
        assert_eq!(check.uri, "https://pair.example/api/v1/pairing/receipt");
        assert_eq!(
            serde_json::from_slice::<Value>(&check.data).unwrap(),
            json!({"receipt":key(2)})
        );
        assert_eq!(p.finish(Err("exchange")).unwrap_err(), "exchange");
        assert!(p.prepare(true).is_err());
        assert!(p.prepare(false).is_ok());
        p.finish(parse_reply(&reply("approved", None), false))
            .unwrap();
        assert!(p.secret.is_none());
        assert!(p.prepare(false).is_err());
        assert!(p.can_save(&p.request).is_ok());
        assert_eq!(
            p.can_save(&Document::Request {
                v: 1,
                ingress_id: "other".into(),
                public_key: key(3)
            }),
            Err("identity")
        );
    }

    #[test]
    fn malformed_or_uncertain_submission_cannot_be_replayed() {
        let mut p = exchange();
        p.prepare(true).unwrap();
        assert!(p.finish(Err("exchange")).is_err());
        assert!(p.prepare(true).is_err());
        assert!(p.prepare(false).is_err());
        for data in [
            reply("pending", None),
            reply("approved", Some(key(1))),
            reply("pending", Some("invalid".into())),
            reply("unknown", Some(key(1))),
        ] {
            assert!(parse_reply(&data, true).is_err())
        }
        assert!(parse_reply(&reply("approved", Some(key(1))), false).is_err());
    }

    #[test]
    fn negative_decisions_are_terminal() {
        for state in ["cancelled", "expired", "rejected"] {
            let mut p = exchange();
            p.prepare(true).unwrap();
            p.finish(parse_reply(&reply("pending", Some(key(2))), true))
                .unwrap();
            p.prepare(false).unwrap();
            p.finish(parse_reply(&reply(state, None), false)).unwrap();
            assert!(p.can_save(&p.request).is_err());
            assert!(p.prepare(false).is_err());
            assert!(p.secret.is_none());
        }
    }

    #[test]
    #[ignore = "requires packaged pathchordctl in PATHCHORD_TEST_BIN_DIR"]
    fn stale_replies_and_pending_saves_cannot_replace_a_profile() {
        let root =
            std::env::temp_dir().join(format!("pc-pair-{:032x}", crate::random_id().unwrap()));
        let mut h = Host::open(root.clone()).unwrap();
        let invite=json!({"v":1,"kind":"invitation","exchangeUrl":"https://pair.example","token":key(1),
            "connection":{"v":1,"kind":"connection","egressId":"exit","publicKey":key(2),"endpoints":[{"host":"example.org","port":7443}]}
        }).to_string();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(h.initialize()).unwrap();
        let original = h.edit_source().unwrap();
        let review = h.pairing_preview(&invite).unwrap();
        assert!(!review.to_string().contains(&key(1)));
        let handle = review["token"].as_str().unwrap().to_owned();
        assert_eq!(rt.block_on(h.save(handle.clone())), Err("pending"));
        h.prepare_exchange(&handle, true).unwrap();
        let replacement = h
            .preview("Direct".into(), crate::profiles::DEFAULT.into())
            .unwrap();
        assert!(
            h.finish_exchange(&handle, parse_reply(&reply("pending", Some(key(3))), true))
                .is_err()
        );
        assert_eq!(rt.block_on(h.save(handle)), Err("conflict"));
        assert_eq!(h.pending.as_ref().unwrap().token, replacement["token"]);
        assert_eq!(h.edit_source().unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }
}

// The local harness supplies a synthetic CLI QR via stdin. It approves the
// matching device over a separate admin channel after checking both values.
#[cfg(unix)]
#[test]
#[ignore = "run with desktop/tests/loopback.py and isolated role binaries"]
fn loopback_invitation() {
    use std::io::{Read, Write};
    let mut png = Zeroizing::new(Vec::new());
    let mut length = [0; 4];
    std::io::stdin().read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!(length <= 8 * 1024 * 1024);
    png.resize(length, 0);
    std::io::stdin().read_exact(&mut png).unwrap();
    let payload = Zeroizing::new(crate::qr::decode(&png).unwrap());
    let root = std::env::temp_dir().join(format!("pc-pair-{:032x}", crate::random_id().unwrap()));
    let mut host = Host::open(root.clone()).unwrap();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(host.initialize())
        .unwrap();
    let original = host.edit_source().unwrap();
    let review = host.pairing_preview(&payload).unwrap();
    let invitation = &review["invitation"];
    let handle = review["token"].as_str().unwrap();
    assert_eq!(
        invitation["origin"],
        std::env::var("PC_TEST_ORIGIN").unwrap()
    );
    assert_eq!(
        review["peers"][0]["pin"],
        std::env::var("PC_TEST_EGRESS_PIN").unwrap()
    );
    assert_eq!(invitation["state"], "issued");
    assert_eq!(invitation["device"], host.prefs.device);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for (submit, expected) in [(true, "pending"), (false, "pending"), (false, "approved")] {
            let exchange = host.prepare_exchange(handle, submit).unwrap();
            let reply = exchange.send().await;
            let next = host.finish_exchange(handle, reply).unwrap();
            assert_eq!(next["invitation"]["state"], expected);
            if !submit && expected == "pending" {
                assert_eq!(host.edit_source().unwrap(), original);
                writeln!(std::io::stdout(), "REVIEW {}", invitation).unwrap();
                let mut command = String::new();
                std::io::stdin().read_line(&mut command).unwrap();
                assert_eq!(command.trim(), "approved");
            }
        }
        assert_eq!(host.edit_source().unwrap(), original);
        host.save(handle.to_owned()).await.unwrap();
        assert!(host.edit_source().unwrap().0.starts_with(&original.0));
        assert!(host.owned.is_none());
        assert_eq!(host.rules().unwrap()["peers"], review["peers"]);
        host.start().await.unwrap();
        let connected = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let view = host.state().await.unwrap();
                if view["sessions"].as_u64().unwrap_or_default() > 0
                    && view["paths"].as_u64().unwrap_or_default() > 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        let sessions = host.inventory("sessions").await.unwrap();
        let paths = host.inventory("paths").await.unwrap();
        host.stop().await.unwrap();
        connected.expect("approved profile did not establish a Session and Path");
        let session = sessions["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| {
                s["freshness"] == "fresh"
                    && s["egress_id"] == review["peers"][0]["name"]
                    && s["ready_paths"].as_u64().unwrap_or(0) > 0
            })
            .expect("fresh session for the reviewed Egress");
        assert!(
            paths["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path["session_id"] == session["session_id"]
                    && path["egress_id"] == session["egress_id"]
                    && path["freshness"] == "fresh")
        );
    });
    std::fs::remove_dir_all(root).unwrap();
}
