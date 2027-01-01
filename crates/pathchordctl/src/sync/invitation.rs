use super::*;
use pathchord_sync_client::source::{Settings, Source};
use std::collections::BTreeMap;
use std::io::Write;
use url::Url;

const KIND: &str = "pathchord-sync-invitation";

#[derive(Debug, Args)]
pub(crate) struct Configure {
    #[command(flatten)]
    pub(super) input: Input,
    /// HTTPS origin for a source, with --source and --token-file.
    #[arg(long,requires_all=["source","token_file"],conflicts_with="file")]
    origin: Option<String>,
    /// Select automatic checks. No change is signed or pushed by polling.
    #[arg(long,requires="origin",value_parser=["manual","pull","push","bidirectional"])]
    direction: Option<String>,
    /// Automatic polling interval in seconds (default 300).
    #[arg(long, requires = "direction")]
    interval_seconds: Option<std::num::NonZeroU64>,
    /// Read a device Token without placing it on the command line.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct Invite {
    #[command(flatten)]
    pub(super) input: Input,
    #[command(flatten)]
    pub(super) display: Display,
}

#[derive(Debug, Args)]
pub(super) struct Display {
    /// Write the complete invitation once to a new private file.
    #[arg(long, conflicts_with = "qr", required_unless_present = "qr")]
    out: Option<PathBuf>,
    /// Render the invitation only on interactive standard output.
    #[arg(long, required_unless_present = "out")]
    qr: bool,
    /// Use ASCII cells for a text-only terminal.
    #[arg(long, requires = "qr")]
    ascii: bool,
    /// Reverse foreground and background.
    #[arg(long, requires = "qr")]
    invert: bool,
}
impl Display {
    pub(super) fn preflight(self, output: Output) -> Result<Self> {
        if self.qr && (!std::io::stdout().is_terminal() || !matches!(output, Output::Human)) {
            return Err(invalid(
                "invitation QR requires an interactive terminal and human output",
            ));
        }
        if let Some(path) = &self.out {
            prepare_output(path)?;
        }
        Ok(self)
    }
    pub(super) fn emit(&self, document: Value) -> Result<bool> {
        check(&document, true)?;
        if let Some(path) = &self.out {
            save(path, &document)?;
            return Ok(false);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&document)?);
        let out = std::io::stdout();
        let symbol=Zeroizing::new(qr::render(&bytes,self.ascii,self.invert,terminal_size::terminal_size_of(&out))
            .map_err(|_|invalid("invitation issued but QR does not fit. Revoke the invitation before retrying with --out"))?);
        let mut write = out.lock();
        write
            .write_all(symbol.as_bytes())
            .and_then(|_| write.flush())
            .map_err(|_| invalid("invitation issued but display failed"))?;
        Ok(true)
    }
}

#[derive(Debug, Args)]
pub(crate) struct Join {
    #[command(flatten)]
    pub(super) input: Input,
    /// A private, versioned sync invitation file.
    #[arg(long,conflicts_with_all=["link","secret_file"])]
    invitation: Option<PathBuf>,
    /// Non-secret pathchord://sync/join locator. Provide its secret separately.
    #[arg(long, requires = "secret_file")]
    link: Option<String>,
    /// Read the one-time secret privately. Use - for stdin.
    #[arg(long, requires = "link")]
    secret_file: Option<PathBuf>,
    /// Confirm the invitation destination without enabling automatic trust.
    #[arg(long)]
    yes: bool,
}

fn secret(path: &Path) -> Result<String> {
    let input = private_read(path)?;
    let s = input.trim_end_matches(['\r', '\n']);
    if !valid_secret(s) {
        return Err(invalid("invalid private credential"));
    }
    Ok(s.into())
}
fn valid_secret(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn validate_settings(v: &Value, source: Option<&str>) -> Result<()> {
    let settings: Settings =
        serde_json::from_value(v.clone()).map_err(|_| invalid("invalid source settings"))?;
    if source.is_some_and(|s| s != settings.namespace_id) {
        return Err(invalid("source UUID mismatch"));
    }
    Source::new(settings)
        .map_err(|_| invalid("expected a valid HTTPS source without embedded credentials"))?;
    Ok(())
}
impl Configure {
    pub(super) fn body(&self) -> Result<Value> {
        let mut body = self.input.body()?;
        let selection = body.as_object_mut().unwrap().remove("source");
        if let Some(origin) = &self.origin {
            let direction = self.direction.as_deref().unwrap_or("manual");
            let mut settings =
                json!({"origin":origin,"namespaceId":self.input.source,"direction":direction});
            if let Some(seconds) = self.interval_seconds {
                if direction == "manual" {
                    return Err(invalid("manual sources have no polling interval"));
                }
                settings["intervalSeconds"] = json!(seconds);
            }
            insert(&mut body, "settings", settings)?;
        }
        if let Some(path) = &self.token_file {
            insert(&mut body, "token", json!(secret(path)?))?;
        }
        if !body["token"].as_str().is_some_and(valid_secret) {
            return Err(invalid("expected a private device Token"));
        }
        validate_settings(
            &body["settings"],
            selection.as_ref().and_then(Value::as_str),
        )?;
        Ok(body)
    }
}

fn locator(link: &str, credential: &str) -> Result<Value> {
    let error = || invalid("expected a non-secret pathchord://sync/join locator");
    let url = Url::parse(link).map_err(|_| error())?;
    if !link.starts_with("pathchord://sync/join?")
        || url.host_str() != Some("sync")
        || url.path() != "/join"
        || url.fragment().is_some()
    {
        return Err(error());
    }
    let mut query = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        if !matches!(key.as_ref(), "origin" | "namespace" | "epoch" | "id")
            || query.insert(key.into_owned(), value.into_owned()).is_some()
        {
            return Err(error());
        }
    }
    if query.len() != 4 {
        return Err(error());
    }
    let invitation = json!({
        "kind":KIND,"version":1,"origin":query["origin"],"namespaceId":query["namespace"],
        "epoch":query["epoch"],"invitationId":query["id"],"secret":credential,
        "verification":"unverified","baseline":null
    });
    check(&invitation, false)?;
    Ok(invitation)
}

fn check(v: &Value, full: bool) -> Result<()> {
    let bad = || invalid("invalid or unrelated sync invitation");
    if v["kind"] != KIND
        || v["version"] != 1
        || !v["secret"].as_str().is_some_and(valid_secret)
        || ["namespaceId", "epoch", "invitationId"]
            .iter()
            .any(|k| !v[k].as_str().is_some_and(uuid))
        || contains_private_key(v)
        || v.as_object().is_none_or(|map| {
            map.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "kind"
                        | "version"
                        | "origin"
                        | "namespaceId"
                        | "epoch"
                        | "invitationId"
                        | "expiresAt"
                        | "grant"
                        | "secret"
                        | "baseline"
                        | "verification"
                )
            })
        })
    {
        return Err(bad());
    }
    let origin = v["origin"].as_str().ok_or_else(bad)?;
    let parsed = Url::parse(origin).map_err(|_| bad())?;
    if parsed.scheme() != "https" || parsed.origin().ascii_serialization() != origin {
        return Err(bad());
    }
    if full
        && (!v["expiresAt"].is_string()
            || !matches!(
                v["grant"]["permission"].as_str(),
                Some("admin" | "read" | "write")
            ))
    {
        return Err(bad());
    }
    let baseline = &v["baseline"];
    match v["verification"].as_str() {
        Some("unverified") if baseline.is_null() => (),
        Some("confirm-locally")
            if baseline["version"]["namespaceId"] == v["namespaceId"]
                && baseline["version"]["epoch"] == v["epoch"]
                && baseline["version"]["revision"]
                    .as_u64()
                    .is_some_and(|n| n > 0)
                && baseline["ownerFingerprint"].is_string()
                && baseline["checkpointDigest"].is_string() => {}
        _ => return Err(bad()),
    }
    Ok(())
}

impl Join {
    pub(super) fn body(&self) -> Result<Value> {
        let mut body = self.input.body()?;
        let selection = body.as_object_mut().unwrap().remove("source");
        if let Some(path) = &self.invitation {
            insert(&mut body, "invitation", object(path)?)?;
        }
        if let (Some(link), Some(path)) = (&self.link, &self.secret_file) {
            insert(&mut body, "invitation", locator(link, &secret(path)?)?)?;
        }
        let v = &body["invitation"];
        check(v, self.link.is_none())?;
        if selection.as_ref().is_some_and(|s| v["namespaceId"] != *s) {
            return Err(invalid("invitation source mismatch"));
        }
        if let Some(settings) = body.get("settings") {
            if settings["origin"] != v["origin"] || settings["namespaceId"] != v["namespaceId"] {
                return Err(invalid("invitation destination mismatch"));
            }
            validate_settings(settings, self.input.source.as_deref())?;
        }
        if !self.yes {
            if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
                return Err(invalid(
                    "review invitation on a terminal or supply --yes after independent review",
                ));
            }
            if let Some(note) = v["grant"]["name"].as_str() {
                eprintln!("Device note {}", crate::view::safe(note, 128));
            }
            if let Some(owner) = v["baseline"]["ownerFingerprint"].as_str() {
                eprintln!("Owner fingerprint {}", crate::view::safe(owner, 128));
            }
            if let Some(key) = v["baseline"]["recoveryFingerprint"].as_str() {
                eprintln!("Recovery fingerprint {}", crate::view::safe(key, 128));
            }
            eprintln!(
                "Server {}\nNamespace {}\nPermission {}\nExpires {}\nVerification {}\nConfirm Owner and Recovery fingerprints independently. This operation grants no automatic trust.",
                v["origin"],
                v["namespaceId"],
                v["grant"]["permission"],
                v["expiresAt"],
                v["verification"]
            );
            eprint!("Exchange this invitation? [y/N] ");
            std::io::stderr().flush()?;
            if !crate::confirmed()? {
                return Err(invalid("invitation cancelled"));
            }
        }
        Ok(body)
    }
}
