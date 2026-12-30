use super::*;
use pathchord_sync_protocol::{
    approval::{Policy, sign_checkpoint, sign_commit},
    jcs::canonicalize,
    merkle::{CommitStatement, MAX_CHANGES, commit_statement},
    ssh::{KeyType, Protection, PublicKey, Purpose, Signer},
};
use sha2::{Digest, Sha256};
use std::io::Write;

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum Algorithm {
    Ed25519,
    Ecdsa256,
    Ecdsa384,
    Ecdsa521,
    Rsa,
}
#[derive(Debug, Args)]
pub(crate) struct Generate {
    /// New private OpenSSH file. Existing files are never overwritten.
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_enum, default_value = "ed25519")]
    algorithm: Algorithm,
    /// Bits for a new RSA key. Minimum 3072.
    #[arg(long)]
    bits: Option<u32>,
    /// Explicitly skip OpenSSH passphrase protection.
    #[arg(long)]
    unencrypted: bool,
}
#[derive(Debug, Args)]
pub(crate) struct KeyInfo {
    /// Import an existing OpenSSH private key. OpenSSH handles passphrases.
    #[arg(long)]
    key: PathBuf,
}

fn provider(_: pathchord_sync_protocol::ssh::Error) -> CliError {
    invalid(
        "OpenSSH refused the operation or the key is unsupported. No alternative signer was used",
    )
}
fn show(signer: &Signer, output: Output) -> Result<()> {
    reads::document(
        &json!({"public_key":signer.public_key().as_str(),"fingerprint":signer.public_key().key_id()}),
        output,
    )
}
impl Generate {
    pub(super) fn run(self, output: Output) -> Result<()> {
        if self.bits.is_some() && !matches!(self.algorithm, Algorithm::Rsa) {
            return Err(invalid("--bits requires RSA"));
        }
        let algorithm = match self.algorithm {
            Algorithm::Ed25519 => KeyType::Ed25519,
            Algorithm::Ecdsa256 => KeyType::Ecdsa256,
            Algorithm::Ecdsa384 => KeyType::Ecdsa384,
            Algorithm::Ecdsa521 => KeyType::Ecdsa521,
            Algorithm::Rsa => KeyType::Rsa(self.bits.unwrap_or(3072)),
        };
        let protection = if self.unencrypted {
            Protection::Unencrypted
        } else {
            Protection::Prompt
        };
        prepare_output(&self.out)?;
        let signer = Signer::generate(self.out, algorithm, protection).map_err(provider)?;
        show(&signer, output)
    }
}
impl KeyInfo {
    pub(super) fn run(self, output: Output) -> Result<()> {
        show(&Signer::import(self.key).map_err(provider)?, output)
    }
}

#[derive(Debug, Args)]
pub(crate) struct Approve {
    #[command(flatten)]
    pub(super) input: Input,
    #[command(flatten)]
    pub(super) signer: Approval,
}

#[derive(Debug, Args)]
pub(super) struct Approval {
    /// Local OpenSSH private key. Omit when submitting a pre-signed file.
    #[arg(long, conflicts_with = "agent_key")]
    key: Option<PathBuf>,
    /// Public OpenSSH key file identifying the exact local Agent key.
    #[arg(long)]
    agent_key: Option<PathBuf>,
    /// Save the signed execution request privately for exact retries.
    #[arg(long)]
    out: Option<PathBuf>,
}

impl Approval {
    pub(super) fn plan(self, retry: bool) -> Result<Option<Self>> {
        if self.key.is_none() && self.agent_key.is_none() {
            if self.out.is_some() {
                return Err(invalid("--out requires a signing key"));
            }
            return Ok(None);
        }
        if retry {
            return Err(invalid(
                "replay the exact signed execution file. Never sign twice for a retry",
            ));
        }
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(invalid(
                "local signing requires explicit terminal review. Use --file to submit an existing approval",
            ));
        }
        if let Some(out) = &self.out {
            prepare_output(out)?
        }
        Ok(Some(self))
    }

    fn open(&self) -> Result<Signer> {
        if let Some(path) = &self.key {
            return Signer::import(path).map_err(provider);
        }
        let file = std::fs::File::open(self.agent_key.as_ref().ok_or(CliError::InvalidResponse)?)?;
        let mut line = String::new();
        file.take(16385).read_to_string(&mut line)?;
        if line.len() > 16384 {
            return Err(invalid("invalid Agent public key file"));
        }
        Ok(Signer::agent(
            PublicKey::parse(line.trim_end()).map_err(provider)?,
        ))
    }

    pub(super) async fn prepare(
        self,
        socket: &Path,
        actor: &str,
        op: Op,
        body: &mut Value,
        expected: Option<u64>,
    ) -> Result<u64> {
        if body.get("preview_id").is_some() {
            return Err(invalid(
                "local signing obtains a fresh preview. Use --file alone to submit a previously signed preview",
            ));
        }
        let signer = self.open()?;
        let key = signer.public_key();
        if op == Op::InitializeSigning {
            if let Some(owner) = body.get("owner")
                && owner != key.as_str()
            {
                return Err(invalid("wrong Owner key"));
            }
            body["owner"] = json!(key.as_str());
            if body.get("recovery_key").is_none() {
                body["recovery_key"] = Value::Null;
            }
        }
        let reply = query(
            socket,
            actor,
            Op::Preview,
            json!({"operation":op.as_str(),"body":body}),
        )
        .await?;
        if !reply.ok {
            return Err(CliError::Remote {
                code: reply.error.ok_or(CliError::InvalidResponse)?.code,
                message: "signing preview rejected".into(),
            });
        }
        let generation = reply.observed_generation.value;
        if expected.is_some_and(|n| n != generation) {
            return Err(invalid("generation changed. Review again"));
        }
        let detail = reply.result.ok_or(CliError::InvalidResponse)?;
        let preview = detail["preview_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(CliError::InvalidResponse)?;
        let statement = match op {
            Op::Sign => validate_statement(body, &detail["statement"])?,
            Op::InitializeSigning => validate_genesis(body, &detail["publication"])?,
            _ => return Err(CliError::InvalidResponse),
        };
        let digest =
            Sha256::digest(canonicalize(statement).map_err(|_| CliError::InvalidResponse)?);
        // Print only the validated statement and safe claims. The endpoint
        // cannot ask the CLI to sign arbitrary host data or change purpose.
        eprintln!(
            "Operation {}\nSigner {}\nTarget {}\nStatement {}\nReview digest {}",
            op.as_str(),
            key.key_id(),
            body["source"],
            statement,
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        if op == Op::Sign
            && let Some(resources) = detail["resources"].as_array()
        {
            for r in resources {
                eprintln!(
                    "{} {} {}/{} {}",
                    r["operation"], r["kind"], r["namespace"], r["name"], r["digest"]
                );
            }
        }
        if op == Op::InitializeSigning {
            if let Some(public) = body["recovery_key"].as_str() {
                eprintln!(
                    "Recovery fingerprint {}",
                    PublicKey::parse(public).map_err(provider)?.key_id()
                );
            }
            eprintln!(
                "Genesis establishes authority only. Existing unsigned resources remain unapproved."
            );
        }
        eprint!("Approve this exact statement? [y/N] ");
        std::io::stderr().flush()?;
        if !crate::confirmed()? {
            return Err(invalid("signing cancelled"));
        }
        if op == Op::Sign {
            let signature = signer.sign(Purpose::Commit, statement).map_err(provider)?;
            insert(body, "keys", json!([key.as_str()]))?;
            insert(body, "signatures", json!([signature]))?;
        } else {
            let mut publication = statement.clone();
            let policy = Policy::default();
            let commit = sign_commit(&signer, &publication["commit"], &policy)
                .map_err(|_| invalid("Owner Commit approval failed"))?;
            let checkpoint = sign_checkpoint(&signer, &publication["checkpoint"], &policy)
                .map_err(|_| invalid("Owner Checkpoint approval failed"))?;
            publication["commit"]["signatures"] = json!([commit]);
            publication["checkpoint"]["signatures"] = json!([checkpoint]);
            insert(body, "publication", publication)?;
        }
        insert(body, "preview_id", json!(preview))?;
        if let Some(path) = self.out {
            save(&path, body)?;
        }
        Ok(generation)
    }
}

fn hex(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn validate_statement<'a>(body: &Value, v: &'a Value) -> Result<&'a Value> {
    let s: CommitStatement =
        serde_json::from_value(v.clone()).map_err(|_| CliError::InvalidResponse)?;
    if s.version != 1
        || s.hash != "sha256"
        || !uuid(&s.namespace_id)
        || !uuid(&s.commit_id)
        || !uuid(&s.epoch)
        || body["source"] != s.namespace_id
        || body["commit_id"] != s.commit_id
        || !hex(&v["root"])
        || !(1..=MAX_CHANGES).contains(&s.count)
    {
        return Err(CliError::InvalidResponse);
    }
    Ok(v)
}

fn validate_genesis<'a>(body: &Value, v: &'a Value) -> Result<&'a Value> {
    let c = &v["commit"];
    let p = &v["checkpoint"];
    let g = &c["genesis"];
    let candidate = &v["candidate"];
    let root = commit_statement(c).ok_or(CliError::InvalidResponse)?;
    let known = |obj: &Value, fields: &[&str]| {
        obj.as_object()
            .is_some_and(|m| m.len() == fields.len() && fields.iter().all(|k| m.contains_key(*k)))
    };
    if !known(v, &["operation", "candidate", "commit", "checkpoint"])
        || !known(candidate, &["namespaceId", "epoch", "revision"])
        || !known(
            c,
            &[
                "namespaceId",
                "epoch",
                "commitId",
                "changes",
                "signatures",
                "genesis",
            ],
        )
        || !known(g, &["owner", "recoveryKey", "previous"])
        || !known(
            p,
            &[
                "namespaceId",
                "epoch",
                "revision",
                "commitId",
                "parentDigest",
                "root",
                "authorityDigest",
                "stateDigest",
                "revocationVersion",
                "revocationDigest",
                "genesis",
                "signatures",
            ],
        )
        || v["operation"] != "genesis"
        || body["source"] != c["namespaceId"]
        || body["owner"] != g["owner"]
        || body["recovery_key"] != g["recoveryKey"]
        || !g["recoveryKey"].is_null() && !g["recoveryKey"].is_string()
        || !c["commitId"].as_str().is_some_and(uuid)
        || !c["epoch"].as_str().is_some_and(uuid)
        || c["changes"] != json!([])
        || c["signatures"] != json!([])
        || p["signatures"] != json!([])
        || p["genesis"] != *g
        || p["root"] != root["root"]
        || !p["parentDigest"].is_null()
        || ["root", "authorityDigest", "stateDigest", "revocationDigest"]
            .iter()
            .any(|k| !hex(&p[k]))
        || p["revocationVersion"].as_u64().is_none_or(|x| x >= 1 << 53)
        || ["namespaceId", "epoch", "commitId"]
            .iter()
            .any(|k| p[k] != c[k])
        || ["namespaceId", "epoch", "revision"]
            .iter()
            .any(|k| p[k] != candidate[k])
    {
        return Err(CliError::InvalidResponse);
    }
    let previous = &g["previous"];
    let base = if previous.is_null() {
        0
    } else if known(previous, &["revision", "digest"]) && hex(&previous["digest"]) {
        previous["revision"]
            .as_u64()
            .filter(|x| *x > 0 && *x < (1 << 53) - 1)
            .ok_or(CliError::InvalidResponse)?
    } else {
        return Err(CliError::InvalidResponse);
    };
    let hash = |value: &Value| -> Result<String> {
        use std::fmt::Write;
        let bytes = canonicalize(value).map_err(|_| CliError::InvalidResponse)?;
        let mut hex = String::with_capacity(64);
        for byte in Sha256::digest(bytes) {
            write!(hex, "{byte:02x}").unwrap();
        }
        Ok(hex)
    };
    if p["revision"] != base + 1
        || p["authorityDigest"]
            != hash(&json!({"owner":g["owner"],"recoveryKey":g["recoveryKey"]}))?
        || p["stateDigest"] != hash(&json!({}))?
        || (p["revocationVersion"] == 0 && p["revocationDigest"] != hash(&json!([]))?)
        || g["owner"] == g["recoveryKey"]
    {
        return Err(CliError::InvalidResponse);
    }
    Ok(v)
}
