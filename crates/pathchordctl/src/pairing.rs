use super::*;
use pathchord_policy::pairing::{Document, Endpoint, MAX_BYTES};
use sha2::{Digest, Sha256};
use std::io::Read;

#[derive(Debug, Subcommand)]
pub(super) enum Identity {
    /// Export a public request from an existing Ingress identity without contacting a service.
    Request {
        #[arg(long)]
        ingress_id: String,
        #[arg(long)]
        identity_file: PathBuf,
        #[command(flatten)]
        destination: Destination,
    },
}

#[derive(Debug, Args)]
pub(super) struct Destination {
    /// Print a scannable QR symbol using text only.
    #[arg(long, required_unless_present = "file", conflicts_with = "file")]
    qr: bool,
    /// Use ## and spaces instead of compact Unicode blocks.
    #[arg(long, requires = "qr", conflicts_with = "file")]
    ascii: bool,
    /// Reverse foreground and background for light text on dark terminals.
    #[arg(long, requires = "qr", conflicts_with = "file")]
    invert: bool,
    /// Create a new public pairing file.
    #[arg(long, required_unless_present = "qr")]
    file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(super) struct Export {
    /// Advertised host:port or [IPv6]:port. Repeat in connection order.
    #[arg(long="endpoint",required=true,value_parser=parse_endpoint)]
    endpoints: Vec<Endpoint>,
    #[command(flatten)]
    destination: Destination,
}

fn parse_endpoint(s: &str) -> Result<Endpoint, String> {
    let (host, port) = s.rsplit_once(':').ok_or("expected HOST:PORT")?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address")?
            .to_string()
    } else if host.contains(':') {
        return Err("use [IPv6]:PORT".into());
    } else {
        host.to_owned()
    };
    Ok(Endpoint {
        host,
        port: port.parse().map_err(|_| "invalid port")?,
    })
}

fn invalid(reason: &str) -> CliError {
    CliError::Config(reason.into())
}

impl Destination {
    fn emit(self, document: Document, output: Output) -> Result<(), CliError> {
        if !matches!(output, Output::Human) {
            return Err(invalid(
                "pairing exports require human output without -o json or -o yaml",
            ));
        }
        let bytes = document.encode().map_err(invalid)?;
        if let Some(path) = self.file {
            let mut file = std::fs::File::create_new(&path)
                .map_err(|e| invalid(&format!("cannot create pairing file: {e}")))?;
            if let Err(e) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
                let _ = std::fs::remove_file(path);
                return Err(invalid(&format!("cannot write pairing file: {e}")));
            }
            Ok(())
        } else {
            qr::print_qr(&bytes, self.ascii, self.invert).map_err(CliError::Config)
        }
    }
}

impl Identity {
    pub(super) fn run(self, output: Output) -> Result<(), CliError> {
        let Self::Request {
            ingress_id,
            identity_file,
            destination,
        } = self;
        let pem = pathchord_config::read_path_identity(&identity_file)
            .map_err(|e| invalid(&format!("cannot read identity: {e}")))?;
        let fingerprint = pathchord_path::PathTlsCredentials::from_pem(&pem)
            .and_then(|identity| identity.fingerprint())
            .map_err(|_| invalid("invalid TLS identity"))?;
        destination.emit(
            Document::Request {
                v: 1,
                ingress_id,
                public_key: URL_SAFE_NO_PAD.encode(fingerprint),
            },
            output,
        )
    }
}

fn connection(status: &ResponseEnvelope, endpoints: Vec<Endpoint>) -> Result<Document, CliError> {
    let read = |key| {
        field(status,key).and_then(Value::as_str).map(str::to_owned)
        .ok_or_else(||invalid("Egress does not expose its active identity. Check the endpoint and service version"))
    };
    Ok(Document::Connection {
        v: 1,
        egress_id: read("egress_id")?,
        public_key: read("egress_public_key")?,
        endpoints,
    })
}

impl Export {
    pub(super) fn run(self, status: &ResponseEnvelope, output: Output) -> Result<(), CliError> {
        self.destination
            .emit(connection(status, self.endpoints)?, output)
    }
}

#[derive(Debug, Args)]
pub(super) struct Invite {
    /// Reachable Egress data endpoint, repeated in connection order.
    #[arg(long="endpoint",required=true,value_parser=parse_endpoint)]
    endpoints: Vec<Endpoint>,
    /// Explicitly reveal the invitation on this terminal.
    #[arg(long, required = true)]
    qr: bool,
    /// Use ## and spaces.
    #[arg(long)]
    ascii: bool,
    /// Invert dark and light cells.
    #[arg(long)]
    invert: bool,
}

impl Invite {
    pub(super) async fn run(
        self,
        socket: &Path,
        actor: String,
        status: &ResponseEnvelope,
    ) -> Result<(), CliError> {
        let origin = field(status, "pairing_exchange_url")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("remote invitations are disabled on this Egress"))?;
        let generation = field(status, "authorization_generation")
            .and_then(Value::as_u64)
            .ok_or(CliError::MissingGeneration)?;
        let mut token = Zeroizing::new([0u8; 32]);
        fill(token.as_mut()).map_err(|e| CliError::RequestId(e.to_string()))?;
        let hash = Sha256::digest(token.as_slice());
        let invitation = pathchord_policy::pairing::Invitation::new(
            connection(status, self.endpoints)?,
            origin.into(),
            URL_SAFE_NO_PAD.encode(token.as_ref()),
        );
        let bytes = Zeroizing::new(invitation.encode().map_err(invalid)?);
        let stdout = std::io::stdout();
        let symbol = Zeroizing::new(
            qr::render(
                &bytes,
                self.ascii,
                self.invert,
                terminal_size::terminal_size_of(&stdout),
            )
            .map_err(|reason| {
                CliError::Config(
                    reason
                        .replace(" or use --file instead", "")
                        .replace("; use --file instead", ""),
                )
            })?,
        );
        let id = request_id()?;
        let mut create = request_with_generation(
            "invite.create",
            actor,
            serde_json::json!({"id":id,"token_hash":URL_SAFE_NO_PAD.encode(hash)}),
            vec!["authorization:write"],
            generation,
        );
        create.request_id = id.clone();
        let result = call_local(socket, create).await.map_err(|_| {
            invalid(&format!(
                "issuance uncertain. Inspect invitation {id} before issuing another"
            ))
        })?;
        if !result.ok {
            return print_response(&result, Output::Human, false);
        }
        let mut output = stdout.lock();
        output
            .write_all(symbol.as_bytes())
            .and_then(|_| output.flush())
            .map_err(|_| invalid(&format!("display failed. Cancel invitation {id}")))
    }
}

pub(super) fn review_request(args: &mut EnrollmentAddArgs, path: &Path) -> Result<(), CliError> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| invalid(&format!("cannot read pairing request: {e}")))?;
    let Document::Request {
        ingress_id,
        public_key,
        ..
    } = Document::decode(&bytes).map_err(invalid)?
    else {
        return Err(invalid(
            "expected a device request, received a connection card",
        ));
    };
    let egress_id = args.egress_id.as_deref().ok_or(CliError::MissingMetadata)?;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(invalid(
            "request-file enrollment requires interactive verification. For automation use verified --ingress-id and --public-key",
        ));
    }
    eprint!(
        "Egress: {egress_id:?}\nIngress: {ingress_id}\nFingerprint: {public_key}\nIndependently verified this identity and approve enrollment? [y/N] "
    );
    std::io::stderr().flush()?;
    if !confirmed()? {
        return Err(invalid("enrollment cancelled"));
    }
    args.ingress_id = Some(ingress_id);
    args.public_key = Some(public_key);
    Ok(())
}

pub(super) async fn review_rotation(
    socket: &Path,
    actor: &str,
    args: &EnrollmentMutationArgs,
    promote: bool,
    replay: Option<&(String, bool)>,
) -> Result<(Value, bool), CliError> {
    // A committed request may already have removed the staged identity.
    if let Some((key, offline)) = replay {
        if !args.yes {
            eprintln!("Original staged fingerprint: {key:?}, offline acknowledgment: {offline}");
            confirm(
                if promote {
                    "Replay promotion for"
                } else {
                    "Replay cancellation for"
                },
                args,
            )?;
        }
        return Ok((Value::String(key.clone()), *offline));
    }
    let response = call_local(
        socket,
        request(
            "authorizations.get",
            actor,
            serde_json::json!({"ingress_id":args.ingress_id}),
            vec!["status:read"],
        ),
    )
    .await?;
    if !response.ok {
        print_response(&response, Output::Human, false)?;
    }
    if Some(response.observed_generation.value) != args.expected_generation {
        return Err(invalid(
            "authorization changed. Read the record again before retrying",
        ));
    }
    let key = field(&response, "staged_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            invalid("no staged fingerprint available. Check enrollment and service version")
        })?;
    let fresh = field(&response, "staged_activity").is_some_and(|a| {
        a["freshness"] == "fresh" && a["active_session_count"].as_u64().is_some_and(|n| n > 0)
    });
    if !args.yes {
        eprintln!("Staged fingerprint: {key:?}");
        if promote && !fresh {
            confirm(
                "No verified active Session for the replacement. Accept offline rotation and disconnect the old identity of",
                args,
            )?;
        }
        confirm(
            if promote {
                "Promote staged key for"
            } else {
                "Cancel staged key and terminate its Sessions for"
            },
            args,
        )?;
    }
    Ok((Value::String(key.into()), promote && !fresh))
}

async fn key_set(
    socket: &Path,
    actor: &str,
    args: &EnrollmentMutationArgs,
) -> Result<(u64, Vec<String>), CliError> {
    let response = call_local(
        socket,
        request(
            "authorizations.get",
            actor,
            serde_json::json!({"ingress_id":args.ingress_id}),
            vec!["status:read"],
        ),
    )
    .await?;
    if !response.ok {
        print_response(&response, Output::Human, false)?;
    }
    let generation = response.observed_generation.value;
    if response.observed_generation.scope != "authorization"
        || args.expected_generation.is_some_and(|g| g != generation)
    {
        return Err(invalid(
            "authorization changed. Review again before retrying",
        ));
    }
    let mut keys = Vec::new();
    for field_name in ["public_key", "staged_public_key"] {
        let value = field(&response, field_name);
        if field_name == "staged_public_key" && value.is_none_or(Value::is_null) {
            continue;
        }
        let key = value
            .and_then(Value::as_str)
            .filter(|k| URL_SAFE_NO_PAD.decode(k).is_ok_and(|v| v.len() == 32))
            .ok_or(CliError::InvalidResponse)?;
        keys.push(key.to_owned());
    }
    Ok((generation, keys))
}

pub(super) async fn review_device(
    socket: &Path,
    actor: &str,
    args: &EnrollmentMutationArgs,
) -> Result<Value, CliError> {
    let (_, keys) = key_set(socket, actor, args).await?;
    eprintln!("Permanently deny all current fingerprints across local sources:");
    for key in &keys {
        eprintln!("  {key}");
    }
    Ok(serde_json::json!(keys))
}

pub(super) async fn targeted(
    socket: &Path,
    actor: String,
    command: EnrollmentCommand,
    retry: Option<RetryRequest>,
    output: Output,
) -> Result<(), CliError> {
    let (operation, key, source) = match command {
        EnrollmentCommand::RevokeKey(key) => ("authorizations.revoke_key", key, None),
        EnrollmentCommand::RemoveSource { key, source } => {
            if source != "Local" && !sync::uuid(&source) {
                return Err(invalid("source must be Local or a Namespace UUID"));
            }
            ("authorizations.remove_source", key, Some(source))
        }
        _ => unreachable!(),
    };
    if !URL_SAFE_NO_PAD
        .decode(&key.public_key)
        .is_ok_and(|v| v.len() == 32)
    {
        return Err(invalid("expected an unpadded base64url fingerprint"));
    }
    let args = &key.mutation;
    // A successful mutation may already have removed the selected key.
    // A retry must use the original exact generation and arguments.
    let generation = if let Some(replay) = &retry {
        if args
            .expected_generation
            .is_some_and(|g| g != replay.generation)
        {
            return Err(invalid("retry generation mismatch"));
        }
        replay.generation
    } else {
        let (generation, keys) = key_set(socket, &actor, args).await?;
        if !keys.contains(&key.public_key) {
            return Err(invalid("fingerprint does not belong to this device"));
        }
        generation
    };
    let mut body = serde_json::json!({"ingress_id":args.ingress_id,"public_key":key.public_key});
    if let Some(source) = source {
        if !args.yes {
            eprintln!("Remove source {source} for fingerprint {}", key.public_key);
        }
        confirm("Remove grant for", args)?;
        body["source"] = Value::String(source);
    } else {
        if !args.yes {
            eprintln!(
                "Permanently deny fingerprint {} across local sources",
                key.public_key
            );
        }
        confirm("Revoke key for", args)?;
    }
    let req = request_with_generation(
        operation,
        actor,
        body,
        vec!["authorization:write"],
        generation,
    );
    print_response(&mutate(socket, req, retry).await?, output, false)
}
