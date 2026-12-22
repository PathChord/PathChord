//! Stateless Streamable HTTP. Each POST returns one JSON response. There
//! are no session IDs, resumable streams or ambient browser credentials.
use super::catalog::Access;
use super::issuer::Issuer;
use super::{Host, Mutex, Result, Shared, Value, Weak, json};
use crate::profiles;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header,
    service::service_fn,
};

use std::sync::Arc;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    io::Write,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
    },
};

fn tls_acceptor(cert: &[u8], key: &[u8]) -> Result<TlsAcceptor> {
    let chain = CertificateDer::pem_slice_iter(cert)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "mcpTls")?;
    let key = PrivatePkcs8KeyDer::from_pem_slice(key).map_err(|_| "mcpTls")?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| "mcpTls")?
    .with_no_client_auth()
    .with_single_cert(chain, key.into())
    .map_err(|_| "mcpTls")?;
    Ok(Arc::new(config).into())
}

type Reply = Response<Full<Bytes>>;
struct Grant {
    verifier: Vec<u8>,
    expires: u64,
    deadline: Instant,
    access: Access,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceGrant {
    verifier: Vec<u8>,
    expires: u64,
    access: Access,
}

pub struct Remote {
    service_root: Option<std::path::PathBuf>,
    certificate_until: u64,
    public_pem: String,
    activity: BTreeMap<String, u64>,
    address: SocketAddr,
    issuer: Option<Arc<Issuer>>,
    clients: BTreeMap<String, Grant>,
    server: super::Server,
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |t| t.as_secs())
}
pub(super) fn digest(token: &str) -> Vec<u8> {
    digest_bytes(token.as_bytes())
}
pub(super) fn digest_bytes(bytes: &[u8]) -> Vec<u8> {
    orion::hazardous::hash::sha2::sha256::Sha256::digest(bytes)
        .expect("bounded input")
        .as_ref()
        .to_vec()
}
impl Grant {
    fn active(&self) -> bool {
        now() < self.expires && Instant::now() < self.deadline
    }
}
// Export only the parsed leaf, even if an operator supplied a combined PEM.
pub fn public_certificate(h: &Host) -> Result<String> {
    if let Some(remote) = &h.remote {
        return Ok(remote.public_pem.clone());
    }
    let cert = profiles::read(&h.root.join("mcp-cert.pem"))?;
    let leaf = CertificateDer::from_pem_slice(cert.as_bytes()).map_err(|_| "mcpTls")?;
    public_pem(&leaf)
}

fn public_pem(leaf: &CertificateDer<'_>) -> Result<String> {
    let (rest, _) = x509_parser::parse_x509_certificate(leaf).map_err(|_| "mcpTls")?;
    if !rest.is_empty() {
        return Err("mcpTls");
    }
    Ok(pem::encode(&pem::Pem::new("CERTIFICATE", leaf.to_vec())))
}

fn create_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| "storage")?;
    if file.write_all(bytes).and_then(|_| file.sync_all()).is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err("storage");
    }
    Ok(())
}

pub(crate) fn ensure_certificate(h: &Host, address: SocketAddr) -> Result<()> {
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err("invalid");
    }
    let cert = h.root.join("mcp-cert.pem");
    let key = h.root.join("mcp-key.pem");
    match (cert.try_exists(), key.try_exists()) {
        (Ok(true), Ok(true)) => return Ok(()),
        (Ok(false), Ok(false)) if !h.management.service => {}
        _ => return Err("mcpTls"),
    }
    let mut params =
        rcgen::CertificateParams::new(vec![address.ip().to_string()]).map_err(|_| "mcpTls")?;
    params.not_after = (SystemTime::now() + Duration::from_secs(365 * 86400)).into();
    let signing = rcgen::KeyPair::generate().map_err(|_| "mcpTls")?;
    let certificate = params.self_signed(&signing).map_err(|_| "mcpTls")?;
    let private = zeroize::Zeroizing::new(signing.serialize_pem());
    create_private(&key, private.as_bytes())?;
    if let Err(err) = create_private(&cert, certificate.pem().as_bytes()) {
        let _ = std::fs::remove_file(key);
        return Err(err);
    }
    Ok(())
}

impl Remote {
    pub async fn start(shared: &Shared, h: &Host, address: SocketAddr) -> Result<Self> {
        if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err("invalid");
        }
        let listener = TcpListener::bind(address).await.map_err(|_| "control")?;
        ensure_certificate(h, address)?;
        let cert = profiles::read(&h.root.join("mcp-cert.pem"))?;
        let key = zeroize::Zeroizing::new(profiles::read(&h.root.join("mcp-key.pem"))?);
        let tls = tls_acceptor(cert.as_bytes(), key.as_bytes())?;
        let leaf = CertificateDer::from_pem_slice(cert.as_bytes()).map_err(|_| "mcpTls")?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&leaf).map_err(|_| "mcpTls")?;
        let names = parsed
            .subject_alternative_name()
            .map_err(|_| "mcpTls")?
            .ok_or("mcpTls")?;
        let ip = match address.ip() {
            std::net::IpAddr::V4(v) => v.octets().to_vec(),
            std::net::IpAddr::V6(v) => v.octets().to_vec(),
        };
        if !parsed.validity().is_valid() || !names.value.general_names.iter().any(|n|matches!(n,x509_parser::extensions::GeneralName::IPAddress(v) if *v==ip.as_slice())){return Err("mcpTls")}
        let certificate_until = parsed.validity().not_after.timestamp() as u64;
        let issuer = Issuer::load(&h.root).await?.map(Arc::new);
        let owner = std::sync::Arc::downgrade(shared);
        let server = super::Server(tokio::spawn(serve(listener, tls, owner)));
        Ok(Self {
            address,
            certificate_until,
            public_pem: public_pem(&leaf)?,
            activity: BTreeMap::new(),
            service_root: h.management.service.then(|| h.root.clone()),
            issuer,
            server,
            clients: BTreeMap::new(),
        })
    }
    pub fn view(&self) -> Value {
        let clients = self
            .clients
            .iter()
            .filter(|(_, g)| g.active())
            .map(|(id, g)| json!({"id":id,"expires":g.expires,"write":g.access.has("nodes:write"),"access":g.access}))
            .collect::<Vec<_>>();
        json!({"url":format!("https://{}/mcp",self.address),"clients":clients,"running":!self.server.0.is_finished() && self.certificate_until>now(),"certificateUntil":self.certificate_until,"lastSeen":self.activity})
    }
    pub fn issue(&mut self, access: Access, rotate: Option<String>) -> Result<Value> {
        access.check()?;
        self.clients.retain(|_, g| g.active());
        let id = if let Some(id) = rotate {
            if self.clients.get(&id).is_none_or(|g| g.access != access) {
                return Err("denied");
            }
            id
        } else {
            if self.clients.len() >= 64 {
                return Err("denied");
            }
            format!("{:032x}", crate::random_id().map_err(|_| "control")?)
        };
        let token = format!(
            "pc1.{id}.{:032x}{:032x}",
            crate::random_id().map_err(|_| "control")?,
            crate::random_id().map_err(|_| "control")?
        );
        let expires = now().checked_add(3600).ok_or("control")?;
        self.clients.insert(
            id.clone(),
            Grant {
                verifier: digest(&token),
                expires,
                deadline: Instant::now() + Duration::from_secs(3600),
                access,
            },
        );
        Ok(json!({"id":id,"token":token,"expires":expires}))
    }
    pub fn revoke(&mut self, id: &str) -> Result<()> {
        self.clients.remove(id).map(|_| ()).ok_or("denied")
    }
    fn verify<'a>(&self, token: &'a str) -> Option<(&'a str, Access)> {
        let token_id = token.strip_prefix("pc1.")?;
        if token_id.len() != 97 {
            return None;
        }
        let (id, _) = token_id.split_once('.')?;
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if let Some(dir) = &self.service_root {
            let path = dir.join(format!("mcp-grant-{id}.json"));
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= 4096)
            {
                return None;
            }
            let g: ServiceGrant = serde_json::from_str(&profiles::read(&path).ok()?).ok()?;
            g.access.check().ok()?;
            let time = now();
            return (time < g.expires
                && g.expires - time <= 3600
                && bool::from(g.verifier.ct_eq(&digest(token))))
            .then_some((id, g.access));
        }
        let g = self.clients.get(id)?;
        (g.active() && bool::from(g.verifier.ct_eq(&digest(token)))).then(|| (id, g.access.clone()))
    }
}

async fn serve(listener: TcpListener, tls: TlsAcceptor, owner: Weak<Mutex<Host>>) {
    let mut tasks = JoinSet::new();
    let mut since = Instant::now();
    let mut admitted = 0;
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            break;
        };
        while tasks.try_join_next().is_some() {}
        if since.elapsed() >= Duration::from_secs(1) {
            since = Instant::now();
            admitted = 0
        }
        // Global budget bounds failed handshakes and invalid credentials too.
        if tasks.len() >= 16 || admitted >= 40 {
            continue;
        }
        admitted += 1;
        let tls = tls.clone();
        let owner = owner.clone();
        tasks.spawn(async move {
            let _ = timeout(Duration::from_secs(15), async move {
                let Ok(stream) = tls.accept(socket).await else {
                    return;
                };
                let svc = service_fn(move |req| {
                    let owner = owner.clone();
                    async move { Ok::<_, Infallible>(handle(req, owner).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .max_buf_size(32768)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            })
            .await;
        });
    }
}
fn reply(status: u16, body: Value) -> Reply {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if status == 401 {
        builder = builder.header(header::WWW_AUTHENTICATE, "Bearer realm=\"PathChord\"")
    }
    if status == 405 {
        builder = builder.header(header::ALLOW, "POST")
    }
    if body.is_null() {
        builder.body(Full::default()).unwrap()
    } else {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }
}

pub(super) fn audit(host: &Host, id: &str, action: &str, outcome: &str) -> Result<()> {
    let path = host.root.join("mcp-audit.jsonl");
    if path
        .symlink_metadata()
        .is_ok_and(|m| !m.is_file() || m.len() > 8 * 1024 * 1024)
    {
        return Err("storage");
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| "storage")?;
    let record =
        json!({"time":now(),"client":id,"action":action,"outcome":outcome,"target":"desktop"});
    writeln!(file, "{record}")
        .and_then(|_| file.sync_data())
        .map_err(|_| "storage")
}

async fn handle(req: Request<Incoming>, owner: Weak<Mutex<Host>>) -> Reply {
    let Some(owner) = owner.upgrade() else {
        return reply(503, Value::Null);
    };
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;
    let (issuer, audience, metadata_url) = {
        let h = owner.lock().await;
        let Some(remote) = h.remote.as_ref() else {
            return reply(503, Value::Null);
        };
        let origin = format!("https://{}", remote.address);
        (
            remote.issuer.clone(),
            format!("{origin}/mcp"),
            format!("{origin}/.well-known/oauth-protected-resource/mcp"),
        )
    };
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/.well-known/oauth-protected-resource/mcp"
    {
        let servers: Vec<_> = issuer.iter().map(|i| i.url()).collect();
        return reply(
            200,
            json!({"resource":audience,"authorization_servers":servers,"bearer_methods_supported":["header"],"scopes_supported":super::catalog::SCOPES}),
        );
    }
    let challenge = || {
        let mut r = reply(401, Value::Null);
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            format!("Bearer resource_metadata=\"{metadata_url}\"")
                .parse()
                .unwrap(),
        );
        r
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, t)| {
            scheme.eq_ignore_ascii_case("Bearer")
                && !t.is_empty()
                && t.len() <= 8192
                && !t.contains(char::is_whitespace)
        })
        .map(|(_, t)| t)
        .unwrap_or("");
    let authenticate = || async {
        if token.is_empty() || headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
            return None;
        }
        if token.starts_with("pc1.") {
            let h = owner.lock().await;
            let (id, write) = h.remote.as_ref()?.verify(token)?;
            Some((id.to_owned(), write, u64::MAX))
        } else {
            issuer.as_ref()?.verify(token, &audience).await
        }
    };
    let Some((client, _, _)) = authenticate().await else {
        let h = owner.lock().await;
        let _ = audit(&h, "unknown", "authenticate", "denied");
        return challenge();
    };
    if headers.contains_key(header::ORIGIN) || headers.contains_key("mcp-session-id") {
        return reply(403, Value::Null);
    }
    if parts.uri.path() != "/mcp" || parts.uri.query().is_some() {
        return reply(404, Value::Null);
    }
    if parts.method != hyper::Method::POST {
        return reply(405, Value::Null);
    }
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(';').next() == Some("application/json"))
    {
        return reply(415, Value::Null);
    }
    let Ok(bytes) = Limited::new(body, 65536).collect().await else {
        return reply(413, Value::Null);
    };
    let Ok(request) = serde_json::from_slice::<Value>(&bytes.to_bytes()) else {
        return reply(400, Value::Null);
    };
    let Some(method) = request["method"]
        .as_str()
        .filter(|_| request["jsonrpc"] == "2.0")
    else {
        return reply(400, Value::Null);
    };
    // Recheck after consuming a potentially slow request body. Automation
    // credentials are checked under the same lock as dispatch and revocation.
    let external = if token.starts_with("pc1.") {
        None
    } else {
        authenticate().await
    };
    let token = zeroize::Zeroizing::new(token.to_owned());
    let method = method.to_owned();
    let Ok(mut h) = owner.clone().try_lock_owned() else {
        return reply(503, Value::Null);
    };
    let result = tokio::spawn(async move {
        let Some(remote) = h.remote.as_ref() else {
            return reply(401, Value::Null);
        };
        let access = if token.starts_with("pc1.") {
            let Some((_, write)) = remote.verify(&token) else {
                return reply(401, Value::Null);
            };
            write
        } else {
            let Some((actor, write, expiry)) = external else {
                return reply(401, Value::Null);
            };
            if actor != client
                || expiry <= now()
                || !remote
                    .issuer
                    .as_ref()
                    .zip(issuer.as_ref())
                    .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
            {
                return reply(401, Value::Null);
            }
            write
        };
        let id = client.as_str();
        if let Some(remote) = h.remote.as_mut() {
            if remote.certificate_until <= now() {
                return reply(503, Value::Null);
            }
            remote
                .activity
                .retain(|_, last| now().saturating_sub(*last) < 3600);
            if remote.activity.len() < 128 || remote.activity.contains_key(id) {
                remote.activity.insert(id.into(), now());
            }
        }
        if request.get("id").is_none() {
            return reply(202, Value::Null);
        }
        let action = match method.as_str() {
            "initialize" | "tools/list" | "ping" => method.as_str(),
            "tools/call" => match super::Tool::dispatch(&h, &access, id, &request["params"]) {
                Some(tool) if h.allowed_for(&access, tool, &request["params"]["arguments"], id) => {
                    tool.name
                }
                _ => {
                    let _ = audit(&h, id, "tools/call", "denied");
                    return reply(403, Value::Null);
                }
            },
            _ => "unknown",
        };
        if audit(&h, id, action, "authorized").is_err() {
            return reply(503, Value::Null);
        }
        // Once accepted, a remote change must finish journaling even if Hyper
        // drops the connection. Keep the host lock across the permission check
        // and the mutation. Only one accepted call can run at a time.
        let result = super::rpc(&mut h, &request, id, &access).await;
        let failed = result.get("error").is_some() || result["result"]["isError"] == true;
        let _ = audit(&h, id, action, if failed { "failed" } else { "ok" });
        reply(200, result)
    })
    .await
    .unwrap_or_else(|_| reply(503, Value::Null));
    if result.status() == 401 {
        challenge()
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn desktop_generates_once_and_only_exports_public_certificate() {
        let root =
            std::env::temp_dir().join(format!("pc-cert-{:032x}", crate::random_id().unwrap()));
        let shared = Arc::new(Mutex::new(Host::open(root.clone()).unwrap()));
        let mut h = shared.lock().await;
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        h.management.service = true;
        assert!(Remote::start(&shared, &h, addr).await.is_err());
        h.management.service = false;
        h.remote = Some(Remote::start(&shared, &h, addr).await.unwrap());
        let pem = public_certificate(&h).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        h.remote = None;
        tokio::task::yield_now().await;
        h.remote = Some(Remote::start(&shared, &h, addr).await.unwrap());
        assert_eq!(public_certificate(&h).unwrap(), pem);
        h.remote = None;
        let key = std::fs::read_to_string(root.join("mcp-key.pem")).unwrap();
        std::fs::write(root.join("mcp-cert.pem"), format!("{pem}{key}")).unwrap();
        assert_eq!(public_certificate(&h).unwrap(), pem);
        ensure_certificate(&h, addr).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("mcp-key.pem")).unwrap(),
            key
        );
        std::fs::remove_file(root.join("mcp-cert.pem")).unwrap();
        assert!(ensure_certificate(&h, addr).is_err());
        drop(h);
        drop(shared);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires PATHCHORD_MCP_SDK_ROOT, isolated account and desktop sidecars"]
    fn remote_tls_and_node_grants() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise_remote());
    }
    async fn mock_issuer(
        root: &std::path::Path,
        audience: String,
    ) -> (Issuer, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("https://{}", listener.local_addr().unwrap());
        let cert = std::fs::read(root.join("mcp-cert.pem")).unwrap();
        let key = std::fs::read(root.join("mcp-key.pem")).unwrap();
        let acceptor = tls_acceptor(&cert, &key).unwrap();
        let config = json!({"issuer":issuer,"introspection_endpoint":format!("{issuer}/check"),"resource_client_id":"resource","resource_secret":"placeholder","grants":[{"client_id":"client","subject":"operator","nodes_write":true}]});
        let path = root.join("mcp-oauth.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let service = service_fn(|request: Request<Incoming>| async {
                    let result = match request.uri().path() {
                        "/.well-known/oauth-authorization-server" => {
                            json!({"issuer":issuer,"introspection_endpoint":format!("{issuer}/check"),"response_types_supported":["code"],"code_challenge_methods_supported":["S256"]})
                        }
                        "/check" if request.headers().contains_key(header::AUTHORIZATION) => {
                            let body = request.into_body().collect().await.unwrap().to_bytes();
                            json!({"active":body==b"token=fixture"[..],"iss":issuer,"aud":[audience],"sub":"operator","client_id":"client","scope":"status:read nodes:write","token_type":"Bearer","exp":now()+60})
                        }
                        _ => Value::Null,
                    };
                    Ok::<_, Infallible>(reply(200, result))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });
        let builder = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only([reqwest::Certificate::from_pem(&cert).unwrap()]);
        let provider = Issuer::with_client(root, builder).await.unwrap().unwrap();
        std::fs::remove_file(path).unwrap();
        (provider, task)
    }
    async fn exercise_remote() {
        let root = std::env::temp_dir().join(format!("tls-{:032x}", crate::random_id().unwrap()));
        let shared = std::sync::Arc::new(Mutex::new(Host::open(root.clone()).unwrap()));
        let mut h = shared.lock().await;
        let ip = std::env::var("PATHCHORD_MCP_TEST_ADDRESS").unwrap_or_else(|_| "127.0.0.1".into());
        let address = std::net::TcpListener::bind((ip.as_str(), 0))
            .unwrap()
            .local_addr()
            .unwrap();
        std::fs::write(root.join("mcp-key.pem"), "invalid").unwrap();
        std::fs::write(root.join("mcp-cert.pem"), "invalid").unwrap();
        assert!(Remote::start(&shared, &h, address).await.is_err());
        let key = rcgen::generate_simple_self_signed(vec![ip, "127.0.0.1".to_owned()]).unwrap();
        std::fs::write(root.join("mcp-key.pem"), key.signing_key.serialize_pem()).unwrap();
        std::fs::write(root.join("mcp-cert.pem"), key.cert.pem()).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let preview = h
            .preview(
                "Direct".into(),
                profiles::DEFAULT.replace(":7890", &format!(":{port}")),
            )
            .unwrap();
        h.save(preview["token"].as_str().unwrap().to_owned())
            .await
            .unwrap();
        h.start().await.unwrap();
        let mut remote = Remote::start(&shared, &h, address).await.unwrap();
        let (issuer, provider) = mock_issuer(&root, format!("https://{address}/mcp")).await;
        remote.issuer = Some(Arc::new(issuer));
        let reader = remote.issue(Access::limited(false), None).unwrap();
        let writer = remote.issue(Access::limited(true), None).unwrap();
        let secret = writer["token"].as_str().unwrap();
        assert!(!remote.view().to_string().contains(secret));
        h.remote = Some(remote);
        drop(h);
        let url = format!("https://{address}/mcp");
        let mut sdk = std::process::Command::new("node")
            .arg(crate::mcp::fixture("mcp-https.mjs"))
            .arg(&url)
            .env("NODE_EXTRA_CA_CERTS", root.join("mcp-cert.pem"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        sdk.stdin
            .take()
            .unwrap()
            .write_all(secret.as_bytes())
            .unwrap();
        assert!(
            tokio::task::spawn_blocking(move || sdk.wait().unwrap())
                .await
                .unwrap()
                .success()
        );
        let cert = std::fs::read(root.join("mcp-cert.pem")).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_rustls()
            .tls_certs_only([reqwest::Certificate::from_pem(&cert).unwrap()])
            .build()
            .unwrap();
        let post = |token: &str, request: Value| {
            client
                .post(&url)
                .bearer_auth(token)
                .header("Content-Type", "application/json")
                .body(request.to_string())
        };
        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        assert_eq!(
            post("fixture", list.clone()).send().await.unwrap().status(),
            200
        );
        assert_eq!(
            post("inactive", list.clone())
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        provider.abort();
        assert_eq!(
            post("fixture", list.clone()).send().await.unwrap().status(),
            401
        );
        for method in [
            reqwest::Method::POST,
            reqwest::Method::GET,
            reqwest::Method::DELETE,
        ] {
            assert_eq!(
                client.request(method, &url).send().await.unwrap().status(),
                401
            );
        }
        assert_eq!(
            post(secret, list.clone())
                .header("Origin", "https://untrusted.invalid")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        let metadata = client
            .get(format!(
                "https://{address}/.well-known/oauth-protected-resource/mcp"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metadata.contains(&url));
        assert_eq!(
            post(secret, list.clone())
                .header("Mcp-Session-Id", "other")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            post(secret, json!({"extra":"a".repeat(70000)}))
                .send()
                .await
                .unwrap()
                .status(),
            413
        );
        let read = reader["token"].as_str().unwrap();
        assert!(
            !post(read, list.clone())
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
                .contains("probe_nodes")
        );
        assert!(
            post(secret, list.clone())
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
                .contains("probe_nodes")
        );
        let call = |generation: u64| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"set_node_preference","arguments":{"request_key":format!("change-{generation}"),"generation":generation,"node_id":null}}});
        assert_eq!(post(read, call(1)).send().await.unwrap().status(), 403);
        let stale = post(secret, call(u64::MAX))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(stale.contains("Generation conflict"), "{stale}");
        let generation = shared.lock().await.state().await.unwrap()["generation"]
            .as_u64()
            .unwrap();
        let accepted = post(secret, call(generation))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(accepted.contains("accepted"), "{accepted}");
        let audit_path = root.join("mcp-audit.jsonl");
        let saved = root.join("saved-audit");
        std::fs::rename(&audit_path, &saved).unwrap();
        std::fs::create_dir(&audit_path).unwrap();
        assert_eq!(post(secret, call(2)).send().await.unwrap().status(), 503);
        std::fs::remove_dir(&audit_path).unwrap();
        std::fs::rename(saved, audit_path).unwrap();
        let id = writer["id"].as_str().unwrap();
        let rotated = shared
            .lock()
            .await
            .remote
            .as_mut()
            .unwrap()
            .issue(Access::limited(true), Some(id.into()))
            .unwrap();
        assert_eq!(
            post(secret, list.clone()).send().await.unwrap().status(),
            401
        );
        shared
            .lock()
            .await
            .remote
            .as_mut()
            .unwrap()
            .revoke(id)
            .unwrap();
        assert_eq!(
            post(rotated["token"].as_str().unwrap(), list.clone())
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        shared
            .lock()
            .await
            .remote
            .as_mut()
            .unwrap()
            .clients
            .get_mut(reader["id"].as_str().unwrap())
            .unwrap()
            .expires = 0;
        assert_eq!(post(read, list).send().await.unwrap().status(), 401);
        let audit = std::fs::read_to_string(root.join("mcp-audit.jsonl")).unwrap();
        assert!(audit.contains(id) && !audit.contains(secret));
        // Saturate the handshake budget with idle TCP sockets. New TLS
        // connections must be rejected before application dispatch.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut idle = vec![];
        for _ in 0..16 {
            idle.push(tokio::net::TcpStream::connect(address).await.unwrap());
        }
        assert!(
            client
                .get(&url)
                .timeout(Duration::from_secs(2))
                .send()
                .await
                .is_err()
        );
        drop(idle);
        let mut h = shared.lock().await;
        h.remote = None;
        h.stop().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
