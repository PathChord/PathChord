//! Stateless Streamable HTTP. Each POST returns one JSON response. There
//! are no session IDs, resumable streams or ambient browser credentials.
use super::catalog::Access;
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
        let owner = std::sync::Arc::downgrade(shared);
        let server = super::Server(tokio::spawn(serve(listener, tls, owner)));
        Ok(Self {
            address,
            certificate_until,
            public_pem: public_pem(&leaf)?,
            activity: BTreeMap::new(),
            service_root: h.management.service.then(|| h.root.clone()),
            server,
            clients: BTreeMap::new(),
        })
    }
    pub fn view(&self) -> Value {
        let clients = self
            .clients
            .iter()
            .map(|(id, g)| json!({"id":id,"write":g.access.has("nodes:write"),"access":g.access}))
            .collect::<Vec<_>>();
        json!({"loopbackReadOnly":self.loopback_read_only(),"url":format!("https://{}/mcp",self.address),"clients":clients,"running":!self.server.0.is_finished() && self.certificate_until>now(),"certificateUntil":self.certificate_until,"lastSeen":self.activity})
    }
    pub fn issue(&mut self, access: Access, rotate: Option<String>) -> Result<Value> {
        access.check()?;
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
        self.clients.insert(
            id.clone(),
            Grant {
                verifier: digest(&token),
                access,
            },
        );
        Ok(json!({"id":id,"token":token}))
    }
    pub fn revoke(&mut self, id: &str) -> Result<()> {
        self.clients.remove(id).map(|_| ()).ok_or("denied")
    }
    fn loopback_read_only(&self) -> bool {
        self.service_root.is_none() && self.address.ip().is_loopback()
    }

    fn authenticate<'a>(
        &self,
        headers: &'a hyper::HeaderMap,
        peer: SocketAddr,
    ) -> Option<(&'a str, Access)> {
        let mut credentials = headers.get_all(header::AUTHORIZATION).iter();
        let Some(header) = credentials.next() else {
            return (self.loopback_read_only() && peer.ip().is_loopback())
                .then(|| ("loopback", Access::limited(false)));
        };
        let (scheme, token) = header.to_str().ok()?.split_once(' ')?;
        if credentials.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        self.verify(token)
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
        bool::from(g.verifier.ct_eq(&digest(token))).then(|| (id, g.access.clone()))
    }
}

async fn serve(listener: TcpListener, tls: TlsAcceptor, owner: Weak<Mutex<Host>>) {
    let listener_id = tokio::task::id();
    let mut tasks = JoinSet::new();
    let mut since = Instant::now();
    let mut admitted = 0;
    loop {
        let Ok((socket, peer)) = listener.accept().await else {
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
                    async move { Ok::<_, Infallible>(handle(req, owner, listener_id, peer).await) }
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

async fn handle(
    req: Request<Incoming>,
    owner: Weak<Mutex<Host>>,
    listener_id: tokio::task::Id,
    peer: SocketAddr,
) -> Reply {
    let Some(owner) = owner.upgrade() else {
        return reply(503, Value::Null);
    };
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;
    let authenticate = |h: &Host| {
        let remote = h
            .remote
            .as_ref()
            .filter(|r| r.server.0.id() == listener_id)
            .ok_or(503u16)?;
        remote.authenticate(headers, peer).ok_or_else(|| {
            let _ = audit(h, "unknown", "authenticate", "denied");
            401
        })
    };
    {
        let h = owner.lock().await;
        if let Err(status) = authenticate(&h) {
            return reply(status, Value::Null);
        }
    }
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
    // A slow body may outlive the key or the listener that accepted it.
    // Recheck under the dispatch lock to serialize with revocation.
    let Ok(mut h) = owner.try_lock_owned() else {
        return reply(503, Value::Null);
    };
    let (id, access) = match authenticate(&h) {
        Ok(grant) => grant,
        Err(status) => return reply(status, Value::Null),
    };
    let client = id.to_owned();
    let method = method.to_owned();
    tokio::spawn(async move {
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
    .unwrap_or_else(|_| reply(503, Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_status_is_keyless_but_supplied_keys_must_validate() {
        let root =
            std::env::temp_dir().join(format!("pc-auth-{:032x}", crate::random_id().unwrap()));
        let shared = Arc::new(Mutex::new(Host::open(root.clone()).unwrap()));
        let mut h = shared.lock().await;
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut remote = Remote::start(&shared, &h, address).await.unwrap();
        assert_eq!(remote.view()["loopbackReadOnly"], true);
        let mut grant = Access::limited(false);
        grant.scopes.insert("service:control".into());
        let issued = remote.issue(grant.clone(), None).unwrap();
        let key = issued["token"].as_str().unwrap();
        let id = issued["id"].as_str().unwrap();
        assert!(!remote.view().to_string().contains(key));
        let cert = reqwest::Certificate::from_pem(remote.public_pem.as_bytes()).unwrap();
        h.remote = Some(remote);
        drop(h);
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_rustls()
            .tls_certs_only([cert])
            .build()
            .unwrap();
        let url = format!("https://{address}/mcp");
        let post = |request: Value| {
            client
                .post(&url)
                .header("Content-Type", "application/json")
                .body(request.to_string())
        };
        let list = || post(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
        let tools = list().send().await.unwrap().text().await.unwrap();
        assert!(
            tools.contains("get_status") && !tools.contains("start_service"),
            "{tools}"
        );
        let call = |name: &str| {
            post(
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":{}}}),
            )
        };
        assert_eq!(call("get_status").send().await.unwrap().status(), 200);
        assert_eq!(call("start_service").send().await.unwrap().status(), 403);
        assert_eq!(
            list()
                .header("Origin", "https://example.invalid")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            list()
                .header("Mcp-Session-Id", "other")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .get(format!(
                    "https://{address}/.well-known/oauth-protected-resource/mcp"
                ))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        for invalid in [
            list().bearer_auth("unknown"),
            list().header("Authorization", "Basic invalid"),
            list().bearer_auth(key).bearer_auth(key),
        ] {
            let denied = invalid.send().await.unwrap();
            assert_eq!(denied.status(), 401);
            assert_eq!(
                denied.headers()["www-authenticate"],
                "Bearer realm=\"PathChord\""
            );
        }
        let tools = list()
            .bearer_auth(key)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(tools.contains("start_service"), "{tools}");
        let rotated = shared
            .lock()
            .await
            .remote
            .as_mut()
            .unwrap()
            .issue(grant, Some(id.into()))
            .unwrap();
        assert_eq!(list().bearer_auth(key).send().await.unwrap().status(), 401);
        let replacement = rotated["token"].as_str().unwrap();
        assert_eq!(
            list()
                .bearer_auth(replacement)
                .send()
                .await
                .unwrap()
                .status(),
            200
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
            list()
                .bearer_auth(replacement)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let audit = std::fs::read_to_string(root.join("mcp-audit.jsonl")).unwrap();
        assert!(audit.contains("loopback") && audit.contains(id) && !audit.contains(key));
        shared.lock().await.remote = None;
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn keyless_access_requires_desktop_loopback_on_both_ends() {
        let root =
            std::env::temp_dir().join(format!("pc-bind-{:032x}", crate::random_id().unwrap()));
        let shared = Arc::new(Mutex::new(Host::open(root.clone()).unwrap()));
        let mut h = shared.lock().await;
        let local = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let lan = "192.0.2.1:9843".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        headers.insert("host", "localhost".parse().unwrap());
        let mut remote = Remote::start(&shared, &h, local).await.unwrap();
        assert!(remote.authenticate(&headers, lan).is_none());
        remote.address = lan;
        assert!(remote.authenticate(&headers, local).is_none());
        remote.address = "[::1]:9843".parse().unwrap();
        assert_eq!(
            remote.authenticate(&headers, remote.address).unwrap().1,
            Access::limited(false)
        );
        let issued = remote.issue(Access::limited(false), None).unwrap();
        let key = issued["token"].as_str().unwrap();
        drop(remote);
        tokio::task::yield_now().await;
        let remote = Remote::start(&shared, &h, local).await.unwrap();
        assert!(remote.verify(key).is_none());
        drop(remote);
        tokio::task::yield_now().await;
        h.management.service = true;
        let service = Remote::start(&shared, &h, local).await.unwrap();
        assert!(service.authenticate(&headers, local).is_none());
        let path = root.join(format!("mcp-grant-{}.json", issued["id"].as_str().unwrap()));
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().unwrap(),
        );
        for (expires, allowed) in [(now() + 300, true), (now() - 1, false)] {
            std::fs::write(
                &path,
                json!({"access":Access::limited(false),"verifier":digest(key),"expires":expires})
                    .to_string(),
            )
            .unwrap();
            assert_eq!(service.authenticate(&headers, local).is_some(), allowed);
        }
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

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
            post("unknown", list.clone()).send().await.unwrap().status(),
            401
        );
        assert_eq!(
            post(secret, list.clone())
                .header("Origin", "https://untrusted.invalid")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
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
