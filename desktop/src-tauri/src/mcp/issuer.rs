//! OAuth protected resource. Authorization code + PKCE happens at the
//! configured authorization server. No client-selected URLs or redirects.
use super::catalog::Access;
use super::remote::{digest, now};
use crate::{Result, profiles};
use oauth2::{
    AccessToken, ClientId, ClientSecret, HttpRequest, HttpResponse, IntrospectionUrl,
    TokenIntrospectionResponse,
    basic::{BasicClient, BasicTokenIntrospectionResponse},
};
use serde::Deserialize;
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientGrant {
    client_id: String,
    subject: String,
    #[serde(default)]
    nodes_write: bool,
    #[serde(default)]
    access: Option<Access>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    introspection_endpoint: String,
    resource_client_id: String,
    resource_secret: String,
    grants: Vec<ClientGrant>,
}
pub struct Issuer {
    config: Config,
    http: reqwest::Client,
}
async fn bounded(mut response: reqwest::Response) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(std::io::Error::other)? {
        if out.len() + chunk.len() > 65536 {
            return Err(std::io::Error::other("metadata too large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
impl Issuer {
    pub async fn load(root: &Path) -> Result<Option<Self>> {
        Self::with_client(root, reqwest::Client::builder()).await
    }
    pub(super) async fn with_client(
        root: &Path,
        builder: reqwest::ClientBuilder,
    ) -> Result<Option<Self>> {
        let file = root.join("mcp-oauth.json");
        if !file.try_exists().map_err(|_| "file")? {
            return Ok(None);
        }
        let config: Config =
            serde_json::from_str(&Zeroizing::new(profiles::read(&file)?)).map_err(|_| "invalid")?;
        if config.resource_client_id.is_empty()
            || config.resource_secret.is_empty()
            || config.grants.is_empty()
            || config
                .grants
                .iter()
                .any(|g| g.client_id.is_empty() || g.subject.is_empty())
        {
            return Err("invalid");
        }
        let mut discovery = reqwest::Url::parse(&config.issuer).map_err(|_| "invalid")?;
        for value in [&config.issuer, &config.introspection_endpoint] {
            let url = reqwest::Url::parse(value).map_err(|_| "invalid")?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("invalid");
            }
        }
        let path = discovery.path().trim_end_matches('/');
        discovery.set_path(&format!("/.well-known/oauth-authorization-server{path}"));
        let http = builder
            .no_proxy()
            .https_only(true)
            .timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "control")?;
        let response = http.get(discovery).send().await.map_err(|_| "control")?;
        if response.status() != 200 {
            return Err("invalid");
        }
        let metadata: serde_json::Value =
            serde_json::from_slice(&bounded(response).await.map_err(|_| "invalid")?)
                .map_err(|_| "invalid")?;
        if metadata["issuer"] != config.issuer
            || metadata["introspection_endpoint"] != config.introspection_endpoint
            || !metadata["code_challenge_methods_supported"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "S256"))
            || !metadata["response_types_supported"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "code"))
        {
            return Err("invalid");
        }
        Ok(Some(Self { config, http }))
    }
    pub fn url(&self) -> &str {
        &self.config.issuer
    }
    pub async fn verify(&self, token: &str, audience: &str) -> Option<(String, Access, u64)> {
        let c = &self.config;
        let client = BasicClient::new(ClientId::new(c.resource_client_id.clone()))
            .set_client_secret(ClientSecret::new(c.resource_secret.clone()))
            .set_introspection_url(IntrospectionUrl::new(c.introspection_endpoint.clone()).ok()?);
        let send = |req: HttpRequest| {
            let http = self.http.clone();
            async move {
                let response = http
                    .post(req.uri().to_string())
                    .headers(req.headers().clone())
                    .body(req.into_body())
                    .send()
                    .await
                    .map_err(std::io::Error::other)?;
                let mut result = HttpResponse::new(Vec::new());
                *result.status_mut() = response.status();
                *result.headers_mut() = response.headers().clone();
                *result.body_mut() = bounded(response).await?;
                Ok::<_, std::io::Error>(result)
            }
        };
        let response = client
            .introspect(&AccessToken::new(token.into()))
            .request_async(&send)
            .await
            .ok()?;
        authorize(c, &response, audience)
    }
}
fn authorize(
    c: &Config,
    r: &BasicTokenIntrospectionResponse,
    audience: &str,
) -> Option<(String, Access, u64)> {
    let expires = u64::try_from(r.exp()?.timestamp()).ok()?;
    let time = now();
    if !r.active()
        || !matches!(r.token_type(), Some(oauth2::basic::BasicTokenType::Bearer))
        || r.iss()? != c.issuer
        || !r.aud()?.iter().any(|a| a == audience)
        || expires <= time
        || r.nbf().is_some_and(|t| t.timestamp() > time as i64)
    {
        return None;
    }
    let id = r.client_id()?.as_str();
    let sub = r.sub()?;
    let g = c
        .grants
        .iter()
        .find(|g| g.client_id == id && g.subject == sub)?;
    let scopes = r.scopes()?;
    if !scopes.iter().any(|s| s.as_str() == "status:read") {
        return None;
    }
    let identity = serde_json::to_string(&(&c.issuer, id, sub)).ok()?;
    let actor = digest(&identity)[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut access = g
        .access
        .clone()
        .unwrap_or_else(|| Access::limited(g.nodes_write));
    access.check().ok()?;
    access
        .scopes
        .retain(|key| scopes.iter().any(|s| s.as_str() == key));
    access.review.retain(|key| access.scopes.contains(key));
    Some((actor, access, expires))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn token_and_local_grant_must_both_allow_the_client_and_scope() {
        let mut c = Config {
            issuer: "https://accounts.example".into(),
            introspection_endpoint: "https://accounts.example/check".into(),
            resource_client_id: "resource".into(),
            resource_secret: "placeholder".into(),
            grants: vec![ClientGrant {
                client_id: "client".into(),
                subject: "subject".into(),
                nodes_write: false,
                access: None,
            }],
        };
        let audience = "https://127.0.0.1:9843/mcp";
        let valid = json!({"active":true,"token_type":"Bearer","exp":now()+60,"iss":c.issuer,"aud":[audience],
            "client_id":"client","sub":"subject","scope":"status:read nodes:write"});
        let check = |c: &Config, v| authorize(c, &serde_json::from_value(v).unwrap(), audience);
        assert!(!check(&c, valid.clone()).unwrap().1.has("nodes:write"));
        c.grants[0].nodes_write = true;
        assert!(check(&c, valid.clone()).unwrap().1.has("nodes:write"));
        let mut read = valid.clone();
        read["scope"] = json!("status:read");
        assert!(!check(&c, read).unwrap().1.has("nodes:write"));
        for (key, value) in [
            ("active", json!(false)),
            ("aud", json!(["https://other.example"])),
            ("iss", json!("https://other.example")),
            ("sub", json!("other")),
            ("client_id", json!("other")),
            ("exp", json!(0)),
            ("nbf", json!(now() + 60)),
        ] {
            let mut v = valid.clone();
            v[key] = value;
            assert!(check(&c, v).is_none(), "{key}");
        }
    }
}
