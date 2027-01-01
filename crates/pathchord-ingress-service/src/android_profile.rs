//! Encrypted profiles are decrypted by the application only for admission.
use pathchord_ingress::ConfigReloadHandle;
use pathchord_path::PathTlsCredentials;
use pathchord_policy::KubeConfig;
use zeroize::Zeroizing;

use super::{ServiceError, embedded_tun};

pub struct AndroidProfile {
    pub yaml: Zeroizing<Vec<u8>>,
    pub identity: Option<PathTlsCredentials>,
}

impl AndroidProfile {
    // Parse and reject external resources before compilation can open geodata.
    // The profile is self-contained. Imported Transit credentials are held by
    // the in-memory subscription manager for the lifetime of this activation.
    fn validate(input: &[u8]) -> Result<(ConfigReloadHandle, bool), ServiceError> {
        let invalid = || ServiceError::InvalidEmbeddedProfile;
        if input.len() > 4 * 1024 * 1024 {
            return Err(invalid());
        }
        let yaml = std::str::from_utf8(input).map_err(|_| invalid())?;
        let docs = [yaml.to_owned()];
        let needs = Self::check_documents(&docs)?;
        Ok((ConfigReloadHandle::from_yaml(yaml, 1)?, needs))
    }
    pub(super) fn check_documents(docs: &[String]) -> Result<bool, ServiceError> {
        let invalid = || ServiceError::InvalidEmbeddedProfile;
        if docs.iter().map(String::len).sum::<usize>() > 4 * 1024 * 1024 {
            return Err(invalid());
        }
        let graph = KubeConfig::from_documents(docs.iter().map(String::as_str))
            .and_then(KubeConfig::into_policy_config)
            .map_err(|_| invalid())?;
        let tun = embedded_tun(&graph)?;
        if !graph.geo_site_databases.is_empty()
            || !graph.geo_ip_databases.is_empty()
            || graph
                .subscriptions
                .iter()
                .any(|s| s.cache.is_some() || s.source.credentials_ref.is_some())
            || graph
                .transit_proxies
                .iter()
                .any(|p| p.credentials_ref.is_some())
            || graph.listeners.iter().any(|l| l.credentials_ref.is_some())
            || tun.address != std::net::Ipv4Addr::new(198, 18, 0, 1)
            || tun.prefix != 30
            || tun.mtu != 1500
        {
            return Err(invalid());
        }
        Ok(!graph.egresses.is_empty())
    }

    pub fn preflight(input: &[u8]) -> Result<bool, ServiceError> {
        Self::validate(input).map(|(_, needs_identity)| needs_identity)
    }

    pub(super) fn with_managed(
        &self,
        mut docs: Vec<String>,
    ) -> Result<ConfigReloadHandle, ServiceError> {
        if docs.is_empty() {
            return self.handle();
        }
        let yaml =
            std::str::from_utf8(&self.yaml).map_err(|_| ServiceError::InvalidEmbeddedProfile)?;
        docs.insert(0, yaml.to_owned());
        if Self::check_documents(&docs)? && self.identity.is_none() {
            return Err(ServiceError::InvalidEmbeddedProfile);
        }
        Ok(ConfigReloadHandle::from_documents(
            docs.iter().map(String::as_str),
            1,
        )?)
    }

    pub fn handle(&self) -> Result<ConfigReloadHandle, ServiceError> {
        let (handle, requires_identity) = Self::validate(&self.yaml)?;
        if requires_identity && self.identity.is_none() {
            return Err(ServiceError::InvalidEmbeddedProfile);
        }
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROFILE: &str = include_str!("../../../examples/ingress-tun.yaml");

    #[test]
    fn admission_rejects_conflicts_and_external_resources_before_loading() {
        assert!(!AndroidProfile::preflight(PROFILE.as_bytes()).unwrap());
        for extra in [
            PROFILE,
            "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {name: client}\nspec: {web: {bind: '127.0.0.1:9843'}}",
            "apiVersion: pathchord.io/v1\nkind: GeoIpDatabase\nmetadata: {name: geo}\nspec: {path: ../../private/metadata}",
            "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {name: client}\nspec: {identity: /tmp/identity}",
            "apiVersion: pathchord.io/v1\nkind: Subscription\nmetadata: {name: nodes}\nspec: {source: {type: clash, url: 'https://example.org/nodes'}, cache: {path: ../../cache, maxAgeSeconds: 90}}",
        ] {
            let input = format!("{PROFILE}---\n{extra}");
            assert!(matches!(
                AndroidProfile::preflight(input.as_bytes()),
                Err(ServiceError::InvalidEmbeddedProfile)
            ));
        }
    }
}
