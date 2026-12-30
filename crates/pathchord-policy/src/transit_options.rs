//! Non-secret, typed connection options shared by configuration and imports.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitOptions {
    #[serde(default)]
    pub tls: Option<TransitTls>,
    #[serde(default)]
    pub transport: Option<TransitTransport>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub udp: Option<bool>,
    /// SOCKS or Shadowsocks UDP-over-TCP wire version; absent uses native UDP.
    #[serde(default, rename = "udpOverTcpVersion")]
    pub udp_over_tcp: Option<u8>,
    #[serde(default)]
    pub vmess: Option<TransitVmessOptions>,
    #[serde(default)]
    pub multiplex: Option<TransitMultiplex>,
    #[serde(default)]
    pub tcp_fast_open: Option<bool>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
}

impl std::fmt::Debug for TransitOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransitOptions")
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("udp", &self.udp)
            .field("udpOverTcpVersion", &self.udp_over_tcp)
            .field("vmess", &self.vmess)
            .field("multiplex", &self.multiplex)
            .field("tcp_fast_open", &self.tcp_fast_open)
            .field("bind_interface", &self.bind_interface)
            .field("routing_mark", &self.routing_mark)
            .field("packet_encoding", &self.packet_encoding)
            .finish()
    }
}

/// VMess body framing options; the adapter validates them against its cipher.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitVmessOptions {
    #[serde(default)]
    pub global_padding: bool,
    #[serde(default)]
    pub authenticated_length: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitTls {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_truststore_sources")]
    pub truststore: Vec<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default, rename = "certificates")]
    pub certificate: Vec<String>,
    /// SHA-256 of a DER-encoded peer certificate, in hexadecimal form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(default, rename = "clientCertificates")]
    pub client_certificate: Vec<String>,
    /// The private key stays in the credential document, under this field name.
    #[serde(default)]
    pub client_key_field: Option<String>,
    #[serde(default, rename = "clientHelloFingerprint")]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub reality: Option<TransitReality>,
}

impl Default for TransitTls {
    fn default() -> Self {
        Self {
            enabled: false,
            server_name: None,
            insecure: false,
            truststore: default_truststore_sources(),
            alpn: Vec::new(),
            certificate: Vec::new(),
            certificate_sha256: None,
            client_certificate: Vec::new(),
            client_key_field: None,
            fingerprint: None,
            reality: None,
        }
    }
}

/// Parse a complete SHA-256 certificate pin, with optional colon separators.
#[must_use]
pub fn parse_certificate_sha256(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let mut output = [0; 32];
    if value.len() == 64 {
        for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            output[index] = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
        }
    } else if value.len() == 95 {
        for (index, pair) in value.split(':').enumerate() {
            if index >= 32 || pair.len() != 2 {
                return None;
            }
            let bytes = pair.as_bytes();
            output[index] = (hex_digit(bytes[0])? << 4) | hex_digit(bytes[1])?;
        }
        if value
            .as_bytes()
            .iter()
            .filter(|byte| **byte == b':')
            .count()
            != 31
        {
            return None;
        }
    } else {
        return None;
    }
    Some(output)
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod certificate_pin_tests {
    use super::*;

    #[test]
    fn validates_and_roundtrips_certificate_pin() {
        let encoded = format!(
            "{{\"tls\":{{\"enabled\":true,\"certificateSha256\":\"{}\"}}}}",
            "AB:".repeat(31) + "AB"
        );
        let options: TransitOptions = serde_yaml::from_str(&encoded).unwrap();
        options.validate().unwrap();
        assert_eq!(
            parse_certificate_sha256(
                options
                    .tls
                    .as_ref()
                    .unwrap()
                    .certificate_sha256
                    .as_deref()
                    .unwrap()
            ),
            Some([0xab; 32])
        );
        assert!(
            serde_yaml::to_string(&options)
                .unwrap()
                .contains("certificateSha256")
        );
        for value in ["", "ab:cd", "gg".repeat(32).as_str()] {
            let mut options = options.clone();
            options.tls.as_mut().unwrap().certificate_sha256 = Some(value.into());
            assert!(options.validate().is_err());
        }
    }
}

fn default_truststore_sources() -> Vec<String> {
    vec!["system".to_owned()]
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitReality {
    pub public_key: String,
    pub short_id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitTransport {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_request: Option<Box<TransitHttpRequest>>,
    #[serde(default, rename = "hosts")]
    pub host: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default, rename = "maxEarlyDataBytes")]
    pub max_early_data: Option<u32>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitHttpRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub header_values: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for TransitTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransitTransport")
            .field("type", &self.kind)
            .field("path", &self.path.as_ref().map(|_| "<redacted>"))
            .field("has_http_request", &self.http_request.is_some())
            .field("hosts", &self.host)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("service_name", &self.service_name)
            .field("maxEarlyDataBytes", &self.max_early_data)
            .field("early_data_header_name", &self.early_data_header_name)
            .finish()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitMultiplex {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub max_connections: Option<u32>,
    #[serde(default)]
    pub min_streams: Option<u32>,
    #[serde(default)]
    pub max_streams: Option<u32>,
    #[serde(default)]
    pub padding: bool,
}

impl TransitOptions {
    pub const TRANSPORTS: &'static [&'static str] = &[
        "tcp",
        "ws",
        "grpc",
        "http",
        "http1",
        "h2",
        "httpupgrade",
        "quic",
        "xhttp",
    ];
    pub const PACKET_ENCODINGS: &'static [&'static str] = &["xudp", "packetaddr"];
    pub const MULTIPLEX_PROTOCOLS: &'static [&'static str] = &["smux", "yamux", "h2mux"];
    pub const UDP_OVER_TCP_VERSIONS: &'static [u8] = &[1, 2];

    pub fn validate(&self) -> Result<(), &'static str> {
        fn bounded(value: &str, maximum: usize) -> bool {
            value.len() <= maximum && !value.chars().any(char::is_control)
        }
        fn valid_header_name(name: &str) -> bool {
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
                && !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "proxy-authorization" | "authorization"
                )
        }
        fn headers(values: &BTreeMap<String, String>) -> bool {
            values.len() <= 128
                && values
                    .iter()
                    .all(|(name, value)| valid_header_name(name) && bounded(value, 8192))
        }
        if !headers(&self.headers) {
            return Err("options.headers contains invalid, secret, or excessive fields");
        }
        if let Some(tls) = &self.tls {
            if tls
                .server_name
                .as_ref()
                .is_some_and(|name| name.is_empty() || !bounded(name, 255))
                || tls.alpn.len() > 16
                || tls
                    .alpn
                    .iter()
                    .any(|value| value.is_empty() || !bounded(value, 255))
                || tls.certificate.len() > 16
                || tls
                    .certificate_sha256
                    .as_deref()
                    .is_some_and(|value| parse_certificate_sha256(value).is_none())
                || tls.client_certificate.len() > 16
                || tls
                    .certificate
                    .iter()
                    .chain(&tls.client_certificate)
                    .any(|value| value.len() > 65536)
                || tls
                    .client_key_field
                    .as_ref()
                    .is_some_and(|value| value.is_empty() || !bounded(value, 128))
                || tls
                    .fingerprint
                    .as_ref()
                    .is_some_and(|value| value.is_empty() || !bounded(value, 64))
            {
                return Err("options.tls contains invalid or excessive fields");
            }
            if !tls.enabled && tls != &TransitTls::default() {
                return Err("options.tls settings require enabled: true");
            }
            if let Some(reality) = &tls.reality
                && (reality.public_key.is_empty()
                    || !bounded(&reality.public_key, 128)
                    || !bounded(&reality.short_id, 16)
                    || !reality
                        .short_id
                        .bytes()
                        .all(|value| value.is_ascii_hexdigit())
                    || !reality.short_id.len().is_multiple_of(2))
            {
                return Err("options.tls.reality contains invalid fields");
            }
            if tls.reality.is_some() && tls.certificate_sha256.is_some() {
                return Err("options.tls certificate pin is not supported with REALITY");
            }
        }
        if let Some(transport) = &self.transport
            && (!Self::TRANSPORTS.contains(&transport.kind.as_str())
                || !headers(&transport.headers)
                || transport.http_request.as_ref().is_some_and(|request| {
                    !matches!(transport.kind.as_str(), "http" | "http1")
                        || request
                            .method
                            .as_ref()
                            .is_some_and(|method| method.is_empty() || !bounded(method, 64))
                        || (!request.paths.is_empty() || !request.header_values.is_empty())
                            && transport.kind != "http1"
                        || !request.paths.is_empty() && transport.path.is_some()
                        || request.paths.len() > 16
                        || request.paths.iter().any(|path| !bounded(path, 8192))
                        || transport.headers.len() + request.header_values.len() > 128
                        || request.header_values.iter().any(|(name, values)| {
                            !valid_header_name(name)
                                || matches!(
                                    name.to_ascii_lowercase().as_str(),
                                    "cookie" | "set-cookie"
                                )
                                || values.is_empty()
                                || values.len() > 16
                                || values.iter().any(|value| !bounded(value, 8192))
                        })
                })
                || transport.host.len() > 16
                || transport
                    .host
                    .iter()
                    .any(|value| value.is_empty() || !bounded(value, 255))
                || transport
                    .path
                    .as_ref()
                    .is_some_and(|value| !bounded(value, 8192))
                || transport
                    .service_name
                    .as_ref()
                    .is_some_and(|value| !bounded(value, 255))
                || transport.max_early_data.is_some_and(|value| value > 65536)
                || transport
                    .early_data_header_name
                    .as_ref()
                    .is_some_and(|value| !bounded(value, 128)))
        {
            return Err("options.transport contains invalid or excessive fields");
        }
        if self
            .bind_interface
            .as_ref()
            .is_some_and(|value| value.is_empty() || !bounded(value, 128))
            || self
                .packet_encoding
                .as_ref()
                .is_some_and(|value| !Self::PACKET_ENCODINGS.contains(&value.as_str()))
        {
            return Err("options contains invalid dialer or packet settings");
        }
        if self
            .udp_over_tcp
            .is_some_and(|version| !Self::UDP_OVER_TCP_VERSIONS.contains(&version))
            || self.udp_over_tcp.is_some() && self.udp == Some(false)
        {
            return Err("options.udpOverTcpVersion contains an invalid or conflicting version");
        }
        if let Some(mux) = &self.multiplex
            && (mux
                .protocol
                .as_ref()
                .is_some_and(|value| !Self::MULTIPLEX_PROTOCOLS.contains(&value.as_str()))
                || [mux.max_connections, mux.min_streams, mux.max_streams]
                    .into_iter()
                    .flatten()
                    .any(|value| value == 0 || value > 65536))
        {
            return Err("options.multiplex contains invalid fields");
        }
        Ok(())
    }
}

#[cfg(test)]
mod udp_over_tcp_tests {
    use super::TransitOptions;

    #[test]
    fn validates_and_roundtrips_supported_versions() {
        for version in [1, 2] {
            let options = TransitOptions {
                udp_over_tcp: Some(version),
                ..Default::default()
            };
            options.validate().unwrap();
            let value = serde_yaml::to_string(&options).unwrap();
            assert!(value.contains(&format!("udpOverTcpVersion: {version}")));
            assert_eq!(
                serde_yaml::from_str::<TransitOptions>(&value).unwrap(),
                options
            );
        }
        for version in [0, 3] {
            assert!(
                TransitOptions {
                    udp_over_tcp: Some(version),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            TransitOptions {
                udp: Some(false),
                udp_over_tcp: Some(2),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn canonical_native_names_roundtrip_and_retired_names_fail() {
        let encoded = r#"
udpOverTcpVersion: 2
tls:
  enabled: true
  certificates: ["root.pem"]
  clientCertificates: ["client.pem"]
  clientHelloFingerprint: chrome
transport:
  type: httpupgrade
  hosts: ["proxy.example.test"]
  maxEarlyDataBytes: 4096
"#;
        let options: TransitOptions = serde_yaml::from_str(encoded).unwrap();
        options.validate().unwrap();
        let normalized = serde_yaml::to_string(&options).unwrap();
        for field in [
            "udpOverTcpVersion",
            "certificates",
            "clientCertificates",
            "clientHelloFingerprint",
            "hosts",
            "maxEarlyDataBytes",
        ] {
            assert!(
                normalized.contains(field),
                "missing canonical field {field}"
            );
        }
        assert_eq!(
            serde_yaml::from_str::<TransitOptions>(&normalized).unwrap(),
            options
        );

        for retired in [
            "udpOverTcp: 2",
            "tls: {enabled: true, certificate: []}",
            "tls: {enabled: true, clientCertificate: []}",
            "tls: {enabled: true, fingerprint: chrome}",
            "transport: {type: httpupgrade, host: [proxy.example.test]}",
            "transport: {type: ws, maxEarlyData: 3}",
        ] {
            assert!(
                serde_yaml::from_str::<TransitOptions>(retired).is_err(),
                "retired field was accepted: {retired}"
            );
        }
    }
}
