use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use pathchord_peer_trust::{Action, Entry, VerifiedContinuity};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme, SupportedCipherSuite,
};
use x509_parser::time::ASN1Time;

use crate::tls_tickets::{ClientTicketStore, SessionTicketStore};

const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const PUBLIC_KEY_LEN: usize = 1952;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathTlsMode {
    Bootstrap,
    Join,
}

impl PathTlsMode {
    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Bootstrap => b"pathchord/2/bootstrap",
            Self::Join => b"pathchord/2/join",
        }
    }
}

/// Certificate and matching private key provisioned for the local role.
#[derive(Debug)]
pub struct PathTlsCredentials {
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
}

/// Explicit raw ML-DSA-65 public keys authorized for the peer role.
///
/// The application resolves an authenticated public key to the logical ID
/// and applies the current authorization generation before committing a Path.
#[derive(Debug)]
pub struct PathTlsPins(HashSet<[u8; 32]>);

impl PathTlsPins {
    pub fn new(keys: Vec<[u8; PUBLIC_KEY_LEN]>) -> Self {
        Self::from_fingerprints(keys.iter().map(fingerprint))
    }

    pub fn from_fingerprints(keys: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self(keys.into_iter().collect())
    }

    /// Use the current non-revoked pins for the exact peer and target.
    /// A directory-supplied key cannot establish its own continuity. The
    /// role store must still recheck authorization at its write boundary.
    pub fn verify_rotation(
        &self,
        entry: &Entry,
        previous_key: &[u8; PUBLIC_KEY_LEN],
        signature: &[u8],
    ) -> Result<VerifiedContinuity, pathchord_peer_trust::Error> {
        VerifiedContinuity::verify(entry, |prior, payload| {
            self.0.contains(&prior)
                && fingerprint(previous_key) == prior
                && verify_ml_dsa_65(previous_key, payload, signature).is_ok()
        })
    }

    fn check(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        if !intermediates.is_empty() {
            return Err(CertificateError::BadEncoding.into());
        }
        let (cert, key) = parse_certificate(certificate)?;
        if !self.0.contains(&fingerprint(&key)) {
            return Err(CertificateError::UnknownIssuer.into());
        }
        let time = i64::try_from(now.as_secs())
            .ok()
            .and_then(|seconds| ASN1Time::from_timestamp(seconds).ok())
            .ok_or(CertificateError::BadEncoding)?;
        if !cert.validity().is_valid_at(time) {
            return Err(CertificateError::Expired.into());
        }
        if !cert
            .signature_algorithm
            .algorithm
            .to_id_string()
            .eq(ML_DSA_65)
            || cert.signature_algorithm.parameters.is_some()
            || cert.signature_value.unused_bits != 0
            || cert.issuer() != cert.subject()
        {
            return Err(CertificateError::BadEncoding.into());
        }
        verify_ml_dsa_65(
            &key,
            cert.tbs_certificate.as_ref(),
            &cert.signature_value.data,
        )
    }
}

fn verify_ml_dsa_65(
    key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let algorithm = verification_algorithms()
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        .and_then(|(_, algorithms)| algorithms.first())
        .ok_or(CertificateError::BadSignature)?;
    algorithm
        .verify_signature(key, message, signature)
        .map_err(|_| CertificateError::BadSignature.into())
}

fn parse_certificate<'a>(
    certificate: &'a CertificateDer<'_>,
) -> Result<
    (
        x509_parser::certificate::X509Certificate<'a>,
        [u8; PUBLIC_KEY_LEN],
    ),
    Error,
> {
    use x509_parser::prelude::FromDer;

    let (remaining, cert) =
        x509_parser::certificate::X509Certificate::from_der(certificate.as_ref())
            .map_err(|_| CertificateError::BadEncoding)?;
    let spki = cert.public_key();
    if !remaining.is_empty()
        || spki.algorithm.algorithm.to_id_string() != ML_DSA_65
        || spki.algorithm.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
    {
        return Err(CertificateError::BadEncoding.into());
    }
    let key = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| CertificateError::BadEncoding)?;
    Ok((cert, key))
}

fn fingerprint(key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
    cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .common
        .hash_provider
        .hash(key)
        .as_ref()
        .try_into()
        .expect("SHA-256 output")
}

fn provider_with_suites(prefer_chacha: bool) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    let aes = cipher_suite::TLS13_AES_128_GCM_SHA256;
    let chacha = cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    let suites: [SupportedCipherSuite; 2] = if prefer_chacha {
        [chacha, aes]
    } else {
        [aes, chacha]
    };
    provider.cipher_suites = suites.to_vec();
    Arc::new(provider)
}

fn verification_algorithms() -> &'static rustls::crypto::WebPkiSupportedAlgorithms {
    static ALGORITHMS: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    ALGORITHMS.get_or_init(|| aws_lc_rs::default_provider().signature_verification_algorithms)
}

fn check_handshake_signature(
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if signature.scheme != SignatureScheme::ML_DSA_65 {
        return Err(CertificateError::BadSignature.into());
    }
    verify_tls13_signature(message, certificate, signature, verification_algorithms())
}

impl ClientCertVerifier for PathTlsPins {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(certificate, intermediates, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_handshake_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

impl ServerCertVerifier for PathTlsPins {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(certificate, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_handshake_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

impl PathTlsCredentials {
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject};

        let error = CertificateError::BadEncoding;
        let mut certificates = CertificateDer::pem_slice_iter(pem);
        let mut keys = PrivatePkcs8KeyDer::pem_slice_iter(pem);
        let certificate = certificates
            .next()
            .ok_or_else(|| error.clone())?
            .map_err(|_| error.clone())?;
        let private_key = keys
            .next()
            .ok_or_else(|| error.clone())?
            .map_err(|_| error.clone())?;
        if certificates.next().is_some() || keys.next().is_some() {
            return Err(error.into());
        }
        let credentials = Self {
            certificate,
            private_key: private_key.into(),
        };
        let pin = credentials.fingerprint()?;
        PathTlsPins::from_fingerprints([pin]).check(
            &credentials.certificate,
            &[],
            UnixTime::now(),
        )?;
        credentials.certified_key()?;
        Ok(credentials)
    }

    fn certified_key(&self) -> Result<CertifiedKey, Error> {
        let key = CertifiedKey::from_der(
            vec![self.certificate.clone()],
            self.private_key.clone_key(),
            &provider_with_suites(false),
        )?;
        key.keys_match()?;
        Ok(key)
    }

    /// Sign only a validated normal rotation, with the dedicated domain
    /// and all reviewed fields supplied by the directory entry. Only the
    /// prior public key and detached signature leave this credential.
    pub fn prove_rotation(&self, entry: &Entry) -> Result<([u8; PUBLIC_KEY_LEN], Vec<u8>), Error> {
        let Action::Rotate { prior } = entry.action else {
            return Err(Error::General("expected a normal peer rotation".into()));
        };
        let payload = entry
            .rotation_message()
            .map_err(|_| Error::General("invalid peer rotation".into()))?;
        PathTlsPins::from_fingerprints([prior]).check(&self.certificate, &[], UnixTime::now())?;
        let key = self.certified_key()?;
        let signer = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(CertificateError::BadSignature)?;
        Ok((Self::public_key(&self.certificate)?, signer.sign(&payload)?))
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], Error> {
        Self::peer_fingerprint(&self.certificate)
    }

    pub fn peer_fingerprint(certificate: &CertificateDer<'_>) -> Result<[u8; 32], Error> {
        Self::public_key(certificate).map(|key| fingerprint(&key))
    }

    pub fn public_key(certificate: &CertificateDer<'_>) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
        parse_certificate(certificate).map(|(_, key)| key)
    }

    /// Build the Ingress profile for a single Session. Clone it for each
    /// attempt and select the mode's ALPN without changing its ticket store.
    pub fn client_config(
        &self,
        pins: Arc<PathTlsPins>,
        prefer_chacha: bool,
    ) -> Result<ClientConfig, Error> {
        self.client_config_with_tickets(pins, prefer_chacha)
            .map(|(config, _)| config)
    }

    pub fn client_config_with_tickets(
        &self,
        pins: Arc<PathTlsPins>,
        prefer_chacha: bool,
    ) -> Result<(ClientConfig, Arc<ClientTicketStore>), Error> {
        Self::public_key(&self.certificate)?;
        let mut config = ClientConfig::builder_with_provider(provider_with_suites(prefer_chacha))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(pins)
            .with_client_auth_cert(vec![self.certificate.clone()], self.private_key.clone_key())?;
        config.enable_sni = false;
        let tickets = Arc::new(ClientTicketStore::default());
        config.resumption = Resumption::store(tickets.clone());
        config.alpn_protocols = vec![PathTlsMode::Bootstrap.alpn().to_vec()];
        Ok((config, tickets))
    }

    pub fn server_config(
        &self,
        pins: Arc<PathTlsPins>,
        tickets: Arc<SessionTicketStore>,
        prefer_chacha: bool,
        mode: PathTlsMode,
    ) -> Result<ServerConfig, Error> {
        Self::public_key(&self.certificate)?;
        let mut config = ServerConfig::builder_with_provider(provider_with_suites(prefer_chacha))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(pins)
            .with_single_cert(vec![self.certificate.clone()], self.private_key.clone_key())?;
        config.ignore_client_order = true;
        config.session_storage = tickets;
        config.alpn_protocols = vec![mode.alpn().to_vec()];
        config.send_tls13_tickets = 0;
        config.require_tls13_resumption = mode == PathTlsMode::Join;
        Ok(config)
    }
}

fn check_mode(connection: &rustls::CommonState, mode: PathTlsMode) -> std::io::Result<()> {
    use rustls::{HandshakeKind, NamedGroup};

    let kind = match mode {
        PathTlsMode::Bootstrap => HandshakeKind::Full,
        PathTlsMode::Join => HandshakeKind::Resumed,
    };
    if connection.handshake_kind() != Some(kind)
        || connection.alpn_protocol() != Some(mode.alpn())
        || connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            != Some(NamedGroup::X25519MLKEM768)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Path TLS handshake did not select the required mode and hybrid key exchange",
        ));
    }
    Ok(())
}

/// Establish the TLS channel over an eligible Path carrier.
pub async fn connect_path_tls<S>(
    io: S,
    session_config: &ClientConfig,
    mode: PathTlsMode,
) -> std::io::Result<tokio_rustls::client::TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut config = session_config.clone();
    config.alpn_protocols = vec![mode.alpn().to_vec()];
    let name = ServerName::try_from("pathchord.invalid").expect("static TLS cache key");
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    check_mode(stream.get_ref().1, mode)?;
    Ok(stream)
}

/// Select the Egress mode from the ClientHello before processing the handshake.
pub async fn accept_path_tls<S>(
    io: S,
    bootstrap: Arc<ServerConfig>,
    join: Arc<ServerConfig>,
) -> std::io::Result<(PathTlsMode, tokio_rustls::server::TlsStream<S>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let start = tokio_rustls::LazyConfigAcceptor::new(Default::default(), io).await?;
    let hello = start.client_hello();
    let mode = hello
        .alpn()
        .and_then(|mut offered| {
            let first = offered.next()?;
            if offered.next().is_some() {
                return None;
            }
            [PathTlsMode::Bootstrap, PathTlsMode::Join]
                .into_iter()
                .find(|mode| mode.alpn() == first)
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Path TLS requires exactly one v2 ALPN mode",
            )
        })?;
    let config = match mode {
        PathTlsMode::Bootstrap => bootstrap,
        PathTlsMode::Join => join,
    };
    let mut refill = Ok(());
    let stream = start
        .into_stream_with(config, |connection| {
            refill = connection.enable_tls13_ticket_refill()
        })
        .await?;
    refill.map_err(std::io::Error::other)?;
    check_mode(stream.get_ref().1, mode)?;
    Ok((mode, stream))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rustls::{CipherSuite, ClientConnection, ServerConnection};

    use super::*;

    fn identity() -> PathTlsCredentials {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let certificate = rcgen::CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = zeroize::Zeroizing::new(certificate.pem() + &key.serialize_pem());
        PathTlsCredentials::from_pem(pem.as_bytes()).unwrap()
    }

    fn pins(credentials: &PathTlsCredentials) -> Arc<PathTlsPins> {
        Arc::new(PathTlsPins::new(vec![
            PathTlsCredentials::public_key(&credentials.certificate).unwrap(),
        ]))
    }

    fn rotation(old: &PathTlsCredentials, new: &PathTlsCredentials) -> Entry {
        Entry {
            source: "db7ae1ac-22e7-4cfb-a01d-728e2731341e".into(),
            epoch: "6fba69bb-893f-4ceb-b176-53a00d70f410".into(),
            revision: 7,
            peer: "transit-a".into(),
            target: "laptop".into(),
            role: pathchord_peer_trust::Role::Egress,
            fingerprint: new.fingerprint().unwrap(),
            action: Action::Rotate {
                prior: old.fingerprint().unwrap(),
            },
            expires_at_ms: None,
        }
    }

    #[test]
    fn rotation_requires_the_pinned_prior_credential_and_an_exact_review() {
        let old = identity();
        let next = identity();
        let unrelated = identity();
        let entry = rotation(&old, &next);
        let trusted = pins(&old);
        let (key, signature) = old.prove_rotation(&entry).unwrap();
        assert_eq!(fingerprint(&key), old.fingerprint().unwrap());
        let proof = trusted.verify_rotation(&entry, &key, &signature).unwrap();
        let reviewed = entry.preview().unwrap();
        assert!(entry.confirm(reviewed).is_err());
        let approved = entry.confirm_rotation(reviewed, proof).unwrap();
        assert_eq!(approved.fingerprint(), next.fingerprint().unwrap());
        assert!(verify_ml_dsa_65(&key, &reviewed, &signature).is_err());
        assert!(unrelated.prove_rotation(&entry).is_err());
        assert!(next.prove_rotation(&entry).is_err());
        let mismatched = PathTlsCredentials {
            certificate: old.certificate.clone(),
            private_key: unrelated.private_key.clone_key(),
        };
        assert!(mismatched.prove_rotation(&entry).is_err());
        assert!(
            pins(&unrelated)
                .verify_rotation(&entry, &key, &signature)
                .is_err()
        );
        let wrong = PathTlsCredentials::public_key(&unrelated.certificate).unwrap();
        assert!(trusted.verify_rotation(&entry, &wrong, &signature).is_err());
        assert!(
            trusted
                .verify_rotation(&entry, &key, &signature[1..])
                .is_err()
        );
        let mut corrupted = signature;
        corrupted[0] ^= 1;
        assert!(trusted.verify_rotation(&entry, &key, &corrupted).is_err());
    }

    #[test]
    fn rotation_proof_cannot_be_retargeted_or_reused_for_another_operation() {
        let old = identity();
        let next = identity();
        let entry = rotation(&old, &next);
        let prior = old.fingerprint().unwrap();
        let trusted = pins(&old);
        let (key, signature) = old.prove_rotation(&entry).unwrap();
        for altered in [
            Entry {
                source: entry.epoch.clone(),
                ..entry.clone()
            },
            Entry {
                epoch: entry.source.clone(),
                ..entry.clone()
            },
            Entry {
                revision: entry.revision + 1,
                ..entry.clone()
            },
            Entry {
                role: pathchord_peer_trust::Role::Ingress,
                ..entry.clone()
            },
            Entry {
                peer: "other-peer".into(),
                ..entry.clone()
            },
            Entry {
                target: "other-target".into(),
                ..entry.clone()
            },
            Entry {
                fingerprint: [7; 32],
                ..entry.clone()
            },
            Entry {
                expires_at_ms: Some(1234),
                ..entry.clone()
            },
            Entry {
                action: Action::Rotate { prior: [8; 32] },
                ..entry.clone()
            },
        ] {
            let new_review = altered.preview().unwrap();
            assert!(trusted.verify_rotation(&altered, &key, &signature).is_err());
            let proof = trusted.verify_rotation(&entry, &key, &signature).unwrap();
            assert!(altered.confirm_rotation(new_review, proof).is_err());
        }
        for action in [
            Action::Add,
            Action::Remove,
            Action::Compromise { global: true },
            Action::Replace { prior },
        ] {
            let other = Entry {
                action,
                ..entry.clone()
            };
            assert!(old.prove_rotation(&other).is_err());
            assert!(trusted.verify_rotation(&other, &key, &signature).is_err());
        }
        assert!(old.prove_rotation(&rotation(&old, &old)).is_err());
    }

    fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
        while client.wants_write() || server.wants_write() {
            let mut bytes = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut bytes).unwrap();
            }
            let mut input = Cursor::new(&bytes);
            while input.position() < bytes.len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets()?;
            }
            bytes.clear();
            while server.wants_write() {
                server.write_tls(&mut bytes).unwrap();
            }
            let mut input = Cursor::new(&bytes);
            while input.position() < bytes.len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_claims_do_not_extend_ticket_lifetime_or_survive_retirement() {
        use pathchord_core::SessionId;
        use tokio::time::{Duration, advance};

        let ingress = identity();
        let egress = identity();
        let (config, tickets) = ingress
            .client_config_with_tickets(pins(&egress), false)
            .unwrap();
        let server_tickets = Arc::new(SessionTicketStore::new(1));
        let mut server = ServerConnection::new(Arc::new(
            egress
                .server_config(
                    pins(&ingress),
                    server_tickets.clone(),
                    false,
                    PathTlsMode::Bootstrap,
                )
                .unwrap(),
        ))
        .unwrap();
        let name = ServerName::try_from("pathchord.invalid").unwrap();
        let mut client = ClientConnection::new(Arc::new(config.clone()), name.clone()).unwrap();
        server.enable_tls13_ticket_refill().unwrap();
        exchange(&mut client, &mut server).unwrap();
        let session = SessionId::new(1);
        assert!(server_tickets.open_session(session));
        server.set_resumption_data(&session.to_be_bytes());
        assert!(server.issue_tls13_ticket().unwrap());
        exchange(&mut client, &mut server).unwrap();
        assert!(tickets.has_ticket());
        advance(Duration::from_secs(104)).await;
        assert!(!tickets.needs_refill());
        advance(Duration::from_secs(1)).await;
        assert!(tickets.needs_refill());
        assert!(!tickets.needs_refill());
        let take = || {
            let (mut join, claim) = tickets.track_join(&config);
            join.alpn_protocols = vec![PathTlsMode::Join.alpn().to_vec()];
            let _ = ClientConnection::new(Arc::new(join), name.clone()).unwrap();
            assert!(claim.valid());
            assert!(!tickets.has_ticket());
            assert!(tickets.can_recover());
            claim
        };
        let first = take();
        advance(Duration::from_secs(5)).await;
        assert!(tickets.needs_refill());
        advance(Duration::from_secs(10)).await;
        assert!(!first.valid());
        assert!(!tickets.can_recover());
        assert!(!server_tickets.has_ticket(session));

        assert!(server.issue_tls13_ticket().unwrap());
        exchange(&mut client, &mut server).unwrap();
        assert!(!tickets.needs_refill());
        let last = take();
        tickets.retire();
        assert!(!last.valid());
        assert!(server.issue_tls13_ticket().unwrap());
        exchange(&mut client, &mut server).unwrap();
        assert!(!tickets.can_recover());
        assert!(!tickets.needs_refill());
    }

    #[tokio::test]
    async fn authenticates_and_resumes_with_each_v2_cipher() {
        use crate::{
            BoxedSessionStream, EgressSessionHandle, EgressStreamFactory, EgressStreamOpenError,
            IngressSessionHandle, PathAdmissionOutcome, TlsAttach, TlsPathAdmission,
            TlsRecordStream,
        };
        use pathchord_core::{
            CAPABILITY_TCP_STREAM, PathId, PathReady, ProtocolLimits, SessionId, TargetEndpoint,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        struct Echo;

        #[async_trait::async_trait]
        impl EgressStreamFactory for Echo {
            async fn open(
                &self,
                _: TargetEndpoint,
            ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
                let (stream, target) = duplex(64 * 1024);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(target);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
                Ok(Box::new(stream))
            }
        }

        let ingress = identity();
        let egress = identity();
        for (prefer_chacha, suite) in [
            (false, CipherSuite::TLS13_AES_128_GCM_SHA256),
            (true, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        ] {
            let (config, client_tickets) = ingress
                .client_config_with_tickets(pins(&egress), prefer_chacha)
                .unwrap();
            let tickets = Arc::new(SessionTicketStore::new(1));
            let session = SessionId::new(7);
            let server_config = |mode| {
                Arc::new(
                    egress
                        .server_config(pins(&ingress), Arc::clone(&tickets), prefer_chacha, mode)
                        .unwrap(),
                )
            };
            let bootstrap = server_config(PathTlsMode::Bootstrap);
            let join = server_config(PathTlsMode::Join);
            let (left, right) = duplex(64 * 1024);
            let (client, server) = tokio::join!(
                connect_path_tls(
                    Box::new(left) as BoxedSessionStream,
                    &config,
                    PathTlsMode::Bootstrap
                ),
                accept_path_tls(
                    Box::new(right) as BoxedSessionStream,
                    Arc::clone(&bootstrap),
                    Arc::clone(&join)
                ),
            );
            let client = client.unwrap();
            let (mode, server) = server.unwrap();
            assert_eq!(mode, PathTlsMode::Bootstrap);
            assert_eq!(
                client
                    .get_ref()
                    .1
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                suite
            );
            assert!(server.get_ref().1.peer_certificates().is_some());
            let original_export = client
                .get_ref()
                .1
                .export_keying_material([0u8; 32], b"EXPORTER-PathChord-test", None)
                .unwrap();
            let limits = ProtocolLimits::default();
            let admission = |path_id| TlsPathAdmission {
                session_id: session,
                path_id,
                ready: PathReady {
                    max_frame_payload: limits.max_frame_payload() as u64,
                    max_control_payload: limits.max_control_payload() as u64,
                    max_session_buffering: limits.max_session_buffering() as u64,
                },
                capabilities: CAPABILITY_TCP_STREAM,
                replication_budget_bytes_per_second: 0,
                limits,
                next_frame_seq: 0,
            };
            let original = PathId::new(9);
            let replacement = PathId::new(10);
            let request = |path_id| TlsAttach {
                ingress_id: b"ingress".to_vec(),
                egress_id: b"egress".to_vec(),
                session_id: session,
                path_id,
                capabilities: CAPABILITY_TCP_STREAM,
                replication_budget_bytes_per_second: 0,
            };
            let mut client_records = TlsRecordStream::new(client, limits);
            let mut server_records = TlsRecordStream::new(server, limits);
            let pending = request(original);
            pending.send(&mut client_records, limits).await.unwrap();
            let received = TlsAttach::receive(&mut server_records, limits, None)
                .await
                .unwrap();
            assert_eq!(received.ingress_id, b"ingress");
            assert_eq!(received.egress_id, b"egress");
            let mut server_admission = admission(original);
            server_admission.next_frame_seq = 2;
            let confirmation = received.encode_ready(&server_admission, 1).unwrap();
            let egress_handle = EgressSessionHandle::start_tls(
                server_records.into_inner(),
                server_admission,
                confirmation,
                Arc::clone(&tickets),
                Echo,
                None,
                Default::default(),
                None,
                None,
                None,
            )
            .unwrap();
            let PathAdmissionOutcome::Ready(client_admission) = pending
                .receive_ready(&mut client_records, limits, CAPABILITY_TCP_STREAM, 2)
                .await
                .unwrap()
            else {
                panic!("bootstrap was rejected")
            };
            let ingress_handle = IngressSessionHandle::start_tls(
                client_records.into_inner(),
                client_admission,
                None,
                None,
            )
            .unwrap();
            let egress_owner = egress_handle.controller();

            let (client_join, client_claim) = client_tickets.track_join(&config);
            let (server_join, server_claim) = tickets.track_join(&join);
            assert!(!server_claim.valid());
            assert!(!client_claim.valid());

            let (left, right) = duplex(64 * 1024);
            let (client, server) = tokio::join!(
                connect_path_tls(
                    Box::new(left) as BoxedSessionStream,
                    &client_join,
                    PathTlsMode::Join
                ),
                accept_path_tls(
                    Box::new(right) as BoxedSessionStream,
                    Arc::clone(&bootstrap),
                    server_join
                ),
            );
            let client = client.unwrap();
            let (mode, server) = server.unwrap();
            assert_eq!(mode, PathTlsMode::Join);
            assert!(client_claim.valid());
            assert!(server_claim.valid());
            let joined_export = client
                .get_ref()
                .1
                .export_keying_material([0u8; 32], b"EXPORTER-PathChord-test", None)
                .unwrap();
            assert_ne!(original_export, joined_export);
            assert_eq!(
                client
                    .get_ref()
                    .1
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                suite
            );
            assert_eq!(
                server.get_ref().1.received_resumption_data(),
                Some(&session.to_be_bytes()[..])
            );
            let mut client_records = TlsRecordStream::new(client, limits);
            let mut server_records = TlsRecordStream::new(server, limits);
            let pending = request(replacement);
            pending.send(&mut client_records, limits).await.unwrap();
            let received = TlsAttach::receive(&mut server_records, limits, Some(session))
                .await
                .unwrap();
            assert_eq!(received.path_id, replacement);
            let mut server_admission = admission(replacement);
            server_admission.next_frame_seq = 2;
            received
                .send_ready(&mut server_records, &server_admission, 1)
                .await
                .unwrap();
            let PathAdmissionOutcome::Ready(client_admission) = pending
                .receive_ready(&mut client_records, limits, CAPABILITY_TCP_STREAM, 2)
                .await
                .unwrap()
            else {
                panic!("replacement was rejected")
            };
            ingress_handle
                .add_tls_path(
                    client_records.into_inner(),
                    client_admission,
                    Default::default(),
                    None,
                )
                .await
                .unwrap();
            egress_owner
                .add_tls_path(
                    server_records.into_inner(),
                    server_admission,
                    Vec::new(),
                    Arc::clone(&tickets),
                    Default::default(),
                    None,
                )
                .await
                .unwrap();
            drop(client_claim);
            drop(server_claim);
            let target = TargetEndpoint {
                hostname: b"test.invalid".to_vec(),
                port: 80,
                resolved_addresses: Vec::new(),
            };
            let mut echo = ingress_handle.open_tcp(target).await.unwrap();
            ingress_handle.close_path(original).await.unwrap();
            echo.write_all(b"after rotation").await.unwrap();
            let mut response = [0; 14];
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                echo.read_exact(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&response, b"after rotation");
            let mut discard_config = config.clone();
            discard_config.alpn_protocols = vec![PathTlsMode::Join.alpn().to_vec()];
            let discard_config = Arc::new(discard_config);
            for _ in 0..crate::MAX_TICKETS_PER_SESSION {
                // The attempt consumes a client ticket but sends nothing to Egress.
                ClientConnection::new(
                    Arc::clone(&discard_config),
                    ServerName::try_from("pathchord.invalid").unwrap(),
                )
                .unwrap();
            }
            assert!(!client_tickets.has_ticket());
            assert!(!client_tickets.can_recover());
            ingress_handle.request_tls_tickets();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let (left, right) = duplex(64 * 1024);
                    let (client, server) = tokio::join!(
                        connect_path_tls(left, &config, PathTlsMode::Join),
                        accept_path_tls(right, Arc::clone(&bootstrap), Arc::clone(&join)),
                    );
                    if let (Ok(_), Ok((PathTlsMode::Join, _))) = (client, server) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            echo.write_all(b"alive").await.unwrap();
            let mut response = [0; 5];
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                echo.read_exact(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&response, b"alive");
            ingress_handle.close_path(replacement).await.unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                egress_owner.wait_path_closed(replacement),
            )
            .await
            .unwrap();
            let (left, right) = duplex(64 * 1024);
            let (late_client, late_server) = tokio::join!(
                connect_path_tls(left, &config, PathTlsMode::Join),
                accept_path_tls(right, Arc::clone(&bootstrap), Arc::clone(&join)),
            );
            assert!(late_client.is_err());
            assert!(late_server.is_err());
            let fresh_config = ingress.client_config(pins(&egress), prefer_chacha).unwrap();
            let (left, right) = duplex(64 * 1024);
            let (fresh_client, fresh_server) = tokio::join!(
                connect_path_tls(left, &fresh_config, PathTlsMode::Bootstrap),
                accept_path_tls(right, bootstrap, join),
            );
            assert!(fresh_client.is_ok());
            assert_eq!(fresh_server.unwrap().0, PathTlsMode::Bootstrap);
        }
    }

    #[test]
    fn rejects_unenrolled_keys_in_both_directions() {
        let ingress = identity();
        let egress = identity();
        let unrelated = identity();
        for (server_pins, client_pins) in [
            (pins(&unrelated), pins(&egress)),
            (pins(&ingress), pins(&unrelated)),
        ] {
            let config = ingress.client_config(client_pins, false).unwrap();
            let server_config = egress
                .server_config(
                    server_pins,
                    Arc::new(SessionTicketStore::new(1)),
                    false,
                    PathTlsMode::Bootstrap,
                )
                .unwrap();
            let mut client = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("pathchord.invalid").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
            assert!(matches!(
                exchange(&mut client, &mut server),
                Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
            ));
        }
    }
}
