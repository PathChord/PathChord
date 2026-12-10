use std::sync::Arc;

use pathchord_path::{PathTlsCredentials, PathTlsMode, PathTlsPins, SessionTicketStore};
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider};
use rustls::internal::msgs::codec::Codec;
use rustls::internal::msgs::message::MessagePayload;
use rustls::pki_types::CertificateDer;
use rustls::{
    CipherSuite, ContentType, DigitallySignedStruct, NamedGroup, ProtocolVersion, SignatureScheme,
};

fn u24(bytes: &[u8]) -> usize {
    usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
}

fn u16_len(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes(bytes[..2].try_into().unwrap()))
}

fn client_extensions_offset(hello: &[u8]) -> usize {
    let suites = 39 + usize::from(hello[38]);
    let compression = suites + 2 + u16_len(&hello[suites..]);
    compression + 1 + usize::from(hello[compression]) + 2
}

fn extensions(mut encoded: &[u8]) -> Vec<(u16, &[u8])> {
    let mut entries = Vec::new();
    while !encoded.is_empty() {
        let (entry, rest) = encoded.split_at(4 + u16_len(&encoded[2..]));
        entries.push((u16::from_be_bytes(entry[..2].try_into().unwrap()), entry));
        encoded = rest;
    }
    entries
}

fn decode<'a>(mut bytes: &'a [u8], expected: &[u8]) -> Vec<&'a [u8]> {
    let mut messages = Vec::new();
    for &kind in expected {
        assert_eq!(bytes[0], kind);
        let (message, rest) = bytes.split_at(4 + u24(&bytes[1..4]));
        let payload =
            MessagePayload::new(ContentType::Handshake, ProtocolVersion::TLSv1_3, message).unwrap();
        let MessagePayload::Handshake { parsed, .. } = payload else {
            panic!("expected handshake message");
        };
        let mut encoded = parsed.get_encoding();
        if kind == 1 {
            // Restore the original ordering of individually re-encoded extensions.
            // Their order is randomized by the sender and covered by CertificateVerify.
            let original = extensions(&message[client_extensions_offset(message)..]);
            let offset = client_extensions_offset(&encoded);
            let typed = encoded.split_off(offset);
            let rebuilt = extensions(&typed);
            assert_eq!(original.len(), rebuilt.len());
            for (kind, _) in original {
                let (_, value) = rebuilt.iter().find(|(ty, _)| *ty == kind).unwrap();
                encoded.extend_from_slice(value);
            }
        }
        assert_eq!(encoded.as_slice(), message);
        messages.push(message);
        bytes = rest;
    }
    assert!(bytes.is_empty());
    messages
}

fn hello_record(message: &[u8]) -> Vec<u8> {
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
    record.extend_from_slice(message);
    record
}

fn check_hellos(messages: &[&[u8]], suite: CipherSuite, mode: PathTlsMode) {
    let mut acceptor = rustls::server::Acceptor::default();
    acceptor
        .read_tls(&mut hello_record(messages[0]).as_slice())
        .unwrap();
    let accepted = acceptor.accept().unwrap().unwrap();
    let hello = accepted.client_hello();
    assert_eq!(hello.alpn().unwrap().collect::<Vec<_>>(), [mode.alpn()]);
    assert_eq!(hello.server_name(), None);
    assert!(hello.cipher_suites().contains(&suite));
    assert_eq!(hello.named_groups().unwrap(), [NamedGroup::X25519MLKEM768]);
    // Skip the version, random and legacy session ID in ServerHello.
    let body = &messages[1][4..];
    let selection = &body[35 + usize::from(body[34])..];
    assert_eq!(&selection[..2], &u16::from(suite).to_be_bytes());
    let mut group = None;
    let mut psk = None;
    for (kind, extension) in extensions(&selection[5..]) {
        let value = &extension[4..];
        match kind {
            51 => {
                group = Some(NamedGroup::from(u16::from_be_bytes(
                    value[..2].try_into().unwrap(),
                )))
            }
            41 => psk = Some(u16::from_be_bytes(value.try_into().unwrap())),
            _ => {}
        }
    }
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(psk, (mode == PathTlsMode::Join).then_some(0));
}

fn verify_signature(messages: &[&[u8]], index: usize, role: &str) {
    let certificate = messages[index - 1];
    // Both certificates are sent with an empty request context and a single entry.
    assert_eq!(certificate[4], 0);
    let der = CertificateDer::from(&certificate[11..11 + u24(&certificate[8..11])]);
    let schemes = &default_provider().signature_verification_algorithms;
    let signature = DigitallySignedStruct::read_bytes(&messages[index][4..]).unwrap();
    assert_eq!(signature.scheme, SignatureScheme::ML_DSA_65);
    let mut signed = vec![b' '; 64];
    signed.extend_from_slice(format!("TLS 1.3, {role} CertificateVerify\0").as_bytes());
    let digest = cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .common
        .hash_provider
        .hash(&messages[..index].concat());
    signed.extend_from_slice(digest.as_ref());
    rustls::crypto::verify_tls13_signature(&signed, &der, &signature, schemes).unwrap();
    let mut damaged = messages[index][4..].to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    let damaged = DigitallySignedStruct::read_bytes(&damaged).unwrap();
    assert!(rustls::crypto::verify_tls13_signature(&signed, &der, &damaged, schemes).is_err());
}

fn rejects_unknown_ticket(hello: &[u8], prefer_chacha: bool) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let cert = rcgen::CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = zeroize::Zeroizing::new(cert.pem() + &key.serialize_pem());
    let credentials = PathTlsCredentials::from_pem(pem.as_bytes()).unwrap();
    let config = credentials
        .server_config(
            Arc::new(PathTlsPins::from_fingerprints([])),
            Arc::new(SessionTicketStore::new(1)),
            prefer_chacha,
            PathTlsMode::Join,
        )
        .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    server
        .read_tls(&mut hello_record(hello).as_slice())
        .unwrap();
    assert!(server.process_new_packets().is_err());
    let mut alert = Vec::new();
    server.write_tls(&mut alert).unwrap();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 115]); // fatal unknown_psk_identity
}

#[test]
fn reproduces_full_and_resumed_transcripts_for_both_v2_suites() {
    for (name, suite, bootstrap, ticket, join) in [
        (
            "aes128",
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            include_bytes!("fixtures/tls-v2/aes128-bootstrap.bin").as_slice(),
            include_bytes!("fixtures/tls-v2/aes128-ticket.bin").as_slice(),
            include_bytes!("fixtures/tls-v2/aes128-join.bin").as_slice(),
        ),
        (
            "chacha20",
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            include_bytes!("fixtures/tls-v2/chacha20-bootstrap.bin").as_slice(),
            include_bytes!("fixtures/tls-v2/chacha20-ticket.bin").as_slice(),
            include_bytes!("fixtures/tls-v2/chacha20-join.bin").as_slice(),
        ),
    ] {
        for (role, bytes) in [("bootstrap", bootstrap), ("ticket", ticket), ("join", join)] {
            verify_digest(&format!("{name}-{role}.bin"), bytes);
        }
        let bootstrap = decode(bootstrap, &[1, 2, 8, 13, 11, 15, 20, 11, 15, 20]);
        check_hellos(&bootstrap, suite, PathTlsMode::Bootstrap);
        verify_signature(&bootstrap, 5, "server");
        verify_signature(&bootstrap, 8, "client");
        let join = decode(join, &[1, 2, 8, 20, 20]);
        check_hellos(&join, suite, PathTlsMode::Join);
        decode(ticket, &[4]);
        assert_eq!(&ticket[4..8], &120u32.to_be_bytes());
        let start = 13 + usize::from(ticket[12]);
        assert_eq!(&ticket[start..start + 2], &32u16.to_be_bytes());
        let identity = &ticket[start + 2..start + 34];
        let offered = extensions(&join[0][client_extensions_offset(join[0])..]);
        let (kind, extension) = offered.last().unwrap();
        assert_eq!(*kind, 41); // pre_shared_key is always last
        let body = &extension[4..];
        assert_eq!(u16_len(body), 2 + identity.len() + 4); // one identity and ticket age
        assert_eq!(u16_len(&body[2..]), identity.len());
        assert_eq!(&body[4..4 + identity.len()], identity);
        rejects_unknown_ticket(
            join[0],
            suite == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
    }
}

fn verify_digest(name: &str, bytes: &[u8]) {
    let expected = include_str!("fixtures/tls-v2/SHA256SUMS")
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find(|(_, file)| *file == name)
        .unwrap()
        .0;
    let digest = cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .common
        .hash_provider
        .hash(bytes);
    let actual: String = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(actual, expected, "{name}");
}
