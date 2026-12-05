use std::io::Cursor;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ServerConfig, ServerConnection,
};

fn start(
    client_config: &Arc<ClientConfig>,
    server_config: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    let client = ClientConnection::new(
        Arc::clone(client_config),
        ServerName::try_from("pathchord.test").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::clone(server_config)).unwrap();
    server.enable_tls13_ticket_refill().unwrap();
    assert_eq!(
        server.issue_tls13_ticket(),
        Err(rustls::Error::HandshakeNotComplete)
    );
    (client, server)
}

fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    while client.wants_write() || server.wants_write() {
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        if !to_server.is_empty() {
            let mut input = Cursor::new(to_server.as_slice());
            while input.position() < to_server.len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets().unwrap();
            }
        }
        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        if !to_client.is_empty() {
            let mut input = Cursor::new(to_client.as_slice());
            while input.position() < to_client.len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets().unwrap();
            }
        }
    }
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
}

fn assert_resumed(client: &ClientConnection, server: &ServerConnection, session: &[u8]) {
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        server.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(server.received_resumption_data(), Some(session));
}

#[test]
fn issues_multiple_batches_on_full_and_resumed_connections() {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    let provider = Arc::new(provider);
    let version = &[&rustls::version::TLS13];

    let certificate = rcgen::generate_simple_self_signed(vec!["pathchord.test".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(version)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(version)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_config.send_tls13_tickets = 0;
    let mut join_config = server_config.clone();
    join_config.require_tls13_resumption = true;
    let join_config = Arc::new(join_config);
    let server_config = Arc::new(server_config);

    let (mut client, mut server) = start(&client_config, &server_config);
    exchange(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert!(!server.wants_write());

    let session = b"test application resumption data";
    server.set_resumption_data(session);
    for _ in 0..2 {
        for _ in 0..2 {
            assert!(server.issue_tls13_ticket().unwrap());
        }
        exchange(&mut client, &mut server);
    }

    for _ in 0..4 {
        let (mut client, mut server) = start(&client_config, &join_config);
        exchange(&mut client, &mut server);
        assert_resumed(&client, &server, session);

        server.set_resumption_data(session);
        assert!(server.issue_tls13_ticket().unwrap());
        exchange(&mut client, &mut server);
        let (mut next_client, mut next_server) = start(&client_config, &join_config);
        exchange(&mut next_client, &mut next_server);
        assert_resumed(&next_client, &next_server, session);
    }

    let (mut client, mut server) = start(&client_config, &join_config);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.read_tls(&mut hello.as_slice()).unwrap();
    assert!(server.process_new_packets().is_err());
    let mut alert = Vec::new();
    server.write_tls(&mut alert).unwrap();
    client.read_tls(&mut alert.as_slice()).unwrap();
    assert!(matches!(
        client.process_new_packets(),
        Err(rustls::Error::AlertReceived(
            rustls::AlertDescription::UnknownPSKIdentity
        ))
    ));
    assert!(client.peer_certificates().is_none());

    server.send_close_notify();
    assert!(server.issue_tls13_ticket().is_err());
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires an OpenSSL client with X25519MLKEM768 and a loopback socket"]
async fn openssl_resumes_using_a_post_handshake_ticket() {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::process::Command;
    use tokio::time::timeout;

    struct Directory(PathBuf);

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    timeout(Duration::from_secs(15), async {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519MLKEM768];
        provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];

        let certificate =
            rcgen::generate_simple_self_signed(vec!["pathchord.test".into()]).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
            )
            .unwrap();
        config.send_tls13_tickets = 0;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "pathchord-ticket-{:016x}",
            u64::from_ne_bytes(random)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let directory = Directory(path);
        let ca = directory.0.join("ca.pem");
        let session = directory.0.join("session.pem");
        std::fs::write(&ca, certificate.cert.pem()).unwrap();

        for (operation, kind) in [
            ("-sess_out", HandshakeKind::Full),
            ("-sess_in", HandshakeKind::Resumed),
        ] {
            let mut command = Command::new("openssl");
            command
                .args([
                    "s_client",
                    "-quiet",
                    "-ign_eof",
                    "-connect",
                    &address,
                    "-tls1_3",
                    "-groups",
                    "X25519MLKEM768",
                    "-ciphersuites",
                    "TLS_AES_128_GCM_SHA256",
                    "-servername",
                    "pathchord.test",
                    "-verify_hostname",
                    "pathchord.test",
                    "-verify_return_error",
                    "-CAfile",
                ])
                .arg(&ca)
                .arg(operation)
                .arg(&session)
                .kill_on_drop(true);
            let peer = command.output();
            let serve = async {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = acceptor
                    .accept_with(socket, |connection| {
                        connection.enable_tls13_ticket_refill().unwrap()
                    })
                    .await
                    .unwrap();
                let (_, connection) = stream.get_mut();
                assert_eq!(connection.handshake_kind(), Some(kind));
                assert_eq!(
                    connection.negotiated_key_exchange_group().unwrap().name(),
                    NamedGroup::X25519MLKEM768
                );
                if kind == HandshakeKind::Full {
                    connection.set_resumption_data(b"interop");
                    assert!(connection.issue_tls13_ticket().unwrap());
                } else {
                    assert_eq!(
                        connection.received_resumption_data(),
                        Some(b"interop".as_slice())
                    );
                }
                stream.write_all(b"ok\n").await.unwrap();
                stream.shutdown().await.unwrap();
                stream.read_to_end(&mut Vec::new()).await.unwrap();
            };
            let (output, ()) = tokio::join!(peer, serve);
            let output = output.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"ok\n");
        }
    })
    .await
    .unwrap();
}
