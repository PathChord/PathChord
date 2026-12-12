use super::tests::{
    EchoFactory, EchoUdpFactory, admitted_pair_for, authorization, egress_config, ingress_config,
    keys, target, v2_actor_and_carrier, writer_test_actor,
};
use super::*;
use crate::{CompleteFrameTransport, PathAdmissionOutcome, accept_path, dial_path};
use std::task::{Context, Poll};
use tokio::io::{DuplexStream, ReadBuf};

async fn pair_with_capabilities(
    capabilities: u64,
) -> (
    IngressAdmittedPath<DuplexStream>,
    EgressAdmittedPath<DuplexStream>,
) {
    let (ingress_key, egress_key) = keys();
    let mut local = ingress_config();
    local.offered_capabilities = capabilities;
    local.required_capabilities = capabilities;
    let mut remote = egress_config();
    remote.required_capabilities = capabilities;
    remote.supported_capabilities = capabilities;
    let authorization = authorization(&ingress_key);
    let (client, server) = duplex(512 * 1024);
    let (client, server) = tokio::join!(
        dial_path(client, ingress_key.private(), egress_key.public(), &local),
        accept_path(server, egress_key.private(), &remote, &authorization),
    );
    let PathAdmissionOutcome::Ready(client) = client.unwrap() else {
        panic!("client admission")
    };
    let PathAdmissionOutcome::Ready(server) = server.unwrap() else {
        panic!("server admission")
    };
    (client, server)
}

async fn receive_session_operation(peer: &mut NoiseRecordStream<DuplexStream>) -> SessionControl {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let frame = peer.receive_frame().await.unwrap().unwrap();
            if let Message::SessionControl(control) = Message::decode(
                frame.header().frame_type(),
                frame.payload(),
                ProtocolLimits::default(),
            )
            .unwrap()
            {
                return control;
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn ingress_rejects_unnegotiated_protocols_without_disrupting_negotiated_flows() {
    for capabilities in [CAPABILITY_TCP_STREAM, CAPABILITY_UDP_SESSION] {
        let (path, peer) = pair_with_capabilities(capabilities).await;
        let factory = EchoFactory::default();
        let egress =
            EgressSessionHandle::start_with_udp(peer, factory.clone(), EchoUdpFactory).unwrap();
        let ingress = IngressSessionHandle::start(path).unwrap();
        if capabilities == CAPABILITY_TCP_STREAM {
            let mut stream = ingress.open_tcp(target("allowed-tcp.test")).await.unwrap();
            assert_echo(&mut stream, b"before-denial").await;
            assert!(matches!(
                ingress.open_udp(target("denied-udp.test")).await,
                Err(OpenUdpError::Rejected {
                    error: ErrorClass::EgressFailure,
                    ..
                })
            ));
            assert_echo(&mut stream, b"after-denial").await;
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
        } else {
            let mut udp = ingress.open_udp(target("allowed-udp.test")).await.unwrap();
            assert!(matches!(
                ingress.open_tcp(target("denied-tcp.test")).await,
                Err(OpenStreamError::Rejected {
                    error: ErrorClass::EgressFailure,
                    ..
                })
            ));
            udp.send(b"after-denial".to_vec()).await.unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), udp.receive())
                    .await
                    .unwrap(),
                Some(b"after-denial".to_vec())
            );
            udp.close().await.unwrap();
        }
        assert!(!ingress.snapshot().closed);
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }
}

#[tokio::test]
async fn egress_rejects_authenticated_opens_outside_the_negotiated_protocols() {
    for capabilities in [CAPABILITY_TCP_STREAM, CAPABILITY_UDP_SESSION] {
        let (path, peer) = pair_with_capabilities(capabilities).await;
        let factory = EchoFactory::default();
        let egress =
            EgressSessionHandle::start_with_udp(peer, factory.clone(), EchoUdpFactory).unwrap();
        let path_id = path.path_id();
        let mut peer = path.into_transport();
        let mut wire_sequence = 2;
        for operation in 0..2 {
            let tcp = (capabilities == CAPABILITY_UDP_SESSION) == (operation == 0);
            let request = if tcp {
                Message::StreamOpen(StreamOpen {
                    request_id: RequestId::new(77),
                    stream_id: StreamId::new(1).unwrap(),
                    target: target("gate.test"),
                })
            } else {
                Message::UdpOpen(UdpOpen {
                    association_id: 1,
                    target_flags: 1,
                    target: target("gate.test"),
                })
            };
            send_peer_message(
                &mut peer,
                path_id,
                &mut wire_sequence,
                Message::SessionControl(SessionControl {
                    sequence: operation,
                    depends_on: operation.checked_sub(1),
                    frame_type: request.frame_type(),
                    eligible_paths: Vec::new(),
                    payload: request.encode(ProtocolLimits::default()).unwrap(),
                }),
            )
            .await;
            let response = receive_session_operation(&mut peer).await;
            let message = Message::decode(
                response.frame_type,
                &response.payload,
                ProtocolLimits::default(),
            )
            .unwrap();
            if operation == 0 {
                assert!(matches!(
                    message,
                    Message::StreamOpenErr(StreamOpenErr {
                        error: ErrorClass::EgressFailure,
                        ..
                    }) | Message::UdpOpenErr(UdpOpenErr {
                        error: ErrorClass::EgressFailure,
                        ..
                    })
                ));
            } else {
                assert!(matches!(
                    message,
                    Message::StreamOpenOk(_) | Message::UdpOpenOk(_)
                ));
            }
            send_peer_message(
                &mut peer,
                path_id,
                &mut wire_sequence,
                Message::SessionControlAck(ControlAck {
                    highest_contiguous: response.sequence,
                    ranges: Vec::new(),
                }),
            )
            .await;
            assert!(!egress.controller().snapshot().closed);
        }
        drop(peer);
        assert!(matches!(
            egress.wait().await,
            Err(SessionRuntimeError::PathClosed)
        ));
        factory.join().await;
    }
}

#[tokio::test]
async fn non_empty_open_path_list_is_rejected_without_target_dial() {
    let (ingress_key, egress_key) = keys();
    let (path, peer_path) = admitted_pair_for(&ingress_key, &egress_key, 1).await;
    let path_id = path.path_id();
    let mut peer = path.into_transport();
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start(peer_path, factory.clone()).unwrap();
    let limits = ProtocolLimits::default();
    let open = Message::StreamOpen(StreamOpen {
        stream_id: StreamId::new(1).unwrap(),
        request_id: RequestId::new(1),
        target: target("retired-path-list.test"),
    });
    let rejected = Message::SessionControl(SessionControl {
        sequence: 0,
        depends_on: None,
        frame_type: FrameType::StreamOpen,
        eligible_paths: vec![PathId::new(999)],
        payload: open.encode(limits).unwrap(),
    });
    let mut frame_sequence = 2;
    send_peer_message(&mut peer, path_id, &mut frame_sequence, rejected.clone()).await;
    let response = receive_session_operation(&mut peer).await;
    assert_eq!(response.frame_type, FrameType::StreamOpenErr);
    assert!(matches!(
        Message::decode(response.frame_type, &response.payload, limits).unwrap(),
        Message::StreamOpenErr(StreamOpenErr {
            error: ErrorClass::LocalPolicy,
            ..
        })
    ));
    assert_eq!(factory.opened_count(), 0);

    // A duplicate control sequence gets the same typed rejection and does not
    // re-enter target admission.
    send_peer_message(&mut peer, path_id, &mut frame_sequence, rejected).await;
    let duplicate = receive_session_operation(&mut peer).await;
    assert_eq!(duplicate.frame_type, FrameType::StreamOpenErr);
    assert!(matches!(
        Message::decode(duplicate.frame_type, &duplicate.payload, limits).unwrap(),
        Message::StreamOpenErr(StreamOpenErr {
            error: ErrorClass::LocalPolicy,
            ..
        })
    ));
    assert_eq!(factory.opened_count(), 0);

    // The next Session-control sequence can use the whole pool normally.
    let valid = Message::SessionControl(SessionControl {
        sequence: 1,
        depends_on: Some(0),
        frame_type: FrameType::StreamOpen,
        eligible_paths: Vec::new(),
        payload: open.encode(limits).unwrap(),
    });
    send_peer_message(&mut peer, path_id, &mut frame_sequence, valid).await;
    let accepted = receive_session_operation(&mut peer).await;
    assert_eq!(accepted.frame_type, FrameType::StreamOpenOk);
    assert!(matches!(
        Message::decode(accepted.frame_type, &accepted.payload, limits).unwrap(),
        Message::StreamOpenOk(_)
    ));
    assert_eq!(factory.opened_count(), 1);

    drop(peer);
    let _ = egress.wait().await;
    factory.join().await;
}

async fn send_peer_message(
    peer: &mut NoiseRecordStream<DuplexStream>,
    path_id: PathId,
    sequence: &mut u64,
    message: Message,
) {
    let limits = ProtocolLimits::default();
    peer.send_frame(
        PathFrame::new(
            message.frame_type(),
            FrameFlags::empty(),
            ingress_config().session_id,
            path_id,
            *sequence,
            message.encode(limits).unwrap(),
            limits,
        )
        .unwrap(),
    )
    .await
    .unwrap();
    *sequence += 1;
}

async fn wait_for_retired_path(
    ingress: &IngressSessionHandle,
    path: PathId,
    terminal: pathchord_core::PathState,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = ingress.snapshot();
            assert!(
                !snapshot.closed,
                "a second healthy Path must keep the Session live: {snapshot:?}"
            );
            if snapshot.path_states.get(&path) == Some(&terminal) {
                assert_eq!(snapshot.ready_paths, 1);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn assert_echo(stream: &mut BoxedSessionStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut received = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn malformed_authenticated_payload_closes_only_its_path() {
    let (ingress_key, egress_key) = keys();
    let (ingress_primary, egress_primary) = admitted_pair_for(&ingress_key, &egress_key, 1).await;
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start(egress_primary, factory.clone()).unwrap();
    let ingress = IngressSessionHandle::start(ingress_primary).unwrap();
    let mut stream = ingress
        .open_tcp(target("survives-malformed.test"))
        .await
        .unwrap();
    assert_echo(&mut stream, b"before").await;
    let (secondary, peer) = admitted_pair_for(&ingress_key, &egress_key, 2).await;
    ingress
        .add_path(secondary, MultipathPathObservation::default())
        .await
        .unwrap();
    let (mut io, mut noise) = peer.into_transport().into_parts();
    let frame = PathFrame::new(
        FrameType::Heartbeat,
        FrameFlags::empty(),
        ingress_config().session_id,
        PathId::new(2),
        noise.next_send_nonce().unwrap(),
        Vec::new(),
        ProtocolLimits::default(),
    )
    .unwrap();
    io.write_all(
        &noise
            .seal_frame(&frame, ProtocolLimits::default())
            .unwrap()
            .encode(),
    )
    .await
    .unwrap();
    wait_for_retired_path(&ingress, PathId::new(2), pathchord_core::PathState::Failed).await;
    assert_echo(&mut stream, b"after").await;
    assert!(!egress.controller().snapshot().closed);
    stream.shutdown().await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    ingress.shutdown().await.unwrap();
    egress.wait().await.unwrap();
    factory.join().await;
}

#[tokio::test]
async fn a_path_with_different_non_class_capabilities_cannot_join() {
    let (ingress_key, egress_key) = keys();
    let (primary, peer) = admitted_pair_for(&ingress_key, &egress_key, 1).await;
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start(peer, factory.clone()).unwrap();
    let ingress = IngressSessionHandle::start(primary).unwrap();
    let mut stream = ingress
        .open_tcp(target("unchanged-capabilities.test"))
        .await
        .unwrap();

    let mut local = ingress_config();
    local.path_id = PathId::new(2);
    local.offered_capabilities = 1;
    let mut remote = egress_config();
    remote.supported_capabilities = 1;
    let authorization = authorization(&ingress_key);
    let (client, server) = duplex(512 * 1024);
    let (client, server) = tokio::join!(
        dial_path(client, ingress_key.private(), egress_key.public(), &local),
        accept_path(server, egress_key.private(), &remote, &authorization),
    );
    let PathAdmissionOutcome::Ready(client) = client.unwrap() else {
        panic!("client admission")
    };
    let PathAdmissionOutcome::Ready(server) = server.unwrap() else {
        panic!("server admission")
    };
    assert_eq!(client.negotiated_capabilities(), 1);
    assert_eq!(server.negotiated_capabilities(), 1);
    assert!(matches!(
        ingress
            .add_path(client, MultipathPathObservation::default())
            .await,
        Err(SessionRuntimeError::InvalidRuntimeLimit)
    ));
    assert!(matches!(
        egress
            .controller()
            .add_path(server, MultipathPathObservation::default())
            .await,
        Err(SessionRuntimeError::InvalidRuntimeLimit)
    ));
    assert_eq!(ingress.snapshot().ready_paths, 1);
    assert_echo(&mut stream, b"still-compatible").await;
    stream.shutdown().await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    ingress.shutdown().await.unwrap();
    egress.wait().await.unwrap();
    factory.join().await;
}

struct ResetTarget;

impl AsyncRead for ResetTarget {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "target reset",
        )))
    }
}

impl AsyncWrite for ResetTarget {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct ResetFactory;

#[async_trait]
impl EgressStreamFactory for ResetFactory {
    async fn open(
        &self,
        _target: TargetEndpoint,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
        Ok(Box::new(ResetTarget))
    }
}

#[tokio::test]
async fn target_io_reset_preserves_target_failure_on_the_peer() {
    let (ingress_key, egress_key) = keys();
    let (path, peer) = admitted_pair_for(&ingress_key, &egress_key, 1).await;
    let egress = EgressSessionHandle::start(peer, ResetFactory).unwrap();
    let ingress = IngressSessionHandle::start(path).unwrap();
    let mut stream = ingress.open_tcp(target("target-reset.test")).await.unwrap();
    assert_eq!(
        stream
            .read_to_end(&mut Vec::new())
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        stream.write_all(b"after reset").await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if ingress
                .snapshot()
                .streams
                .values()
                .any(|stream| stream.close_reason.as_deref() == Some("target_failure"))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!ingress.snapshot().closed);
    assert_eq!(ingress.snapshot().ready_paths, 1);
    ingress.shutdown().await.unwrap();
    egress.wait().await.unwrap();
}

#[tokio::test]
async fn opens_use_random_request_ids_and_retries_preserve_them() {
    let (ingress_key, egress_key) = keys();
    let (path, peer) = admitted_pair_for(&ingress_key, &egress_key, 1).await;
    let ingress = Arc::new(IngressSessionHandle::start(path).unwrap());
    let mut peer = peer.into_transport();
    let mut sequence = 2;
    let mut identifiers = BTreeSet::new();
    for index in 0_u64..16 {
        let pending = {
            let ingress = Arc::clone(&ingress);
            tokio::spawn(async move { ingress.open_tcp(target("request-id.test")).await })
        };
        let control = loop {
            let frame = peer.receive_frame().await.unwrap().unwrap();
            if let Message::SessionControl(control) = Message::decode(
                frame.header().frame_type(),
                frame.payload(),
                ProtocolLimits::default(),
            )
            .unwrap()
                && control.frame_type == FrameType::StreamOpen
            {
                break control;
            }
        };
        let Message::StreamOpen(open) = Message::decode(
            control.frame_type,
            &control.payload,
            ProtocolLimits::default(),
        )
        .unwrap() else {
            panic!("Stream open")
        };
        assert!(identifiers.insert(open.request_id));
        assert_ne!(open.request_id.get(), u128::from(open.stream_id.get()));
        if index == 0 {
            let retry = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let frame = peer.receive_frame().await.unwrap().unwrap();
                    if let Message::SessionControl(retry) = Message::decode(
                        frame.header().frame_type(),
                        frame.payload(),
                        ProtocolLimits::default(),
                    )
                    .unwrap()
                        && retry.frame_type == FrameType::StreamOpen
                    {
                        break retry;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(retry, control);
        }
        send_peer_message(
            &mut peer,
            PathId::new(1),
            &mut sequence,
            Message::SessionControlAck(ControlAck {
                highest_contiguous: control.sequence,
                ranges: Vec::new(),
            }),
        )
        .await;
        let response = Message::StreamOpenErr(StreamOpenErr {
            stream_id: open.stream_id,
            error: ErrorClass::TargetFailure,
            reason: b"test rejection".to_vec(),
        });
        send_peer_message(
            &mut peer,
            PathId::new(1),
            &mut sequence,
            Message::SessionControl(SessionControl {
                sequence: index,
                depends_on: index.checked_sub(1),
                frame_type: response.frame_type(),
                eligible_paths: Vec::new(),
                payload: response.encode(ProtocolLimits::default()).unwrap(),
            }),
        )
        .await;
        assert!(matches!(
            pending.await.unwrap(),
            Err(OpenStreamError::Rejected {
                error: ErrorClass::TargetFailure,
                ..
            })
        ));
    }
}

#[tokio::test]
async fn server_greeting_waits_for_the_openers_window_across_paths() {
    let (mut actor, _peer, admission, _) = v2_actor_and_carrier();
    let id = StreamId::new(1).unwrap();
    let mut other = admission.clone();
    other.path_id = PathId::new(77);
    let (_other_peer, carrier) = duplex(64 * 1024);
    actor
        .add_erased_path(
            ErasedAdmittedPath::from_tls(Box::new(carrier), other, None, Vec::new()),
            MultipathPathObservation::default(),
        )
        .unwrap();
    let (io, mut target) = duplex(64);
    actor
        .spawn_active_stream(
            id,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    target.write_all(b"greeting").await.unwrap();
    target.shutdown().await.unwrap();
    for _ in 0..2 {
        let event = actor.stream_events.recv().await.unwrap();
        actor.handle_stream_event(event).await.unwrap();
    }
    // OPEN_OK is in flight. DATA on the second Path could overtake it.
    actor.flush_business().await.unwrap();
    assert_eq!(actor.session_sent_total, 0);
    assert!(!actor.business_ready());
    let window = StreamWindow {
        stream_id: id,
        stream_limit: 8,
        session_limit: actor.remote_session_limit,
    };
    actor.handle_stream_window(window.clone()).await.unwrap();
    actor.handle_stream_window(window).await.unwrap();
    actor.flush_business().await.unwrap();
    actor.flush_business().await.unwrap();
    assert_eq!(actor.session_sent_total, 8);
    assert_eq!(actor.streams[&id].retained[&0].data, b"greeting");
    actor.cleanup().await;
}

#[tokio::test]
async fn peer_reset_before_data_reclaims_only_unacknowledged_session_credit() {
    let (peer, path) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut peer = peer.into_transport();
    let mut actor = writer_test_actor(path);
    let reset = StreamId::new(1).unwrap();
    let survivor = StreamId::new(2).unwrap();
    let (left, _left) = duplex(8);
    let (right, _right) = duplex(8);
    actor.remote_session_limit = 8;
    for (id, io) in [(reset, left), (survivor, right)] {
        actor
            .spawn_active_stream(
                id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        let permit = actor.send_budget.clone().try_acquire_many_owned(8).unwrap();
        actor
            .queue_stream_data(id, vec![1; 8], permit)
            .await
            .unwrap();
    }
    actor.flush_stream(reset).await.unwrap();
    assert_eq!(
        peer.receive_frame()
            .await
            .unwrap()
            .unwrap()
            .header()
            .frame_type(),
        FrameType::StreamData
    );
    let ack = StreamAck {
        stream_id: reset,
        ranges: vec![AckRange { start: 0, end: 2 }],
    };
    actor.handle_stream_ack(ack.clone()).await.unwrap();
    let rst = StreamRst {
        stream_id: reset,
        error: ErrorClass::TargetFailure,
        reason: Vec::new(),
    };
    actor.handle_stream_rst(rst.clone()).await.unwrap();
    actor.handle_stream_rst(rst).await.unwrap();
    actor.handle_stream_ack(ack).await.unwrap();
    assert_eq!(actor.session_sent_total, 3);
    actor
        .handle_stream_window(StreamWindow {
            stream_id: survivor,
            stream_limit: actor.streams[&survivor].remote_receive_limit,
            session_limit: 11,
        })
        .await
        .unwrap();
    actor.flush_stream(survivor).await.unwrap();
    assert_eq!(actor.session_sent_total, 11);
    assert_eq!(actor.streams[&survivor].retained.len(), 1);
    actor.cleanup().await;
}

#[tokio::test]
async fn a_local_reset_refunds_on_confirmation_and_recharges_each_late_ack_once() {
    let (peer, path) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut peer = peer.into_transport();
    let mut actor = writer_test_actor(path);
    let id = StreamId::new(1).unwrap();
    let (io, _app) = duplex(8);
    actor
        .spawn_active_stream(
            id,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    let permit = actor.send_budget.clone().try_acquire_many_owned(8).unwrap();
    actor
        .queue_stream_data(id, vec![1; 8], permit)
        .await
        .unwrap();
    actor.flush_stream(id).await.unwrap();
    assert_eq!(
        peer.receive_frame()
            .await
            .unwrap()
            .unwrap()
            .header()
            .frame_type(),
        FrameType::StreamData
    );
    actor.reset_stream(id, true, Vec::new()).await.unwrap();
    let rst = receive_session_operation(&mut peer).await;
    assert_eq!(rst.frame_type, FrameType::StreamRst);
    let window = MAX_SESSION_CONTROL_MESSAGES as u64;
    actor.next_session_control = window;
    actor.retired.expire(window);
    assert!(actor.retired.emitted(id).is_some());
    assert_eq!(actor.session_sent_total, 8);
    let confirm = Message::SessionControlAck(ControlAck {
        highest_contiguous: rst.sequence,
        ranges: Vec::new(),
    });
    for seq in 1..=2 {
        let frame = PathFrame::new(
            confirm.frame_type(),
            FrameFlags::empty(),
            actor.session_id,
            actor.path_id,
            seq,
            confirm.encode(actor.limits).unwrap(),
            actor.limits,
        )
        .unwrap();
        actor.handle_frame(actor.path_id, frame).await.unwrap();
        assert_eq!(actor.session_sent_total, 0);
    }
    let ack = |start, end| StreamAck {
        stream_id: id,
        ranges: vec![AckRange { start, end }],
    };
    actor.retired.expire(2 * window - 1);
    actor.handle_stream_ack(ack(1, 3)).await.unwrap();
    actor.handle_stream_ack(ack(1, 3)).await.unwrap();
    actor.handle_stream_ack(ack(0, 3)).await.unwrap();
    assert_eq!(actor.session_sent_total, 4);
    assert!(matches!(
        actor.handle_stream_ack(ack(7, 8)).await,
        Err(SessionRuntimeError::SessionTrustFailure)
    ));
    actor.next_session_control = 2 * window;
    actor.retired.expire(actor.next_session_control);
    assert!(actor.retired.emitted(id).is_none());
    // The original Session control sequence is already applied. A delayed
    // copy is idempotent even after the per-Stream history has expired.
    actor
        .handle_session_control(
            actor.path_id,
            SessionControl {
                sequence: window,
                depends_on: Some(window - 1),
                frame_type: FrameType::StreamAck,
                eligible_paths: Vec::new(),
                payload: Message::StreamAck(ack(0, 3)).encode(actor.limits).unwrap(),
            },
        )
        .await
        .unwrap();
    assert_eq!(actor.session_sent_total, 4);
    assert!(matches!(
        actor.handle_stream_ack(ack(0, 3)).await,
        Err(SessionRuntimeError::SessionTrustFailure)
    ));
    actor.cleanup().await;
}

#[tokio::test]
async fn retiring_streams_does_not_exhaust_admission_with_a_surviving_stream() {
    let (_peer, path) =
        pair_with_capabilities(CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION).await;
    let mut actor = writer_test_actor(path);
    let survivor = StreamId::new(1).unwrap();
    let (io, _app) = duplex(8);
    actor
        .spawn_active_stream(
            survivor,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    // Model terminal receipts advancing one ordered peer control per Stream.
    // Real open and close operations advance the sequence even faster.
    let window = MAX_SESSION_CONTROL_MESSAGES as u64;
    for seq in 0..2 * window {
        let id = StreamId::new(seq + 2).unwrap();
        actor.retired.expire(seq);
        actor
            .retired
            .retire(
                id,
                Arc::default(),
                None,
                None,
                seq,
                &mut actor.session_sent_total,
            )
            .unwrap();
    }
    actor.next_session_control = 2 * window;
    actor.next_stream_id = actor.next_session_control + 2;
    assert!(actor.retired.emitted(StreamId::new(2).unwrap()).is_none());
    let (reply, mut result) = oneshot::channel();
    actor
        .handle_command(IngressCommand::OpenTcp {
            admitted_generation: None,
            target: target("tcp.test"),
            eligible_paths: None,
            multipath_config: None,
            reply,
        })
        .await
        .unwrap();
    assert!(matches!(
        result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(actor.pending_ingress.len(), 1);
    let (udp_reply, mut udp_result) = oneshot::channel();
    let (datagrams, _receiver) = mpsc::channel(1);
    actor
        .open_udp(target("udp.test"), datagrams, None, udp_reply)
        .await
        .unwrap();
    assert!(matches!(
        udp_result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(actor.streams.contains_key(&survivor));
    assert!(!actor.is_closing());
    actor.cleanup().await;
}

#[tokio::test]
async fn duplicate_data_after_fin_preserves_the_other_half() {
    let (_peer, path) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut actor = writer_test_actor(path);
    let stream_id = StreamId::new(1).unwrap();
    let (io, mut app) = duplex(8);
    actor
        .spawn_active_stream(
            stream_id,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    let data = StreamData {
        stream_id,
        offset: 0,
        flags: 0,
        data: b"hi".to_vec(),
    };
    actor
        .handle_stream_data(actor.path_id, data.clone())
        .await
        .unwrap();
    actor
        .handle_stream_fin(
            StreamFin {
                stream_id,
                flags: STREAM_FLAG_FIN,
            },
            None,
        )
        .await
        .unwrap();
    actor.handle_stream_data(actor.path_id, data).await.unwrap();
    assert!(actor.streams[&stream_id].remote_fin);
    let mut received = Vec::new();
    app.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"hi");
    app.write_all(b"bye").await.unwrap();
    assert_eq!(actor.session_received_total, 2);
    actor.cleanup().await;
}
