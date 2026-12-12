use super::tests::{
    EchoFactory, EchoUdpFactory, admitted_pair_for, target, v2_actor_and_carrier, writer_test_actor,
};
use super::*;
use crate::{CompleteFrameTransport, TlsRecordStream};
use std::task::{Context, Poll};
use tokio::io::{DuplexStream, ReadBuf};

async fn pair_with_capabilities(
    capabilities: u64,
) -> (TestPath<DuplexStream>, TestPath<DuplexStream>) {
    let mut attach = attachment();
    attach.capabilities = capabilities;
    admit_duplex_pair(attach, duplex(512 * 1024)).await
}

async fn receive_session_operation(peer: &mut TlsRecordStream<DuplexStream>) -> SessionControl {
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
            EgressSessionHandle::start_test_with_udp(peer, factory.clone(), EchoUdpFactory)
                .unwrap();
        let ingress = IngressSessionHandle::start_test(path).unwrap();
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
            EgressSessionHandle::start_test_with_udp(peer, factory.clone(), EchoUdpFactory)
                .unwrap();
        let path_id = path.path_id();
        let mut peer = path.records;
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
    let (path, peer_path) = admitted_pair_for(1).await;
    let path_id = path.path_id();
    let mut peer = path.records;
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start_test(peer_path, factory.clone()).unwrap();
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
    peer: &mut TlsRecordStream<DuplexStream>,
    path_id: PathId,
    sequence: &mut u64,
    message: Message,
) {
    let limits = ProtocolLimits::default();
    peer.send_frame(
        PathFrame::new(
            message.frame_type(),
            FrameFlags::empty(),
            attachment().session_id,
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
    let (ingress_primary, egress_primary) = admitted_pair_for(1).await;
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start_test(egress_primary, factory.clone()).unwrap();
    let ingress = IngressSessionHandle::start_test(ingress_primary).unwrap();
    let mut stream = ingress
        .open_tcp(target("survives-malformed.test"))
        .await
        .unwrap();
    assert_echo(&mut stream, b"before").await;
    let (secondary, peer) = admitted_pair_for(2).await;
    ingress
        .add_test_path(secondary, MultipathPathObservation::default())
        .await
        .unwrap();
    let mut io = peer.records;
    let frame = PathFrame::new(
        FrameType::Heartbeat,
        FrameFlags::empty(),
        attachment().session_id,
        PathId::new(2),
        2,
        Vec::new(),
        ProtocolLimits::default(),
    )
    .unwrap();
    io.send_frame(frame).await.unwrap();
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
    let (primary, peer) = admitted_pair_for(1).await;
    let factory = EchoFactory::default();
    let egress = EgressSessionHandle::start_test(peer, factory.clone()).unwrap();
    let ingress = IngressSessionHandle::start_test(primary).unwrap();
    let mut stream = ingress
        .open_tcp(target("unchanged-capabilities.test"))
        .await
        .unwrap();

    let mut local = attachment();
    local.path_id = PathId::new(2);
    local.capabilities = 1;
    let (client, server) = admit_duplex_pair(local, duplex(512 * 1024)).await;
    assert_eq!(client.admission.capabilities, 1);
    assert_eq!(server.admission.capabilities, 1);
    assert!(matches!(
        ingress
            .add_test_path(client, MultipathPathObservation::default())
            .await,
        Err(SessionRuntimeError::InvalidRuntimeLimit)
    ));
    assert!(matches!(
        egress
            .controller()
            .add_test_path(server, MultipathPathObservation::default())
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
    let (path, peer) = admitted_pair_for(1).await;
    let egress = EgressSessionHandle::start_test(peer, ResetFactory).unwrap();
    let ingress = IngressSessionHandle::start_test(path).unwrap();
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
    let (path, peer) = admitted_pair_for(1).await;
    let ingress = Arc::new(IngressSessionHandle::start_test(path).unwrap());
    let mut peer = peer.records;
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
    assert!(
        tokio::time::timeout(Duration::from_millis(10), actor.stream_events.recv())
            .await
            .is_err()
    );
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
    for _ in 0..2 {
        let event = actor.stream_events.recv().await.unwrap();
        actor.handle_stream_event(event).await.unwrap();
    }
    actor.flush_business().await.unwrap();
    actor.flush_business().await.unwrap();
    assert_eq!(actor.session_sent_total, 8);
    assert_eq!(actor.streams[&id].retained[&0].data, b"greeting");
    actor.cleanup().await;
}

#[tokio::test]
async fn peer_reset_before_data_reclaims_only_unacknowledged_session_credit() {
    let (peer, path) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut peer = peer.records;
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
        let permit = actor.send_budget.for_stream().reserve(8).await.unwrap();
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
    let mut peer = peer.records;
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
    let permit = actor.send_budget.for_stream().reserve(8).await.unwrap();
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

fn spawn_delivery_stream(actor: &mut SessionActor, id: StreamId, capacity: usize) -> DuplexStream {
    let (io, app) = duplex(capacity);
    actor
        .spawn_active_stream(
            id,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    app
}

async fn fill_control_window(
    actor: &mut SessionActor,
    peer: &mut TlsRecordStream<DuplexStream>,
    stream_id: StreamId,
    count: usize,
) {
    for sequence in 0..count {
        actor.send_window(stream_id).await.unwrap();
        let control = receive_session_operation(peer).await;
        assert_eq!(control.sequence, sequence as u64);
        assert_eq!(control.frame_type, FrameType::StreamWindow);
    }
    assert_eq!(actor.session_control_sender.pending_len(), count);
}

async fn apply_receipt(actor: &mut SessionActor, path_id: PathId, highest_contiguous: u64) -> bool {
    let receipt = Message::SessionControlAck(ControlAck {
        highest_contiguous,
        ranges: Vec::new(),
    });
    let frame = PathFrame::new(
        receipt.frame_type(),
        FrameFlags::empty(),
        actor.session_id,
        path_id,
        highest_contiguous + 2,
        receipt.encode(actor.limits).unwrap(),
        actor.limits,
    )
    .unwrap();
    actor.handle_frame(path_id, frame).await.unwrap()
}

#[tokio::test]
async fn full_or_last_control_slot_keeps_both_paths_and_delivers_once_before_fin() {
    for count in [
        MAX_SESSION_CONTROL_MESSAGES,
        MAX_SESSION_CONTROL_MESSAGES - 1,
    ] {
        let (mut actor, peer, mut admission, _) = v2_actor_and_carrier();
        let first = actor.path_id;
        let second = PathId::new(77);
        let mut peer = TlsRecordStream::new(peer, admission.limits);
        admission.path_id = second;
        let (_other_peer, carrier) = duplex(64 * 1024);
        actor
            .add_erased_path(
                ErasedAdmittedPath::from_tls(Box::new(carrier), admission, None, Vec::new()),
                MultipathPathObservation::default(),
            )
            .unwrap();
        let id = StreamId::new(1).unwrap();
        let mut app = spawn_delivery_stream(&mut actor, id, 16);
        fill_control_window(&mut actor, &mut peer, id, count).await;
        let byte = StreamData {
            stream_id: id,
            offset: 0,
            flags: 0,
            data: vec![b'A'],
        };
        actor.handle_stream_data(first, byte.clone()).await.unwrap();
        if count == MAX_SESSION_CONTROL_MESSAGES {
            assert_eq!(actor.streams[&id].receive.next_offset(), 0);
        } else {
            let delivered = actor.stream_events.recv().await.unwrap();
            actor.handle_stream_event(delivered).await.unwrap();
            assert_eq!(actor.streams[&id].receive.next_offset(), 1);
        }
        assert_eq!(
            actor.session_control_sender.pending_len(),
            MAX_SESSION_CONTROL_MESSAGES
        );
        assert!(!apply_receipt(&mut actor, second, count as u64 - 1).await);
        assert_eq!(actor.streams[&id].receive.next_offset(), 1);
        actor.handle_stream_data(second, byte).await.unwrap();
        actor
            .handle_stream_data(
                second,
                StreamData {
                    stream_id: id,
                    offset: 1,
                    flags: STREAM_FLAG_FIN,
                    data: vec![b'B'],
                },
            )
            .await
            .unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), app.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"AB");
        assert_eq!(actor.session_received_total, 2);
        assert_eq!(actor.multipath.ready_path_count(), 2);
        assert_eq!(actor.inbound_budget.available_permits(), actor.buffer_limit);
        actor.cleanup().await;
    }
}

#[tokio::test]
async fn held_data_errors_remain_attributed_to_the_sending_path() {
    let (mut actor, peer, mut admission, _) = v2_actor_and_carrier();
    let mut peer = TlsRecordStream::new(peer, admission.limits);
    let id = StreamId::new(1).unwrap();
    let mut app = spawn_delivery_stream(&mut actor, id, 16);
    let window = MAX_SESSION_CONTROL_MESSAGES;
    fill_control_window(&mut actor, &mut peer, id, window).await;
    let first = actor.path_id;
    let second = PathId::new(77);
    admission.path_id = second;
    let (_other_peer, carrier) = duplex(64 * 1024);
    actor
        .add_erased_path(
            ErasedAdmittedPath::from_tls(Box::new(carrier), admission, None, Vec::new()),
            MultipathPathObservation::default(),
        )
        .unwrap();
    for (path, offset, byte) in [(first, 1, b'B'), (second, 1, b'X'), (first, 0, b'A')] {
        actor
            .handle_stream_data(
                path,
                StreamData {
                    stream_id: id,
                    offset,
                    flags: 0,
                    data: vec![byte],
                },
            )
            .await
            .unwrap();
    }
    assert!(!apply_receipt(&mut actor, first, window as u64 - 1).await);
    assert_eq!(actor.multipath.ready_path_ids(), vec![first]);
    let mut received = [0; 2];
    tokio::time::timeout(Duration::from_secs(2), app.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"AB");
    actor.cleanup().await;
}

#[tokio::test]
async fn held_data_cannot_consume_another_streams_receive_credit() {
    let (mut actor, _peer, admission, _) = v2_actor_and_carrier();
    let busy = StreamId::new(1).unwrap();
    let ready = StreamId::new(2).unwrap();
    let mut busy_app = spawn_delivery_stream(&mut actor, busy, 16);
    let mut ready_app = spawn_delivery_stream(&mut actor, ready, 16);
    actor.inbound_budget = Arc::new(Semaphore::new(2));
    actor.local_session_limit = 2;
    let commands = actor.streams[&busy].commands.clone();
    let stalled = commands
        .reserve_many(STREAM_COMMAND_QUEUE_CAPACITY)
        .await
        .unwrap();
    let frame = |stream_id| StreamData {
        stream_id,
        offset: 0,
        flags: 0,
        data: vec![1],
    };
    // A retry on the busy Stream cannot revoke credit advertised to its peer.
    for id in [busy, busy, ready] {
        actor
            .handle_stream_data(admission.path_id, frame(id))
            .await
            .unwrap();
    }
    assert!(actor.streams.contains_key(&ready));
    assert_eq!(actor.session_received_total, 1);
    drop(stalled);
    actor.resume_held_data().await.unwrap();
    assert_eq!(actor.session_received_total, 2);
    for app in [&mut busy_app, &mut ready_app] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), app.read_u8())
                .await
                .unwrap()
                .unwrap(),
            1
        );
    }
    assert_eq!(actor.inbound_budget.available_permits(), 2);
    actor.cleanup().await;
}

#[tokio::test]
async fn cancellation_replaces_deferred_controls_without_leaving_a_sequence_gap() {
    let (mut actor, peer, admission, _) = v2_actor_and_carrier();
    let mut peer = TlsRecordStream::new(peer, admission.limits);
    let id = StreamId::new(1).unwrap();
    let _app = spawn_delivery_stream(&mut actor, id, 16);
    let window = MAX_SESSION_CONTROL_MESSAGES;
    fill_control_window(&mut actor, &mut peer, id, window).await;
    let flow = SessionControlFlow::Stream(id);
    actor.reset_stream(id, true, Vec::new()).await.unwrap();
    actor
        .cancel_flow_local(flow, ResetOrigin::Peer)
        .await
        .unwrap();
    actor
        .cancel_flow_local(flow, ResetOrigin::Peer)
        .await
        .unwrap();
    assert!(!apply_receipt(&mut actor, admission.path_id, window as u64 - 1).await);
    let frame = tokio::time::timeout(Duration::from_secs(2), peer.receive_frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(frame.header().frame_type(), frame.payload(), actor.limits).unwrap(),
        Message::SessionControlCancel(SessionControlCancel {
            sequence: window as u64,
            flow,
        })
    );
    assert!(!apply_receipt(&mut actor, admission.path_id, window as u64).await);
    assert_eq!(actor.session_control_sender.pending_len(), 0);
    actor.cleanup().await;
}

#[tokio::test]
async fn reset_waits_for_its_own_receipt_when_control_window_is_full() {
    let (mut actor, peer, admission, _) = v2_actor_and_carrier();
    let mut peer = TlsRecordStream::new(peer, admission.limits);
    let id = StreamId::new(1).unwrap();
    let _app = spawn_delivery_stream(&mut actor, id, 16);
    let window = MAX_SESSION_CONTROL_MESSAGES;
    fill_control_window(&mut actor, &mut peer, id, window).await;
    actor
        .handle_stream_data(
            admission.path_id,
            StreamData {
                stream_id: id,
                offset: 0,
                flags: 0,
                data: vec![1],
            },
        )
        .await
        .unwrap();
    assert_eq!(
        actor.inbound_budget.available_permits(),
        actor.buffer_limit - 1
    );
    actor.session_sent_total = 5;
    actor.streams.get_mut(&id).unwrap().charged_bytes = 5;
    actor.reset_stream(id, true, Vec::new()).await.unwrap();
    assert_eq!(actor.inbound_budget.available_permits(), actor.buffer_limit);
    assert!(!apply_receipt(&mut actor, admission.path_id, window as u64 - 1).await);
    assert_eq!(actor.session_sent_total, 5);
    let terminal = receive_session_operation(&mut peer).await;
    assert_eq!(terminal.frame_type, FrameType::StreamRst);
    assert_eq!(terminal.sequence, window as u64);
    assert!(!apply_receipt(&mut actor, admission.path_id, terminal.sequence).await);
    assert_eq!(actor.session_sent_total, 0);
    actor.cleanup().await;
}

#[tokio::test]
async fn a_full_batch_of_held_data_reserves_fin_and_resumes_on_local_progress() {
    let (mut actor, peer, admission, _) = v2_actor_and_carrier();
    let mut peer = TlsRecordStream::new(peer, admission.limits);
    let id = StreamId::new(1).unwrap();
    let mut app = spawn_delivery_stream(&mut actor, id, 256);
    let window = MAX_SESSION_CONTROL_MESSAGES;
    fill_control_window(&mut actor, &mut peer, id, window).await;
    let frame = |offset: usize, flags| StreamData {
        stream_id: id,
        offset: offset as u64,
        flags,
        data: vec![offset as u8],
    };
    for offset in 0..FRAME_QUEUE_CAPACITY {
        actor
            .handle_stream_data(admission.path_id, frame(offset, 0))
            .await
            .unwrap();
    }
    assert_eq!(
        actor.inbound_budget.available_permits(),
        actor.buffer_limit - FRAME_QUEUE_CAPACITY
    );
    // A receipt and another DATA may arrive in the same reader batch,
    // without the local writer getting a scheduling turn.
    assert!(!apply_receipt(&mut actor, admission.path_id, window as u64 - 1).await);
    actor
        .handle_stream_data(
            admission.path_id,
            frame(FRAME_QUEUE_CAPACITY, STREAM_FLAG_FIN),
        )
        .await
        .unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2),async{
        loop {
            tokio::select! {
                result = app.read_buf(&mut received) => if result.unwrap()==0 {break;},
                event = actor.stream_events.recv() => actor.handle_stream_event(event.unwrap()).await.unwrap(),
            }
        }
    }).await.unwrap();
    assert_eq!(
        received,
        (0..=FRAME_QUEUE_CAPACITY as u8).collect::<Vec<_>>()
    );
    assert!(actor.streams[&id].remote_fin);
    assert_eq!(actor.inbound_budget.available_permits(), actor.buffer_limit);
    actor.cleanup().await;
}

#[tokio::test]
async fn a_deferred_session_close_needs_its_own_cumulative_receipt() {
    let (mut actor, peer, admission, _) = v2_actor_and_carrier();
    let mut peer = TlsRecordStream::new(peer, admission.limits);
    let id = StreamId::new(1).unwrap();
    let _app = spawn_delivery_stream(&mut actor, id, 16);
    let window = MAX_SESSION_CONTROL_MESSAGES;
    fill_control_window(&mut actor, &mut peer, id, window).await;
    for _ in 0..100 {
        actor.send_window(id).await.unwrap();
    }
    actor.discard_stream_io(id, None).await.unwrap();
    assert!(actor.released_session_credit);
    assert!(
        !actor
            .handle_command(IngressCommand::Shutdown)
            .await
            .unwrap()
    );
    assert_eq!(actor.local_close_sequence, Some(window as u64));
    assert!(!apply_receipt(&mut actor, admission.path_id, 0).await);
    let terminal = receive_session_operation(&mut peer).await;
    assert_eq!(terminal.frame_type, FrameType::SessionClose);
    assert!(!apply_receipt(&mut actor, admission.path_id, window as u64 - 1).await);
    assert!(apply_receipt(&mut actor, admission.path_id, terminal.sequence).await);
    actor.cleanup().await;
}

#[tokio::test]
async fn session_retries_leave_writer_slots_for_heartbeat_and_receipts() {
    let (mut actor, _peer, admission, _) = v2_actor_and_carrier();
    let path_id = admission.path_id;
    let sender = actor.path_io[&path_id].sender.clone();
    let _busy = sender
        .reserve_many(COMMAND_QUEUE_CAPACITY - RESERVED_PATH_HEALTH_SLOTS)
        .await
        .unwrap();
    let retry = Message::SessionControl(SessionControl {
        sequence: 0,
        depends_on: None,
        frame_type: FrameType::StreamFin,
        eligible_paths: Vec::new(),
        payload: vec![1, 1],
    });
    assert!(matches!(
        actor.send_raw_message_on(path_id, retry).await,
        Err(SessionRuntimeError::WireBudgetExhausted)
    ));
    actor
        .send_raw_message_on(path_id, Message::Heartbeat(Heartbeat { control_seq: 1 }))
        .await
        .unwrap();
    actor
        .send_raw_message_on(
            path_id,
            Message::SessionControlAck(ControlAck {
                highest_contiguous: 0,
                ranges: Vec::new(),
            }),
        )
        .await
        .unwrap();
    actor.cleanup().await;
}

#[tokio::test]
async fn held_duplicate_cannot_reset_another_stream_with_advertised_credit() {
    let (mut actor, _peer, admission, _) = v2_actor_and_carrier();
    let first = StreamId::new(1).unwrap();
    let second = StreamId::new(2).unwrap();
    actor.inbound_budget = Arc::new(Semaphore::new(1));
    actor.local_session_limit = 1;
    let mut app_a = spawn_delivery_stream(&mut actor, first, 8);
    let mut app_b = spawn_delivery_stream(&mut actor, second, 8);
    let frame = |stream_id| StreamData {
        stream_id,
        offset: 0,
        flags: 0,
        data: vec![42],
    };
    let path = admission.path_id;
    actor.handle_stream_data(path, frame(first)).await.unwrap();
    assert_eq!(app_a.read_u8().await.unwrap(), 42);
    let delivered = actor.stream_events.recv().await.unwrap();
    actor.handle_stream_event(delivered).await.unwrap();
    assert_eq!(actor.local_session_limit, 2);
    // The held duplicate consumes the physical permit without using credit.
    actor.hold_data(path, frame(first));
    assert_eq!(actor.inbound_budget.available_permits(), 0);
    actor.handle_stream_data(path, frame(second)).await.unwrap();
    assert_eq!(actor.streams[&second].receive.next_offset(), 0);
    actor.resume_held_data().await.unwrap();
    actor.handle_stream_data(path, frame(second)).await.unwrap();
    assert_eq!(app_b.read_u8().await.unwrap(), 42);
    assert_eq!(actor.session_received_total, 2);
    actor.cleanup().await;
}

#[tokio::test]
async fn quality_pause_preserves_pending_bytes_and_fin_order() {
    let (path, mut peer) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut actor = writer_test_actor(path);
    let id = StreamId::new(1).unwrap();
    let _app = spawn_delivery_stream(&mut actor, id, 64);
    let permit = actor.send_budget.for_stream().reserve(3).await.unwrap();
    actor
        .queue_stream_data(id, b"tcp".to_vec(), permit)
        .await
        .unwrap();
    actor.streams.get_mut(&id).unwrap().local_fin = true;
    actor
        .multipath
        .update_observation(
            actor.path_id,
            MultipathPathObservation {
                congestion_window_bytes: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
    actor.flush_business().await.unwrap();
    assert!(actor.writer_backpressured);
    assert_eq!(actor.streams[&id].pending.len(), 1);
    assert!(actor.streams[&id].fin_sequence.is_none());
    assert_eq!(actor.session_sent_total, 0);
    let (reply, result) = oneshot::channel();
    actor
        .handle_command(IngressCommand::PathObservation {
            path_id: actor.path_id,
            observation: Default::default(),
            reply,
        })
        .await
        .unwrap();
    result.await.unwrap().unwrap();
    actor.flush_business().await.unwrap();
    let frame = peer.records.receive_frame().await.unwrap().unwrap();
    let Message::StreamData(data) = Message::decode(
        frame.header().frame_type(),
        frame.payload(),
        ProtocolLimits::default(),
    )
    .unwrap() else {
        panic!("expected DATA before FIN")
    };
    assert_eq!(data.offset, 0);
    assert_eq!(data.data, b"tcp");
    assert_eq!(actor.session_sent_total, 3);
    assert!(actor.streams[&id].fin_sequence.is_none());
    actor.cleanup().await;
}

#[tokio::test]
async fn sparse_single_range_acks_span_multiple_wire_limits() {
    let (path, _peer) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
    let mut actor = writer_test_actor(path);
    let id = StreamId::new(1).unwrap();
    let _app = spawn_delivery_stream(&mut actor, id, 64);
    let count = ProtocolLimits::HARD_MAX_ACK_RANGES as u64 + 1;
    let stream = actor.streams.get_mut(&id).unwrap();
    stream.remote_receive_limit = u64::MAX;
    stream.emitted.lock().unwrap().push(AckRange {
        start: 0,
        end: 2 * count - 1,
    });
    let window = actor.limits.max_stream_reordering() as u64;
    for parity in [1, 0] {
        for n in 0..count {
            let start = 2 * n + parity;
            actor
                .handle_stream_ack(StreamAck {
                    stream_id: id,
                    ranges: vec![AckRange { start, end: start }],
                })
                .await
                .unwrap();
        }
        let stream = &actor.streams[&id];
        assert_eq!(
            *stream.reader_limit.borrow(),
            stream.dispatch_limit(actor.limits)
        );
        if parity == 1 {
            assert_eq!(stream.acknowledged.len(), count as usize);
            assert_eq!(stream.dispatch_limit(actor.limits), window);
        } else {
            assert_eq!(
                stream.acknowledged,
                [AckRange {
                    start: 0,
                    end: 2 * count - 1
                }]
            );
            assert_eq!(stream.dispatch_limit(actor.limits), window + 2 * count);
        }
    }
    actor.cleanup().await;
}

#[tokio::test(start_paused = true)]
async fn blocked_stream_write_keeps_reading_the_opposite_direction() {
    for egress_target in [true, false] {
        let (io, mut app) = duplex(1);
        let (commands, rx) = mpsc::channel(2);
        let (tx, mut events) = mpsc::channel(4);
        let id = StreamId::new(1).unwrap();
        let task = tokio::spawn(run_stream_io(
            id,
            Box::new(io),
            rx,
            tx,
            SendBudget::new(64).for_stream(),
            64,
            egress_target,
        ));
        commands
            .send(StreamIoCommand::Data {
                bytes: vec![1, 2, 3],
                permits: vec![],
            })
            .await
            .unwrap();
        // Reading one byte proves the worker entered write_all. The third
        // byte cannot fit until the application resumes draining its input.
        assert_eq!(app.read_u8().await.unwrap(), 1);
        app.write_all(b"x").await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, StreamEvent::Data { data, .. } if data == b"x"));
        app.shutdown().await.unwrap();
        assert!(matches!(
            events.recv().await,
            Some(StreamEvent::LocalFin { .. })
        ));
        commands.send(StreamIoCommand::Fin).await.unwrap();
        let mut remaining = Vec::new();
        app.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(remaining, [2, 3]);
        assert!(matches!(
            events.recv().await,
            Some(StreamEvent::Delivered { bytes: 3, .. })
        ));
        task.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn short_reads_use_exact_storage_and_wait_for_chunk_credit() {
    let (io, mut app) = duplex(1);
    let (read, _write) = split(Box::new(io) as BoxedSessionStream);
    let budget = SendBudget::new(64 * 1024);
    assert!(budget.stream_chunks.available_permits() < budget.bytes.available_permits());
    let held = budget
        .stream_chunks
        .clone()
        .acquire_many_owned(budget.stream_chunks.available_permits() as u32 - 1)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    let task = tokio::spawn(stream_read_loop(
        StreamId::new(1).unwrap(),
        read,
        tx,
        budget.for_stream(),
        MAX_DATA_CHUNK,
    ));
    app.write_all(b"a").await.unwrap();
    let Some(StreamEvent::Data { data, permit, .. }) = rx.recv().await else {
        panic!("expected data")
    };
    assert_eq!(data, b"a");
    assert_eq!(data.capacity(), 1);
    assert_eq!(budget.bytes.available_permits(), 65535);
    app.write_all(b"b").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1), rx.recv())
            .await
            .is_err()
    );
    drop(permit);
    assert!(matches!(rx.recv().await, Some(StreamEvent::Data {data,..}) if data == b"b"));
    app.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    drop(held);
    assert_eq!(budget.bytes.available_permits(), 65536);
}

#[tokio::test(start_paused = true)]
async fn stalled_streams_leave_chunk_and_byte_credit_for_another_stream() {
    for read_size in [1, MAX_DATA_CHUNK] {
        let (path, mut peer) = pair_with_capabilities(CAPABILITY_TCP_STREAM).await;
        let mut actor = writer_test_actor(path);
        let read_size = read_size.min(actor.chunk_size);
        let live = StreamId::new(3).unwrap();
        let mut live_app = spawn_delivery_stream(&mut actor, live, 64);
        let slots = actor.send_budget.stream_chunks.available_permits();
        let mut blocked = Vec::new();
        for n in 1..=2 {
            let id = StreamId::new(n).unwrap();
            let mut app = spawn_delivery_stream(&mut actor, id, read_size);
            let stream = actor.streams.get_mut(&id).unwrap();
            stream.remote_receive_limit = 0;
            stream.update_reader_limit(actor.limits);
            app.write_all(&vec![1; read_size]).await.unwrap();
            // The second write completes once the reader has consumed the first.
            tokio::time::timeout(Duration::from_secs(1), app.write_all(&vec![2; read_size]))
                .await
                .unwrap()
                .unwrap();
            blocked.push(app);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(1), actor.stream_events.recv())
                .await
                .is_err()
        );
        assert_eq!(actor.send_budget.stream_chunks.available_permits(), slots);
        assert_eq!(
            actor.send_budget.bytes.available_permits(),
            actor.buffer_limit
        );
        live_app.write_all(b"live").await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), actor.stream_events.recv())
            .await
            .unwrap()
            .unwrap();
        actor.handle_stream_event(event).await.unwrap();
        actor.flush_business().await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(1), peer.records.receive_frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::StreamData(data) = Message::decode(
            frame.header().frame_type(),
            frame.payload(),
            ProtocolLimits::default(),
        )
        .unwrap() else {
            panic!("expected DATA")
        };
        assert_eq!(data.stream_id, live);
        assert_eq!(data.data, b"live");
        let stalled = StreamId::new(1).unwrap();
        for limit in [1, 2 * read_size] {
            actor
                .handle_stream_window(StreamWindow {
                    stream_id: stalled,
                    stream_limit: limit as u64,
                    session_limit: actor.remote_session_limit,
                })
                .await
                .unwrap();
            while actor.streams[&stalled].next_send_offset < limit as u64 {
                let event =
                    tokio::time::timeout(Duration::from_secs(1), actor.stream_events.recv())
                        .await
                        .unwrap()
                        .unwrap();
                actor.handle_stream_event(event).await.unwrap();
            }
            let actual: Vec<_> = actor.streams[&stalled]
                .pending
                .iter()
                .flat_map(|chunk| chunk.data.iter().copied())
                .collect();
            assert_eq!(
                actual,
                [vec![1; read_size], vec![2; read_size]].concat()[..limit]
            );
        }
        actor.discard_stream_io(stalled, None).await.unwrap();
        assert_eq!(
            actor.send_budget.stream_chunks.available_permits(),
            slots - 1
        );
        assert_eq!(
            actor.send_budget.bytes.available_permits(),
            actor.buffer_limit - 4
        );
        actor.cleanup().await;
    }
}

#[tokio::test]
async fn cancellation_during_cleanup_aborts_all_openers_and_blocked_streams() {
    for opening in [true, false] {
        let (mut actor, _carrier, _, _) = v2_actor_and_carrier();
        let mut handles = Vec::new();
        let mut apps = Vec::new();
        for n in 1..=3 {
            let id = StreamId::new(n).unwrap();
            if opening {
                let task = tokio::spawn(std::future::pending::<()>());
                handles.push(task.abort_handle());
                actor.opening_tasks.insert(id, task);
            } else {
                let mut app = spawn_delivery_stream(&mut actor, id, 1);
                let stream = &actor.streams[&id];
                handles.push(stream.task.abort_handle());
                stream
                    .commands
                    .send(StreamIoCommand::Data {
                        bytes: vec![1, 2, 3],
                        permits: Vec::new(),
                    })
                    .await
                    .unwrap();
                // Leave the writer blocked even after its command channel closes.
                assert_eq!(app.read_u8().await.unwrap(), 1);
                apps.push(app);
            }
        }
        tokio::select! {
            biased;
            () = actor.cleanup() => panic!("cleanup did not wait for the first child"),
            () = std::future::ready(()) => {}
        }
        drop(actor);
        tokio::time::timeout(Duration::from_secs(1), async {
            while handles.iter().any(|task| !task.is_finished()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancellation detached a Stream task");
    }
}
