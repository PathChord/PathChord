use super::*;
use crate::CompleteFrameTransport;
use tokio::io::{DuplexStream, duplex};

async fn outstanding() -> (SessionActor, TestPath<DuplexStream>, DuplexStream, StreamId) {
    let (mut peer, path) = tests::admitted_pair_for(1).await;
    let mut actor = tests::writer_test_actor(path);
    let id = StreamId::new(1).unwrap();
    let (stream, local) = duplex(64);
    actor
        .spawn_active_stream(
            id,
            Box::new(stream),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    let permit = actor.send_budget.for_stream().reserve(3).await.unwrap();
    actor
        .queue_stream_data(id, b"tcp".to_vec(), permit)
        .await
        .unwrap();
    actor.flush_stream(id).await.unwrap();
    peer.records.receive_frame().await.unwrap().unwrap();
    (actor, peer, local, id)
}

fn ack(id: StreamId, start: u64, end: u64) -> StreamAck {
    StreamAck {
        stream_id: id,
        ranges: vec![AckRange { start, end }],
    }
}

#[tokio::test(start_paused = true)]
async fn delayed_ack_after_three_retries_keeps_the_stream_open() {
    let (mut actor, mut peer, _local, id) = outstanding().await;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(5)).await;
        actor.handle_retransmission_timeouts().await.unwrap();
        peer.records.receive_frame().await.unwrap().unwrap();
    }
    tokio::time::advance(Duration::from_secs(5)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(
        actor.streams.contains_key(&id),
        "retry count alone closed the Stream"
    );
    actor.handle_stream_ack(ack(id, 0, 2)).await.unwrap();
    assert!(actor.streams[&id].retained.is_empty());
    tokio::time::advance(Duration::from_secs(31)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(actor.streams.contains_key(&id));
}

#[tokio::test(start_paused = true)]
async fn sparse_and_duplicate_acks_cannot_keep_a_gap_alive() {
    let (mut actor, _peer, _local, id) = outstanding().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    actor.handle_stream_ack(ack(id, 1, 2)).await.unwrap();
    actor.handle_stream_ack(ack(id, 1, 2)).await.unwrap();
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(actor.streams.contains_key(&id));
    tokio::time::advance(Duration::from_secs(1)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(!actor.streams.contains_key(&id));
    assert_eq!(actor.multipath.ready_path_count(), 1);
}

#[test]
fn retry_delay_is_stable_per_attempt_and_saturates() {
    assert_eq!(data_retry_delay(148, 0, 123), Duration::from_millis(148));
    for n in 1..=4 {
        let min = Duration::from_millis(148 << n);
        let actual = data_retry_delay(148, n, 123);
        assert!((min..=min * 5 / 4).contains(&actual));
        assert_eq!(actual, data_retry_delay(148, n, 123));
    }
    assert_eq!(
        data_retry_delay(100, u32::MAX, 0),
        MAX_RETRANSMISSION_TIMEOUT
    );
}

#[tokio::test(start_paused = true)]
async fn queued_ack_suppresses_retries_without_applying_credit_or_renewing_timeout() {
    let (mut actor, peer, _local, id) = outstanding().await;
    let before = actor.next_session_control;
    let payload = Message::StreamAck(ack(id, 0, 2))
        .encode(actor.receive_limits)
        .unwrap();
    actor
        .handle_session_control(
            peer.path_id(),
            SessionControl {
                sequence: before + 1,
                depends_on: Some(before),
                frame_type: FrameType::StreamAck,
                eligible_paths: vec![],
                payload,
            },
        )
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert_eq!(actor.streams[&id].retained[&0].attempts, 0);
    assert_eq!(actor.streams[&id].ack_prefix(), 0);
    assert_eq!(actor.next_session_control, before);
    assert!(
        !actor
            .join_retries()
            .iter()
            .any(|m| matches!(m, Message::StreamData(_)))
    );
    tokio::time::advance(Duration::from_secs(25)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(!actor.streams.contains_key(&id));
}

#[tokio::test(start_paused = true)]
async fn contiguous_progress_renews_the_deadline_only_for_its_stream() {
    let (mut actor, _peer, _local, id) = outstanding().await;
    let other = StreamId::new(3).unwrap();
    let (io, _app) = duplex(64);
    actor
        .spawn_active_stream(
            other,
            Box::new(io),
            None,
            None,
            FlowReplicationBudget::unlimited(0),
        )
        .unwrap();
    tokio::time::advance(Duration::from_secs(29)).await;
    actor.handle_stream_ack(ack(id, 0, 0)).await.unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(actor.streams.contains_key(&id));
    tokio::time::advance(Duration::from_secs(28)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(!actor.streams.contains_key(&id));
    assert!(actor.streams.contains_key(&other));
}

#[tokio::test(start_paused = true)]
async fn data_ack_delay_protects_the_next_chunk_from_a_premature_retry() {
    let (mut actor, mut peer, _local, id) = outstanding().await;
    tokio::time::advance(Duration::from_millis(360)).await;
    actor.handle_stream_ack(ack(id, 0, 2)).await.unwrap();
    let permit = actor.send_budget.for_stream().reserve(3).await.unwrap();
    actor
        .queue_stream_data(id, b"new".to_vec(), permit)
        .await
        .unwrap();
    actor.flush_stream(id).await.unwrap();
    peer.records.receive_frame().await.unwrap().unwrap();
    tokio::time::advance(Duration::from_millis(300)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert_eq!(actor.streams[&id].retained[&3].attempts, 0);
    tokio::time::advance(Duration::from_secs(5)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert_eq!(actor.streams[&id].retained[&3].attempts, 1);
}

#[test]
fn ack_delay_floor_expires_and_never_exceeds_the_retry_cap() {
    let mut delay = AckDelay::default();
    let now = Instant::now();
    assert_eq!(delay.floor_ms(now), 0);
    delay.observe(now, Duration::from_secs(10));
    assert_eq!(delay.floor_ms(now), 5000);
    let later = now + Duration::from_secs(1);
    delay.observe(later, Duration::from_millis(185));
    assert_eq!(delay.floor_ms(later), 5000);
    assert_eq!(delay.floor_ms(later + Duration::from_secs(1)), 285);
    assert_eq!(delay.floor_ms(later + Duration::from_secs(2)), 0);
    delay.observe(later + Duration::from_secs(3), Duration::from_millis(200));
    assert_eq!(delay.floor_ms(later + Duration::from_secs(3)), 300);
}

fn suspend_capable(actor: &mut SessionActor) -> Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::AtomicBool;
    let viable = Arc::new(AtomicBool::new(true));
    let check = viable.clone();
    actor.capabilities |= pathchord_core::CAPABILITY_SESSION_SUSPEND;
    actor.suspension.client = Some(suspension::ClientInventory::new(
        Arc::new(move || check.load(AtomicOrdering::Acquire)),
        || {},
    ));
    viable
}

async fn recover(actor: &mut SessionActor, path_id: u128) -> TestPath<DuplexStream> {
    let (peer, mut path) = tests::admitted_pair_for(path_id).await;
    path.admission.capabilities = actor.capabilities;
    actor
        .add_erased_path(path.into_path(), Default::default())
        .unwrap();
    peer
}

#[tokio::test(start_paused = true)]
async fn suspended_ledger_resumes_once_and_ignores_the_first_deadline() {
    let (mut actor, _peer, _local, id) = outstanding().await;
    let _ = suspend_capable(&mut actor);
    let identity = actor.session_id;
    let loss = Instant::now();
    assert!(
        !actor
            .retire_path(PathId::new(1), false, PathTerminationReason::PeerEof, None)
            .await
            .unwrap()
    );
    let snap = actor.current_snapshot(false);
    assert_eq!(snap.state, pathchord_core::SessionState::Suspended);
    assert_eq!(snap.ready_paths, 0);
    assert_eq!(snap.retained_outbound_bytes, 3);
    assert!(actor.join_retries().is_empty());
    let (reply, result) = oneshot::channel();
    actor
        .handle_command(IngressCommand::SendUdp {
            queued: loss,
            association_id: 1,
            payload: vec![1],
            reply,
        })
        .await
        .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    tokio::time::advance(SESSION_SUSPEND_GRACE - Duration::from_millis(1)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert_eq!(actor.streams[&id].retained[&0].attempts, 0);
    let mut replacement = recover(&mut actor, 2).await;
    assert_eq!(actor.session_id, identity);
    assert_eq!(actor.suspension.stats.recoveries, 1);
    assert!(actor.suspension.drop_datagram(loss));
    assert_eq!(actor.suspension.stats.udp_drops, 2);
    actor.handle_retransmission_timeouts().await.unwrap();
    let frame = replacement.records.receive_frame().await.unwrap().unwrap();
    assert_eq!(frame.header().path_id(), PathId::new(2));
    actor.handle_stream_ack(ack(id, 0, 2)).await.unwrap();
    assert!(actor.streams[&id].retained.is_empty());
    assert!(
        !actor
            .retire_path(
                PathId::new(2),
                false,
                PathTerminationReason::ReadError,
                None
            )
            .await
            .unwrap()
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    actor.check_suspension().unwrap();
    assert_eq!(actor.suspension.stats.count, 2);
    tokio::time::advance(SESSION_SUSPEND_GRACE - Duration::from_millis(1)).await;
    let (_, mut late) = tests::admitted_pair_for(3).await;
    late.admission.capabilities = actor.capabilities;
    assert!(
        actor
            .add_erased_path(late.into_path(), Default::default())
            .is_err()
    );
    assert!(actor.check_suspension().is_err());
    assert_eq!(actor.suspension.stats.expired, 1);
    assert_eq!(
        actor.multipath.state(),
        pathchord_core::SessionState::Closed
    );
    actor.cleanup().await;
}

#[tokio::test(start_paused = true)]
async fn retries_and_loss_of_recovery_credentials_do_not_extend_suspension() {
    let (mut actor, _peer, _local, _id) = outstanding().await;
    let viable = suspend_capable(&mut actor);
    actor
        .retire_path(
            PathId::new(1),
            false,
            PathTerminationReason::WriteError,
            None,
        )
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(7)).await;
    let (_, mut candidate) = tests::admitted_pair_for(2).await;
    candidate.admission.capabilities = actor.capabilities;
    let mut path = candidate.into_path();
    path.commit_guard = Some(Box::new(|| false));
    assert!(actor.add_erased_path(path, Default::default()).is_err());
    assert_eq!(actor.suspension.snapshot().duration_ms, 7000);
    assert_eq!(actor.suspension.stats.count, 1);
    viable.store(false, AtomicOrdering::Release);
    assert!(actor.check_suspension().is_err());
    assert_eq!(actor.suspension.stats.last_reason, Some("no_ticket"));
    actor.cleanup().await;
}

#[tokio::test(start_paused = true)]
async fn suspension_does_not_renew_the_ack_progress_timeout() {
    let (mut actor, _peer, _local, id) = outstanding().await;
    let _ = suspend_capable(&mut actor);
    tokio::time::advance(STREAM_ACK_TIMEOUT - Duration::from_secs(1)).await;
    actor
        .retire_path(
            PathId::new(1),
            false,
            PathTerminationReason::HeartbeatTimeout,
            None,
        )
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    actor.handle_retransmission_timeouts().await.unwrap();
    assert!(!actor.streams.contains_key(&id));
    assert!(actor.check_suspension().is_err());
    assert_eq!(actor.suspension.stats.last_reason, Some("no_business"));
    actor.cleanup().await;
}
