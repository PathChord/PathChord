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
