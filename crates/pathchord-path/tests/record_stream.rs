use pathchord_core::{
    FrameFlags, FrameType, Message, PathFrame, PathId, ProtocolLimits, SessionId,
};
use pathchord_path::{CompleteFrameTransport, TlsRecordStream};

#[tokio::test]
async fn exchanges_complete_records_over_a_byte_stream() {
    let limits = ProtocolLimits::default();
    let (left, right) = tokio::io::duplex(16 * 1024);
    let mut sender = TlsRecordStream::new(left, limits);
    let mut receiver = TlsRecordStream::new(right, limits);
    let payload = Message::Heartbeat(pathchord_core::Heartbeat { control_seq: 7 })
        .encode(limits)
        .expect("heartbeat payload");
    let frame = PathFrame::new(
        FrameType::Heartbeat,
        FrameFlags::empty(),
        SessionId::new(91),
        PathId::new(92),
        2,
        payload,
        limits,
    )
    .expect("frame");

    sender.send_frame(frame.clone()).await.expect("send record");
    assert_eq!(
        receiver.receive_frame().await.expect("receive record"),
        Some(frame)
    );
}

#[tokio::test]
async fn tls_frames_survive_fragmentation_and_coalescing() {
    let limits = ProtocolLimits::default();
    let (mut wire, incoming) = tokio::io::duplex(5);
    let frame = PathFrame::new(
        FrameType::Heartbeat,
        FrameFlags::empty(),
        SessionId::new(91),
        PathId::new(92),
        2,
        vec![7],
        limits,
    )
    .unwrap();
    let mut expected = vec![0, 38, 2, 10, 0];
    expected.extend_from_slice(&91_u128.to_be_bytes());
    expected.extend_from_slice(&92_u128.to_be_bytes());
    expected.extend_from_slice(&[2, 1, 7]);
    let (mut outgoing, mut tapped) = tokio::io::duplex(128);
    let mut producer = pathchord_path::TlsRecordStream::new(&mut outgoing, limits);
    producer.send_frame(frame.clone()).await.unwrap();
    let mut encoded = vec![0; expected.len()];
    tokio::io::AsyncReadExt::read_exact(&mut tapped, &mut encoded)
        .await
        .unwrap();
    assert_eq!(encoded, expected);

    let mut decoder = pathchord_path::TlsRecordStream::new(incoming, limits);
    let writer = async {
        use tokio::io::AsyncWriteExt;
        wire.write_all(&encoded[..1]).await.unwrap();
        wire.write_all(&encoded[1..]).await.unwrap();
        wire.write_all(&encoded).await.unwrap();
        wire.write_all(&encoded[..7]).await.unwrap();
        wire.shutdown().await.unwrap();
    };
    let reader = async {
        for _ in 0..2 {
            let received = decoder.receive_frame().await.unwrap().unwrap();
            assert_eq!(
                received.header().version(),
                pathchord_core::WIRE_PROFILE_V2_VERSION
            );
            assert_eq!(received.payload(), frame.payload());
        }
        assert!(matches!(
            decoder.receive_frame().await,
            Err(pathchord_path::TlsRecordStreamError::Io(error))
                if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    };
    tokio::join!(writer, reader);
}

#[tokio::test]
async fn tls_frame_adapter_rejects_short_lengths_and_v1_frames() {
    use pathchord_core::FrameCodecError;
    use pathchord_path::{TlsRecordStream, TlsRecordStreamError};

    let limits = ProtocolLimits::default();
    let mut short =
        TlsRecordStream::new(tokio::io::join(&[0_u8, 36][..], tokio::io::sink()), limits);
    assert!(matches!(
        short.receive_frame().await,
        Err(TlsRecordStreamError::InvalidFrameLength(36))
    ));

    let frame = PathFrame::new(
        FrameType::Heartbeat,
        FrameFlags::empty(),
        SessionId::new(91),
        PathId::new(92),
        2,
        vec![7],
        limits,
    )
    .unwrap();
    let mut encoded = vec![0, 38];
    encoded.extend(frame.encode(limits).unwrap());
    encoded[2] = 1;
    let mut legacy = TlsRecordStream::new(
        tokio::io::join(encoded.as_slice(), tokio::io::sink()),
        limits,
    );
    assert!(matches!(
        legacy.receive_frame().await,
        Err(TlsRecordStreamError::Frame(
            FrameCodecError::UnsupportedVersion {
                found: 1,
                supported: 2
            }
        ))
    ));
}
