//! Exercise the v2 attach and confirmation at the TLS plaintext boundary.
use pathchord_core::{
    CAPABILITY_TCP_STREAM, CAPABILITY_UDP_SESSION, PathId, PathReady, ProtocolLimits, SessionId,
};
use pathchord_path::{
    PathAdmissionError, PathAdmissionOutcome, TlsAttach, TlsPathAdmission, TlsRecordStream,
};

fn offer() -> TlsAttach {
    TlsAttach {
        ingress_id: b"test-ingress".to_vec(),
        egress_id: b"test-egress".to_vec(),
        path_id: PathId::new(17),
        session_id: SessionId::new(41),
        capabilities: CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION,
        replication_budget_bytes_per_second: 10_000,
    }
}

fn accepted(offer: &TlsAttach) -> TlsPathAdmission {
    TlsPathAdmission {
        session_id: offer.session_id,
        path_id: offer.path_id,
        ready: PathReady {
            max_frame_payload: 32_768,
            max_control_payload: 2_048,
            max_session_buffering: 1024 * 1024,
        },
        capabilities: offer.capabilities,
        replication_budget_bytes_per_second: offer.replication_budget_bytes_per_second,
        limits: ProtocolLimits::default(),
        next_frame_seq: 2,
    }
}

async fn attach(
    offer: &TlsAttach,
    admission: &TlsPathAdmission,
    required: u64,
) -> Result<PathAdmissionOutcome<TlsPathAdmission>, PathAdmissionError> {
    let limits = ProtocolLimits::default();
    let (client, server) = tokio::io::duplex(4096);
    let mut client = TlsRecordStream::new(client, limits);
    let mut server = TlsRecordStream::new(server, limits);
    offer.send(&mut client, limits).await?;
    let received = TlsAttach::receive(&mut server, limits, None).await?;
    assert_eq!(received.ingress_id, offer.ingress_id);
    assert_eq!(received.egress_id, offer.egress_id);
    assert_eq!(received.path_id, offer.path_id);
    assert_eq!(received.session_id, offer.session_id);
    assert_eq!(
        received.replication_budget_bytes_per_second,
        offer.replication_budget_bytes_per_second
    );
    received.send_ready(&mut server, admission, 1).await?;
    offer.receive_ready(&mut client, limits, required, 2).await
}

#[tokio::test]
async fn attach_negotiates_intersection_limits_and_replication_ceiling() {
    let mut offer = offer();
    offer.capabilities |= 1 << 50;
    for cap in [0, 700, offer.replication_budget_bytes_per_second] {
        let mut peer = accepted(&offer);
        peer.replication_budget_bytes_per_second = cap;
        let PathAdmissionOutcome::Ready(admission) =
            attach(&offer, &peer, CAPABILITY_TCP_STREAM).await.unwrap()
        else {
            panic!("unexpected rejection")
        };
        assert_eq!(
            admission.capabilities,
            CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION
        );
        assert_eq!(
            admission.limits.max_frame_payload() as u64,
            peer.ready.max_frame_payload
        );
        assert_eq!(
            admission.limits.max_session_buffering() as u64,
            peer.ready.max_session_buffering
        );
        assert_eq!(admission.replication_budget_bytes_per_second, cap);
        assert_eq!(admission.next_frame_seq, 2);
    }
}

#[tokio::test]
async fn attach_rejects_missing_required_or_unoffered_capabilities() {
    let mut offer = offer();
    let mut peer = accepted(&offer);
    peer.capabilities = CAPABILITY_TCP_STREAM;
    assert!(matches!(
        attach(&offer, &peer, CAPABILITY_UDP_SESSION).await,
        Err(PathAdmissionError::InvalidCapabilities)
    ));
    offer.capabilities = CAPABILITY_TCP_STREAM;
    peer.capabilities |= CAPABILITY_UDP_SESSION;
    assert!(matches!(
        attach(&offer, &peer, CAPABILITY_TCP_STREAM).await,
        Err(PathAdmissionError::InvalidCapabilities)
    ));
}

#[tokio::test]
async fn attach_rejects_excessive_budgets_and_limits_before_business() {
    let offer = offer();
    let mut peer = accepted(&offer);
    peer.replication_budget_bytes_per_second += 1;
    assert!(matches!(
        attach(&offer, &peer, 0).await,
        Err(PathAdmissionError::InvalidSessionAttach)
    ));
    peer.ready.max_frame_payload = ProtocolLimits::HARD_MAX_FRAME_PAYLOAD as u64 + 1;
    assert!(matches!(
        attach(&offer, &peer, 0).await,
        Err(PathAdmissionError::ReadyLimitsExceedLocal)
    ));
}

#[tokio::test]
async fn attach_rejects_invalid_logical_role_names() {
    let mut offer = offer();
    let peer = accepted(&offer);
    offer.egress_id = b"bad/egress".to_vec();
    assert!(matches!(
        attach(&offer, &peer, 0).await,
        Err(PathAdmissionError::InvalidIdentity)
    ));
    offer.egress_id = b"test-egress".to_vec();
    offer.ingress_id = Vec::new();
    assert!(matches!(
        attach(&offer, &peer, 0).await,
        Err(PathAdmissionError::InvalidIdentity)
    ));
}
