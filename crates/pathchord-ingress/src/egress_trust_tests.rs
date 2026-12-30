use super::super::{
    IngressDataPlaneConfig, PathTlsCredentials, PathTlsMode, PathTlsPins, ProtocolLimits,
    TlsAttach, TlsPathAdmission, TlsRecordStream, test_identity,
};
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pathchord_path::{SessionTicketStore, accept_path_tls};
use pathchord_peer_trust::Entry;
use pathchord_policy::{EgressId, Generation, KubeConfig, ValidatedPolicySnapshot};
use std::path::PathBuf;
use tokio::{net::TcpListener, time::timeout};

const A: &str = "00000000-0000-4000-8000-000000000001";
const B: &str = "00000000-0000-4000-8000-000000000002";
const EPOCH: &str = "00000000-0000-4000-8000-000000000003";
struct Db(PathBuf);
impl Db {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "pathchord-egress-trust-{:032x}.db",
            super::super::random_u128().unwrap()
        )))
    }
}
impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn peer() -> String {
    EgressId::new("exit").as_str().to_owned()
}
fn plane(
    db: &Db,
    generated: bool,
    ingress: PathTlsCredentials,
    port: u16,
    primary: Fingerprint,
    next: Fingerprint,
) -> IngressDataPlane {
    let profile = include_str!("../../../examples/ingress-egress.yaml").replace(
        "REPLACE_WITH_EGRESS_PUBLIC_KEY",
        &URL_SAFE_NO_PAD.encode(primary),
    );
    let mut config = KubeConfig::from_documents([profile.as_str()])
        .unwrap()
        .into_policy_config()
        .unwrap();
    config.egresses[0].next_public_key = Some(URL_SAFE_NO_PAD.encode(next));
    config.egresses[0].endpoints.truncate(1);
    config.egresses[0].endpoints[0].port = port;
    let generated = if generated {
        BTreeSet::from([peer()])
    } else {
        BTreeSet::new()
    };
    let snapshot = ValidatedPolicySnapshot::new(Generation::new(1), config).unwrap();
    IngressDataPlane::new(IngressDataPlaneConfig::new("mobile", ingress, snapshot))
        .unwrap()
        .with_egress_trust(&db.0, &generated)
        .unwrap()
}
fn entry(source: &str, revision: u64, key: Fingerprint, action: Action) -> Entry {
    Entry {
        source: source.into(),
        epoch: EPOCH.into(),
        revision,
        peer: peer(),
        target: "mobile".into(),
        role: Role::Egress,
        fingerprint: key,
        action,
        expires_at_ms: None,
    }
}
async fn change(
    plane: &IngressDataPlane,
    operation: EgressTrustChange<'_>,
) -> Result<EgressTrustOutcome> {
    plane
        .update_egress_trust(plane.egress_trust_generation().unwrap(), operation)
        .await
}
async fn apply(plane: &IngressDataPlane, e: Entry) -> Result<EgressTrustOutcome> {
    let approval = e.confirm(e.preview().unwrap()).unwrap();
    change(plane, EgressTrustChange::Directory(&approval)).await
}
async fn rotate(
    plane: &IngressDataPlane,
    prior: &PathTlsCredentials,
    revision: u64,
    next: Fingerprint,
) -> Result<EgressTrustOutcome> {
    let old = prior.fingerprint().unwrap();
    let rotation = entry(A, revision, next, Action::Rotate { prior: old });
    let (key, signature) = prior.prove_rotation(&rotation).unwrap();
    let proof = PathTlsPins::from_fingerprints([old])
        .verify_rotation(&rotation, &key, &signature)
        .unwrap();
    let approval = rotation
        .confirm_rotation(rotation.preview().unwrap(), proof)
        .unwrap();
    change(plane, EgressTrustChange::Directory(&approval)).await
}
fn keys(plane: &IngressDataPlane) -> Vec<Fingerprint> {
    plane.eligible_egress_keys(&peer()).unwrap()
}

#[tokio::test]
async fn local_yaml_and_generated_keys_keep_separate_eligibility_after_localization_and_restart() {
    let db = Db::new();
    let prior = test_identity();
    let (primary, next) = (prior.fingerprint().unwrap(), [2; 32]);
    let local = plane(&db, false, test_identity(), 9443, primary, next);
    assert_eq!(keys(&local), [primary, next]);
    let generation = local.egress_trust_generation().unwrap();
    change(
        &local,
        EgressTrustChange::Disable {
            peer: &peer(),
            key: next,
            disabled: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(keys(&local), [primary]);
    assert_eq!(
        local
            .update_egress_trust(generation, EgressTrustChange::Revoke { peer: &peer() })
            .await,
        Err(Error::Stale)
    );
    change(
        &local,
        EgressTrustChange::Disable {
            peer: &peer(),
            key: next,
            disabled: false,
        },
    )
    .await
    .unwrap();
    change(
        &local,
        EgressTrustChange::Generated(&BTreeSet::from([peer()])),
    )
    .await
    .unwrap();
    assert!(keys(&local).is_empty());
    drop(local);

    // Localized or missing provenance in YAML cannot turn an old sync
    // descriptor into two permanent local enrollments.
    let synced = plane(&db, false, test_identity(), 9443, primary, next);
    assert!(keys(&synced).is_empty());
    let mut wrong = entry(A, 1, primary, Action::Add);
    wrong.target = "different".into();
    assert_eq!(apply(&synced, wrong).await, Err(Error::Identity));
    apply(&synced, entry(A, 1, primary, Action::Add))
        .await
        .unwrap();
    assert_eq!(keys(&synced), [primary]);
    apply(&synced, entry(B, 1, primary, Action::Add))
        .await
        .unwrap();
    change(
        &synced,
        EgressTrustChange::RemoveSource {
            peer: &peer(),
            key: primary,
            source: A,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        apply(&synced, entry(A, 1, primary, Action::Add)).await,
        Err(Error::Stale)
    );
    assert_eq!(keys(&synced), [primary]);
    change(&synced, EgressTrustChange::Detach(B)).await.unwrap();
    assert!(keys(&synced).is_empty());
    apply(&synced, entry(A, 2, primary, Action::Add))
        .await
        .unwrap();
    assert_eq!(
        apply(&synced, entry(A, 3, next, Action::Add)).await,
        Err(Error::Conflict)
    );
    rotate(&synced, &prior, 3, next).await.unwrap();
    assert_eq!(keys(&synced), [primary, next]);
    change(
        &synced,
        EgressTrustChange::RevokeKey {
            peer: &peer(),
            key: primary,
        },
    )
    .await
    .unwrap();
    assert_eq!(keys(&synced), [next]);
    assert_eq!(rotate(&synced, &prior, 4, next).await, Err(Error::Conflict));
    drop(synced);

    let restored = plane(&db, false, test_identity(), 9443, primary, next);
    assert_eq!(keys(&restored), [next]);
    assert_eq!(
        apply(&restored, entry(A, 5, primary, Action::Add)).await,
        Err(Error::Revoked)
    );
    assert_eq!(
        restored.egresses[&EgressId::new("exit")].public_key,
        URL_SAFE_NO_PAD.encode(primary)
    );
    change(&restored, EgressTrustChange::Revoke { peer: &peer() })
        .await
        .unwrap();
    assert!(keys(&restored).is_empty());
}

#[tokio::test]
async fn source_and_global_denials_override_configuration_without_revoking_unrelated_grants() {
    let db = Db::new();
    let (primary, next) = ([3; 32], [4; 32]);
    let local = plane(&db, false, test_identity(), 9443, primary, next);
    apply(&local, entry(A, 1, primary, Action::Add))
        .await
        .unwrap();
    apply(
        &local,
        entry(A, 2, primary, Action::Compromise { global: false }),
    )
    .await
    .unwrap();
    assert_eq!(keys(&local), [primary, next]);
    assert_eq!(
        apply(&local, entry(A, 3, primary, Action::Add)).await,
        Err(Error::Revoked)
    );
    apply(
        &local,
        entry(A, 2, primary, Action::Compromise { global: true }),
    )
    .await
    .unwrap();
    assert_eq!(keys(&local), [next]);
    drop(local);
    let local = plane(&db, false, test_identity(), 9443, primary, next);
    assert_eq!(keys(&local), [next]);
    assert_eq!(
        apply(&local, entry(B, 1, primary, Action::Add)).await,
        Err(Error::Revoked)
    );
    // An offline device can enforce a verified directory withdrawal before
    // an affected ordinary declaration is eligible for configuration reload.
    let pending = [5; 32];
    apply(
        &local,
        entry(B, 2, pending, Action::Compromise { global: true }),
    )
    .await
    .unwrap();
    drop(local);
    let reloaded = plane(&db, false, test_identity(), 9443, pending, next);
    assert_eq!(keys(&reloaded), [next]);
    change(
        &reloaded,
        EgressTrustChange::RevokeKey {
            peer: &peer(),
            key: next,
        },
    )
    .await
    .unwrap();
    assert!(keys(&reloaded).is_empty());
}

#[tokio::test]
async fn replacement_and_expired_grants_never_resurrect_a_compromised_fingerprint() {
    let db = Db::new();
    let (primary, next) = ([6; 32], [7; 32]);
    let plane = plane(&db, true, test_identity(), 9443, primary, next);
    let mut expired = entry(A, 1, primary, Action::Add);
    expired.expires_at_ms = Some(1);
    apply(&plane, expired).await.unwrap();
    assert!(keys(&plane).is_empty());
    apply(&plane, entry(A, 2, primary, Action::Add))
        .await
        .unwrap();
    apply(
        &plane,
        entry(A, 3, primary, Action::Compromise { global: true }),
    )
    .await
    .unwrap();
    apply(
        &plane,
        entry(A, 4, next, Action::Replace { prior: primary }),
    )
    .await
    .unwrap();
    assert_eq!(keys(&plane), [next]);
    apply(&plane, entry(A, 5, next, Action::Remove))
        .await
        .unwrap();
    assert!(keys(&plane).is_empty());
}

#[tokio::test]
async fn actual_tls_fingerprint_controls_live_session_and_resumption_tickets() {
    for use_next in [false, true] {
        let db = Db::new();
        let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ingress = test_identity();
        let egress = test_identity();
        let actual = egress.fingerprint().unwrap();
        let other = test_identity();
        let alternate = other.fingerprint().unwrap();
        let (primary, next) = if use_next {
            (alternate, actual)
        } else {
            (actual, alternate)
        };
        let pins = Arc::new(PathTlsPins::from_fingerprints([ingress
            .fingerprint()
            .unwrap()]));
        let tickets = Arc::new(SessionTicketStore::new(1));
        let server = Arc::new(
            egress
                .server_config(pins, tickets.clone(), false, PathTlsMode::Bootstrap)
                .unwrap(),
        );
        let plane = plane(
            &db,
            true,
            ingress,
            address.local_addr().unwrap().port(),
            primary,
            next,
        );
        plane.bootstrap_paths().await;
        assert!(
            timeout(Duration::from_millis(25), address.accept())
                .await
                .is_err()
        );
        apply(&plane, entry(A, 1, primary, Action::Add))
            .await
            .unwrap();
        rotate(&plane, if use_next { &other } else { &egress }, 2, next)
            .await
            .unwrap();
        apply(&plane, entry(B, 1, actual, Action::Add))
            .await
            .unwrap();
        let accept = async {
            let (stream, _) = address.accept().await.unwrap();
            let (_, stream) = accept_path_tls(stream, server.clone(), server)
                .await
                .unwrap();
            let limits = ProtocolLimits::default();
            let mut records = TlsRecordStream::new(stream, limits);
            let request = TlsAttach::receive(&mut records, limits, None)
                .await
                .unwrap();
            assert!(tickets.open_session(request.session_id));
            let mut stream = records.into_inner();
            let tls = &mut stream.get_mut().1;
            tls.set_resumption_data(&request.session_id.to_be_bytes());
            assert!(tls.issue_tls13_ticket().unwrap());
            let mut records = TlsRecordStream::new(stream, limits);
            let admission = TlsPathAdmission {
                session_id: request.session_id,
                path_id: request.path_id,
                capabilities: request.capabilities,
                replication_budget_bytes_per_second: 0,
                limits,
                next_frame_seq: 2,
                ready: pathchord_core::PathReady {
                    max_frame_payload: 4096,
                    max_control_payload: 1024,
                    max_session_buffering: 65536,
                },
            };
            request
                .send_ready(&mut records, &admission, 1)
                .await
                .unwrap();
            records
        };
        let ((), _peer) = timeout(Duration::from_secs(5), async {
            tokio::join!(plane.bootstrap_paths(), accept)
        })
        .await
        .unwrap();
        let slot = &plane.sessions[&EgressId::new("exit")];
        let active = slot.session.lock().await.clone().unwrap();
        assert_eq!(active.fingerprint, actual);
        assert!(active.tls.tickets.can_recover());
        apply(&plane, entry(A, 3, actual, Action::Remove))
            .await
            .unwrap();
        change(
            &plane,
            EgressTrustChange::RevokeKey {
                peer: &peer(),
                key: alternate,
            },
        )
        .await
        .unwrap();
        assert!(!active.handle.admission_summary().closed);
        assert!(active.tls.tickets.can_recover());
        let result = change(&plane, EgressTrustChange::Detach(B)).await.unwrap();
        assert_eq!(result.closed, [peer()]);
        assert!(!active.tls.tickets.can_recover());
        assert!(slot.session.lock().await.is_none());
        timeout(Duration::from_secs(2), async {
            while !active.handle.admission_summary().closed {
                tokio::task::yield_now().await
            }
        })
        .await
        .unwrap();
        assert!(keys(&plane).is_empty());
    }
}

#[tokio::test]
async fn final_withdrawal_aborts_a_stalled_bootstrap_without_waiting_for_network_timeout() {
    let db = Db::new();
    let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = [1; 32];
    let plane = plane(
        &db,
        true,
        test_identity(),
        address.local_addr().unwrap().port(),
        primary,
        [2; 32],
    );
    apply(&plane, entry(A, 1, primary, Action::Add))
        .await
        .unwrap();
    let withdrawal = async {
        let (pending, _) = address.accept().await.unwrap();
        change(
            &plane,
            EgressTrustChange::RevokeKey {
                peer: &peer(),
                key: primary,
            },
        )
        .await
        .unwrap();
        // Hold the socket open until bootstrap exits via the grant watcher.
        pending
    };
    let ((), _pending) = timeout(Duration::from_secs(2), async {
        tokio::join!(plane.bootstrap_paths(), withdrawal)
    })
    .await
    .unwrap();
    assert!(
        plane.sessions[&EgressId::new("exit")]
            .session
            .lock()
            .await
            .is_none()
    );
    assert!(keys(&plane).is_empty());
}

#[tokio::test]
async fn explicit_local_grant_survives_detach_but_never_overrides_a_forced_block_or_denial() {
    let db = Db::new();
    let (primary, next) = ([1; 32], [2; 32]);
    let ingress = plane(&db, true, test_identity(), 9443, primary, next);
    change(
        &ingress,
        EgressTrustChange::EnrollLocal {
            peer: &peer(),
            key: primary,
        },
    )
    .await
    .unwrap();
    change(
        &ingress,
        EgressTrustChange::DisablePeer {
            peer: &peer(),
            disabled: true,
        },
    )
    .await
    .unwrap();
    apply(&ingress, entry(A, 1, primary, Action::Add))
        .await
        .unwrap();
    assert!(keys(&ingress).is_empty());
    change(&ingress, EgressTrustChange::Detach(A))
        .await
        .unwrap();
    change(
        &ingress,
        EgressTrustChange::DisablePeer {
            peer: &peer(),
            disabled: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(keys(&ingress), [primary]);
    change(
        &ingress,
        EgressTrustChange::RevokeKey {
            peer: &peer(),
            key: primary,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        change(
            &ingress,
            EgressTrustChange::EnrollLocal {
                peer: &peer(),
                key: primary
            }
        )
        .await,
        Err(Error::Revoked)
    );
    drop(ingress);
    let restored = plane(&db, false, test_identity(), 9443, primary, next);
    assert!(keys(&restored).is_empty());
}
