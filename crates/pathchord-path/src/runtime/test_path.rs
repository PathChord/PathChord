//! Inject failures at the v2 record boundary after authentication. TLS identity
//! and resumption are exercised against the real handshake in tls_profile.
use super::*;
use crate::{PathAdmissionOutcome, TlsAttach, TlsRecordStream};
use pathchord_core::PathReady;

pub(super) struct TestPath<S> {
    pub(super) admission: TlsPathAdmission,
    pub(super) records: TlsRecordStream<S>,
}

impl<S: SessionStream + 'static> TestPath<S> {
    pub(super) fn session_id(&self) -> SessionId {
        self.admission.session_id
    }

    pub(super) fn path_id(&self) -> PathId {
        self.admission.path_id
    }

    pub(super) fn limits(&self) -> &PathReady {
        &self.admission.ready
    }

    pub(super) fn into_path(self) -> ErasedAdmittedPath {
        ErasedAdmittedPath::from_tls(
            Box::new(self.records.into_inner()),
            self.admission,
            None,
            Vec::new(),
        )
    }
}

pub(super) fn attachment() -> TlsAttach {
    TlsAttach {
        ingress_id: b"runtime-ingress".to_vec(),
        egress_id: b"runtime-egress".to_vec(),
        session_id: SessionId::new(0x1234),
        path_id: PathId::new(0x5678),
        capabilities: CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION,
        replication_budget_bytes_per_second: 8 * 1024 * 1024,
    }
}

pub(super) async fn admit_duplex_pair<I: SessionStream, E: SessionStream>(
    attach: TlsAttach,
    (client, server): (I, E),
) -> (TestPath<I>, TestPath<E>) {
    let limits = ProtocolLimits::default();
    let mut client = TlsRecordStream::new(client, limits);
    let mut server = TlsRecordStream::new(server, limits);
    let (ingress, egress) = tokio::join!(
        async {
            attach.send(&mut client, limits).await.unwrap();
            let PathAdmissionOutcome::Ready(admission) = attach
                .receive_ready(&mut client, limits, attach.capabilities, 2)
                .await
                .unwrap()
            else {
                panic!("test Path rejected")
            };
            TestPath {
                admission,
                records: client,
            }
        },
        async {
            let request = TlsAttach::receive(&mut server, limits, None).await.unwrap();
            let admission = TlsPathAdmission {
                session_id: request.session_id,
                path_id: request.path_id,
                ready: PathReady {
                    max_frame_payload: 4096,
                    max_control_payload: 1024,
                    max_session_buffering: 64 * 1024,
                },
                capabilities: request.capabilities,
                replication_budget_bytes_per_second: request.replication_budget_bytes_per_second,
                limits,
                next_frame_seq: 2,
            };
            request
                .send_ready(&mut server, &admission, 3)
                .await
                .unwrap();
            TestPath {
                admission,
                records: server,
            }
        }
    );
    (ingress, egress)
}

impl IngressSessionHandle {
    pub(super) fn start_test<S: SessionStream + 'static>(
        path: TestPath<S>,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_inner(path.into_path(), None, None, None)
    }

    pub(super) async fn add_test_path<S: SessionStream + 'static>(
        &self,
        path: TestPath<S>,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError> {
        enqueue_path(&self.commands, path.into_path(), observation).await
    }
}

impl EgressSessionController {
    pub(super) async fn add_test_path<S: SessionStream + 'static>(
        &self,
        path: TestPath<S>,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError> {
        enqueue_path(&self.commands, path.into_path(), observation).await
    }
}

impl EgressSessionHandle {
    pub(super) fn start_test<S: SessionStream + 'static, F: EgressStreamFactory>(
        path: TestPath<S>,
        factory: F,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_test_with_status(path, factory, EgressStatusConfig::default())
    }

    pub(super) fn start_test_with_status<S: SessionStream + 'static, F: EgressStreamFactory>(
        path: TestPath<S>,
        factory: F,
        status: EgressStatusConfig,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_test_inner(path, factory, None, status, None, None, None)
    }

    pub(super) fn start_test_with_udp<
        S: SessionStream + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    >(
        path: TestPath<S>,
        factory: F,
        udp: U,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_test_inner(
            path,
            factory,
            Some(Arc::new(udp)),
            EgressStatusConfig::default(),
            None,
            None,
            None,
        )
    }

    pub(super) fn start_test_inner<S: SessionStream + 'static, F: EgressStreamFactory>(
        path: TestPath<S>,
        factory: F,
        udp_factory: Option<Arc<dyn UdpTargetFactory>>,
        status: EgressStatusConfig,
        provider: Option<Arc<dyn EgressStatusProvider>>,
        target_open_slots: Option<Arc<Semaphore>>,
        diagnostics: Option<SessionDiagnostics>,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_records(
            path.into_path(),
            factory,
            udp_factory,
            status,
            provider,
            target_open_slots,
            diagnostics,
            None,
        )
    }
}

pub(super) async fn run_egress_session<S: SessionStream + 'static, F: EgressStreamFactory>(
    path: TestPath<S>,
    factory: F,
) -> Result<SessionSnapshot, SessionRuntimeError> {
    EgressSessionHandle::start_test(path, factory)?.wait().await
}
