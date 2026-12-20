//! Desktop source selection and failover use a process-local network owner.
#![cfg(target_os = "linux")]
use pathchord_transit::outbound::*;
use serde_json::json;
use std::{io, net::IpAddr, sync::Arc};

struct Host;
impl NetworkHost for Host {
    fn bind(&self, _: i32, _: u64) -> bool {
        true
    }
    fn source(&self, id: u64, ipv4: bool) -> io::Result<Option<IpAddr>> {
        assert!(ipv4);
        Ok(Some([127, 0, 0, id as u8].into()))
    }
    fn resolve(&self, _: &str, _: u64) -> io::Result<Vec<IpAddr>> {
        unreachable!()
    }
    fn persist(&self, _: u64, _: u64, _: bool) -> bool {
        unreachable!()
    }
}

#[tokio::test]
async fn uses_selected_tcp_and_udp_sources_and_promotes_remaining_link() {
    let mut plan = json!({"mode":"aggregate","generation":1,"primary":1,"cellular":2,
        "networks":[{"id":1,"kind":"other","metered":false,"roaming":false},{"id":2,"kind":"cellular","metered":false,"roaming":false}],
        "consent":true,"allowRoaming":false,"suppressCopies":false,"limit":null,"used":0,"epoch":1});
    let _guard = install_network(Arc::new(Host), &plan.to_string()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for id in [1, 2] {
        let _connection = with_network(id, connect_tcp(listener.local_addr().unwrap()))
            .await
            .unwrap();
        assert_eq!(
            listener.accept().await.unwrap().1.ip(),
            Host.source(id, true).unwrap().unwrap()
        );
    }
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    plan["networks"].as_array_mut().unwrap().remove(0);
    plan["generation"] = json!(2);
    assert!(network_changed(&plan.to_string()));
    assert_eq!(network_plan().unwrap().primary, Some(2));
    let socket = bind_udp("0.0.0.0:0").await.unwrap();
    socket.connect(sink.local_addr().unwrap()).await.unwrap();
    socket.send(b"ping").await.unwrap();
    assert_eq!(
        sink.recv_from(&mut [0; 8])
            .await
            .unwrap()
            .1
            .ip()
            .to_string(),
        "127.0.0.2"
    );
    assert!(with_network(1, bind_udp("0.0.0.0:0")).await.is_err());
}
