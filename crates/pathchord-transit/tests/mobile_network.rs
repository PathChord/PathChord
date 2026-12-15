//! Each Android process has one active VPN, so this fixture runs in its own executable.
#![cfg(unix)]
use pathchord_transit::outbound::*;
use serde_json::{Value, json};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
struct Host {
    bound: Mutex<Vec<u64>>,
    saved: Mutex<Vec<(u64, u64, bool)>>,
    next: Mutex<Option<String>>,
    persist_error: AtomicBool,
}
impl NetworkHost for Host {
    fn bind(&self, fd: i32, id: u64) -> bool {
        assert!(fd >= 0);
        self.bound.lock().unwrap().push(id);
        if let Some(change) = self.next.lock().unwrap().take() {
            assert!(network_changed(&change));
        }
        true
    }
    fn resolve(&self, _: &str, id: u64) -> io::Result<Vec<IpAddr>> {
        if let Some(change) = self.next.lock().unwrap().take() {
            assert!(network_changed(&change));
        }
        Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, id as u8))])
    }
    fn persist(&self, epoch: u64, used: u64, settle: bool) -> bool {
        if self.persist_error.load(Ordering::Acquire) {
            return false;
        }
        self.saved.lock().unwrap().push((epoch, used, settle));
        true
    }
}
fn plan(generation: u64, mode: &str) -> Value {
    json!({"generation":generation,"mode":mode,"primary":1,"cellular":2,
        "networks":[{"id":1,"kind":"wifi","metered":false,"roaming":false},
            {"id":2,"kind":"cellular","metered":true,"roaming":false}],
        "consent":mode!="system","allowRoaming":false,"suppressCopies":true,
        "limit":12,"used":0,"epoch":1})
}
fn usage() -> Value {
    serde_json::from_str(&network_usage()).unwrap()
}

#[tokio::test]
async fn mixed_transports_share_a_fail_closed_allowance_across_generations() {
    let host = Arc::new(Host::default());
    let guard = install_network(host.clone(), &plan(1, "cold").to_string()).unwrap();
    let mut updates = network_changes().unwrap();
    assert_eq!(network_plan().unwrap().cellular, None);
    assert!(with_network(2, bind_udp("127.0.0.1:0")).await.is_err());
    assert!(host.bound.lock().unwrap().is_empty());

    let change = |p: Value| assert!(network_changed(&p.to_string()));
    change(plan(2, "hot"));
    updates.changed().await.unwrap();
    let ips = with_network(2, lookup_host(("fixture.invalid", 443)))
        .await
        .unwrap();
    assert_eq!(
        ips.collect::<Vec<_>>(),
        vec!["127.0.0.2:443".parse::<std::net::SocketAddr>().unwrap()]
    );
    *host.next.lock().unwrap() = Some(plan(3, "cold").to_string());
    assert!(
        with_network(2, lookup_host(("fixture.invalid", 80)))
            .await
            .is_err()
    );
    change(plan(4, "aggregate"));
    *host.next.lock().unwrap() = Some(plan(5, "system").to_string());
    assert!(with_network(2, bind_udp("127.0.0.1:0")).await.is_err());
    change(plan(4, "aggregate"));
    assert_eq!(network_plan().unwrap().generation, 5);
    let mut roaming = plan(6, "hot");
    roaming["networks"][1]["roaming"] = true.into();
    change(roaming);
    assert_eq!(network_plan().unwrap().cellular, None);
    let mut revoked = plan(7, "aggregate");
    revoked["consent"] = false.into();
    change(revoked);
    assert_eq!(network_plan().unwrap().cellular, None);

    change(plan(8, "aggregate"));
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut tcp = with_network(2, connect_tcp(server.local_addr().unwrap()))
        .await
        .unwrap();
    let (mut remote, _) = server.accept().await.unwrap();
    tcp.write_all(b"ab").await.unwrap();
    let mut buf = [0; 2];
    remote.read_exact(&mut buf).await.unwrap();
    remote.write_all(b"cd").await.unwrap();
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"cd");
    assert_eq!(usage()["used"], 4);
    assert_eq!(host.saved.lock().unwrap().as_slice(), [(1, 12, false)]);

    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let make = || async {
        let s = with_network(2, bind_udp("127.0.0.1:0")).await.unwrap();
        s.connect(server.local_addr().unwrap()).await.unwrap();
        s
    };
    let a = make().await;
    let b = make().await;
    let (one, two) = tokio::join!(a.send(b"12345"), b.send(b"abcde"));
    assert_ne!(one.is_ok(), two.is_ok());
    let mut bytes = [0; 32];
    let (n, peer) = server.recv_from(&mut bytes).await.unwrap();
    assert_eq!(n, 5);
    server.send_to(b"overrun", peer).await.unwrap();
    let allowed = if one.is_ok() { &a } else { &b };
    assert_eq!(allowed.recv(&mut bytes).await.unwrap(), 7);
    assert!(tcp.write_all(b"x").await.is_err());
    assert!(usage()["blocked"].as_bool().unwrap());
    assert_eq!(usage()["used"], 16);
    assert_eq!(usage()["networks"][1]["sent"], 7);
    assert_eq!(usage()["networks"][1]["received"], 9);
    assert_eq!(network_plan().unwrap().primary, Some(1));
    assert_eq!(network_plan().unwrap().cellular, None);
    change(plan(9, "hot"));
    assert_eq!(usage()["used"], 16);

    let mut reset = plan(10, "hot");
    reset["epoch"] = 2.into();
    change(reset);
    assert!(allowed.send(b"old").await.is_err());
    assert_eq!(usage()["used"], 0);
    let next = make().await;
    host.persist_error.store(true, Ordering::Release);
    assert!(next.send(b"new").await.is_err());
    assert_eq!(usage()["reason"], "accounting_unavailable");
    drop(guard);
    assert!(network_plan().is_none());
}
