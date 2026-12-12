use std::net::UdpSocket;

fn main() {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP echo bind");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("UDP echo timeout");
    println!("{}", socket.local_addr().unwrap().port());
    let mut buffer = [0_u8; 2048];
    let (length, peer) = socket.recv_from(&mut buffer).expect("UDP echo receive");
    socket
        .send_to(&buffer[..length], peer)
        .expect("UDP echo response");
}
