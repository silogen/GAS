use super::*;

#[test]
fn a_proxied_connection_ends_when_the_vsock_cannot_be_reached() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // The loopback CID and a port nothing listens on: refused, or no vsock here at all.
    assert!(vsock_connect(1, 1).is_err());
    assert!(proxy_one(tcp, 1, 1).is_err());
}
