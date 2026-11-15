//! In-memory framing tests only: no TLS handshake, admission, or VPN.
use std::sync::Arc;
use kvp_transport_quic::{
    tls_tcp::Stream,
    transport::{Metrics, Receiver, Sender},
    Error,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;

fn sender() -> (Sender, DuplexStream, watch::Receiver<bool>, Arc<Metrics>) {
    let (local, peer) = tokio::io::duplex(4096);
    let stream: Stream = Box::new(local);
    let (_, write) = tokio::io::split(stream);
    let (closed, status) = watch::channel(false);
    let metrics = Arc::new(Metrics::default());
    (Sender::Tls(write, closed, metrics.clone()), peer, status, metrics)
}

fn receiver() -> (Receiver, DuplexStream, watch::Receiver<bool>, Arc<Metrics>) {
    let (local, peer) = tokio::io::duplex(4096);
    let stream: Stream = Box::new(local);
    let (read, _) = tokio::io::split(stream);
    let (closed, status) = watch::channel(false);
    let metrics = Arc::new(Metrics::default());
    (Receiver::Tls(read, closed, metrics.clone()), peer, status, metrics)
}

#[tokio::test]
async fn outgoing_bounds_and_wire_format() {
    let (mut tx, mut peer, status, metrics) = sender();
    for length in [0, 13, 1523, 65535] {
        assert!(matches!(tx.send_frame(&vec![0xa5; length]).await, Err(Error::FrameSize)), "length {length}");
        assert!(!*status.borrow());
        assert_eq!(metrics.snapshot(), [0, 0, 0, 0]);
    }
    // A valid frame immediately after the failures must start with its own header;
    // this also catches any bytes emitted for an invalid frame.
    for length in [14usize, 15, 1518, 1521, 1522] {
        let frame: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        tx.send_frame(&frame).await.unwrap();
        let mut wire = vec![0; length + 2];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..2], &(length as u16).to_be_bytes());
        assert_eq!(&wire[2..], frame.as_slice());
    }
    assert_eq!(metrics.snapshot(), [5, 0, 4590, 0]);
}

#[tokio::test]
async fn incoming_valid_bounds_and_wire_format() {
    let (mut rx, mut peer, status, metrics) = receiver();
    for length in [14usize, 15, 1518, 1521, 1522] {
        let frame: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        let header = (length as u16).to_be_bytes();
        peer.write_all(&header[..1]).await.unwrap();
        peer.write_all(&header[1..]).await.unwrap();
        peer.write_all(&frame).await.unwrap();
        assert_eq!(rx.receive_frame().await.unwrap(), frame);
    }
    assert!(!*status.borrow());
    assert_eq!(metrics.snapshot(), [0, 5, 0, 4590]);
}

#[tokio::test]
async fn incoming_invalid_lengths_close_the_codec() {
    for length in [0u16, 13, 1523, u16::MAX] {
        let (mut rx, mut peer, status, metrics) = receiver();
        peer.write_all(&length.to_be_bytes()).await.unwrap();
        assert!(matches!(rx.receive_frame().await, Err(Error::FrameSize)), "length {length}");
        assert!(*status.borrow());
        assert_eq!(metrics.snapshot(), [0, 0, 0, 0]);
        assert!(matches!(rx.receive_frame().await, Err(Error::Transport)));
    }
}
