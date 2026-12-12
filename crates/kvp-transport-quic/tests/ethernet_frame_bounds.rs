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

#[tokio::test]
async fn tls_sender_combines_header_and_payload_and_handles_short_writes() {
    use std::{io::{self, IoSlice}, pin::Pin, sync::Mutex, task::{Context, Poll}};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Default)]
    struct Capture { bytes: Vec<u8>, writes: usize, flushes: usize }
    struct Sink { limit: usize, capture: Arc<Mutex<Capture>> }
    impl AsyncRead for Sink {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Sink {
        fn is_write_vectored(&self) -> bool { true }
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(bytes)])
        }
        fn poll_write_vectored(self: Pin<&mut Self>, _: &mut Context<'_>, slices: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
            let mut capture = self.capture.lock().unwrap();
            capture.writes += 1;
            let mut total = 0;
            for bytes in slices {
                let count = bytes.len().min(self.limit - total);
                capture.bytes.extend_from_slice(&bytes[..count]);
                total += count;
            }
            Poll::Ready(Ok(total))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.capture.lock().unwrap().flushes += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let frame: Vec<u8> = (0..1522).map(|i| (i % 251) as u8).collect();
    let expected = [&1522u16.to_be_bytes()[..], &frame[..]].concat();
    for limit in [usize::MAX, 137, 2, 1, 0] {
        let capture = Arc::new(Mutex::new(Capture::default()));
        let stream: Stream = Box::new(Sink { limit, capture: capture.clone() });
        let (_, writer) = tokio::io::split(stream);
        let (closed, status) = watch::channel(false);
        let metrics = Arc::new(Metrics::default());
        let mut sender = Sender::Tls(writer, closed, metrics.clone());
        let outcome = sender.send_frame(&frame).await;
        let captured = capture.lock().unwrap();
        if limit == 0 {
            assert!(matches!(outcome, Err(Error::Transport)));
            assert!(*status.borrow());
            assert_eq!(metrics.snapshot(), [0; 4]);
            assert_eq!((captured.writes, captured.flushes), (1, 0));
        } else {
            outcome.unwrap();
            assert_eq!(captured.bytes, expected);
            assert_eq!(captured.writes, expected.len().div_ceil(limit));
            assert_eq!(captured.flushes, 1);
            assert_eq!(metrics.snapshot(), [1, 0, 1522, 0]);
        }
    }
}
