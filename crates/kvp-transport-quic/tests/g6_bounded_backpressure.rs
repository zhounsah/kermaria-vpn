//! Bounded stalled fixture only; no socket admission or VPN throughput claim.
use kvp_transport_quic::{tls_tcp::Stream, transport::{Metrics, Sender}};
use std::{sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, duplex, split}, sync::watch, time::timeout};

#[tokio::test]
async fn retained_bounded_stream_waits_cancels_and_closes() {
    let (local, mut retained) = duplex(64);
    let stream: Stream = Box::new(local);
    let (_, writer) = split(stream);
    let (closed, _) = watch::channel(false);
    let mut sender = Sender::Tls(writer, closed, Arc::new(Metrics::default()));
    let frame = vec![0x55; 1522];
    let pending = timeout(Duration::from_millis(200), sender.send_frame(&frame)).await;
    assert!(pending.is_err(), "the retained 64-byte stream must apply backpressure");
    // Cancelling a partially written frame makes the stream unusable; discard it.
    drop(sender);
    let mut drained = Vec::new();
    timeout(Duration::from_secs(2), retained.read_to_end(&mut drained)).await.unwrap().unwrap();
    assert_eq!(drained.len(), 64);
    assert_eq!(&drained[..2], &1522u16.to_be_bytes());
}
