// Append to a scratch copy of ssl_tls_fabric.rs. Reuses its signed policy,
// server, TLS peer and WSS peer. Measures one outstanding frame per direction.
#[tokio::test]
async fn profile_tls_wss_receipt_windows() {
    use std::time::Instant;

    const COUNT: usize = 600;
    let f = Fixture::new();
    println!(
        "pass,transport,client_nodelay,direction,frame_bytes,frames,payload_bytes,ms,mbit_s,p95_us"
    );
    for pass in 1..=3 {
        let cases = ["tls", "wss", "wss-nodelay"];
        for i in 0..cases.len() {
            let mode = cases[(i + pass - 1) % cases.len()];
            let wss = mode != "tls";
            let (server, address) = start_server_mode(&f, verified(&f), wss).await;
            let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(server.run(async {
                let _ = shutdown.await;
            }));
            let mut peers = if wss {
                let a = WssPeer::connect(&f, address, 6, "lab").await;
                let b = WssPeer::connect(&f, address, 8, "lab").await;
                if mode == "wss-nodelay" {
                    a.ws.get_ref().get_ref().0.set_nodelay(true).unwrap();
                    b.ws.get_ref().get_ref().0.set_nodelay(true).unwrap();
                }
                MeasuredPeers::Wss(a, b)
            } else {
                let (atx, arx) = peer(&f, address, 6, "lab").await.split();
                let (btx, brx) = peer(&f, address, 8, "lab").await.split();
                MeasuredPeers::Tls(atx, arx, btx, brx)
            };
            for (sender, receiver) in [(1, 2), (2, 1)] {
                let mut samples = Vec::with_capacity(COUNT);
                let mut frame = ethernet(sender, receiver, 0x7e);
                frame.resize(1514, 0x7e);
                let started = Instant::now();
                tokio::time::timeout(Duration::from_secs(30), async {
                    for sequence in 0..COUNT {
                        frame[14..22].copy_from_slice(&(sequence as u64).to_be_bytes());
                        let sent = Instant::now();
                        match &mut peers {
                            MeasuredPeers::Wss(a, b) => {
                                let (tx, rx) = if sender == 1 { (a, b) } else { (b, a) };
                                tx.send(&frame).await;
                                assert_eq!(rx.frame().await, frame);
                            }
                            MeasuredPeers::Tls(atx, arx, btx, brx) => {
                                let (tx, rx) = if sender == 1 { (atx, brx) } else { (btx, arx) };
                                tx.send_frame(&frame).await.unwrap();
                                assert_eq!(rx.receive_frame().await.unwrap(), frame);
                            }
                        }
                        samples.push(sent.elapsed().as_secs_f64() * 1_000_000.0);
                    }
                })
                .await
                .expect("fabric measurement deadline");
                let elapsed = started.elapsed().as_secs_f64();
                samples.sort_by(f64::total_cmp);
                let p95 = samples[(samples.len() * 95).div_ceil(100) - 1];
                let payload = 1500 * COUNT;
                println!(
                    "{pass},{mode},{},{sender}-{receiver},1514,{COUNT},{payload},{:.3},{:.3},{p95:.3}",
                    if mode == "wss-nodelay" { "true" } else { "fixture-default" },
                    elapsed * 1000.0,
                    payload as f64 * 8.0 / elapsed / 1_000_000.0,
                );
            }
            drop(peers);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap();
        }
    }
}

enum MeasuredPeers {
    Wss(WssPeer, WssPeer),
    Tls(
        kvp_transport_quic::transport::Sender,
        kvp_transport_quic::transport::Receiver,
        kvp_transport_quic::transport::Sender,
        kvp_transport_quic::transport::Receiver,
    ),
}
