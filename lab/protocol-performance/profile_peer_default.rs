use kvp_switch::{Hub, Limits, Port, PortKind};
use std::hint::black_box;
use std::time::Instant;

fn mac(id: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, id]
}

fn submit(hub: &mut Hub, frame: &[u8], now_ms: u64) -> usize {
    #[cfg(peer_quota)]
    {
        let deliver = hub
            .forward_peer(1, frame, now_ms, [17; 16], |port| match port {
                1 => Some([17; 16]),
                2 => Some([23; 16]),
                _ => None,
            })
            .unwrap();
        assert_eq!(deliver[0].port, 2);
        black_box(deliver).len()
    }
    #[cfg(not(peer_quota))]
    {
        let deliver = hub.forward(1, frame, now_ms).unwrap();
        assert_eq!(deliver[0].port, 2);
        black_box(deliver).len()
    }
}

fn main() {
    let candidate = cfg!(peer_quota);
    println!("candidate,pass,frames,ns_per_frame");
    let mut hub = Hub::new(Limits::default());
    for id in 1..=2 {
        let mut port = Port::access(PortKind::Client, 7);
        port.allowed_sources = Some([mac(id)].into_iter().collect());
        hub.attach_port(id.into(), port).unwrap();
        hub.reserve_mac(7, mac(id), id.into()).unwrap();
    }
    hub.allow(1, 2).unwrap();
    let mut frame = vec![0x21; 1514];
    frame[..6].copy_from_slice(&mac(2));
    frame[6..12].copy_from_slice(&mac(1));
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    let mut now_ms = 1;
    for pass in 0..=7 {
        let begin = Instant::now();
        for _ in 0..250 {
            for _ in 0..800 {
                assert_eq!(submit(&mut hub, black_box(&frame), now_ms), 1);
            }
            now_ms += 1000;
        }
        let ns = begin.elapsed().as_secs_f64() * 1e9 / 200_000.0;
        if pass > 0 {
            println!("{candidate},{pass},200000,{ns:.3}");
        }
    }
}
