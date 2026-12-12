//! Offline cost of admitted, known unicast in the actual kvp-switch Hub.
//! The logical quota clock is frozen within one window. Wall time is only
//! used for the cost measurement, never for a network throughput estimate.
use kvp_switch::{Error, Hub, Limits, Port, PortKind};
use std::hint::black_box;
use std::time::Instant;

const CLIENT: u32 = 1;
const BRIDGE: u32 = 2;
const VLAN: u16 = 7;
const TRIAL_FRAMES: usize = 10_000;
const PASSES: usize = 5;

fn ethernet(source: u16, destination: u16, size: usize) -> Vec<u8> {
    let mut frame = vec![0x5a; size];
    frame[..6].copy_from_slice(&mac(destination));
    frame[6..12].copy_from_slice(&mac(source));
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame
}

fn mac(id: u16) -> [u8; 6] {
    let [hi, lo] = id.to_be_bytes();
    [2, 0, 0, 0, hi, lo]
}

fn fixture(ports: u32, learned: u16, quota: Option<u32>) -> Hub {
    let mut hub = Hub::new(Limits::default());
    let mut client = Port::access(PortKind::Client, VLAN);
    client.max_unicast_frames_per_second = quota;
    client.unicast_quota_bridge_only = true;
    let mut bridge = Port::access(PortKind::Bridge, VLAN);
    bridge.max_unicast_frames_per_second = quota;
    hub.attach_port(CLIENT, client).unwrap();
    hub.attach_port(BRIDGE, bridge).unwrap();
    for port in 3..=ports {
        hub.attach_port(port, Port::access(PortKind::Client, VLAN))
            .unwrap();
    }
    hub.allow(CLIENT, BRIDGE).unwrap();
    hub.allow(BRIDGE, CLIENT).unwrap();
    hub.reserve_mac(VLAN, mac(1), CLIENT).unwrap();
    let deliveries = hub.forward(CLIENT, &ethernet(1, 2, 60), 0).unwrap();
    assert_eq!(deliveries.len(), 1);
    for id in 2..=learned {
        let deliveries = hub
            .forward_bridge(BRIDGE, &ethernet(id, 1, 60), 0, |p| p == CLIENT)
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].port, CLIENT);
    }
    assert_eq!(hub.fdb().len(), usize::from(learned));
    hub
}

fn verify_quota() {
    let up = ethernet(1, 2, 1514);
    let down = ethernet(2, 1, 1514);
    for quota in [None, Some(1200)] {
        let mut hub = fixture(2, 2, quota);
        let limit = quota.unwrap_or(1000);
        for _ in 0..limit {
            assert_eq!(hub.forward(CLIENT, &up, 1000).unwrap()[0].port, BRIDGE);
            assert_eq!(
                hub.forward_bridge(BRIDGE, &down, 1000, |p| p == CLIENT)
                    .unwrap()[0]
                    .port,
                CLIENT
            );
        }
        assert_eq!(hub.forward(CLIENT, &up, 1000), Err(Error::RateLimited));
        assert_eq!(
            hub.forward_bridge(BRIDGE, &down, 1000, |p| p == CLIENT),
            Err(Error::RateLimited)
        );
        assert_eq!(hub.stats().rate_limited, 2);
        assert_eq!(hub.forward(CLIENT, &up, 2000).unwrap()[0].port, BRIDGE);
        assert_eq!(
            hub.forward_bridge(BRIDGE, &down, 2000, |_| true).unwrap()[0].port,
            CLIENT
        );
    }
}

fn main() {
    verify_quota();
    let cases = [(2, 2), (64, 2), (128, 2), (2, 128), (2, 1024), (2, 4096)];
    println!("pass,ports,learned,frame_bytes,direction,frames,ns_per_frame");
    for pass in 1..=PASSES {
        for offset in 0..cases.len() {
            let (ports, learned) = cases[(offset + pass - 1) % cases.len()];
            let mut hub = fixture(ports, learned, Some(65_536));
            for size in [60, 1514] {
                for ingress in [CLIENT, BRIDGE] {
                    let (direction, frame, target) = match ingress {
                        CLIENT => ("client_bridge", ethernet(1, 2, size), BRIDGE),
                        _ => ("bridge_client", ethernet(2, 1, size), CLIENT),
                    };
                    let start = Instant::now();
                    for _ in 0..TRIAL_FRAMES {
                        let delivered = if ingress == CLIENT {
                            hub.forward(CLIENT, black_box(&frame), 1000)
                        } else {
                            hub.forward_bridge(BRIDGE, black_box(&frame), 1000, |p| p == CLIENT)
                        }
                        .unwrap();
                        assert_eq!(delivered.len(), 1);
                        assert_eq!(delivered[0].port, target);
                        assert_eq!(delivered[0].frame.len(), size);
                        black_box(delivered);
                    }
                    let ns = start.elapsed().as_nanos() as f64 / TRIAL_FRAMES as f64;
                    println!("{pass},{ports},{learned},{size},{direction},{TRIAL_FRAMES},{ns:.2}");
                }
            }
            assert_eq!(hub.stats().dropped, 0);
            assert_eq!(hub.fdb().len(), usize::from(learned));
        }
    }
}
