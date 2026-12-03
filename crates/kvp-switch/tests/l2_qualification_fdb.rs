use kvp_switch::{Error, Hub, Limits, Port, PortKind};

const CLIENT: [u8; 6] = [2, 0xaa, 0, 0, 0, 1];
const PEER: [u8; 6] = [2, 0xaa, 0, 0, 0, 2];

fn frame(source: [u8; 6], destination: [u8; 6]) -> Vec<u8> {
    let mut result = vec![0; 60];
    result[..6].copy_from_slice(&destination);
    result[6..12].copy_from_slice(&source);
    result[12..14].copy_from_slice(&[8, 6]);
    result
}

fn hub(capacity: usize) -> Hub {
    let mut hub = Hub::new(Limits {
        max_fdb: capacity,
        ..Limits::default()
    });
    let mut client = Port::access(PortKind::Client, 7);
    client.allowed_sources = Some([CLIENT].into_iter().collect());
    client.frames_per_second = 1;
    client.max_unicast_frames_per_second = Some(2);
    hub.attach_port(1, client).unwrap();
    hub.attach_port(2, Port::access(PortKind::Client, 7))
        .unwrap();
    hub.attach_port(3, Port::access(PortKind::Client, 8))
        .unwrap();
    hub.attach_port(9, Port::access(PortKind::Bridge, 7))
        .unwrap();
    hub.reserve_mac(7, CLIENT, 1).unwrap();
    hub.reserve_mac(7, PEER, 2).unwrap();
    hub.allow(1, 2).unwrap();
    hub.allow(1, 3).unwrap();
    hub
}

fn fill(hub: &mut Hub, count: u32) -> u64 {
    for i in 0..count {
        let mac = [2, 0x10, (i >> 16) as u8, (i >> 8) as u8, i as u8, 1];
        assert!(hub
            .forward(9, &frame(mac, [255; 6]), u64::from(i) * 2)
            .is_ok());
    }
    u64::from(count) * 2
}

#[test]
fn reserved_l2_source_survives_default_fdb_saturation() {
    let mut baseline = hub(4096);
    assert_eq!(
        baseline.forward(1, &frame(CLIENT, PEER), 0).unwrap().len(),
        1
    );
    let mut saturated = hub(4096);
    let now = fill(&mut saturated, 4096);
    assert_eq!(saturated.fdb().len(), 4096);
    let deliveries = saturated.forward(1, &frame(CLIENT, PEER), now).unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].port, 2);
    assert_eq!(
        saturated.fdb().len(),
        4096,
        "no eviction or fabricated FDB entry"
    );
    assert!(saturated.fdb().iter().all(|entry| entry.mac != CLIENT));
}

#[test]
fn saturation_does_not_authorize_unreserved_or_spoofed_sources() {
    let mut h = hub(1);
    let now = fill(&mut h, 1);
    assert_eq!(
        h.forward(9, &frame([2, 0x20, 0, 0, 0, 1], PEER), now),
        Err(Error::FdbFull)
    );
    assert_eq!(
        h.forward(9, &frame(CLIENT, PEER), now),
        Err(Error::MacSpoof)
    );
    assert_eq!(
        h.forward(1, &frame(PEER, CLIENT), now),
        Err(Error::MacSpoof)
    );
    assert_eq!(
        h.forward(3, &frame(CLIENT, PEER), now),
        Err(Error::FdbFull),
        "reservation is VLAN-scoped"
    );
    assert_eq!(h.fdb().len(), 1);
}

#[test]
fn broadcast_stays_within_vlan_and_acl_while_saturated() {
    let mut h = hub(1);
    let now = fill(&mut h, 1);
    let destinations = h.forward(1, &frame(CLIENT, [255; 6]), now).unwrap();
    assert_eq!(
        destinations.iter().map(|d| d.port).collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(h.fdb().len(), 1);
}

#[test]
fn learning_resumes_after_dynamic_entries_age_out() {
    let mut h = hub(1);
    fill(&mut h, 1);
    assert_eq!(
        h.forward(1, &frame(CLIENT, PEER), 300_000).unwrap().len(),
        1
    );
    assert_eq!(h.fdb().len(), 1);
    assert_eq!(h.fdb()[0].mac, CLIENT);
}

#[test]
fn saturated_fdb_preserves_vlan_acl_and_both_rate_limits() {
    let mut h = hub(1);
    let now = fill(&mut h, 1);
    let mut tagged = frame(CLIENT, PEER);
    tagged.splice(12..12, [0x81, 0x00, 0, 8]);
    assert_eq!(h.forward(1, &tagged, now), Err(Error::VlanDenied));
    let routed = h.forward(1, &frame(CLIENT, PEER), now).unwrap();
    assert_eq!(routed.iter().map(|x| x.port).collect::<Vec<_>>(), vec![2]);
    assert_eq!(h.forward(1, &frame(CLIENT, PEER), now).unwrap().len(), 1);
    assert_eq!(
        h.forward(1, &frame(CLIENT, PEER), now),
        Err(Error::RateLimited)
    );
    h.deny(1, 2);
    assert!(h.forward(1, &frame(CLIENT, PEER), now).unwrap().is_empty());
    assert_eq!(
        h.forward(1, &frame(CLIENT, PEER), now),
        Err(Error::RateLimited)
    );
    assert_eq!(h.stats().rate_limited, 2);
}

#[test]
fn reserved_source_is_still_learned_when_capacity_exists() {
    let mut h = hub(2);
    assert_eq!(h.forward(1, &frame(CLIENT, PEER), 0).unwrap().len(), 1);
    assert!(h
        .fdb()
        .iter()
        .any(|entry| entry.mac == CLIENT && entry.port == 1));
    assert_eq!(h.forget_port(1), Ok(1));
}
