use kvp_transport_quic::{
    datagram::{fragment, Reassembler},
    Error,
};
use std::time::{Duration, Instant};

#[test]
fn malformed_offsets_and_inconsistent_sizes_do_not_complete_or_corrupt_a_frame() {
    let now = Instant::now();
    let frame = vec![0x42; 1518];
    let packets = fragment(&frame, 9, 600).unwrap();
    let mut r = Reassembler::default();
    assert!(matches!(
        r.push(&packets[0][..16], now),
        Err(Error::Protocol)
    ));
    let mut offset = packets[0].clone();
    offset[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(matches!(r.push(&offset, now), Err(Error::Protocol)));
    let mut tiny = packets[0].clone();
    tiny[12..14].copy_from_slice(&13u16.to_be_bytes());
    assert!(matches!(r.push(&tiny, now), Err(Error::Protocol)));
    assert_eq!(r.push(&packets[0], now).unwrap(), None);
    let mut mismatch = packets[1].clone();
    mismatch[12..14].copy_from_slice(&1517u16.to_be_bytes());
    assert!(matches!(r.push(&mismatch, now), Err(Error::Protocol)));
    assert_eq!(r.push(&packets[1], now).unwrap(), None);
    assert_eq!(r.push(&packets[2], now).unwrap(), Some(frame));
}

#[test]
fn missing_fragment_expires_independently_and_frees_saturated_slots() {
    let start = Instant::now();
    let mut r = Reassembler::default();
    for id in 0..32 {
        r.push(&fragment(&[7; 1518], id, 600).unwrap()[0], start)
            .unwrap();
    }
    assert!(matches!(
        r.push(&fragment(&[7; 1518], 32, 600).unwrap()[0], start),
        Err(Error::DatagramQuota)
    ));
    r.expire(start + Duration::from_secs(2));
    let fresh = fragment(&[8; 1518], 32, 600).unwrap();
    assert_eq!(
        r.push(&fresh[0], start + Duration::from_secs(2)).unwrap(),
        None
    );
    assert_eq!(
        r.push(&fresh[1], start + Duration::from_secs(2)).unwrap(),
        None
    );
    assert_eq!(
        r.push(&fresh[2], start + Duration::from_secs(2)).unwrap(),
        Some(vec![8; 1518])
    );
}
