use kvp_ha_lab::{Error, LabCluster, Node};

fn exclusive(cluster: &LabCluster) {
    assert!(!(cluster.active(Node::A) && cluster.active(Node::B)));
}

#[test]
fn failure_fence_failover_address_and_old_restart() {
    let mut c = LabCluster::new();
    c.acquire(Node::A).unwrap();
    assert_eq!(c.endpoint(), Some("192.0.2.10"));
    c.set_node(Node::A, false, false);
    let old_epoch = c.term();
    c.acquire(Node::B).unwrap();
    assert!(!c.access_accepts(Node::A, old_epoch));
    assert!(c.access_accepts(Node::B, c.term()));
    assert_eq!(c.endpoint(), Some("192.0.2.11"));
    assert!(c.isolated(Node::A));
    assert_eq!(c.term(), 2);
    c.restart(Node::A);
    assert!(!c.active(Node::A));
    assert!(!c.access_accepts(Node::A, old_epoch));
    exclusive(&c);
    let events = c.events();
    assert!(
        events
            .iter()
            .position(|e| e.kind == "fence_effect_verified")
            .unwrap()
            < events.iter().rposition(|e| e.kind == "acquired").unwrap()
    );
}

#[test]
fn partition_frozen_owner_requires_external_effect() {
    let mut c = LabCluster::new();
    c.acquire(Node::A).unwrap();
    c.set_node(Node::A, true, true);
    c.set_links(false, false, true);
    c.reconcile();
    assert!(c.active(Node::A)); // freeze prevents self-stop
    let old_epoch = c.term();
    assert!(c.access_accepts(Node::A, old_epoch));
    c.set_fence(true, false); // command acknowledged but isolation did not happen
    assert_eq!(c.acquire(Node::B), Err(Error::FenceUnverified));
    assert_eq!(c.owner(), Some(Node::A));
    assert!(c.access_accepts(Node::A, old_epoch));
    assert!(!c.active(Node::B));
    c.set_fence(false, true);
    assert_eq!(c.acquire(Node::B), Err(Error::FenceUnavailable));
    c.set_fence(true, true);
    c.acquire(Node::B).unwrap();
    assert!(c.isolated(Node::A));
    assert!(!c.access_accepts(Node::A, old_epoch));
    exclusive(&c);
    c.restart(Node::A);
    assert!(!c.access_accepts(Node::A, old_epoch));
    c.set_links(true, true, true);
    assert!(!c.active(Node::A));
    exclusive(&c);
}

#[test]
fn quorum_loss_stops_responsive_owner_and_minorities_cannot_acquire() {
    let mut c = LabCluster::new();
    c.acquire(Node::A).unwrap();
    c.set_links(false, false, true);
    c.reconcile();
    assert!(!c.active(Node::A));
    assert_eq!(c.endpoint(), None);
    assert_eq!(c.acquire(Node::A), Err(Error::NoQuorum));
    c.acquire(Node::B).unwrap();
    exclusive(&c);
}

#[test]
fn witness_loss_and_total_quorum_loss() {
    let mut c = LabCluster::new();
    c.set_witness(false);
    c.acquire(Node::A).unwrap(); // two servers still form a majority
    c.set_links(false, false, false);
    c.reconcile();
    assert!(!c.active(Node::A));
    assert_eq!(c.acquire(Node::B), Err(Error::NoQuorum));
    assert_eq!(c.term(), 1);
}

#[test]
fn ownership_returns_only_after_new_fence_and_new_election() {
    let mut c = LabCluster::new();
    c.acquire(Node::A).unwrap();
    c.acquire(Node::B).unwrap();
    c.restart(Node::A);
    assert!(!c.active(Node::A));
    c.acquire(Node::A).unwrap();
    assert!(c.isolated(Node::B));
    assert!(c.active(Node::A));
    assert_eq!(c.term(), 3);
    exclusive(&c);
}

#[test]
fn same_owner_recovery_requires_verified_fencing_before_rotating_epoch() {
    let mut c = LabCluster::new();
    c.acquire(Node::A).unwrap();
    let old_epoch = c.term();
    c.restart(Node::A);
    c.set_fence(false, true);
    assert_eq!(c.acquire(Node::A), Err(Error::FenceUnavailable));
    assert_eq!(c.term(), old_epoch);
    assert!(!c.active(Node::A));
    c.set_fence(true, false);
    assert_eq!(c.acquire(Node::A), Err(Error::FenceUnverified));
    assert_eq!(c.term(), old_epoch);
    c.set_fence(true, true);
    c.acquire(Node::A).unwrap();
    assert_eq!(c.term(), old_epoch + 1);
    assert!(!c.access_accepts(Node::A, old_epoch));
    assert!(c.active(Node::A));
}

#[test]
fn all_partition_and_fence_combinations_remain_exclusive() {
    for between in [false, true] {
        for wa in [false, true] {
            for wb in [false, true] {
                for available in [false, true] {
                    for effective in [false, true] {
                        let mut c = LabCluster::new();
                        c.acquire(Node::A).unwrap();
                        c.set_node(Node::A, true, true);
                        c.set_links(between, wa, wb);
                        c.set_fence(available, effective);
                        let _ = c.acquire(Node::B);
                        exclusive(&c);
                    }
                }
            }
        }
    }
}
