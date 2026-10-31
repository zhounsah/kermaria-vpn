use kvp_switch::{Fabric, FabricError, Limits, Port, PortKind};

fn frame(src: u8, dest: [u8; 6]) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&dest);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, src]);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame
}

#[test]
fn separate_organizations_can_reuse_names_ports_and_macs_without_leaks() {
    let mut fabric = Fabric::new(4);
    for org in ["org-a", "org-b"] {
        fabric
            .create_hub(org, org, "main", Limits::default())
            .unwrap();
        let hub = fabric.hub_mut(org, org, "main").unwrap();
        for id in [1, 2] {
            hub.attach_port(id, Port::access(PortKind::Client, 10))
                .unwrap();
        }
        hub.allow(1, 2).unwrap();
    }
    assert!(matches!(
        fabric.create_hub("org-a", "org-a", "main", Limits::default()),
        Err(FabricError::DuplicateHub)
    ));
    let result = fabric
        .hub_mut("org-a", "org-a", "main")
        .unwrap()
        .forward(1, &frame(1, [255; 6]), 1)
        .unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].port, 2);
    assert_eq!(fabric.hub("org-a", "org-a", "main").unwrap().fdb().len(), 1);
    assert!(fabric
        .hub("org-b", "org-b", "main")
        .unwrap()
        .fdb()
        .is_empty());
    // A forged cross-organization target is rejected before any frame reaches a hub.
    assert!(matches!(
        fabric.hub_mut("org-a", "org-b", "main"),
        Err(FabricError::OrganizationDenied)
    ));
    assert!(matches!(
        fabric.hub("org-a", "org-b", "nonexistent"),
        Err(FabricError::OrganizationDenied)
    ));
    assert!(matches!(
        fabric.create_hub("org-a", "org-b", "other", Limits::default()),
        Err(FabricError::OrganizationDenied)
    ));
    let second = fabric
        .hub_mut("org-b", "org-b", "main")
        .unwrap()
        .forward(1, &frame(1, [255; 6]), 2)
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(fabric.hub("org-b", "org-b", "main").unwrap().fdb().len(), 1);
}

#[test]
fn ids_are_bounded_and_registry_has_capacity() {
    let mut fabric = Fabric::new(1);
    for invalid in ["", "../other", "org/other", "é"] {
        assert!(matches!(
            fabric.create_hub(invalid, invalid, "main", Limits::default()),
            Err(FabricError::InvalidIdentifier)
        ));
    }
    assert!(matches!(
        fabric.create_hub("a", "a", &"x".repeat(65), Limits::default()),
        Err(FabricError::InvalidIdentifier)
    ));
    fabric
        .create_hub("a", "a", "main", Limits::default())
        .unwrap();
    assert!(matches!(
        fabric.create_hub("b", "b", "main", Limits::default()),
        Err(FabricError::HubLimit)
    ));
}

#[test]
fn remove_empty_hub_checks_organization_and_attached_ports() {
    let mut fabric = Fabric::new(2);
    fabric
        .create_hub("org-a", "org-a", "hub", Limits::default())
        .unwrap();
    assert_eq!(
        fabric.remove_empty_hub("org-b", "org-a", "hub"),
        Err(FabricError::OrganizationDenied)
    );
    let hub = fabric.hub_mut("org-a", "org-a", "hub").unwrap();
    hub.attach_port(1, Port::access(PortKind::Client, 10))
        .unwrap();
    assert_eq!(
        fabric.remove_empty_hub("org-a", "org-a", "hub"),
        Err(FabricError::HubNotEmpty)
    );
    fabric
        .hub_mut("org-a", "org-a", "hub")
        .unwrap()
        .detach_port(1)
        .unwrap();
    assert_eq!(fabric.remove_empty_hub("org-a", "org-a", "hub"), Ok(()));
}
