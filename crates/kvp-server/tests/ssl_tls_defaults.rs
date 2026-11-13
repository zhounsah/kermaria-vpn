use kvp_server::listeners::ListenerConfig;

#[test]
fn new_ssl_bootstrap_opens_only_the_requested_tcp_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let addresses = [
        "127.0.0.1:443".parse().unwrap(),
        "127.0.0.2:8443".parse().unwrap(),
    ];
    ListenerConfig::provision_ssl_tls(&path, &addresses, false).unwrap();
    let config: ListenerConfig = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config.validate(false).unwrap();
    assert_eq!(config.listeners.len(), 2);
    assert!(config
        .listeners
        .iter()
        .all(|x| x.enabled && x.transport == "tls_tcp"));
    assert_eq!(config.listeners[0].port, 443);
    assert_eq!(config.listeners[1].port, 8443);
}

#[test]
fn startup_never_replaces_an_administrators_existing_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let previous = br#"{"schema_version":1,"revision":9,"listeners":[{"id":"explicit-legacy","enabled":true,"type":"quic_udp","bind":"127.0.0.1","port":992,"certificate_ref":"configured"}]}"#;
    std::fs::write(&path, previous).unwrap();
    ListenerConfig::provision_ssl_tls(&path, &["127.0.0.1:443".parse().unwrap()], false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), previous);
}

#[test]
fn invalid_bootstrap_does_not_leave_a_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    for addresses in [
        vec![],
        vec!["0.0.0.0:443".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["127.0.0.1:443".parse().unwrap(); 2],
    ] {
        assert!(ListenerConfig::provision_ssl_tls(&path, &addresses, false).is_err());
        assert!(!path.exists());
    }
    assert!(ListenerConfig::provision_ssl_tls(
        std::path::Path::new("relative.json"),
        &["127.0.0.1:443".parse().unwrap()],
        false
    )
    .is_err());
}
