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

#[test]
fn wss_is_opt_in_and_shares_the_raw_tls_tcp_bind_namespace() {
    let mut config = ListenerConfig::ssl_tls(&["127.0.0.1:443".parse().unwrap()]);
    let mut extra = config.listeners[0].clone();
    extra.id = "data-websocket".into();
    extra.transport = "wss_data".into();
    config.listeners.push(extra);
    assert!(
        config.validate(false).is_err(),
        "raw TLS and WSS collide on TCP"
    );
    config.listeners[0].transport = "quic_udp".into();
    config.validate(false).unwrap();
    let json = serde_json::to_vec(&config).unwrap();
    let decoded: ListenerConfig = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, config);
    assert_eq!(decoded.schema_version, 1);
}
