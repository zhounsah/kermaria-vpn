use kvp_server::listeners::{Identity, ListenerConfig, ListenerController};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
#[path = "support/production_fixture.rs"]
mod support;

fn fixture_identity() -> Identity {
    // Independent ephemeral fixture only, never an installed/store identity.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca = CertificateDer::from(cert.cert.der().to_vec());
    Identity {
        certificate: kvp_transport_quic::server_identity::from_pkcs8(
            vec![ca.clone()],
            PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap(),
        ca,
        crl: None,
        delta_crl: None,
        active: false,
        lab_active_alpn: false,
    }
}

#[test]
fn explicit_empty_and_all_disabled_are_valid_without_an_implicit_bootstrap() {
    let empty = ListenerConfig {
        schema_version: 1,
        revision: 1,
        listeners: vec![],
    };
    empty.validate(false).unwrap();
    empty.validate(true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-created.json");
    assert!(ListenerConfig::provision_ssl_tls(&path, &[], false).is_err());
    assert!(!path.exists());
}

#[tokio::test]
async fn idle_engine_waits_for_shutdown_instead_of_exiting_on_an_empty_accept_set() {
    let fixture = support::Fixture::empty();
    let journal = fixture.directory.path().join("independent-empty-test-journal");
    std::fs::write(&journal, []).unwrap();
    let (_source, verified) = kvp_server::PolicySource::open_production(fixture.files.clone(), journal, &[7; 32]).unwrap();
    assert!(verified.policy().bindings.is_empty(), "fixture must grant no data");
    let path = fixture.directory.path().join("idle-listeners.json");
    std::fs::write(&path, br#"{"schema_version":1,"revision":1,"listeners":[]}"#).unwrap();
    let mut identity = fixture_identity();
    identity.active = true;
    let server = kvp_server::Server::with_listener_config(path, identity, verified,
        Some(vec!["10.240.5.2".parse().unwrap()])).await.unwrap();
    let (stop, receiver) = tokio::sync::oneshot::channel::<()>();
    let run = server.run(async { let _ = receiver.await; });
    tokio::pin!(run);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(80), &mut run).await.is_err(), "idle engine exited before shutdown");
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), run).await.unwrap();
}

#[tokio::test]
async fn refused_bind_is_observable_without_replacing_active_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = ListenerConfig::ssl_tls(&[occupied.local_addr().unwrap()]);
    config.listeners[0].enabled = false;
    let original = serde_json::to_vec(&config).unwrap();
    std::fs::write(&path, &original).unwrap();
    let controller = ListenerController::open(path.clone(), fixture_identity())
        .await
        .unwrap();
    let mut next = config.clone();
    next.revision = 2;
    next.listeners[0].enabled = true;
    assert!(controller.apply(next).await.is_err());
    let runtime = controller.runtime();
    assert_eq!(runtime.config, config);
    assert!(runtime.live.is_empty());
    assert_eq!(runtime.attempts.len(), 1);
    assert_eq!(runtime.attempts[0].state, "failed");
    assert_eq!(runtime.attempts[0].phase, "bind");
    assert!(runtime.attempts[0]
        .last_error
        .as_ref()
        .is_some_and(|x| !x.is_empty()));
    assert_eq!(std::fs::read(&path).unwrap(), original);
    // Never acknowledge a stale in-memory configuration after external change.
    std::fs::write(&path, b"{}").unwrap();
    assert!(controller
        .apply(config)
        .await
        .err()
        .expect("changed source must fail")
        .contains("corrompue"));
}

#[tokio::test]
async fn persistence_failure_preserves_revision_and_never_overwrites_foreign_temp() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let mut config = ListenerConfig::ssl_tls(&["127.0.0.1:18887".parse().unwrap()]);
    config.listeners[0].enabled = false;
    let original = serde_json::to_vec(&config).unwrap();
    std::fs::write(&path, &original).unwrap();
    let controller = ListenerController::open(path.clone(), fixture_identity())
        .await
        .unwrap();
    let foreign = path.with_extension("revision-2.tmp");
    std::fs::write(&foreign, b"owned by another operation").unwrap();
    let mut next = config.clone();
    next.revision = 2;
    assert!(controller.apply(next).await.is_err());
    assert_eq!(controller.runtime().config, config);
    assert_eq!(std::fs::read(path).unwrap(), original);
    assert_eq!(
        std::fs::read(foreign).unwrap(),
        b"owned by another operation"
    );
}

#[tokio::test]
async fn configured_disabled_revision_commits_without_creating_a_listener() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let mut config = ListenerConfig::ssl_tls(&["127.0.0.1:18886".parse().unwrap()]);
    config.listeners[0].enabled = false;
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let controller = ListenerController::open(path.clone(), fixture_identity())
        .await
        .unwrap();
    config.revision = 2;
    let runtime = controller.apply(config.clone()).await.unwrap();
    assert_eq!(runtime.config, config);
    assert!(runtime.live.is_empty());
    assert!(runtime.attempts.is_empty());
    assert_eq!(
        serde_json::from_slice::<ListenerConfig>(&std::fs::read(path).unwrap()).unwrap(),
        config
    );
}
