use super::*;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};

struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
    signer: Ed25519KeyPair,
    first: Publication,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let now = wall_now().unwrap();
        let statement = Statement {
            version: 1,
            mode: "LAB_ONLY".into(),
            authority_id: "authority-a".into(),
            organization: "org-a".into(),
            revision: 1,
            policy_sha256: "a".repeat(64),
            previous_sha256: "0".repeat(64),
            publication_id: "1".repeat(64),
            issued_at: now - 1,
            expires_at: now + 120,
            revoked_certificates: vec![],
        };
        let first = Self::sign(&signer, &statement);
        let config = Config {
            mode: "LAB_ONLY".into(),
            authority_id: statement.authority_id.clone(),
            organization: statement.organization.clone(),
            issuer_public_key: signer.public_key().as_ref().to_vec(),
            checkpoint: Checkpoint {
                revision: 1,
                document_sha256: kvp_policy::fingerprint(&first.document),
            },
            store: dir.path().join("authority.journal"),
            server_certificate: "unused".into(),
            server_key: "unused".into(),
            client_ca: "unused".into(),
            publisher_sha256: "b".repeat(64),
            reader_sha256: "c".repeat(64),
        };
        let mut bytes = serde_json::to_vec(&first).unwrap();
        bytes.push(b'\n');
        std::fs::write(&config.store, bytes).unwrap();
        Self {
            _dir: dir,
            config,
            signer,
            first,
        }
    }
    fn sign(signer: &Ed25519KeyPair, s: &Statement) -> Publication {
        let document = serde_json::to_vec(s).unwrap();
        let signature = signer.sign(&signing_message(&document)).as_ref().to_vec();
        Publication {
            document,
            signature,
        }
    }
    fn next(&self) -> Publication {
        let mut s: Statement = serde_json::from_slice(&self.first.document).unwrap();
        s.revision = 2;
        s.previous_sha256 = kvp_policy::fingerprint(&self.first.document);
        s.publication_id = "2".repeat(64);
        Self::sign(&self.signer, &s)
    }
}

#[test]
fn durable_revision_equivocation_idempotence_and_external_checkpoint() {
    let f = Fixture::new();
    let mut authority = Authority::open(f.config.clone()).unwrap();
    let next = f.next();
    assert_eq!(authority.publish(next.clone()).unwrap(), "published");
    let size = authority.file.metadata().unwrap().len();
    assert_eq!(authority.publish(next.clone()).unwrap(), "unchanged");
    assert_eq!(authority.file.metadata().unwrap().len(), size);
    assert!(matches!(
        authority.publish(f.first.clone()),
        Err(Error::Conflict)
    ));
    let mut s = next.verify(&f.config).unwrap();
    s.policy_sha256 = "d".repeat(64);
    assert!(matches!(
        authority.publish(Fixture::sign(&f.signer, &s)),
        Err(Error::Conflict)
    ));
    s.revision = 3;
    s.previous_sha256 = kvp_policy::fingerprint(&next.document);
    s.publication_id = "1".repeat(64); // Réutilisation d'un ID historique.
    assert!(matches!(
        authority.publish(Fixture::sign(&f.signer, &s)),
        Err(Error::Conflict)
    ));
    drop(authority);
    let mut restarted = Authority::open(f.config.clone()).unwrap();
    assert!(matches!(
        restarted.publish(f.first.clone()),
        Err(Error::Conflict)
    ));
    drop(restarted);
    // Le checkpoint indépendant avancé détecte une restauration cohérente du
    // seul journal. Restaurer aussi la config ne fait pas partie de la garantie.
    let mut floor = f.config.clone();
    floor.checkpoint = Checkpoint {
        revision: 2,
        document_sha256: kvp_policy::fingerprint(&next.document),
    };
    let mut old = serde_json::to_vec(&f.first).unwrap();
    old.push(b'\n');
    std::fs::write(&floor.store, old).unwrap();
    assert!(matches!(Authority::open(floor), Err(Error::Conflict)));
}

#[test]
fn invalid_signature_scope_chain_time_and_revocation_are_closed() {
    let f = Fixture::new();
    let mut authority = Authority::open(f.config.clone()).unwrap();
    let next = f.next();
    let mut bad = next.clone();
    bad.signature[0] ^= 1;
    assert!(matches!(authority.publish(bad), Err(Error::Invalid)));
    let stranger_key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let stranger = Ed25519KeyPair::from_pkcs8(stranger_key.as_ref()).unwrap();
    let unsigned = next.verify(&f.config).unwrap();
    assert!(matches!(
        authority.publish(Fixture::sign(&stranger, &unsigned)),
        Err(Error::Invalid)
    ));
    for mutation in 0..7 {
        let mut s = next.verify(&f.config).unwrap();
        match mutation {
            0 => s.organization = "other".into(),
            1 => s.authority_id = "other".into(),
            2 => s.previous_sha256 = "f".repeat(64),
            3 => {
                s.issued_at += 200;
                s.expires_at += 200;
            }
            4 => s.expires_at = s.issued_at + 301,
            5 => s.expires_at = wall_now().unwrap(),
            _ => s.revoked_certificates = vec!["e".repeat(64), "e".repeat(64)],
        }
        assert!(authority.publish(Fixture::sign(&f.signer, &s)).is_err());
    }
    let mut s = next.verify(&f.config).unwrap();
    s.revoked_certificates = vec!["e".repeat(64)];
    authority.publish(Fixture::sign(&f.signer, &s)).unwrap();
    let query = || Request::Observe {
        organization: "org-a".into(),
        revision: 2,
        policy_sha256: "a".repeat(64),
        certificate_sha256: "e".repeat(64),
        nonce: "9".repeat(64),
    };
    assert_eq!(
        authority
            .handle(&f.config.reader_sha256, query())
            .unwrap()
            .status,
        "revoked"
    );
    assert_eq!(
        authority
            .handle(&f.config.publisher_sha256, query())
            .unwrap()
            .status,
        "forbidden"
    );
    authority.last_wall = u64::MAX;
    assert!(authority.handle(&f.config.reader_sha256, query()).is_err());
    authority.last_wall = 0;
    assert!(authority.publish(next).is_err()); // L'horloge reste empoisonnée.
}

#[test]
fn exclusive_store_malformed_missing_and_write_uncertainty() {
    for fault in [1, 2] {
        let f = Fixture::new();
        let mut authority = Authority::open(f.config.clone()).unwrap();
        assert!(Authority::open(f.config.clone()).is_err());
        let mut linked = f.config.clone();
        linked.store = f._dir.path().join("alias");
        std::fs::hard_link(&f.config.store, &linked.store).unwrap();
        assert!(Authority::open(linked).is_err());
        authority.fault = fault;
        assert!(matches!(authority.publish(f.next()), Err(Error::Store)));
        authority.fault = 0;
        assert!(authority.publish(f.next()).is_err());
        drop(authority);
        if fault == 1 {
            assert!(Authority::open(f.config.clone()).is_err());
        } else {
            // Un sync incertain peut avoir laissé une entrée complète. Elle est
            // relue/signée au redémarrage ; aucun ACK n'avait été envoyé.
            let recovered = Authority::open(f.config.clone()).unwrap();
            assert_eq!(recovered.statement.revision, 2);
        }
    }
    let f = Fixture::new();
    for bytes in [
        vec![],
        b"{}\n".to_vec(),
        b"{}".to_vec(),
        vec![b'x'; MAX_MESSAGE + 1],
    ] {
        std::fs::write(&f.config.store, bytes).unwrap();
        assert!(Authority::open(f.config.clone()).is_err());
    }
    let mut config = f.config.clone();
    config.store = f._dir.path().join("absent");
    assert!(Authority::open(config.clone()).is_err());
    assert!(!config.store.exists());
}

#[test]
fn client_rejects_replayed_nonce_altered_reply_and_expired_signed_statement() {
    let f = Fixture::new();
    let request = Request::Observe {
        organization: "org-a".into(),
        revision: 1,
        policy_sha256: "a".repeat(64),
        certificate_sha256: "e".repeat(64),
        nonce: "9".repeat(64),
    };
    for mutation in 0..8 {
        let mut reply = Reply {
            status: "current".into(),
            nonce: Some("9".repeat(64)),
            publication: Some(f.first.clone()),
        };
        assert!(transport::check_reply(&f.config, &request, &reply).is_ok());
        match mutation {
            0 => reply.nonce = Some("8".repeat(64)),
            1 => reply.publication.as_mut().unwrap().signature[0] ^= 1,
            2 => reply.publication = None,
            3 => reply.status = "connected".into(),
            4 => reply.status = "revoked".into(),
            5 => {
                let mut s = f.first.verify(&f.config).unwrap();
                s.revision = 2;
                reply.publication = Some(Fixture::sign(&f.signer, &s));
            }
            6 => {
                let mut s = f.first.verify(&f.config).unwrap();
                s.expires_at = wall_now().unwrap();
                reply.publication = Some(Fixture::sign(&f.signer, &s));
            }
            _ => {
                let mut s = f.first.verify(&f.config).unwrap();
                s.policy_sha256 = "f".repeat(64);
                reply.publication = Some(Fixture::sign(&f.signer, &s));
            }
        }
        assert!(transport::check_reply(&f.config, &request, &reply).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn noncooperating_edit_poison_and_symlink_rejection() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    let mut authority = Authority::open(f.config.clone()).unwrap();
    std::fs::write(&f.config.store, b"corrupt\n").unwrap();
    assert!(authority.publish(f.next()).is_err());
    drop(authority);
    let mut config = f.config.clone();
    config.store = f._dir.path().join("symbolic");
    symlink(&f.config.store, &config.store).unwrap();
    assert!(Authority::open(config).is_err());
}
